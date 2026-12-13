package firewall

import (
	"strings"
	"testing"
)

// setTestContainerIPs 临时替换容器 IP 缓存，测试结束恢复
func setTestContainerIPs(t *testing.T, ips map[string]string) {
	t.Helper()
	ipMu.Lock()
	old := containerIPs
	containerIPs = ips
	ipMu.Unlock()
	t.Cleanup(func() {
		ipMu.Lock()
		containerIPs = old
		ipMu.Unlock()
	})
}

// TestRenderScriptOmitsFixedObjects 锁定模板拆分边界：
// 策略脚本里不能出现表结构、ACL set 和固定链——它们由 ensureTable 独占维护。
func TestRenderScriptOmitsFixedObjects(t *testing.T) {
	setTestContainerIPs(t, map[string]string{
		"bastionx-web":       "1.1.10.10",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	})

	script := DefaultPolicy().RenderScript()
	for _, forbidden := range []string{
		"bastionx-prerouting-filter",
		"bastionx-postrouting",
		"bastionx-whitelist",
		"bastionx-blacklist",
		"bastionx-phys-if {\n\t\ttype ifname",
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("策略脚本不应包含固定结构 %q:\n%s", forbidden, script)
		}
	}
}

// TestParseNftBlocks 验证策略脚本能按花括号配对提取出 3 条链 + 4 个 map，
// 且不会把 table 外壳当成块。
func TestParseNftBlocks(t *testing.T) {
	setTestContainerIPs(t, map[string]string{
		"bastionx-web":       "1.1.10.10",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	})

	blocks := parseNftBlocks(DefaultPolicy().RenderScript())
	if len(blocks) != 7 {
		t.Fatalf("应解析出 7 个对象（3 chain + 4 map），实际 %d 个", len(blocks))
	}

	got := map[string]string{}
	for _, b := range blocks {
		got[b.kind+" "+b.name] = b.body
	}
	for _, want := range []string{
		"chain bastionx-dnat",
		"chain bastionx-input",
		"chain bastionx-forward",
		"map ssh_policy",
		"map web_policy",
		"map ssh_proxy_policy",
		"map rdp_proxy_policy",
	} {
		body, ok := got[want]
		if !ok {
			t.Errorf("缺少对象 %q", want)
			continue
		}
		if !strings.HasSuffix(strings.TrimSpace(body), "}") {
			t.Errorf("对象 %q 的花括号未闭合:\n%s", want, body)
		}
	}
}

// TestBuildPolicyReplaceScript 是本改动的核心约束：
// dnat/input/forward 三条策略链统一整链重建（delete + add），
// map 只 flush 元素，全程不删表、不删 map、不碰 ACL set。
func TestBuildPolicyReplaceScript(t *testing.T) {
	setTestContainerIPs(t, map[string]string{
		"bastionx-web":       "1.1.10.10",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	})

	sql, err := buildPolicyReplaceScript(parseNftBlocks(DefaultPolicy().RenderScript()))
	if err != nil {
		t.Fatalf("生成替换脚本失败: %v", err)
	}

	// 1. 不能整表重建
	if strings.Contains(sql, "delete table") {
		t.Fatalf("不允许重建整张表:\n%s", sql)
	}

	// 2. 三条策略链都要 delete chain 后重新 add chain
	for _, name := range policyRebuildChains {
		if !strings.Contains(sql, "delete chain inet "+TableName+" "+name) {
			t.Errorf("%s 应整链重建:\n%s", name, sql)
		}
		if !strings.Contains(sql, "chain "+name+" {") {
			t.Errorf("%s 缺少重建后的链定义:\n%s", name, sql)
		}
	}
	// 链对象不再靠 flush 原地改，避免两套实现并存
	if strings.Contains(sql, "flush chain") || strings.Contains(sql, "add rule inet ") {
		t.Errorf("链应走整链重建，不应再出现 flush chain / add rule:\n%s", sql)
	}

	// 3. map 只 flush + add element，不删对象
	if strings.Contains(sql, "delete map") {
		t.Errorf("map 不应删除重建:\n%s", sql)
	}
	if !strings.Contains(sql, "flush map inet "+TableName+" ssh_policy") {
		t.Errorf("map 应走 flush map:\n%s", sql)
	}
	if !strings.Contains(sql, "add element inet "+TableName+" ssh_policy { 0.0.0.0/0 : accept }") {
		t.Errorf("map 元素应以 add element 写入:\n%s", sql)
	}

	// 4. 不触碰 ACL set
	for _, forbidden := range []string{"flush set", "bastionx-whitelist", "bastionx-blacklist", "bastionx-prerouting-filter", "bastionx-postrouting"} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("替换脚本不应包含 %q:\n%s", forbidden, sql)
		}
	}

	// 5. 三条链的重建顺序在脚本里与 policyRebuildChains 一致（dnat 在最前）
	last := -1
	for _, name := range policyRebuildChains {
		idx := strings.Index(sql, "delete chain inet "+TableName+" "+name)
		if idx <= last {
			t.Errorf("%s 的 delete 顺序不符合预期:\n%s", name, sql)
		}
		last = idx
	}

	// 6. 规则内容完整
	for _, want := range []string{
		"dnat ip to 1.1.10.12:22222",
		"tcp dport 22 ip saddr vmap @ssh_policy",
		"ip daddr 1.1.10.13 tcp dport 23389 ip saddr vmap @rdp_proxy_policy",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("缺少内容 %q:\n%s", want, sql)
		}
	}
}

// TestBuildPolicyReplaceScriptRejectsFixedChain 防止模板写错时误删固定链：
// prerouting-filter 承载黑白名单，一旦被替换，ACL 就静默失效。
func TestBuildPolicyReplaceScriptRejectsFixedChain(t *testing.T) {
	blocks := []nftBlock{
		{kind: "chain", name: "bastionx-prerouting-filter", body: "chain bastionx-prerouting-filter {\n}"},
	}
	if _, err := buildPolicyReplaceScript(blocks); err == nil {
		t.Fatal("包含固定链时应拒绝替换")
	}
}

// TestForwardPortsFollowTargetNotListen 锁定 forward 链的端口语义：
// DNAT 改映射端口（webPort / sshProxyPort / rdpProxyPort 即对外监听端口）时，
// forward 放通的是 DNAT 之后的目的端口（容器侧端口，写死在模板里），
// 不能跟着对外监听端口一起变——否则映射端口一改，forward 匹配不到，
// 流量被 policy drop，而「服务端口并没有改」。
func TestForwardPortsFollowTargetNotListen(t *testing.T) {
	setTestContainerIPs(t, map[string]string{
		"bastionx-web":       "1.1.10.10",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	})

	p := DefaultPolicy()
	// 把三个对外映射端口全改成非常规值（模拟「提交修改映射端口」）
	web, tui, rdp := 8443, 12222, 13389
	p.ServiceConfig.WebPort = &web
	p.ServiceConfig.SSHProxyPort = &tui
	p.ServiceConfig.RDPProxyPort = &rdp

	script := p.RenderScript()

	// DNAT 侧要跟随映射端口
	for _, want := range []string{
		"tcp dport 8443 dnat ip to 1.1.10.10:443",
		"tcp dport 12222 dnat ip to 1.1.10.12:22222",
		"tcp dport 13389 dnat ip to 1.1.10.13:23389",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("DNAT 未跟随映射端口 %q:\n%s", want, script)
		}
	}

	// forward 侧必须仍是容器端口
	for _, want := range []string{
		"ip daddr 1.1.10.10 tcp dport 443",
		"ip daddr 1.1.10.10 tcp dport 80",
		"ip daddr 1.1.10.12 tcp dport 22222",
		"ip daddr 1.1.10.13 tcp dport 23389",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("forward 缺少容器端口放通 %q:\n%s", want, script)
		}
	}

	// forward 不应出现对外监听端口（改映射端口不得污染 forward）
	for _, bad := range []string{
		"ip daddr 1.1.10.10 tcp dport 8443",
		"ip daddr 1.1.10.12 tcp dport 12222",
		"ip daddr 1.1.10.13 tcp dport 13389",
	} {
		if strings.Contains(script, bad) {
			t.Errorf("forward 不应使用对外监听端口 %q:\n%s", bad, script)
		}
	}
}

// TestMapElementText 验证 map 元素从块文本里提取后能拼回合法的一行。
func TestMapElementText(t *testing.T) {
	body := `map web_policy {
	type ipv4_addr : verdict
	flags interval
	elements = {
		1.1.1.1 : accept,
		2.2.2.2-2.2.2.9 : drop
	}
}`

	got, ok := mapElementText(body)
	if !ok {
		t.Fatal("应提取出 elements")
	}
	want := "1.1.1.1 : accept, 2.2.2.2-2.2.2.9 : drop"
	if got != want {
		t.Errorf("提取结果不对\n got: %q\nwant: %q", got, want)
	}

	// 空 map：没有 elements 行
	if _, ok := mapElementText("map m {\n\ttype ipv4_addr : verdict\n\tflags interval\n}"); ok {
		t.Error("空 map 不应返回元素")
	}
}
