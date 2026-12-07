// Package firewall：
//  1. bastionxFirewalldTemplate — 固定结构（ACL set、物理网卡集合、
//     prerouting-filter / postrouting），表不存在时才创建，之后永不重建
//  2. bastionxFirewalldDefaultTemplate — 随策略变化的 chain/map，
//     每次策略变更按对象粒度整链替换
//
// 策略存 INI（路径由启动参数 -config 必填），由 main 调 LoadPolicy 读入，
// 再按内存中的策略渲染规则下发给内核。
package firewall

import (
	"fmt"
	"strings"

	"host-agent/logger"
)

const TableName = "bastionx-firewalld"

// 固定链：不参与整链替换。模板里若出现同名对象说明模板被改错，直接拒绝。
var fixedChainNames = map[string]bool{
	"bastionx-prerouting-filter": true,
	"bastionx-postrouting":       true,
}

// Init：首次建出完整表；表已存在时只做增量替换 → 最后灌入 ACL set
func Init() error {
	if !nftAvailable() {
		return fmt.Errorf("nft 命令不可用")
	}

	// 先拉容器 IP，策略渲染要用
	if _, err := RefreshContainerIPs(); err != nil {
		logger.Warn("刷新容器 IP 失败: ", err)
	}
	logger.Debug("容器 IP: ", ContainerIPs())

	// 策略已由调用方（main）在 LoadPolicy 后装入内存，这里只按内存中的策略生成规则
	policy := Current()
	rules := policy.RenderScript()
	logger.Debug("配置文件: ", policyPath)

	created, err := ensureTable(rules)
	if err != nil {
		return err
	}

	// 建表时策略已一并写入；表本来就在（重启 / 升级）才走增量替换
	if !created {
		if err := applyPolicyChains(rules); err != nil {
			return fmt.Errorf("写入链规则失败: %w", err)
		}
	}
	SetLastScript(rules)

	// SQLite 白/黑名单 → ACL set（分批 1000，v4/v6 分开）
	if err := LoadIPsToNft(); err != nil {
		logger.Error("加载黑白名单失败: ", err)
	}

	logger.Info("防火墙已初始化: inet ", TableName)
	return nil
}

// ensureTable 保证表与固定结构存在。
//
// 表不存在：一个脚本建出完整表（固定结构 + 当前策略链/map），created=true 表示
// 策略已随建表下发，调用方无需再替换。
//
// 表已存在：绝不删表——ACL set 里可能存有几千到几万条元素，重建意味着全部清空重灌。
// 这里只补缺失对象、同步物理网卡集合，策略交给 applyPolicyChains 增量替换。
func ensureTable(rules string) (created bool, err error) {
	phys := listPhysicalIfaces()

	text, err := listTable()
	if err != nil {
		if !isNotExist(err) {
			return false, fmt.Errorf("读取 nft 表失败: %w", err)
		}

		blocks := parseNftBlocks(rules)
		if len(blocks) == 0 {
			return false, fmt.Errorf("策略渲染结果中没有 chain/map 定义")
		}
		for _, b := range blocks {
			if b.kind == "chain" && fixedChainNames[b.name] {
				return false, fmt.Errorf("策略脚本中包含固定链 %s，拒绝建表", b.name)
			}
		}

		var buf strings.Builder
		buf.WriteString(renderRootTemplate(phys))
		for _, b := range blocks {
			buf.WriteString("table inet " + TableName + " {\n" + b.body + "\n}\n")
		}
		if err := runNft(buf.String()); err != nil {
			return false, fmt.Errorf("创建根表失败: %w", err)
		}
		logger.Info("已创建 nft 表 inet ", TableName)
		return true, nil
	}

	if err := ensureMissingObjects(text); err != nil {
		return false, err
	}
	if err := syncPhysIf(phys); err != nil {
		return false, err
	}
	return false, nil
}

// renderRootTemplate 渲染固定结构。没有物理网卡时不写 elements 行：
// nft 会把空集合 elements = { } 判为语法错误，整个建表会失败。
func renderRootTemplate(phys []string) string {
	line := ""
	if len(phys) > 0 {
		line = "elements = { " + strings.Join(phys, ", ") + " }"
	}
	return fmt.Sprintf(bastionxFirewalldTemplate, line)
}

// ensureMissingObjects 补齐缺失的表对象（老版本升级、被外部误删）。
// 对象已存在时不会进入清单，因此这里的 add 不会与已有定义冲突。
func ensureMissingObjects(text string) error {
	for _, d := range missingObjectDecls(text) {
		if err := runNft(d.decl); err != nil {
			return fmt.Errorf("补齐 %s %s 失败: %w", d.kind, d.name, err)
		}
		logger.Info("已补齐缺失的 nft 对象: ", d.kind, " ", d.name)
	}
	return nil
}

type nftObjectDecl struct{ kind, name, decl string }

// missingObjectDecls 按 listTable 的输出找出缺失对象，返回需要执行的声明。
// 逐条执行而非一个 batch：某条失败不会连累其它对象。
func missingObjectDecls(text string) []nftObjectDecl {
	all := []nftObjectDecl{
		{"set", "bastionx-phys-if", fmt.Sprintf("add set inet %s bastionx-phys-if { type ifname; }", TableName)},
		{"set", "bastionx-whitelist", fmt.Sprintf("add set inet %s bastionx-whitelist { type ipv4_addr; }", TableName)},
		{"set", "bastionx-whitelist6", fmt.Sprintf("add set inet %s bastionx-whitelist6 { type ipv6_addr; }", TableName)},
		{"set", "bastionx-blacklist", fmt.Sprintf("add set inet %s bastionx-blacklist { type ipv4_addr; }", TableName)},
		{"set", "bastionx-blacklist6", fmt.Sprintf("add set inet %s bastionx-blacklist6 { type ipv6_addr; }", TableName)},

		// 固定链带上自身规则，否则补出来的空链会让 ACL / masquerade 失效
		{"chain", "bastionx-prerouting-filter", fmt.Sprintf(`add chain inet %s bastionx-prerouting-filter {
	type filter hook prerouting priority raw; policy accept;
	iifname @bastionx-phys-if ip saddr @bastionx-whitelist accept
	iifname @bastionx-phys-if ip6 saddr @bastionx-whitelist6 accept
	iifname @bastionx-phys-if ip saddr @bastionx-blacklist drop
	iifname @bastionx-phys-if ip6 saddr @bastionx-blacklist6 drop
}`, TableName)},
		{"chain", "bastionx-postrouting", fmt.Sprintf(`add chain inet %s bastionx-postrouting {
	type nat hook postrouting priority srcnat; policy accept;
	oifname @bastionx-phys-if masquerade
}`, TableName)},

		// 策略链只需骨架存在（随后会被整链替换），但声明必须完整，
		// 否则 applyPolicyChains 的 delete 会因对象不存在让整批回滚
		{"chain", "bastionx-dnat", fmt.Sprintf("add chain inet %s bastionx-dnat { type nat hook prerouting priority -100; policy accept; }", TableName)},
		{"chain", "bastionx-input", fmt.Sprintf("add chain inet %s bastionx-input { type filter hook input priority 0; policy drop; }", TableName)},
		{"chain", "bastionx-forward", fmt.Sprintf("add chain inet %s bastionx-forward { type filter hook forward priority 0; policy drop; }", TableName)},

		{"map", "ssh_policy", fmt.Sprintf("add map inet %s ssh_policy { type ipv4_addr : verdict; flags interval; }", TableName)},
		{"map", "web_policy", fmt.Sprintf("add map inet %s web_policy { type ipv4_addr : verdict; flags interval; }", TableName)},
		{"map", "ssh_proxy_policy", fmt.Sprintf("add map inet %s ssh_proxy_policy { type ipv4_addr : verdict; flags interval; }", TableName)},
		{"map", "rdp_proxy_policy", fmt.Sprintf("add map inet %s rdp_proxy_policy { type ipv4_addr : verdict; flags interval; }", TableName)},
	}

	var missing []nftObjectDecl
	for _, o := range all {
		if strings.Contains(text, o.kind+" "+o.name+" {") {
			continue
		}
		missing = append(missing, o)
	}
	return missing
}

// syncPhysIf 同步物理网卡集合。flush 与 add 放在同一个 batch 里，
// 避免中间出现空集合导致 iifname @bastionx-phys-if 全部不匹配。
func syncPhysIf(phys []string) error {
	if len(phys) == 0 {
		logger.Warn("未识别到物理网卡，保留现有 bastionx-phys-if 集合，避免规则全部失效")
		return nil
	}
	script := fmt.Sprintf("flush set inet %s bastionx-phys-if\n", TableName)
	script += fmt.Sprintf("add element inet %s bastionx-phys-if { %s }\n", TableName, strings.Join(phys, ", "))
	if err := runNft(script); err != nil {
		return fmt.Errorf("同步物理网卡集合失败: %w", err)
	}
	return nil
}

// applyPolicyChains 只替换随策略变化的对象，不触碰表、ACL set 与固定链：
// 三条策略链整链重建（delete + add），map 只 flush 元素、对象保留。
// 全部放进同一次 nft -f：nft 会把整批作为单个事务提交，不存在
// 「规则已删、新规则未生效」的空窗；任何一条失败则整批回滚，旧规则保持可用。
func applyPolicyChains(script string) error {
	sql, err := buildPolicyReplaceScript(parseNftBlocks(script))
	if err != nil {
		return err
	}
	return runNft(sql)
}

// policyRebuildChains 规则内容全部随策略变化的链，允许整链重建。
//
// 三条链都由模板按当前策略重新生成：dnat 随容器 IP / 端口 / DNatPolicy 变化
// （最多 4 条内置 + 100 条自定义），input 含 sshPort 与 22 端口放行，
// forward 含容器 IP 与代理端口。规则条数不固定，整链 delete + add 比逐条
// flush + add 更省事，也不会遗留上一版的多余规则。
var policyRebuildChains = []string{
	"bastionx-dnat",
	"bastionx-input",
	"bastionx-forward",
}

// isRebuildChain 判断链是否属于可整链重建的策略链
func isRebuildChain(name string) bool {
	for _, n := range policyRebuildChains {
		if n == name {
			return true
		}
	}
	return false
}

// rebuildChainScript 生成一条策略链的整链重建语句：delete chain + 重新 add chain。
// 按名称操作不同链的唯一实现，buildPolicyReplaceScript 亦复用此函数。
//
// 前提是该链已存在：同批 delete 不存在的对象会让整批回滚。
// Init 建表、ensureMissingObjects 补骨架都会保证它在位。
func rebuildChainScript(name, body string) string {
	return "delete chain inet " + TableName + " " + name + "\n" +
		"table inet " + TableName + " {\n" + body + "\n}\n"
}

// buildPolicyReplaceScript 把策略块拼成一次原子替换的 nft 脚本。
//
// 三条策略链（dnat/input/forward）统一走整链重建，其余对象「保留对象、原地替换内容」：
//   - map：flush map 后 add element，map 对象本身不删除（否则引用它的链会失败）
//   - set：完全不出现，黑白名单只由 AddListIP / DeleteListIP 精准增删
//
// 全部写在同一个 batch 里，由内核作为单个事务提交，失败即整批回滚。
func buildPolicyReplaceScript(blocks []nftBlock) (string, error) {
	if len(blocks) == 0 {
		return "", fmt.Errorf("策略渲染结果中没有 chain/map 定义")
	}

	for _, b := range blocks {
		if b.kind == "chain" && fixedChainNames[b.name] {
			return "", fmt.Errorf("策略脚本中包含固定链 %s，拒绝替换", b.name)
		}
	}

	var buf strings.Builder
	for _, b := range blocks {
		switch {
		case b.kind == "chain" && isRebuildChain(b.name):
			buf.WriteString(rebuildChainScript(b.name, b.body))

		case b.kind == "chain":
			// 模板新增了未登记的策略链：显式报错，避免静默走错替换路径
			return "", fmt.Errorf("链 %s 未登记为策略链，拒绝替换", b.name)

		case b.kind == "map":
			buf.WriteString("flush map inet " + TableName + " " + b.name + "\n")
			if elems, ok := mapElementText(b.body); ok {
				buf.WriteString("add element inet " + TableName + " " + b.name + " { " + elems + " }\n")
			}
		}
	}

	return buf.String(), nil
}

// mapElementText 取出 map 块里 elements = { ... } 的内容，规整成一行。
// 没有 elements（空 map）时返回 false，调用方只做 flush。
func mapElementText(body string) (string, bool) {
	const marker = "elements = {"
	idx := strings.Index(body, marker)
	if idx < 0 {
		return "", false
	}

	start := idx + len(marker)
	depth := 1
	end := -1
	for i := start; i < len(body) && end < 0; i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
			}
		}
	}
	if end < 0 {
		return "", false
	}

	var parts []string
	for _, l := range strings.Split(body[start:end], "\n") {
		l = strings.TrimSpace(l)
		// 元素之间本来就用逗号分隔，剥掉行尾逗号再用 ", " 重新连接
		l = strings.TrimSuffix(l, ",")
		if l != "" {
			parts = append(parts, l)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ", "), true
}

// nftBlock 策略脚本中的一个 chain 或 map 定义块
type nftBlock struct {
	kind string // "chain" / "map"
	name string
	body string // 含头行的完整块文本
}

// parseNftBlocks 按花括号配对提取 chain/map 定义块，忽略 table 外壳与其它行。
func parseNftBlocks(script string) []nftBlock {
	lines := strings.Split(script, "\n")
	var out []nftBlock

	for i := 0; i < len(lines); i++ {
		trim := strings.TrimSpace(lines[i])
		var kind string
		switch {
		case strings.HasPrefix(trim, "chain "):
			kind = "chain"
		case strings.HasPrefix(trim, "map "):
			kind = "map"
		default:
			continue
		}

		rest := strings.TrimPrefix(trim, kind+" ")
		brace := strings.Index(rest, "{")
		if brace < 0 {
			continue
		}
		name := strings.TrimSpace(rest[:brace])

		body := []string{lines[i]}
		depth := strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		j := i + 1
		for j < len(lines) && depth > 0 {
			body = append(body, lines[j])
			depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			j++
		}

		out = append(out, nftBlock{kind: kind, name: name, body: strings.Join(body, "\n")})
		i = j - 1
	}
	return out
}

// isNotExist 判断 nft 是否因对象不存在而报错
func isNotExist(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist")
}

func runNft(script string) error {
	if strings.TrimSpace(script) == "" {
		return fmt.Errorf("空的 nft 脚本")
	}
	return execNft(script)
}

func nftAvailable() bool {
	return lookPathNft()
}
