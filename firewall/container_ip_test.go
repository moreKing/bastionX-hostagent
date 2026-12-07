package firewall

import (
	"strings"
	"testing"
)

// TestRenderScriptDNATFollowsContainerIP 验证「按容器实际 IP 查漏补缺」：
// 容器未起（IP 缺失）时不生成指向空地址的 DNAT，容器就绪后规则目标
// 跟随容器 IP。这正是容器 start/stop 事件重放规则要达到的效果。
func TestRenderScriptDNATFollowsContainerIP(t *testing.T) {
	ipMu.Lock()
	old := containerIPs
	ipMu.Unlock()
	defer func() {
		ipMu.Lock()
		containerIPs = old
		ipMu.Unlock()
	}()

	p := DefaultPolicy()

	// 场景 1：容器都没起 —— 不应留下 "dnat ip to :port" 这种空目标规则
	ipMu.Lock()
	containerIPs = map[string]string{}
	ipMu.Unlock()
	noIP := p.RenderScript()
	for _, bad := range []string{"dnat ip to :", "ip daddr  tcp", "ip daddr :"} {
		if strings.Contains(noIP, bad) {
			t.Fatalf("容器 IP 缺失时不应生成空目标规则 %q:\n%s", bad, noIP)
		}
	}

	// 场景 2：容器启动后拿到 IP —— DNAT 目标应是容器实际 IP
	ipMu.Lock()
	containerIPs = map[string]string{
		"bastionx-web":       "1.1.10.10",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	}
	ipMu.Unlock()
	withIP := p.RenderScript()
	for _, want := range []string{
		"dnat ip to 1.1.10.10:443",
		"dnat ip to 1.1.10.10:80",
		"dnat ip to 1.1.10.12:22222",
		"dnat ip to 1.1.10.13:23389",
	} {
		if !strings.Contains(withIP, want) {
			t.Errorf("容器 IP 就绪后缺少 DNAT 规则 %q:\n%s", want, withIP)
		}
	}

	// 场景 3：IP 变化（容器重建） —— 新 IP 生效、旧 IP 不再出现
	ipMu.Lock()
	containerIPs = map[string]string{
		"bastionx-web":       "1.1.10.20",
		"bastionx-tui-proxy": "1.1.10.12",
		"bastionx-rdp-proxy": "1.1.10.13",
	}
	ipMu.Unlock()
	changed := p.RenderScript()
	if !strings.Contains(changed, "dnat ip to 1.1.10.20:443") {
		t.Errorf("容器 IP 变化后 DNAT 未更新到新 IP:\n%s", changed)
	}
	if strings.Contains(changed, "dnat ip to 1.1.10.10:") {
		t.Errorf("容器 IP 变化后旧 IP 的 DNAT 仍残留:\n%s", changed)
	}
}

// TestTrackedContainers 锁定参与 DNAT 的容器范围：
// 只有这三个容器的事件会触发规则重放，避免无关容器噪声。
func TestTrackedContainers(t *testing.T) {
	for _, name := range []string{"bastionx-web", "bastionx-tui-proxy", "bastionx-rdp-proxy"} {
		if !trackedContainers[name] {
			t.Errorf("%s 应在 DNAT 跟踪集合内", name)
		}
	}
	for _, name := range []string{"bastionx-server", "bastionx-postgres", "bastionx-redis"} {
		if trackedContainers[name] {
			t.Errorf("%s 不应在 DNAT 跟踪集合内", name)
		}
	}
}
