package spa

import (
	"strings"
	"testing"

	"host-agent/conf"
	"host-agent/firewall"
)

// 改代理端口后，即使 SPA 配置本身一个字段都没动，也必须判定为"运行配置已变化"，
// 否则 Apply 会跳过重启，XDP 继续守旧端口（nft 已放行新端口，形成缝隙）。
func TestSameAsRunningDetectsServicePortChange(t *testing.T) {
	sshPort, webPort, tuiPort := 22, 443, 22222
	p := firewall.Policy{
		ServiceConfig: firewall.ServiceConfigBody{
			SSHPort:      &sshPort,
			WebPort:      &webPort,
			SSHProxyPort: &tuiPort,
		},
	}
	old := firewall.Current()
	defer firewall.SetCurrentPolicy(old)
	firewall.SetCurrentPolicy(p)

	cfg := conf.SPAConfig{
		Enabled:  true,
		Key:      strings.Repeat("30", 32),
		Services: []string{"tuiproxy", "web"},
		UDPPort:  62222,
		Trusted:  []string{"10.0.0.1"},
	}

	m := &Manager{running: true, cur: cfg, curPorts: []uint16{22222, 443}}

	if !m.sameAsRunning(cfg) {
		t.Fatal("配置未变，不应判定为变化")
	}

	// 只改 tui 代理端口，SPAConfig 完全没动
	tuiPort = 22022
	p.ServiceConfig.SSHProxyPort = &tuiPort
	firewall.SetCurrentPolicy(p)

	if m.sameAsRunning(cfg) {
		t.Fatal("代理端口已从 22222 改为 22022，仍判定为未变化 —— XDP 不会重启")
	}

	// 改的是不受 SPA 保护的宿主机 SSH 端口，不应触发重启
	tuiPort = 22222
	p.ServiceConfig.SSHProxyPort = &tuiPort
	sshPort = 2022
	p.ServiceConfig.SSHPort = &sshPort
	firewall.SetCurrentPolicy(p)

	if !m.sameAsRunning(cfg) {
		t.Fatal("宿主机 SSH 端口不在受保护列表，不应触发 SPA 重启")
	}
}

// 端口集合比较应忽略顺序。
func TestSamePortSet(t *testing.T) {
	cases := []struct {
		a, b []uint16
		want bool
	}{
		{[]uint16{443, 22222}, []uint16{22222, 443}, true},
		{[]uint16{443}, []uint16{443}, true},
		{[]uint16{443, 22222}, []uint16{443}, false},
		{[]uint16{443}, []uint16{443, 23389}, false},
		{[]uint16{443}, []uint16{8443}, false},
		{nil, nil, true},
	}
	for _, c := range cases {
		if got := samePortSet(c.a, c.b); got != c.want {
			t.Errorf("samePortSet(%v, %v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
