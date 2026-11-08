package firewall

import (
	"strings"
	"testing"
)

func TestInjectDNatRules(t *testing.T) {
	tmpl := `
table inet bastionx-firewalld {
	chain bastionx-dnat {
		type nat hook prerouting priority -100; policy accept;
		iifname @bastionx-phys-if tcp dport 443 dnat ip to 1.1.1.1:443
	}

	chain bastionx-input {
		type filter hook input priority 0; policy drop;
	}
}
`
	rules := []DNatPolicy{{ListenPort: 8080, Target: "10.0.0.5", TargetPort: 80, Position: 0}}
	out := injectDNatRules(tmpl, &rules)

	dnatIdx := strings.Index(out, "chain bastionx-dnat {")
	inputIdx := strings.Index(out, "chain bastionx-input {")
	ruleIdx := strings.Index(out, "tcp dport 8080 dnat ip to 10.0.0.5:80")
	if dnatIdx < 0 || inputIdx < 0 || ruleIdx < 0 {
		t.Fatalf("missing markers:\n%s", out)
	}
	if ruleIdx < dnatIdx || ruleIdx > inputIdx {
		t.Fatalf("rule not inside bastionx-dnat:\n%s", out)
	}
}

func TestInjectDNatForwardRules(t *testing.T) {
	tmpl := `
table inet bastionx-firewalld {
	chain bastionx-forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
	}
}
`
	rules := []DNatPolicy{
		{Target: "10.0.0.5", TargetPort: 80, ListenPort: 8080, Position: 0, Source: "192.168.1.10"},
	}
	out := injectDNatForwardRules(tmpl, &rules)
	if !strings.Contains(out, "ip daddr 10.0.0.5 tcp dport 80 accept") {
		t.Fatalf("missing forward accept:\n%s", out)
	}
	if !strings.Contains(out, "ip saddr 192.168.1.10 ip daddr 10.0.0.5") {
		t.Fatalf("missing source in forward:\n%s", out)
	}
}
