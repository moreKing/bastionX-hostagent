package firewall

import (
	"fmt"
	"net"
	"strings"
)

const maxDNat = 100

// AddDNat 添加一条 DNAT：校验 → 插入 position → 内存 → 存文件 → 更新防火墙
// 同一时刻最多 100 条，每次只加一条
func AddDNat(rule DNatPolicy) error {
	if err := validateDNat(rule); err != nil {
		return err
	}

	p := Current()
	list := []DNatPolicy{}
	if p.DNatPolicy != nil {
		list = append(list, *p.DNatPolicy...)
	}
	if len(list) >= maxDNat {
		return fmt.Errorf("DNAT 规则最多 %d 条", maxDNat)
	}

	// 按 position 插入（0..len，超出则追加末尾）
	pos := rule.Position
	if pos < 0 {
		pos = 0
	}
	if pos > len(list) {
		pos = len(list)
	}
	list = append(list, DNatPolicy{})
	copy(list[pos+1:], list[pos:])
	list[pos] = rule
	renumberDNat(list)

	p.DNatPolicy = &list
	return commitPolicy(p)
}

// DeleteDNat 按 position 删除一条并重排
func DeleteDNat(position int) error {
	p := Current()
	if p.DNatPolicy == nil || len(*p.DNatPolicy) == 0 {
		return fmt.Errorf("DNAT 规则不存在: position=%d", position)
	}
	list := append([]DNatPolicy{}, *p.DNatPolicy...)
	if position < 0 || position >= len(list) {
		return fmt.Errorf("position 越界: %d（共 %d 条）", position, len(list))
	}
	list = append(list[:position], list[position+1:]...)
	renumberDNat(list)

	p.DNatPolicy = &list
	return commitPolicy(p)
}

// commitPolicy 更新内存 → 保存文件 → 应用防火墙
func commitPolicy(p Policy) error {
	policyMu.Lock()
	cp := p
	currentPolicy = &cp
	policyMu.Unlock()

	if err := p.Save(); err != nil {
		return fmt.Errorf("保存策略失败: %w", err)
	}
	return p.Apply()
}

func renumberDNat(list []DNatPolicy) {
	for i := range list {
		list[i].Position = i
	}
}

// validateDNat 校验一条 DNAT 规则
func validateDNat(r DNatPolicy) error {
	if r.Target == "" {
		return fmt.Errorf("target 不能为空")
	}
	if ip := net.ParseIP(strings.TrimSpace(r.Target)); ip == nil || ip.To4() == nil {
		return fmt.Errorf("target 必须是合法 IPv4: %s", r.Target)
	}
	if r.ListenPort < 1 || r.ListenPort > 65535 {
		return fmt.Errorf("listenPort 必须在 1-65535: %d", r.ListenPort)
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return fmt.Errorf("targetPort 必须在 1-65535: %d", r.TargetPort)
	}
	return validateDNatSource(r.Source)
}

// validateDNatSource source 为空不限制；否则只能是 单IP / CIDR / 范围 三者之一，不可混用
func validateDNatSource(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.Contains(s, ",") || strings.Contains(s, " ") {
		return fmt.Errorf("source 只能是单个 IP、IP 段或 IP 范围其中一种，不能混用: %s", s)
	}

	// 范围 a-b
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		if len(parts) != 2 {
			return fmt.Errorf("source 范围格式应为 起始-结束: %s", s)
		}
		a := net.ParseIP(strings.TrimSpace(parts[0]))
		b := net.ParseIP(strings.TrimSpace(parts[1]))
		if a == nil || b == nil || a.To4() == nil || b.To4() == nil {
			return fmt.Errorf("source 范围两端须为 IPv4: %s", s)
		}
		return nil
	}

	// CIDR
	if strings.Contains(s, "/") {
		ip, _, err := net.ParseCIDR(s)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("source 非法 CIDR: %s", s)
		}
		return nil
	}

	// 单 IP
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("source 非法 IPv4: %s", s)
	}
	return nil
}

// renderDNatRule 生成一条 nft 规则；source 为空则不限制源 IP
func renderDNatRule(r DNatPolicy) string {
	src := strings.TrimSpace(r.Source)
	srcPart := ""
	if src != "" {
		srcPart = fmt.Sprintf("ip saddr %s ", src)
	}
	return fmt.Sprintf(
		"iifname @bastionx-phys-if %stcp dport %d dnat ip to %s:%d",
		srcPart, r.ListenPort, r.Target, r.TargetPort,
	)
}

// renderDNatForwardRule DNAT 后在 bastionx-forward 放通到 target（否则 policy drop）
func renderDNatForwardRule(r DNatPolicy) string {
	src := strings.TrimSpace(r.Source)
	srcPart := ""
	if src != "" {
		srcPart = fmt.Sprintf("ip saddr %s ", src)
	}
	return fmt.Sprintf(
		"iifname @bastionx-phys-if %sip daddr %s tcp dport %d accept",
		srcPart, r.Target, r.TargetPort,
	)
}

// injectDNatRules 在 bastionx-dnat 链内、ServiceConfig 规则之后插入 DNAT 规则
func injectDNatRules(script string, rules *[]DNatPolicy) string {
	if rules == nil || len(*rules) == 0 {
		return script
	}
	lines := make([]string, 0, len(*rules))
	for _, r := range *rules {
		lines = append(lines, renderDNatRule(r))
	}
	return injectIntoChain(script, "chain bastionx-dnat {", lines)
}

// injectDNatForwardRules 在 bastionx-forward 中为每条 DNAT 增加 accept，避免 policy drop
func injectDNatForwardRules(script string, rules *[]DNatPolicy) string {
	if rules == nil || len(*rules) == 0 {
		return script
	}
	lines := make([]string, 0, len(*rules))
	for _, r := range *rules {
		lines = append(lines, renderDNatForwardRule(r))
	}
	return injectIntoChain(script, "chain bastionx-forward {", lines)
}

// injectIntoChain 在指定 chain 收尾 \n\t} 前插入若干行（花括号配对定位）
func injectIntoChain(script, marker string, lines []string) string {
	if len(lines) == 0 {
		return script
	}
	idx := strings.Index(script, marker)
	if idx < 0 {
		return script
	}

	start := idx + len(marker) - 1
	depth := 0
	end := -1
	for i := start; i < len(script); i++ {
		switch script[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
				i = len(script)
			}
		}
	}
	if end < 0 {
		return script
	}

	nl := strings.LastIndex(script[:end], "\n")
	if nl < 0 {
		nl = end
	}

	var b strings.Builder
	for _, line := range lines {
		b.WriteString("\n\t\t")
		b.WriteString(line)
	}
	return script[:nl] + b.String() + script[nl:]
}
