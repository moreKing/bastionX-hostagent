package firewall

import (
	"fmt"
	"host-agent/conf"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// DefaultPolicyPath 配置文件默认路径（仅作文档参考；实际路径由启动参数 -config 必填）
const DefaultPolicyPath = "/var/bastionx/agent/hostagent.conf"

var policyPath = DefaultPolicyPath

// 当前生效策略：启动读入，读接口返回，修改先改内存再落盘
var (
	policyMu      sync.RWMutex
	currentPolicy *Policy
)

// ---- 类型 ----

type accessBody struct {
	Mode     string `json:"mode"`
	AllowIPs string `json:"allowIps"`
	DenyIPs  string `json:"denyIps"`
}

type ServiceConfigBody struct {
	SSHPort        *int       `json:"sshPort"`
	SSHEnabled     *bool      `json:"sshEnabled"`
	SSHAccess      accessBody `json:"sshAccess"`
	WebPort        *int       `json:"webPort"`
	WebAccess      accessBody `json:"webAccess"`
	SSHProxyPort   *int       `json:"sshProxyPort"`
	SSHProxyAccess accessBody `json:"sshProxyAccess"`
	RDPProxyPort   *int       `json:"rdpProxyPort"`
	RDPProxyAccess accessBody `json:"rdpProxyAccess"`
}

type DNatPolicy struct {
	Target      string `json:"target" `
	Source      string `json:"source"`
	ListenPort  uint   `json:"listenPort"`
	TargetPort  uint   `json:"targetPort"`
	Position    int    `json:"position"`
	Description string `json:"description"`
}

type Policy struct {
	Agent         conf.AgentConfig  `json:"agent"` // 进程运行参数（HTTP 端口/日志），存于 [agent] 段
	ServiceConfig ServiceConfigBody `json:"serviceConfig"`
	DNatPolicy    *[]DNatPolicy     `json:"dnatPolicy"`
	SPA           *conf.SPAConfig   `json:"spa,omitempty"` // SPA 单包授权配置（与 nft 策略共用同一份文件）
}

// ---- 全局实例 ----

// SetPolicyPath 覆盖配置文件路径（需在 LoadPolicy/Init 前调用）。
// Save() 回写的就是这个路径，因此启动时必须设置。
func SetPolicyPath(p string) {
	if p != "" {
		policyPath = p
	}
}

// LoadPolicy 读取并解析配置文件（[agent]/[service]/[spa]/[dnat.N]）。
//
// 文件不存在或格式错误一律返回 error，不做静默降级：配置写错时若回退到
// DefaultPolicy，会把防火墙规则重置成默认值（可能直接锁死 SSH），
// 让启动失败远比带着错误规则运行安全。
func LoadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DefaultPolicy(), fmt.Errorf("读取配置文件 %s: %w", path, err)
	}
	p, err := unmarshalPolicyINI(data)
	if err != nil {
		return DefaultPolicy(), fmt.Errorf("解析配置文件 %s: %w", path, err)
	}
	p.fillDefaults()
	if err := p.Agent.Validate(); err != nil {
		return p, fmt.Errorf("配置文件 %s: %w", path, err)
	}
	return p, nil
}

// SetCurrentPolicy 把已解析的配置装入内存（main 在 LoadPolicy 后调用）。
func SetCurrentPolicy(p Policy) {
	policyMu.Lock()
	cp := p
	currentPolicy = &cp
	policyMu.Unlock()
}

// Current 返回当前策略副本
func Current() Policy {
	policyMu.RLock()
	defer policyMu.RUnlock()
	if currentPolicy == nil {
		return DefaultPolicy()
	}
	return *currentPolicy
}

// DefaultPolicy 默认策略（无配置文件时）
func DefaultPolicy() Policy {
	sshPort := 22
	sshEnabled := true
	webPort := 443
	sshProxyPort := 22222
	rdpProxyPort := 23389
	denyFirst := accessBody{Mode: "deny-first"}

	return Policy{
		Agent: conf.DefaultAgentConfig(),
		ServiceConfig: ServiceConfigBody{
			SSHPort:        &sshPort,
			SSHEnabled:     &sshEnabled,
			SSHAccess:      denyFirst,
			WebPort:        &webPort,
			WebAccess:      denyFirst,
			SSHProxyPort:   &sshProxyPort,
			SSHProxyAccess: denyFirst,
			RDPProxyPort:   &rdpProxyPort,
			RDPProxyAccess: denyFirst,
		},
	}
}

// ---- Policy 方法 ----

// fillDefaults 补齐空字段
func (p *Policy) fillDefaults() {
	p.Agent.Normalize()
	if p.SPA == nil {
		def := conf.DefaultSPAConfig()
		p.SPA = &def
	}
	p.SPA.Normalize()
	d := DefaultPolicy()
	if p.ServiceConfig.SSHPort == nil {
		p.ServiceConfig.SSHPort = d.ServiceConfig.SSHPort
	}
	if p.ServiceConfig.SSHEnabled == nil {
		p.ServiceConfig.SSHEnabled = d.ServiceConfig.SSHEnabled
	}
	if p.ServiceConfig.WebPort == nil {
		p.ServiceConfig.WebPort = d.ServiceConfig.WebPort
	}
	if p.ServiceConfig.SSHProxyPort == nil {
		p.ServiceConfig.SSHProxyPort = d.ServiceConfig.SSHProxyPort
	}
	if p.ServiceConfig.RDPProxyPort == nil {
		p.ServiceConfig.RDPProxyPort = d.ServiceConfig.RDPProxyPort
	}
	if p.ServiceConfig.SSHAccess.Mode == "" {
		p.ServiceConfig.SSHAccess.Mode = "deny-first"
	}
	if p.ServiceConfig.WebAccess.Mode == "" {
		p.ServiceConfig.WebAccess.Mode = "deny-first"
	}
	if p.ServiceConfig.SSHProxyAccess.Mode == "" {
		p.ServiceConfig.SSHProxyAccess.Mode = "deny-first"
	}
	if p.ServiceConfig.RDPProxyAccess.Mode == "" {
		p.ServiceConfig.RDPProxyAccess.Mode = "deny-first"
	}
}

// Validate 校验 ServiceConfig：端口、mode、AllowIPs/DenyIPs
func (p Policy) Validate() error {
	sc := p.ServiceConfig
	if err := validatePort("sshPort", sc.SSHPort, true); err != nil {
		return err
	}
	if err := validatePort("webPort", sc.WebPort, false); err != nil {
		return err
	}
	if err := validatePort("sshProxyPort", sc.SSHProxyPort, false); err != nil {
		return err
	}
	if err := validatePort("rdpProxyPort", sc.RDPProxyPort, false); err != nil {
		return err
	}
	if err := validateAccess("sshAccess", sc.SSHAccess); err != nil {
		return err
	}
	if err := validateAccess("webAccess", sc.WebAccess); err != nil {
		return err
	}
	if err := validateAccess("sshProxyAccess", sc.SSHProxyAccess); err != nil {
		return err
	}
	return validateAccess("rdpProxyAccess", sc.RDPProxyAccess)
}

// Save 以 INI 格式写入配置文件。文件已存在时在原有内容上就地更新，
// 保留人工维护的注释、空行与段顺序（见 mergePolicyINI）；文件不存在才按模板生成。
func (p Policy) Save() error {
	data, err := p.encodeINI()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(policyPath), 0755); err != nil {
		return err
	}
	tmp := policyPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, policyPath)
}

// encodeINI 生成要落盘的 INI 文本：优先在现有文件上合并（保住注释），
// 文件不存在时退回模板。现有文件解析失败则直接报错，不静默覆盖人工内容。
func (p Policy) encodeINI() ([]byte, error) {
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return marshalPolicyINI(p)
		}
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	return mergePolicyINI(raw, p)
}

// Apply 生成 nft 脚本并写入内核。
// 只替换策略链（DNAT / input / forward 与 4 个 ACL map），
// 表、ACL set 和固定链保持原样——ACL 可能有上万条元素，不能因改端口而重灌。
func (p Policy) Apply() error {
	_, _ = RefreshContainerIPs()
	rules := p.RenderScript()
	if err := applyPolicyChains(rules); err != nil {
		return fmt.Errorf("写入链规则失败: %w", err)
	}
	SetLastScript(rules)
	return nil
}

// UpdateServiceConfig 校验 → 更新内存 → 保存文件 → 下发 nftables
func (p Policy) UpdateServiceConfig(sc ServiceConfigBody) error {
	p.ServiceConfig = sc
	p.fillDefaults()
	if err := p.Validate(); err != nil {
		return err
	}

	// 1. 提交到内存
	policyMu.Lock()
	cp := p
	currentPolicy = &cp
	policyMu.Unlock()

	// 2. 保存文件
	if err := p.Save(); err != nil {
		return fmt.Errorf("保存策略失败: %w", err)
	}

	// 3. 下发规则
	return p.Apply()
}

// RenderScript 用策略填充模板，生成「策略链部分」的 nft 脚本。
// 返回的文本含 chain/map 定义，由 applyPolicyChains 解析后整链替换；
// 不含表、ACL set 与 prerouting-filter / postrouting（那部分永不重建）。
func (p Policy) RenderScript() string {
	sc := p.ServiceConfig
	sshPort := intOr(sc.SSHPort, 22)
	sshEnabled := boolOr(sc.SSHEnabled, true)
	webPort := intOr(sc.WebPort, 443)
	sshProxyPort := intOr(sc.SSHProxyPort, 22222)
	rdpProxyPort := intOr(sc.RDPProxyPort, 23389)

	ips := ContainerIPs()
	server := ips["bastionx-web"]
	tui := ips["bastionx-tui-proxy"]
	rdp := ips["bastionx-rdp-proxy"]

	var inputRule string
	if sshEnabled {
		inputRule = fmt.Sprintf("tcp dport %d ip saddr vmap @ssh_policy", sshPort)
	} else {
		inputRule = fmt.Sprintf("tcp dport %d drop", sshPort)
	}

	script := fmt.Sprintf(bastionxFirewalldDefaultTemplate,
		webPort, server,
		80, server,
		sshProxyPort, tui,
		rdpProxyPort, rdp,
		inputRule,
		// forward 匹配 DNAT 之后的目的端口（容器端口，已在模板写死），
		// 与对外监听端口无关：改映射端口时不能改这里
		server,
		server,
		tui,
		rdp,
	)
	script = injectAccessElements(script, sc)
	// DNatPolicy：prerouting DNAT + forward 放通（否则 policy drop）
	script = injectDNatRules(script, p.DNatPolicy)
	script = injectDNatForwardRules(script, p.DNatPolicy)
	return dropEmptyIPRules(script)
}

// GetServiceConfig 读当前服务配置
func GetServiceConfig() ServiceConfigBody {
	return Current().ServiceConfig
}

// UpdateServiceConfig 校验并更新当前策略的服务配置
func UpdateServiceConfig(sc ServiceConfigBody) error {
	return Current().UpdateServiceConfig(sc)
}

// ---- 内部：校验 / 渲染辅助 ----

func validatePort(name string, p *int, required bool) error {
	if p == nil {
		if required {
			return fmt.Errorf("%s 不能为空", name)
		}
		return nil
	}
	if *p < 1 || *p > 65535 {
		return fmt.Errorf("%s 必须在 1-65535: %d", name, *p)
	}
	return nil
}

func validateAccess(field string, ac accessBody) error {
	mode := strings.ToLower(strings.TrimSpace(ac.Mode))
	if mode != "" && mode != "deny-first" && mode != "allow-first" {
		return fmt.Errorf("%s.mode 仅支持 deny-first/allow-first: %s", field, ac.Mode)
	}
	if len(ac.AllowIPs) > 512 {
		return fmt.Errorf("%s.allowIps 过长（最多 512 字符）", field)
	}
	if len(ac.DenyIPs) > 512 {
		return fmt.Errorf("%s.denyIps 过长（最多 512 字符）", field)
	}
	if err := validateIPListField(field+".allowIps", ac.AllowIPs); err != nil {
		return err
	}
	return validateIPListField(field+".denyIps", ac.DenyIPs)
}

func validateIPListField(field, s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := normalizeIPv4Entry(p); !ok {
			return fmt.Errorf("%s 含非法条目 %q（支持 单IP、CIDR、范围）", field, p)
		}
	}
	return nil
}

func injectAccessElements(script string, sc ServiceConfigBody) string {
	maps := map[string]accessBody{
		"ssh_policy":       sc.SSHAccess,
		"web_policy":       sc.WebAccess,
		"ssh_proxy_policy": sc.SSHProxyAccess,
		"rdp_proxy_policy": sc.RDPProxyAccess,
	}
	for name, ac := range maps {
		script = replaceMapElements(script, name, renderAccessElements(ac))
	}
	return script
}

func replaceMapElements(script, mapName, elements string) string {
	marker := "map " + mapName + " {"
	idx := strings.Index(script, marker)
	if idx < 0 {
		return script
	}
	rest := script[idx:]
	end := strings.Index(rest, "\n\t}")
	if end < 0 {
		return script
	}
	block := rest[:end+len("\n\t}")]
	if strings.Contains(block, "elements") {
		elemsStart := strings.Index(block, "elements")
		newBlock := strings.TrimRight(block[:elemsStart], " \t") + elements + "\n\t}"
		return script[:idx] + newBlock + script[idx+len(block):]
	}
	const flagsLine = "flags interval"
	fi := strings.Index(block, flagsLine)
	if fi < 0 {
		return script
	}
	insertAt := fi + len(flagsLine)
	newBlock := block[:insertAt] + "\n\t\t" + elements + block[insertAt:]
	return script[:idx] + newBlock + script[idx+len(block):]
}

// renderAccessElements 按 mode 顺序生成；末尾 0.0.0.0/0 accept 默认放行
func renderAccessElements(ac accessBody) string {
	allow := splitIPList(ac.AllowIPs)
	deny := splitIPList(ac.DenyIPs)

	mode := strings.ToLower(strings.TrimSpace(ac.Mode))
	var entries []string
	addAll := func(list []string, verdict string) {
		for _, item := range list {
			entries = append(entries, item+" : "+verdict)
		}
	}
	if mode == "allow-first" {
		addAll(allow, "accept")
		addAll(deny, "drop")
	} else {
		addAll(deny, "drop")
		addAll(allow, "accept")
	}
	entries = append(entries, "0.0.0.0/0 : accept")

	var b strings.Builder
	b.WriteString("elements = {\n\t\t")
	b.WriteString(strings.Join(entries, ",\n\t\t"))
	b.WriteString("\n\t}")
	return b.String()
}

func splitIPList(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if norm, ok := normalizeIPv4Entry(p); ok {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeIPv4Entry(s string) (string, bool) {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		if len(parts) != 2 {
			return "", false
		}
		start := strings.TrimSpace(parts[0])
		end := strings.TrimSpace(parts[1])
		if !isIPv4(start) || !isIPv4(end) {
			return "", false
		}
		return start + "-" + end, true
	}
	if strings.Contains(s, "/") {
		ip, _, err := net.ParseCIDR(s)
		if err != nil || ip.To4() == nil {
			return "", false
		}
		return s, true
	}
	if !isIPv4(s) {
		return "", false
	}
	return s, true
}

func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

func dropEmptyIPRules(script string) string {
	lines := strings.Split(script, "\n")
	out := lines[:0]
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.Contains(trim, "dnat ip to :") ||
			strings.Contains(trim, "ip daddr  tcp") ||
			strings.Contains(trim, "ip daddr :") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func intOr(p *int, def int) int {
	if p == nil || *p <= 0 {
		return def
	}
	return *p
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}
