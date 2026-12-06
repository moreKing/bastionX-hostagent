package firewall

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/ini.v1"

	"host-agent/conf"
)

// Policy 的 INI 序列化/反序列化（使用 gopkg.in/ini.v1）。
//
// 段结构：
//
//	[agent]    AgentConfig：HTTP 端口与日志参数
//	[service]  ServiceConfigBody 全部字段；指针字段写空串表示 nil
//	[spa]      SPAConfig；services/trusted 用逗号分隔
//	[dnat.N]   第 N 条 DNAT 规则，N 从 0 递增
//
// ini.v1 会自动为含特殊字符（#、;、引号、换行）的值加引号并在读取时还原，
// 因此描述字段无需额外转义。
//
// 写盘有两条路径：marshalPolicyINI 从零生成（新文件），mergePolicyINI 在
// 现有文件上改值（保住人工注释与排版）。

// marshalPolicyINI 把 Policy 编码为 INI 文本。
func marshalPolicyINI(p Policy) ([]byte, error) {
	f := ini.Empty()

	ag, err := f.NewSection("agent")
	if err != nil {
		return nil, err
	}
	setKey(ag, "httpPort", strconv.Itoa(p.Agent.HTTPPort))
	setKey(ag, "logPath", p.Agent.LogPath)
	setKey(ag, "logLevel", p.Agent.LogLevel)

	sc := p.ServiceConfig
	sec, err := f.NewSection("service")
	if err != nil {
		return nil, err
	}
	setIntPtr(sec, "sshPort", sc.SSHPort)
	setBoolPtr(sec, "sshEnabled", sc.SSHEnabled)
	setAccess(sec, "sshAccess", sc.SSHAccess)
	setIntPtr(sec, "webPort", sc.WebPort)
	setAccess(sec, "webAccess", sc.WebAccess)
	setIntPtr(sec, "sshProxyPort", sc.SSHProxyPort)
	setAccess(sec, "sshProxyAccess", sc.SSHProxyAccess)
	setIntPtr(sec, "rdpProxyPort", sc.RDPProxyPort)
	setAccess(sec, "rdpProxyAccess", sc.RDPProxyAccess)

	if p.SPA != nil {
		s, err := f.NewSection("spa")
		if err != nil {
			return nil, err
		}
		setKey(s, "enabled", strconv.FormatBool(p.SPA.Enabled))
		setKey(s, "key", p.SPA.Key)
		setKey(s, "services", strings.Join(p.SPA.Services, ","))
		setKey(s, "udpPort", strconv.Itoa(int(p.SPA.UDPPort)))
		setKey(s, "trusted", strings.Join(p.SPA.Trusted, ","))
	}

	if p.DNatPolicy != nil {
		for i, r := range *p.DNatPolicy {
			s, err := f.NewSection(fmt.Sprintf("dnat.%d", i))
			if err != nil {
				return nil, err
			}
			setKey(s, "target", r.Target)
			setKey(s, "source", r.Source)
			setKey(s, "listenPort", strconv.FormatUint(uint64(r.ListenPort), 10))
			setKey(s, "targetPort", strconv.FormatUint(uint64(r.TargetPort), 10))
			setKey(s, "position", strconv.Itoa(r.Position))
			setKey(s, "description", r.Description)
		}
	}

	var buf bytes.Buffer
	buf.WriteString("# bastionx firewall policy (INI)\n")
	buf.WriteString("# 由 hostagent 自动生成；手工修改后重启服务生效\n\n")
	if _, err := f.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// mergePolicyINI 在已有 INI 文本上就地更新配置值。
//
// 与 marshalPolicyINI 的区别是"改值"而非"重新生成"：文件里人工维护的注释、
// 空行、段顺序都会保留下来，只有键值被替换。键不存在时才新建（新建键没有注释）。
// 现有的 dnat 段多于当前规则数时删除多余段，规则被删时不会留残段。
func mergePolicyINI(raw []byte, p Policy) ([]byte, error) {
	f, err := ini.Load(raw)
	if err != nil {
		return nil, fmt.Errorf("解析现有配置失败: %w", err)
	}

	ag := f.Section("agent")
	upsertKey(ag, "httpPort", strconv.Itoa(p.Agent.HTTPPort))
	upsertKey(ag, "logPath", p.Agent.LogPath)
	upsertKey(ag, "logLevel", p.Agent.LogLevel)

	sc := p.ServiceConfig
	sec := f.Section("service")
	upsertIntPtr(sec, "sshPort", sc.SSHPort)
	upsertBoolPtr(sec, "sshEnabled", sc.SSHEnabled)
	upsertAccess(sec, "sshAccess", sc.SSHAccess)
	upsertIntPtr(sec, "webPort", sc.WebPort)
	upsertAccess(sec, "webAccess", sc.WebAccess)
	upsertIntPtr(sec, "sshProxyPort", sc.SSHProxyPort)
	upsertAccess(sec, "sshProxyAccess", sc.SSHProxyAccess)
	upsertIntPtr(sec, "rdpProxyPort", sc.RDPProxyPort)
	upsertAccess(sec, "rdpProxyAccess", sc.RDPProxyAccess)

	if p.SPA != nil {
		s := f.Section("spa")
		upsertKey(s, "enabled", strconv.FormatBool(p.SPA.Enabled))
		upsertKey(s, "key", p.SPA.Key)
		upsertKey(s, "services", strings.Join(p.SPA.Services, ","))
		upsertKey(s, "udpPort", strconv.Itoa(int(p.SPA.UDPPort)))
		upsertKey(s, "trusted", strings.Join(p.SPA.Trusted, ","))
	}

	count := 0
	if p.DNatPolicy != nil {
		count = len(*p.DNatPolicy)
		for i, r := range *p.DNatPolicy {
			s := f.Section(fmt.Sprintf("dnat.%d", i))
			upsertKey(s, "target", r.Target)
			upsertKey(s, "source", r.Source)
			upsertKey(s, "listenPort", strconv.FormatUint(uint64(r.ListenPort), 10))
			upsertKey(s, "targetPort", strconv.FormatUint(uint64(r.TargetPort), 10))
			upsertKey(s, "position", strconv.Itoa(r.Position))
			upsertKey(s, "description", r.Description)
		}
	}
	// 先收集再删除：边遍历边删会让切片下标错位
	for _, name := range staleDNatSections(f, count) {
		f.DeleteSection(name)
	}

	var buf bytes.Buffer
	if _, err := f.WriteTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// staleDNatSections 返回下标 >= keep 或段名不合法的 dnat 段名。
func staleDNatSections(f *ini.File, keep int) []string {
	var out []string
	for _, s := range f.Sections() {
		name := strings.ToLower(s.Name())
		if !strings.HasPrefix(name, "dnat.") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(name, "dnat."))
		if err != nil || n >= keep {
			out = append(out, s.Name())
		}
	}
	return out
}

// unmarshalPolicyINI 解析 INI 文本为 Policy。未知段/未知键忽略，格式错误报错。
func unmarshalPolicyINI(data []byte) (Policy, error) {
	var p Policy

	f, err := ini.Load(data)
	if err != nil {
		return p, err
	}

	if f.HasSection("agent") {
		if err := assignAgent(&p.Agent, f.Section("agent")); err != nil {
			return p, err
		}
	}

	if f.HasSection("service") {
		if err := assignService(&p.ServiceConfig, f.Section("service")); err != nil {
			return p, err
		}
	}

	if f.HasSection("spa") {
		s := &conf.SPAConfig{}
		if err := assignSPA(s, f.Section("spa")); err != nil {
			return p, err
		}
		p.SPA = s
	}

	// DNAT：按段名 dnat.N 的数字后缀排序，保证顺序稳定
	var names []string
	for _, s := range f.Sections() {
		if strings.HasPrefix(strings.ToLower(s.Name()), "dnat.") {
			names = append(names, s.Name())
		}
	}
	if len(names) > 0 {
		sort.Slice(names, func(i, j int) bool {
			ni, _ := strconv.Atoi(strings.TrimPrefix(strings.ToLower(names[i]), "dnat."))
			nj, _ := strconv.Atoi(strings.TrimPrefix(strings.ToLower(names[j]), "dnat."))
			return ni < nj
		})
		list := make([]DNatPolicy, 0, len(names))
		for _, name := range names {
			r, err := parseDNat(f.Section(name))
			if err != nil {
				return p, fmt.Errorf("%s: %w", name, err)
			}
			list = append(list, r)
		}
		p.DNatPolicy = &list
	}

	return p, nil
}

func assignAgent(a *conf.AgentConfig, sec *ini.Section) error {
	port, err := getInt(sec, "httpPort")
	if err != nil {
		return err
	}
	a.HTTPPort = port
	a.LogPath = getString(sec, "logPath")
	a.LogLevel = getString(sec, "logLevel")
	return nil
}

func assignService(sc *ServiceConfigBody, sec *ini.Section) error {
	var err error
	if sc.SSHPort, err = getIntPtr(sec, "sshPort"); err != nil {
		return err
	}
	if sc.SSHEnabled, err = getBoolPtr(sec, "sshEnabled"); err != nil {
		return err
	}
	sc.SSHAccess = getAccess(sec, "sshAccess")
	if sc.WebPort, err = getIntPtr(sec, "webPort"); err != nil {
		return err
	}
	sc.WebAccess = getAccess(sec, "webAccess")
	if sc.SSHProxyPort, err = getIntPtr(sec, "sshProxyPort"); err != nil {
		return err
	}
	sc.SSHProxyAccess = getAccess(sec, "sshProxyAccess")
	if sc.RDPProxyPort, err = getIntPtr(sec, "rdpProxyPort"); err != nil {
		return err
	}
	sc.RDPProxyAccess = getAccess(sec, "rdpProxyAccess")
	return nil
}

func assignSPA(s *conf.SPAConfig, sec *ini.Section) error {
	var err error
	if s.Enabled, err = getBool(sec, "enabled"); err != nil {
		return err
	}
	s.Key = getString(sec, "key")
	s.Services = splitList(getString(sec, "services"))
	udp, err := getInt(sec, "udpPort")
	if err != nil {
		return err
	}
	s.UDPPort = uint16(udp)
	s.Trusted = splitList(getString(sec, "trusted"))
	return nil
}

func parseDNat(sec *ini.Section) (DNatPolicy, error) {
	r := DNatPolicy{
		Target:      getString(sec, "target"),
		Source:      getString(sec, "source"),
		Description: getString(sec, "description"),
	}
	lp, err := getInt(sec, "listenPort")
	if err != nil {
		return r, err
	}
	tp, err := getInt(sec, "targetPort")
	if err != nil {
		return r, err
	}
	pos, err := getInt(sec, "position")
	if err != nil {
		return r, err
	}
	r.ListenPort = uint(lp)
	r.TargetPort = uint(tp)
	r.Position = pos
	return r, nil
}

func getAccess(sec *ini.Section, prefix string) accessBody {
	return accessBody{
		Mode:     getString(sec, prefix+"Mode"),
		AllowIPs: getString(sec, prefix+"AllowIps"),
		DenyIPs:  getString(sec, prefix+"DenyIps"),
	}
}

// ---- 写入辅助 ----

// upsertKey 有则改值、无则新建。改值走 SetValue，Key 对象不变，
// 挂在键上的注释自然保留。
func upsertKey(sec *ini.Section, k, v string) {
	if sec.HasKey(k) {
		sec.Key(k).SetValue(v)
		return
	}
	sec.NewKey(k, v)
}

func upsertIntPtr(sec *ini.Section, k string, p *int) {
	if p == nil {
		upsertKey(sec, k, "")
		return
	}
	upsertKey(sec, k, strconv.Itoa(*p))
}

func upsertBoolPtr(sec *ini.Section, k string, p *bool) {
	if p == nil {
		upsertKey(sec, k, "")
		return
	}
	upsertKey(sec, k, strconv.FormatBool(*p))
}

func upsertAccess(sec *ini.Section, prefix string, a accessBody) {
	upsertKey(sec, prefix+"Mode", a.Mode)
	upsertKey(sec, prefix+"AllowIps", a.AllowIPs)
	upsertKey(sec, prefix+"DenyIps", a.DenyIPs)
}

func setKey(sec *ini.Section, k, v string) {
	sec.NewKey(k, v)
}

func setIntPtr(sec *ini.Section, k string, p *int) {
	if p == nil {
		sec.NewKey(k, "")
		return
	}
	sec.NewKey(k, strconv.Itoa(*p))
}

func setBoolPtr(sec *ini.Section, k string, p *bool) {
	if p == nil {
		sec.NewKey(k, "")
		return
	}
	sec.NewKey(k, strconv.FormatBool(*p))
}

func setAccess(sec *ini.Section, prefix string, a accessBody) {
	sec.NewKey(prefix+"Mode", a.Mode)
	sec.NewKey(prefix+"AllowIps", a.AllowIPs)
	sec.NewKey(prefix+"DenyIps", a.DenyIPs)
}

// ---- 读取辅助 ----

func getString(sec *ini.Section, k string) string {
	if !sec.HasKey(k) {
		return ""
	}
	return strings.TrimSpace(sec.Key(k).String())
}

func getIntPtr(sec *ini.Section, k string) (*int, error) {
	s := getString(sec, k)
	if s == "" {
		return nil, nil
	}
	n, err := sec.Key(k).Int()
	if err != nil {
		return nil, fmt.Errorf("%s 整数解析失败: %q", k, s)
	}
	return &n, nil
}

func getInt(sec *ini.Section, k string) (int, error) {
	p, err := getIntPtr(sec, k)
	if p == nil {
		return 0, err
	}
	return *p, err
}

func getBoolPtr(sec *ini.Section, k string) (*bool, error) {
	s := getString(sec, k)
	if s == "" {
		return nil, nil
	}
	b, err := sec.Key(k).Bool()
	if err != nil {
		return nil, fmt.Errorf("%s 布尔解析失败: %q", k, s)
	}
	return &b, nil
}

func getBool(sec *ini.Section, k string) (bool, error) {
	p, err := getBoolPtr(sec, k)
	if p == nil {
		return false, err
	}
	return *p, err
}

func splitList(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}
