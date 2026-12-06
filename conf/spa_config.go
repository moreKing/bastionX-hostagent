package conf

import (
	"fmt"
	"net"
	"strings"
)

// DefaultSPAUDPPort SPA 接收 UDP 端口缺省值（收 SPA 包 + 回 OK 共用）。
const DefaultSPAUDPPort uint16 = 443

// 内置可保护服务名。服务到端口的映射在 firewall 包从 serviceConfig 动态解析，
// 这里只定义合法服务名集合，供配置校验使用。
const (
	SPAServiceTUIProxy = "tuiproxy"
	SPAServiceRDPProxy = "rdpproxy"
	SPAServiceWeb      = "web"
)

// DefaultSPAServices 缺省保护的服务：三个内置对外服务。
var DefaultSPAServices = []string{SPAServiceTUIProxy, SPAServiceRDPProxy, SPAServiceWeb}

// spaServiceSet 服务名合法性集合。
var spaServiceSet = map[string]bool{
	SPAServiceTUIProxy: true,
	SPAServiceRDPProxy: true,
	SPAServiceWeb:      true,
}

// SPAConfig SPA 单包授权配置，嵌在 hostagent 的统一配置文件里
// （与 firewall policy 共用同一份 JSON，由 hostagent 读写）。
type SPAConfig struct {
	Enabled  bool     `json:"enabled"`  // 是否启用 SPA 服务（hostagent 启动时据此决定是否拉起）
	Key      string   `json:"key"`      // HMAC-SHA256 密钥，32 字节的 hex（64 字符）
	Services []string `json:"services"` // 需要 SPA 保护的内置服务名（tuiproxy/rdpproxy/web）
	UDPPort  uint16   `json:"udpPort"`  // SPA UDP 端口，0 表示用缺省 443
	Trusted  []string `json:"trusted"`  // 免授权的管理 IP（v4/v6），enabled=true 时不可为空
}

// DefaultSPAConfig 缺省 SPA 配置：不启用、保护三个内置服务、UDP 端口用缺省值。
func DefaultSPAConfig() SPAConfig {
	return SPAConfig{
		Enabled:  false,
		Services: append([]string(nil), DefaultSPAServices...),
		UDPPort:  DefaultSPAUDPPort,
	}
}

// Normalize 补齐缺省字段：UDPPort=0 → 62222；并做服务名 trim/小写化与去重。
// 不自动填充 services：Enabled=true 时 services 为空必须由 Validate 报错，
// 静默填充会掩盖配置错误。全新配置的默认服务由 DefaultSPAConfig 提供。
func (c *SPAConfig) Normalize() {
	if c.UDPPort == 0 {
		c.UDPPort = DefaultSPAUDPPort
	}
	seen := make(map[string]bool, len(c.Services))
	out := c.Services[:0]
	for _, s := range c.Services {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	c.Services = out
}

// Validate 校验配置合法性。Enabled=false 时依然校验，避免存进配置的
// 错误参数在启用瞬间才暴露。
func (c SPAConfig) Validate() error {
	if c.UDPPort != 0 && (c.UDPPort < 1 || c.UDPPort > 65535) {
		return fmt.Errorf("spa.udpPort 必须在 1-65535: %d", c.UDPPort)
	}
	if c.Enabled && len(c.Services) == 0 {
		return fmt.Errorf("spa.enabled=true 时 spa.services 不能为空")
	}
	if c.Enabled && len(c.Trusted) == 0 {
		return fmt.Errorf("spa.enabled=true 时 spa.trusted 不能为空（至少填写一个免授权 IP，避免启用后无法管理）")
	}
	seen := make(map[string]bool, len(c.Services))
	for _, s := range c.Services {
		s = strings.ToLower(strings.TrimSpace(s))
		if !spaServiceSet[s] {
			return fmt.Errorf("spa.services 含未知服务 %q（仅支持 tuiproxy/rdpproxy/web）", s)
		}
		if seen[s] {
			return fmt.Errorf("spa.services 含重复服务 %q", s)
		}
		seen[s] = true
	}
	// 密钥：非空时必须是合法的 32 字节 hex；为空则只在启用时才算错
	// （未启用时允许留空，便于先存配置、后补密钥）。
	if strings.TrimSpace(c.Key) == "" {
		if c.Enabled {
			return fmt.Errorf("spa.enabled=true 时 spa.key 不能为空")
		}
	} else if _, err := DecodeSPAKey(c.Key); err != nil {
		return fmt.Errorf("spa.key 必须是 32 字节的 hex（64 个十六进制字符）")
	}
	for _, s := range c.Trusted {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if net.ParseIP(s) == nil {
			return fmt.Errorf("spa.trusted 含非法 IP: %q", s)
		}
	}
	return nil
}

// DecodeSPAKey 把 64 字符 hex 解成 32 字节密钥。
func DecodeSPAKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return nil, fmt.Errorf("key 长度错误: %d", len(s))
	}
	out := make([]byte, 32)
	for i := 0; i < 32; i++ {
		hi, ok1 := hexNibble(s[i*2])
		lo, ok2 := hexNibble(s[i*2+1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("key 含非 hex 字符")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
