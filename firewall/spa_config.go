package firewall

import (
	"fmt"
	"host-agent/conf"
	"strings"
)

// SPA 配置的读写走与 nft 策略同一份 JSON 文件、同一套内存缓存 + 落盘机制。
// 这里只负责「配置持久化」，XDP 程序的启停由 spa.Manager 负责。

// GetSPAConfig 返回当前 SPA 配置副本。
func GetSPAConfig() conf.SPAConfig {
	p := Current()
	if p.SPA == nil {
		return conf.DefaultSPAConfig()
	}
	return *p.SPA
}

// SaveSPAConfig 校验后更新内存缓存并落盘（不触发 XDP 变更）。
// 启停动作由调用方（router）在保存成功后显式执行，避免配置与运行时状态不一致。
func SaveSPAConfig(spaCfg conf.SPAConfig) error {
	spaCfg.Normalize()
	if err := spaCfg.Validate(); err != nil {
		return err
	}

	// 注意：Current() 内部取 policyMu.RLock()，必须在 Lock 之前调用，
	// 否则 RWMutex 不可重入会自锁（stop/start 接口曾因此卡死）。
	cp := Current()
	policyMu.Lock()
	cp.SPA = &spaCfg
	currentPolicy = &cp
	policyMu.Unlock()

	if err := cp.Save(); err != nil {
		return fmt.Errorf("保存 SPA 配置失败: %w", err)
	}
	return nil
}

// ResolveServicePorts 把服务名解析成当前 serviceConfig 配置的本地 TCP 端口。
// 端口从配置动态读取：改了 webPort/sshProxyPort/rdpProxyPort 后，SPA 重启
// 会自动跟随新端口，不会出现 nft 放行新端口而 SPA 仍保护旧端口的缝隙。
// 未知服务名返回错误（配置校验已拦一层，这里防止绕过校验直接调用）。
func ResolveServicePorts(services []string) ([]uint16, error) {
	sc := Current().ServiceConfig
	out := make([]uint16, 0, len(services))
	seen := make(map[uint16]bool, len(services))
	for _, s := range services {
		s = strings.ToLower(strings.TrimSpace(s))
		var p *int
		switch s {
		case conf.SPAServiceWeb:
			p = sc.WebPort
		case conf.SPAServiceTUIProxy:
			p = sc.SSHProxyPort
		case conf.SPAServiceRDPProxy:
			p = sc.RDPProxyPort
		default:
			return nil, fmt.Errorf("未知 SPA 服务 %q（仅支持 tuiproxy/rdpproxy/web）", s)
		}
		port := intOr(p, 0)
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("SPA 服务 %q 的端口未配置或非法: %d", s, port)
		}
		u := uint16(port)
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, nil
}
