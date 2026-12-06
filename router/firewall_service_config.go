package router

import (
	"fmt"
	"host-agent/firewall"
	"host-agent/spa"
	"net/http"

	"github.com/gin-gonic/gin"
)

// getServiceConfig 查询服务配置
func getServiceConfig(c *gin.Context) {
	respondOK(c, firewall.GetServiceConfig())
}

// updateServiceConfig 修改服务配置（校验 AllowIPs/DenyIPs 后保存并应用）
func updateServiceConfig(c *gin.Context) {
	var sc firewall.ServiceConfigBody
	if err := c.ShouldBindJSON(&sc); err != nil {
		respondError(c, err)
		return
	}
	if err := firewall.UpdateServiceConfig(sc); err != nil {
		respondError(c, err)
		return
	}

	// 代理端口（webPort / sshProxyPort / rdpProxyPort）可能被改，而 SPA 的
	// protected_ports 是在启动时按服务名解析出来的。这里必须重新收敛一次：
	// SPA 未启用时 Apply 是 no-op；启用且受保护端口有变化时按新端口重启 XDP，
	// 否则会出现 nftables 已放行新端口、XDP 仍守着旧端口的缝隙。
	if err := spa.Global().Apply(firewall.GetSPAConfig()); err != nil {
		respondError(c, fmt.Errorf("服务配置已保存，但 SPA 应用新端口失败: %w", err))
		return
	}
	c.JSON(http.StatusOK, nil)
}
