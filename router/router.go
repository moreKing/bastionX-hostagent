package router

import (
	"errors"

	"github.com/gin-gonic/gin"
)

var errInvalidID = errors.New("非法 id")

// New 构建 HTTP 路由，注册所有接口
func New() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)

	r := gin.New()
	r.Use(gin.Recovery())

	r.GET("/get-system-info", getSystemInfo)
	r.GET("/get-system-trends", getSystemTrends)
	r.POST("/restart/container/:name", restartContainer)

	// 服务配置（含 AllowIPs/DenyIPs 校验）
	r.GET("/firewall/service-config", getServiceConfig)
	r.PUT("/firewall/service-config", updateServiceConfig)

	// 白/黑名单 IP 列表
	r.POST("/firewall/iplist", addIPList)
	r.DELETE("/firewall/iplist/:id", deleteIPList)
	r.GET("/firewall/iplist", listIPList)

	// DNAT 规则（按 position 插入/删除）
	r.GET("/firewall/dnat", listDNat)
	r.POST("/firewall/dnat", addDNat)
	r.DELETE("/firewall/dnat/:position", deleteDNat)

	return r
}
