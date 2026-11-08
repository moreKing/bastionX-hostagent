package router

import (
	"host-agent/firewall"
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
	c.JSON(http.StatusOK, nil)
}
