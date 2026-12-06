package router

import (
	"fmt"
	"host-agent/firewall"
	"host-agent/spa"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// spaStatus SPA 运行时状态
type spaStatus struct {
	Running bool `json:"running"`
}

// spaConfigView GET 返回的配置视图。
// 密钥不下发前端：它只在客户端与服务端之间共享，暴露到浏览器/接口响应
// 只会扩大泄露面。修改时由客户端显式提交新的 key。
type spaConfigView struct {
	Enabled  bool     `json:"enabled"`
	Services []string `json:"services"`
	UDPPort  uint16   `json:"udpPort"`
	Trusted  []string `json:"trusted"`
}

// spaConfigUpdate PUT 请求体。
// 指针/切片为 nil 表示该字段未提交、保持原值；Key 为空表示沿用已保存的密钥。
// 用显式合并而非直接反序列化到配置，避免"漏传字段被清空"。
type spaConfigUpdate struct {
	Enabled  *bool    `json:"enabled"`
	Services []string `json:"services"`
	UDPPort  *uint16  `json:"udpPort"`
	Trusted  []string `json:"trusted"`
	Key      string   `json:"key"`
}

// getSPAConfig 返回当前 SPA 配置（不含密钥）
func getSPAConfig(c *gin.Context) {
	cfg := firewall.GetSPAConfig()
	respondOK(c, spaConfigView{
		Enabled:  cfg.Enabled,
		Services: cfg.Services,
		UDPPort:  cfg.UDPPort,
		Trusted:  cfg.Trusted,
	})
}

// getSPAStatus 返回 SPA 运行时状态（实际运行态，供页面展示；
// 启停本身不提供接口，完全由配置里的 enabled 驱动）。
func getSPAStatus(c *gin.Context) {
	respondOK(c, spaStatus{Running: spa.Global().Running()})
}

// updateSPAConfig 修改 SPA 配置：落盘后立即把运行状态收敛到新配置。
//   - enabled=true 且未运行 → 自动拉起；
//   - enabled=true 且已在运行、配置有变化 → 自动按新配置重启；
//   - enabled=false → 自动停止。
//
// 未提交的字段保持原值，key 为空则沿用已保存的密钥。
func updateSPAConfig(c *gin.Context) {
	var req spaConfigUpdate
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, err)
		return
	}

	cfg := firewall.GetSPAConfig()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.Services != nil {
		cfg.Services = req.Services
	}
	if req.UDPPort != nil {
		cfg.UDPPort = *req.UDPPort
	}
	if req.Trusted != nil {
		cfg.Trusted = req.Trusted
	}
	if k := strings.TrimSpace(req.Key); k != "" {
		cfg.Key = k
	}

	// 先落盘：SaveSPAConfig 内部会 Normalize + Validate，
	// 校验不过直接返回错误，运行状态保持不动。
	if err := firewall.SaveSPAConfig(cfg); err != nil {
		respondError(c, err)
		return
	}

	// 再收敛运行状态。这里用落盘后的配置（已 Normalize），
	// 避免校验通过但内存里的 Services 仍带空格/大写导致判断偏差。
	if err := spa.Global().Apply(firewall.GetSPAConfig()); err != nil {
		respondError(c, fmt.Errorf("配置已保存，但应用失败: %w", err))
		return
	}
	c.JSON(http.StatusOK, nil)
}
