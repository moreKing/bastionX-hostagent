package router

import (
	"strconv"

	"host-agent/firewall"

	"github.com/gin-gonic/gin"
)

// POST /firewall/iplist  body: {ip, type: white|black}
func addIPList(c *gin.Context) {
	var body struct {
		IP   string `json:"ip" binding:"required"`
		Type string `json:"type" binding:"required,oneof=white black"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		respondError(c, err)
		return
	}
	row, err := firewall.AddListIP(body.IP, body.Type)
	if err != nil {
		respondError(c, err)
		return
	}
	respondOK(c, row)
}

// DELETE /firewall/iplist/:id?type=white
func deleteIPList(c *gin.Context) {
	var q struct {
		Type string `form:"type" binding:"required,oneof=white black"`
	}
	if err := c.ShouldBindQuery(&q); err != nil {
		respondError(c, err)
		return
	}
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		respondError(c, errInvalidID)
		return
	}
	if err := firewall.DeleteListIP(q.Type, uint(id)); err != nil {
		respondError(c, err)
		return
	}
	respondOK(c, gin.H{"deleted": id})
}

// GET /firewall/iplist?type=white&page=0&size=20&search=
func listIPList(c *gin.Context) {
	var q struct {
		Type   string `form:"type" binding:"required,oneof=white black"`
		Page   int    `form:"page"`
		Size   int    `form:"size"`
		Search string `form:"search"`
	}
	if err := c.ShouldBindQuery(&q); err != nil {
		respondError(c, err)
		return
	}

	result, err := firewall.ListListIPs(q.Type, q.Page, q.Size, q.Search)
	if err != nil {
		respondError(c, err)
		return
	}
	respondOK(c, result)
}
