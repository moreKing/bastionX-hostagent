package router

import (
	"net/http"
	"strconv"

	"host-agent/firewall"

	"github.com/gin-gonic/gin"
)

// GET /firewall/dnat → *[]DNatPolicy
func listDNat(c *gin.Context) {
	respondOK(c, firewall.Current().DNatPolicy)
}

// POST /firewall/dnat  每次一条，position 指定插入位置，最多 100
func addDNat(c *gin.Context) {
	var rule firewall.DNatPolicy
	if err := c.ShouldBindJSON(&rule); err != nil {
		respondError(c, err)
		return
	}
	if err := firewall.AddDNat(rule); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, nil)
}

// DELETE /firewall/dnat/:position
func deleteDNat(c *gin.Context) {
	pos, err := strconv.Atoi(c.Param("position"))
	if err != nil {
		respondError(c, errInvalidID)
		return
	}
	if err := firewall.DeleteDNat(pos); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, nil)
}
