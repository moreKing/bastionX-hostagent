package firewall

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// 物理网卡名：合法接口名，避免脚本注入
var ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// listPhysicalIfaces 枚举物理网卡。
// 判定：/sys/class/net/<name>/device 存在（与 host-info 一致）；
// 排除 lo，并跳过 docker0/veth/br-/tun 等常见虚拟口。
func listPhysicalIfaces() []string {
	base := "/sys/class/net"
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}

	var out []string
	for _, e := range entries {
		name := e.Name()
		if name == "" || name == "lo" {
			continue
		}
		if !ifaceNameRe.MatchString(name) {
			continue
		}
		if isVirtualIfaceName(name) {
			continue
		}
		// 有 device 节点视为物理设备
		dev := filepath.Join(base, name, "device")
		if _, err := os.Stat(dev); err != nil {
			continue
		}
		out = append(out, name)
	}
	return out
}

func isVirtualIfaceName(name string) bool {
	prefixes := []string{"docker", "veth", "br-", "virbr", "tun", "tap", "vnet", "wg", "macvtap", "dummy"}
	l := strings.ToLower(name)
	for _, p := range prefixes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}
