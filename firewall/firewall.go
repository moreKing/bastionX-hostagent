// Package firewall：
//  1. bastionxFirewalldTemplate — 根表，只建默认结构，%s 填物理网卡
//  2. 策略存 JSON（默认 /var/bastionx/agent/firewall-policy.json），
//     启动读取；无文件则用 DefaultPolicy，再填 bastionxFirewalldDefaultTemplate
package firewall

import (
	"fmt"
	"strings"

	"host-agent/logger"
)

const TableName = "bastionx-firewalld"

// Init：加载策略 JSON → 生成规则 → applyChainRules（删表 + 根表 + 导入链规则）
func Init() error {
	if !nftAvailable() {
		return fmt.Errorf("nft 命令不可用")
	}

	// 先拉容器 IP，再填模板 %s
	if _, err := RefreshContainerIPs(); err != nil {
		logger.Warn("刷新容器 IP 失败: ", err)
	}
	logger.Debug("容器 IP: ", ContainerIPs())

	// 初始化：读配置到内存变量，再按该变量生成规则
	InitPolicy()
	policy := Current()
	rules := policy.RenderScript()
	logger.Debug("策略 JSON: ", policyPath)

	if err := applyChainRules(rules); err != nil {
		return fmt.Errorf("写入链规则失败: %w", err)
	}
	SetLastScript(rules)

	// SQLite 白/黑名单 → prerouting-filter 使用的 set（分批 1000，v4/v6 分开）
	if err := LoadIPsToNft(); err != nil {
		logger.Error("加载黑白名单失败: ", err)
	}

	logger.Info("防火墙已初始化: inet ", TableName)
	return nil
}

// applyChainRules：删整表（忽略错误）→ 重建根表 → 导入 chain/map 规则
func applyChainRules(script string) error {

	// 1. 先删库表，方便反复导入配置
	if err := runNft("delete table inet " + TableName); err != nil {
		logger.Debug("delete table（忽略）: ", err)
	}

	// 2. 重建根表
	phys := listPhysicalIfaces()
	logger.Info("物理网卡: ", strings.Join(phys, ", "))
	root := fmt.Sprintf(bastionxFirewalldTemplate, strings.Join(phys, ", "))
	if err := runNft(root); err != nil {
		return fmt.Errorf("写入根表失败: %w", err)
	}

	// 3. 提取 chain/map 块（脚本里的 delete 已由删表覆盖，跳过）
	imported := extractChainMapBlocks(script)
	logger.Debug("导入的链规则:\n", imported)

	if strings.TrimSpace(imported) == "" {
		return nil
	}
	return runNft(imported)
}

// extractChainMapBlocks 把 chain/map 定义块包进 table，跳过 delete 与其它行
func extractChainMapBlocks(script string) string {
	lines := strings.Split(script, "\n")
	var out strings.Builder
	i := 0
	for i < len(lines) {
		trim := strings.TrimSpace(lines[i])
		if trim == "" || strings.HasPrefix(trim, "delete ") {
			i++
			continue
		}
		if !strings.HasPrefix(trim, "chain ") && !strings.HasPrefix(trim, "map ") {
			i++
			continue
		}

		block := []string{lines[i]}
		i++
		depth := strings.Count(lines[i-1], "{") - strings.Count(lines[i-1], "}")
		for i < len(lines) && depth > 0 {
			block = append(block, lines[i])
			depth += strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
			i++
		}

		out.WriteString("table inet " + TableName + " {\n")
		for _, l := range block {
			out.WriteString(l)
			out.WriteString("\n")
		}
		out.WriteString("}\n")
	}
	return out.String()
}

func runNft(script string) error {
	if strings.TrimSpace(script) == "" {
		return fmt.Errorf("空的 nft 脚本")
	}
	return execNft(script)
}

func nftAvailable() bool {
	return lookPathNft()
}
