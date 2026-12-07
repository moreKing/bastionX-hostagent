package firewall

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"host-agent/logger"
)

// execNft 通过 nft -f - 执行脚本
func execNft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	logger.Debug("nft:\n", script)

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft: %s", msg)
	}
	return nil
}

func lookPathNft() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}

// listTable 返回当前表的定义文本；表不存在时返回 error。
// 用来判断表/对象是否已存在——不能靠「delete 失败再重建」来探测，
// 因为 nft batch 中一条语句失败会让整批回滚。
func listTable() (string, error) {
	cmd := exec.Command("nft", "list", "table", "inet", TableName)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("nft list table: %s", msg)
	}
	return string(out), nil
}
