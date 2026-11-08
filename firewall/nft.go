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
