package firewall

import (
	"context"
	"fmt"
	"host-agent/logger"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"
)

// 跟踪的容器名（IP 变化时重放规则）
var trackedContainers = map[string]bool{
	"bastionx-web":       true,
	"bastionx-tui-proxy": true,
	"bastionx-rdp-proxy": true,
}

var (
	ipMu         sync.Mutex
	lastScript   string                // 最近一次生成的脚本
	containerIPs = map[string]string{} // 容器名 -> IPv4
)

// ApplyScript 执行外部 nft 脚本文本
func ApplyScript(script string) error {
	SetLastScript(script)
	if _, err := RefreshContainerIPs(); err != nil {
		logger.Warn("刷新容器 IP 失败: ", err)
	}
	return runNft(script)
}

func SetLastScript(script string) {
	ipMu.Lock()
	defer ipMu.Unlock()
	lastScript = script
}

func GetLastScript() string {
	ipMu.Lock()
	defer ipMu.Unlock()
	return lastScript
}

// ContainerIPs 返回容器 IP 快照
func ContainerIPs() map[string]string {
	ipMu.Lock()
	defer ipMu.Unlock()
	out := make(map[string]string, len(containerIPs))
	for k, v := range containerIPs {
		out[k] = v
	}
	return out
}

// RefreshContainerIPs 查询跟踪容器 IPv4，更新缓存
func RefreshContainerIPs() (changed bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cli, err := client.New(client.FromEnv)
	if err != nil {
		return false, fmt.Errorf("创建 Docker 客户端失败: %w", err)
	}
	defer cli.Close()

	newIPs := make(map[string]string, len(trackedContainers))
	for name := range trackedContainers {
		ip, ok := inspectIPv4(ctx, cli, name)
		if !ok {
			continue
		}
		newIPs[name] = ip
	}

	ipMu.Lock()
	defer ipMu.Unlock()
	if !ipEqual(containerIPs, newIPs) {
		containerIPs = newIPs
		changed = true
	}
	return changed, nil
}

func ipEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func inspectIPv4(ctx context.Context, cli *client.Client, name string) (string, bool) {
	res, err := cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		logger.Debug("inspect 容器失败: ", name, " ", err)
		return "", false
	}
	ns := res.Container.NetworkSettings
	if ns == nil {
		return "", false
	}
	for _, ep := range ns.Networks {
		if ep == nil || !ep.IPAddress.IsValid() || !ep.IPAddress.Is4() {
			continue
		}
		return ep.IPAddress.String(), true
	}
	return "", false
}

// ApplyStoredScript 刷新容器 IP 后，按当前策略重新下发规则
func ApplyStoredScript() error {
	if GetLastScript() == "" {
		return nil
	}
	if _, err := RefreshContainerIPs(); err != nil {
		logger.Warn("刷新容器 IP 失败: ", err)
	}
	return Current().Apply()
}

// OnContainerEvent 容器 start/stop 时调用；仅关心跟踪的容器
func OnContainerEvent(name, action string) {
	name = strings.TrimPrefix(name, "/")
	if !trackedContainers[name] {
		return
	}
	logger.Info("防火墙跟踪容器事件: ", name, " action=", action, "，刷新 IP 并重放规则")
	if err := ApplyStoredScript(); err != nil {
		logger.Error("容器事件后重放防火墙规则失败: ", err)
	}
}
