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

// ApplyStoredScript 刷新容器 IP 后，按当前策略重新渲染并下发规则。
// 这是容器事件与 watcher 重连时的统一"查漏补缺"入口：
//
//	RenderScript 每次都从 ContainerIPs 重取 IP，IP 就绪的容器补上 DNAT，
//	IP 消失（stop）的容器由 dropEmptyIPRules 剔除，不依赖上一次脚本的内容。
//
// 注意：不能因为 GetLastScript() 为空就跳过。lastScript 为空只说明上一次
// 渲染没成功（例如 hostagent 比容器先启动时 nft 尚未就绪），此时容器事件
// 恰恰是最需要补规则的一次；跳过会导致 DNAT 永久缺失、只能手动重启。
func ApplyStoredScript() error {
	if _, err := RefreshContainerIPs(); err != nil {
		logger.Warn("刷新容器 IP 失败: ", err)
	}
	return Current().Apply()
}

// OnContainerEvent 容器 start/stop 时调用，做策略判定 + 查漏补缺。
// 判定：只有参与 DNAT 的容器（web / tui-proxy / rdp-proxy）需要重放规则；
// 其余容器（server / postgres / redis 等）的事件不影响 nft，直接忽略。
// 补缺：start 时按容器实际 IP 补齐 DNAT，stop 时剔除指向该容器的规则。
func OnContainerEvent(name, action string) {
	name = strings.TrimPrefix(name, "/")
	if !trackedContainers[name] {
		return
	}
	logger.Info("防火墙跟踪容器事件: ", name, " action=", action, "，按容器 IP 查漏补缺 DNAT")
	if err := ApplyStoredScript(); err != nil {
		logger.Error("容器事件后补齐 DNAT 规则失败: ", err)
	}
}

// Reconcile 刷新容器 IP，仅在 IP 有变化时重新下发策略，返回是否实际下发。
//
// 供周期对账使用：不依赖 Docker 事件流，事件丢失、事件流卡住、
// hostagent 比 docker 先启动时，靠它把 DNAT 收敛到正确状态。
func Reconcile() (applied bool, err error) {
	changed, err := RefreshContainerIPs()
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	if err := Current().Apply(); err != nil {
		return false, err
	}
	return true, nil
}
