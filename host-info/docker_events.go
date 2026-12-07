package hostinfo

import (
	"context"
	"fmt"
	"host-agent/firewall"
	"host-agent/logger"
	"net/netip"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

// StartDockerEventWatcher 在后台监听 Docker 容器 start/stop/restart 事件，
// 打印容器名称、镜像与网络信息；断线后自动重连。
func StartDockerEventWatcher(ctx context.Context) {
	go func() {
		logger.Info("启动 Docker 容器事件监听")
		for {
			if ctx.Err() != nil {
				return
			}
			if err := watchDockerEventsOnce(ctx); err != nil {
				if ctx.Err() != nil {
					logger.Info("Docker 事件监听已退出")
					return
				}
				logger.Warn("Docker 事件监听中断: ", err, "，5 秒后重连")
				select {
				case <-time.After(5 * time.Second):
				case <-ctx.Done():
					return
				}
			}
		}
	}()
}

// 连接阶段的超时保护：
//
// moby client 的 Events 要等服务端返回 HTTP 响应头才返回，daemon 未就绪
// （socket 文件在、dockerd 还没起来，例如 systemd socket activation）时会
// 同步阻塞、永不返回。重连循环卡在 Events 上就永远转不到，DNAT 补偿静默失效。
// 所以先用带超时的 Ping 探活，再给事件流建立加一层超时兜底。
const (
	dockerProbeTimeout  = 5 * time.Second
	dockerStreamTimeout = 15 * time.Second
)

func watchDockerEventsOnce(ctx context.Context) error {
	return watchDockerEvents(ctx, dockerProbeTimeout, dockerStreamTimeout)
}

func watchDockerEvents(ctx context.Context, probeTimeout, streamTimeout time.Duration) error {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return fmt.Errorf("创建 Docker 客户端失败: %w", err)
	}
	defer cli.Close()

	// 探活：daemon 能应答才继续。socket 不存在时这里立即失败，
	// daemon 挂住时由 probeTimeout 兜住，两种都快速回到重连循环。
	pingCtx, cancelPing := context.WithTimeout(ctx, probeTimeout)
	_, pingErr := cli.Ping(pingCtx, client.PingOptions{})
	cancelPing()
	if pingErr != nil {
		return fmt.Errorf("Docker daemon 未就绪: %w", pingErr)
	}

	filters := make(client.Filters).
		Add("type", string(events.ContainerEventType)).
		Add("event",
			string(events.ActionStart),
			string(events.ActionStop),
			// string(events.ActionRestart),
		)

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	// 能 Ping 通但事件流迟迟不返回（daemon 正在恢复容器等）时，
	// 到点取消，让 Events 返回 error 而不是永久占用这个 goroutine。
	guard := time.AfterFunc(streamTimeout, cancelStream)
	result := cli.Events(streamCtx, client.EventsListOptions{Filters: filters})
	if !guard.Stop() {
		return fmt.Errorf("等待 Docker 事件流响应超时(%s)", streamTimeout)
	}

	logger.Info("Docker 容器事件流已连接，监听 start/stop")

	// 事件流只推送「连接之后」发生的事件。watcher 启动前就已运行的容器
	// 不会再有 start 事件（典型场景：hostagent 被重启、容器还在跑），
	// 若不对账，这些容器的 DNAT 会一直缺失。连上后主动查漏补缺一次。
	if err := firewall.ApplyStoredScript(); err != nil {
		logger.Warn("事件流连接后对账容器 DNAT 失败: ", err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err, ok := <-result.Err:
			if !ok || err == nil {
				return fmt.Errorf("事件流已结束")
			}
			return err
		case msg, ok := <-result.Messages:
			if !ok {
				return fmt.Errorf("事件消息通道已关闭")
			}
			handleContainerEvent(ctx, cli, msg)
		}
	}
}

// StartDockerReconciler 周期性对账容器 IP，完全不依赖 Docker 事件流：
// 事件丢失、事件流卡住、hostagent 比 docker 先启动等情况下，
// 只要容器 IP 与缓存不一致就会重新下发策略，保证最终一致。
func StartDockerReconciler(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				applied, err := firewall.Reconcile()
				if err != nil {
					logger.Debug("容器 DNAT 周期对账失败: ", err)
					continue
				}
				if applied {
					logger.Info("周期对账发现容器 IP 变化，已重新下发防火墙策略")
				}
			}
		}
	}()
}

func handleContainerEvent(ctx context.Context, cli *client.Client, msg events.Message) {
	if msg.Type != events.ContainerEventType {
		return
	}
	action := string(msg.Action)
	switch msg.Action {
	// case events.ActionStart, events.ActionStop, events.ActionRestart:
	case events.ActionStart, events.ActionStop:
	default:
		return
	}

	name := msg.Actor.Attributes["name"]
	if name == "" {
		name = shortContainerID(msg.Actor.ID)
	}
	image := msg.Actor.Attributes["image"]

	networkInfo := "无网络信息"
	inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	res, err := cli.ContainerInspect(inspectCtx, msg.Actor.ID, client.ContainerInspectOptions{})
	if err == nil {
		if res.Container.Name != "" {
			name = strings.TrimPrefix(res.Container.Name, "/")
		}
		if res.Container.Config != nil && res.Container.Config.Image != "" {
			image = res.Container.Config.Image
		}
		networkInfo = formatContainerNetworks(res.Container.NetworkSettings)
	} else {
		logger.Debug("事件后 inspect 容器失败: ", name, " ", err)
	}

	logger.Info(fmt.Sprintf(
		"容器事件: %s | 名称: %s | 镜像: %s | 网络: %s",
		action, name, image, networkInfo,
	))

	// 跟踪容器 IP 变化时更新防火墙规则
	firewall.OnContainerEvent(name, action)
}

func formatContainerNetworks(ns *container.NetworkSettings) string {
	if ns == nil || len(ns.Networks) == 0 {
		return "无网络信息"
	}

	parts := make([]string, 0, len(ns.Networks))
	for netName, ep := range ns.Networks {
		if ep == nil {
			parts = append(parts, netName+"=(无端点)")
			continue
		}
		parts = append(parts, fmt.Sprintf(
			"%s[ip=%s gateway=%s]",
			netName,
			formatAddr(ep.IPAddress),
			formatAddr(ep.Gateway),
		))
	}
	return strings.Join(parts, ", ")
}

func formatAddr(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

func shortContainerID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
