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

func watchDockerEventsOnce(ctx context.Context) error {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return fmt.Errorf("创建 Docker 客户端失败: %w", err)
	}
	defer cli.Close()

	filters := make(client.Filters).
		Add("type", string(events.ContainerEventType)).
		Add("event",
			string(events.ActionStart),
			string(events.ActionStop),
			// string(events.ActionRestart),
		)

	result := cli.Events(ctx, client.EventsListOptions{Filters: filters})
	logger.Info("Docker 容器事件流已连接，监听 start/stop")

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
