package main

import (
	"context"
	"flag"
	"fmt"
	"host-agent/cron"
	"host-agent/firewall"
	hostinfo "host-agent/host-info"
	"host-agent/logger"
	"host-agent/router"
	"host-agent/spa"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {

	configPath := flag.String("config", "", "INI 配置文件路径（必填，其余参数均在文件内）")
	flag.Parse()

	if strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(os.Stderr, "缺少必填参数 -config：请指定 INI 配置文件路径")
		os.Exit(1)
	}

	// 配置文件优先：HTTP 端口与日志参数都在 [agent] 段里，
	// 必须先读配置才能初始化日志。
	firewall.SetPolicyPath(*configPath)
	cfg, err := firewall.LoadPolicy(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	logPath := cfg.Agent.LogPath
	if logPath == "" {
		logPath = logger.DefaultLogPath
	}
	level, err := logger.ParseLevel(cfg.Agent.LogLevel)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	logger.Init(logPath, level)
	logger.Debug("配置文件: ", *configPath)

	// 统一配置文件：SPA 与 nft 策略共用这一份 INI，
	// 与 nft 是否可用解耦，保证 SPA 能独立读到 enabled 配置。
	firewall.SetCurrentPolicy(cfg)

	// nftables：填模板 → 写入
	if err := firewall.Init(); err != nil {
		logger.Error("防火墙初始化失败（不影响其它功能）: ", err)
	}

	logger.Debug("启动定时器")

	cron.GetCron().Add("get-network-info", 60*time.Second, hostinfo.UpdateNetInfoTrends, true)
	cron.GetCron().Add("get-cpu-info", 60*time.Second, hostinfo.UpdateCpuInfoTrends, true)
	cron.GetCron().Add("get-memory-info", 60*time.Second, hostinfo.UpdateMemoryTrends, true)
	cron.GetCron().Add("get-docker-container-info", 30*time.Second, hostinfo.UpdateDockerContainerInfo, true)

	logger.Debug("定时器启动完成")

	r := router.New()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// SPA 单包授权：按统一配置里的 spa.enabled 决定是否拉起。
	// 启动失败不影响 hostagent 主服务（与 firewall 初始化同样的容错）。
	// 用 Apply 而非 Start：运行状态统一由配置里的 enabled 驱动。
	spaCfg := firewall.GetSPAConfig()
	if spaCfg.Enabled {
		if err := spa.Global().Apply(spaCfg); err != nil {
			logger.Error("SPA 启动失败（不影响其它功能）: ", err)
		} else {
			// 退出时随 ctx 一起卸载 XDP
			go func() {
				<-ctx.Done()
				spa.Global().Stop()
			}()
		}
	} else {
		logger.Debug("SPA 未启用（配置 spa.enabled=false）")
	}

	// 监听容器 start/stop，打印名称与网络信息
	hostinfo.StartDockerEventWatcher(ctx)
	// 事件流之外的兜底：周期核对容器 IP，事件丢失或事件流卡住时也能收敛 DNAT
	hostinfo.StartDockerReconciler(ctx, 30*time.Second)

	// 启动时绑定全部 Docker 网关 + 127.0.0.1，之后不随网络变化自动调整
	logger.Info("HTTP 服务准备监听全部 Docker 网络与 127.0.0.1，端口: ", cfg.Agent.HTTPPort)
	listener := newMultiNetListener(cfg.Agent.HTTPPort, r)
	listener.Run(ctx)

	logger.Info("服务已停止")
}
