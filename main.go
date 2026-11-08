package main

import (
	"context"
	"flag"
	"fmt"
	"host-agent/conf"
	"host-agent/cron"
	"host-agent/firewall"
	hostinfo "host-agent/host-info"
	"host-agent/logger"
	"host-agent/router"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {

	port := flag.Int("port", conf.DEFAULT_PORT, "HTTP 服务监听端口")
	logPath := flag.String("log-path", logger.DefaultLogPath, "日志输出目录")
	logLevel := flag.String("log-level", "info", "日志级别：debug/info/warn/error")
	policyPath := flag.String("policy-path", firewall.DefaultPolicyPath, "防火墙策略 JSON 路径")
	flag.Parse()

	level, err := logger.ParseLevel(*logLevel)
	if err != nil {
		fmt.Println(err)
		return
	}
	logger.Init(*logPath, level)

	// nftables：读策略 JSON（无文件用默认）→ 填模板 → 写入
	firewall.SetPolicyPath(*policyPath)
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

	// 监听容器 start/stop，打印名称与网络信息
	hostinfo.StartDockerEventWatcher(ctx)

	// 启动时绑定全部 Docker 网关 + 127.0.0.1，之后不随网络变化自动调整
	logger.Info("HTTP 服务准备监听全部 Docker 网络与 127.0.0.1，端口: ", *port)
	listener := newMultiNetListener(*port, r)
	listener.Run(ctx)

	logger.Info("服务已停止")
}
