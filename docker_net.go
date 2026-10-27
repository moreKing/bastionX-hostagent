package main

import (
	"context"
	"errors"
	"fmt"
	"host-agent/logger"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"
)

// listNetworkGateways 枚举所有含可用 IPv4 网关的 Docker 网络，返回 网络名 -> 网关地址
func listNetworkGateways(ctx context.Context) (map[string]string, error) {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("创建 Docker 客户端失败: %w", err)
	}
	defer cli.Close()

	res, err := cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return nil, fmt.Errorf("获取网络列表失败: %w", err)
	}

	result := make(map[string]string)
	for _, n := range res.Items {
		if n.Name == "host" || n.Name == "none" {
			continue
		}
		for _, c := range n.IPAM.Config {
			if c.Gateway.IsValid() && c.Gateway.Is4() {
				result[n.Name] = c.Gateway.String()
				break
			}
		}
	}
	return result, nil
}

// multiNetListener 在多个地址上提供同一 HTTP 服务（启动时一次性绑定）
type multiNetListener struct {
	port    int
	handler http.Handler

	mu      sync.Mutex
	servers map[string]*http.Server // IP -> server
}

func newMultiNetListener(port int, handler http.Handler) *multiNetListener {
	return &multiNetListener{
		port:    port,
		handler: handler,
		servers: make(map[string]*http.Server),
	}
}

// Run 启动时绑定全部 Docker 网关与 127.0.0.1，之后不再动态调整
func (m *multiNetListener) Run(ctx context.Context) {
	// 等待至少一个 Docker 网络网关可用（网络就绪后再统一绑定）
	for {
		if ctx.Err() != nil {
			return
		}
		gateways, err := listNetworkGateways(ctx)
		if err == nil && len(gateways) > 0 {
			break
		}
		logger.Warn("等待 Docker 网络就绪: ", err)
		select {
		case <-time.After(3 * time.Second):
		case <-ctx.Done():
			return
		}
	}

	gateways, err := listNetworkGateways(ctx)
	if err != nil {
		// 理论上上面循环已保证成功；失败则至少监听回环
		logger.Error("获取 Docker 网络失败，仅监听 127.0.0.1: ", err)
		gateways = map[string]string{}
	}

	// 同一网关可能对应多个网络名
	ipToNets := make(map[string][]string, len(gateways)+1)
	for name, gw := range gateways {
		ipToNets[gw] = append(ipToNets[gw], name)
	}
	ipToNets["127.0.0.1"] = append(ipToNets["127.0.0.1"], "loopback")

	m.mu.Lock()
	for ip, names := range ipToNets {
		sort.Strings(names)
		addr := net.JoinHostPort(ip, fmt.Sprintf("%d", m.port))
		if err := m.startLocked(addr, ip, names); err != nil {
			logger.Error("HTTP 监听启动失败: ", addr, " ", err)
		}
	}
	total := len(m.servers)
	m.mu.Unlock()

	logger.Info("HTTP 监听已启动，共 ", total, " 个地址（启动时绑定，网络变更需重启服务）")

	<-ctx.Done()
	m.Shutdown()
}

func (m *multiNetListener) startLocked(addr, ip string, names []string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	srv := &http.Server{Handler: m.handler}
	m.servers[ip] = srv
	logger.Info("HTTP 服务监听: ", addr, " | 来源: ", strings.Join(names, ", "))

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP 监听异常退出: ", addr, " ", err)
			m.mu.Lock()
			if m.servers[ip] == srv {
				delete(m.servers, ip)
			}
			m.mu.Unlock()
		}
	}()
	return nil
}

// Shutdown 关闭全部监听
func (m *multiNetListener) Shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for ip, srv := range m.servers {
		logger.Info("停止监听: ", ip)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Warn("关闭监听失败: ", ip, " ", err)
		}
		cancel()
		delete(m.servers, ip)
	}
}
