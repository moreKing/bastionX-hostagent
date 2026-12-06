package conf

import (
	"fmt"
	"strings"
)

// DEFAULT_PORT HTTP 服务默认监听端口（配置文件 [agent] httpPort 的缺省值）
var DEFAULT_PORT = 9090

// DefaultLogLevel 默认日志级别
const DefaultLogLevel = "info"

var SOCKET_KEY = []byte("BastionX!@#qwe12")

// AgentConfig hostagent 进程自身的运行参数，存于配置文件 [agent] 段，
// 不再通过启动参数传递（启动参数只保留 -config）。
type AgentConfig struct {
	HTTPPort int    `json:"httpPort"` // HTTP 服务监听端口
	LogPath  string `json:"logPath"`  // 日志输出目录
	LogLevel string `json:"logLevel"` // debug/info/warn/error
}

// DefaultAgentConfig 缺省运行参数。LogPath 留空，由 main 回填
// logger.DefaultLogPath，避免两处重复维护同一个默认路径。
func DefaultAgentConfig() AgentConfig {
	return AgentConfig{HTTPPort: DEFAULT_PORT, LogLevel: DefaultLogLevel}
}

// Normalize 补齐缺省值：端口 0 → 9090，级别空 → info。
func (a *AgentConfig) Normalize() {
	if a.HTTPPort == 0 {
		a.HTTPPort = DEFAULT_PORT
	}
	a.LogLevel = strings.ToLower(strings.TrimSpace(a.LogLevel))
	if a.LogLevel == "" {
		a.LogLevel = DefaultLogLevel
	}
	a.LogPath = strings.TrimSpace(a.LogPath)
}

// Validate 校验运行参数。配置写错时启动即失败，避免带着错误配置跑起来。
func (a AgentConfig) Validate() error {
	if a.HTTPPort < 1 || a.HTTPPort > 65535 {
		return fmt.Errorf("agent.httpPort 必须在 1-65535: %d", a.HTTPPort)
	}
	switch a.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("agent.logLevel 仅支持 debug/info/warn/error: %q", a.LogLevel)
	}
	return nil
}

// API响应结构 正常 status 0 其他值为错误
type Response struct {
	Status  int    `json:"status"`
	Message string `json:"message"`        // 错误信息
	Data    []byte `json:"data,omitempty"` // 返回内容
}
