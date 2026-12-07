package spa

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"host-agent/conf"
	"host-agent/firewall"
	"host-agent/logger"
	"host-agent/spa/bpf"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

// Manager 管理 SPA 的 BPF 程序生命周期。由 hostagent 的 ctx 统一收口：
// Start 加载 BPF、写配置 map、挂载 XDP、启动 perfbuf 读循环；
// Stop 关闭读循环与 socket、卸载全部 XDP、释放 BPF 资源。
type Manager struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}

	objs   *bpf.SpaObjects
	links  []link.Link
	reader *perf.Reader
	conn   *net.UDPConn

	// cur 记录当前运行生效的配置（已 Normalize），用于判断配置是否真的变化，
	// 避免无改动时也重启导致 XDP 短暂卸载。
	cur conf.SPAConfig

	// curPorts 记录启动时实际写入 protected_ports 的端口。
	// 代理端口可以单独通过服务配置接口修改（SPAConfig 本身不变），
	// 只比 cur 会漏掉这种情况，XDP 会继续守旧端口。
	curPorts []uint16
}

var global = &Manager{}

// Global 返回进程级单例，供 main 与 router 共用。
func Global() *Manager { return global }

// Running 返回当前是否在运行。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// Start 按配置启动 SPA。配置必须已通过 Validate。
func (m *Manager) Start(cfg conf.SPAConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		return fmt.Errorf("SPA 已在运行")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.Normalize()

	// 服务名 → 当前 serviceConfig 里的实际端口。端口改了重启即跟随。
	ports, err := firewall.ResolveServicePorts(cfg.Services)
	if err != nil {
		return err
	}

	// 5.11+ 内核 memlock 已由 memcg 记账，RemoveMemlock 是 no-op；
	// 老内核（麒麟 V10 4.19）需要它，保留以兼容。
	if err := rlimit.RemoveMemlock(); err != nil {
		logger.Warn("SPA RemoveMemlock: ", err)
	}

	objs := &bpf.SpaObjects{}
	if err := bpf.LoadSpaObjects(objs, nil); err != nil {
		return fmt.Errorf("加载 BPF 对象失败: %w", err)
	}
	m.objs = objs

	if err := m.setupMaps(cfg, ports); err != nil {
		objs.Close()
		m.objs = nil
		return err
	}

	// 回 OK 的 socket：AF_INET6 双栈，源端口 = SPA UDP 端口。
	// XDP 只 hook ingress，egress 的 OK 包不经过它。
	conn, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   net.IPv6unspecified,
		Port: int(cfg.UDPPort),
	})
	if err != nil {
		objs.Close()
		m.objs = nil
		return fmt.Errorf("绑定 UDP %d 失败: %w", cfg.UDPPort, err)
	}
	m.conn = conn

	// 枚举物理网卡并逐个挂载 XDP（native 失败退 generic）。
	ifaces := listPhysicalIfaces()
	if len(ifaces) == 0 {
		conn.Close()
		objs.Close()
		m.objs, m.conn = nil, nil
		return fmt.Errorf("未找到物理网卡，无法挂载 XDP")
	}
	links := make([]link.Link, 0, len(ifaces))
	for _, iface := range ifaces {
		l, err := attachXDP(objs.SpaXdp, iface)
		if err != nil {
			for _, prev := range links {
				prev.Close()
			}
			conn.Close()
			objs.Close()
			m.objs, m.conn = nil, nil
			return fmt.Errorf("挂载 XDP 到 %s 失败: %w", iface, err)
		}
		links = append(links, l)
		logger.Info("SPA XDP 已挂载: ", iface)
	}
	m.links = links

	// perfbuf 读取循环
	reader, err := perf.NewReader(objs.Events, os.Getpagesize()*16)
	if err != nil {
		m.closeLinks()
		conn.Close()
		objs.Close()
		m.objs, m.conn = nil, nil
		return fmt.Errorf("创建 perfbuf reader 失败: %w", err)
	}
	m.reader = reader

	key, err := conf.DecodeSPAKey(cfg.Key)
	if err != nil {
		reader.Close()
		m.closeLinks()
		conn.Close()
		objs.Close()
		m.objs, m.conn, m.reader = nil, nil, nil
		return err
	}
	// 每个受保护端口"一次 SPA 放行几个 SYN"的额度：web 端口 6 个，其余 1 个。
	webPorts, err := firewall.ResolveServicePorts([]string{conf.SPAServiceWeb})
	if err != nil {
		webPorts = nil
	}
	quota := buildQuota(ports, webPorts)

	v := newVerifier(key, ports, quota, parseTrusted(cfg.Trusted), objs, conn, cfg.UDPPort,
		func(format string, args ...any) { logger.Info(fmt.Sprintf(format, args...)) })

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.done = make(chan struct{})
	go m.readLoop(ctx, reader, m.done, v)

	m.running = true
	m.cur = cfg
	m.curPorts = ports
	logger.Info(fmt.Sprintf("SPA 已启动：udp=%d services=%v ports=%v quota=%v 网卡数=%d",
		cfg.UDPPort, cfg.Services, ports, quota, len(ifaces)))
	return nil
}

// Stop 停止 SPA，释放全部资源。幂等。
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	m.running = false
	m.cur = conf.SPAConfig{}
	m.curPorts = nil
	if m.cancel != nil {
		m.cancel()
	}
	// 先关 reader 立即中断阻塞的 Read()，再等读循环收口，
	// 避免 cancel 后 Read 仍阻塞导致 2 秒空等。
	if m.reader != nil {
		m.reader.Close()
		m.reader = nil
	}
	if m.done != nil {
		select {
		case <-m.done:
		case <-time.After(2 * time.Second):
			logger.Warn("SPA 读循环退出超时")
		}
	}
	if m.conn != nil {
		m.conn.Close()
		m.conn = nil
	}
	m.closeLinks()
	if m.objs != nil {
		m.objs.Close()
		m.objs = nil
	}
	logger.Info("SPA 已停止，XDP 已卸载")
	return nil
}

// Restart 用新配置重启（先 Stop 再 Start）。配置变更走这里。
func (m *Manager) Restart(cfg conf.SPAConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if m.Running() {
		if err := m.Stop(); err != nil {
			return err
		}
	}
	return m.Start(cfg)
}

// Apply 把运行状态收敛到配置，是启停的唯一入口：
//   - enabled=false：运行中则停止，未运行则什么都不做；
//   - enabled=true：未运行则启动，已运行且配置有变化则按新配置重启。
//
// 配置无变化时不会重启，避免 XDP 无谓地卸载再挂载（那段时间端口是放开的）。
func (m *Manager) Apply(cfg conf.SPAConfig) error {
	if !cfg.Enabled {
		return m.Stop()
	}
	cfg.Normalize()
	if m.Running() {
		if m.sameAsRunning(cfg) {
			return nil
		}
		logger.Info("SPA 配置有变更，按新配置重启")
		return m.Restart(cfg)
	}
	return m.Start(cfg)
}

// sameAsRunning 判断 cfg 是否与当前运行生效的配置一致（调用方需已 Normalize）。
// 除了 SPA 自身字段，还要比解析后的受保护端口：代理端口是通过服务配置接口
// 单独改的，SPAConfig 一个字段都不变，但 protected_ports 必须跟着换。
func (m *Manager) sameAsRunning(cfg conf.SPAConfig) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return false
	}
	if !sameSPAConfig(m.cur, cfg) {
		return false
	}
	ports, err := firewall.ResolveServicePorts(cfg.Services)
	if err != nil {
		// 服务名在上次 Start 时已经解析成功过，这里失败说明服务配置被改坏，
		// 按"有变化"处理，让 Apply 走重启并把错误暴露出来。
		return false
	}
	return samePortSet(m.curPorts, ports)
}

// samePortSet 按集合比较端口，忽略顺序。
func samePortSet(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]uint16(nil), a...)
	y := append([]uint16(nil), b...)
	sort.Slice(x, func(i, j int) bool { return x[i] < x[j] })
	sort.Slice(y, func(i, j int) bool { return y[i] < y[j] })
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// sameSPAConfig 比较两份配置中影响运行行为的字段。
func sameSPAConfig(a, b conf.SPAConfig) bool {
	if a.Enabled != b.Enabled || a.UDPPort != b.UDPPort || a.Key != b.Key {
		return false
	}
	return sameStrings(a.Services, b.Services) && sameStrings(a.Trusted, b.Trusted)
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *Manager) readLoop(ctx context.Context, reader *perf.Reader, done chan struct{}, v *verifier) {
	defer close(done)
	for {
		rec, err := reader.Read()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if errorsIsClosed(err) {
				return
			}
			logger.Warn("SPA perfbuf 读取错误: ", err)
			continue
		}
		if rec.RawSample == nil {
			continue
		}
		if rec.LostSamples > 0 {
			logger.Warn("SPA perfbuf 丢事件: ", rec.LostSamples)
		}
		v.handleEvent(rec.RawSample)
	}
}

// setupMaps 把配置写进 BPF maps。ports 由 services 从 serviceConfig 动态解析。
func (m *Manager) setupMaps(cfg conf.SPAConfig, ports []uint16) error {
	objs := m.objs
	// 受保护端口（主机序 u16 → map key）
	one := uint8(1)
	for _, p := range ports {
		if err := objs.ProtectedPorts.Put(&p, &one); err != nil {
			return fmt.Errorf("写 protected_ports %d: %w", p, err)
		}
	}
	// RDP 端口单独标记：走「五元组 + 30s」放行，而不是按次数发额度。
	// 解析失败不阻断启动 —— rdp 未被保护时该端口本就不在 protected_ports 里，
	// XDP 会直接 PASS，标记与否都没有影响。
	if rdpPorts, err := firewall.ResolveServicePorts([]string{conf.SPAServiceRDPProxy}); err == nil {
		for _, p := range rdpPorts {
			if err := objs.RdpPorts.Put(&p, &one); err != nil {
				return fmt.Errorf("写 rdp_ports %d: %w", p, err)
			}
		}
	}
	// SPA UDP 端口（index 0）
	zero := uint32(0)
	if err := objs.SpaUdpPort.Put(&zero, &cfg.UDPPort); err != nil {
		return fmt.Errorf("写 spa_udp_port: %w", err)
	}
	// 白名单 IP（16 字节统一地址）
	for _, s := range cfg.Trusted {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		a := toBPFAddr(ip)
		key := bpf.SpaAddr{V6: a}
		if err := objs.Trusted.Put(&key, &one); err != nil {
			return fmt.Errorf("写 trusted %s: %w", s, err)
		}
	}
	// 时间偏移：realtime - monotonic，供 XDP 预过滤时间戳。
	off, err := clockOffsetNS()
	if err != nil {
		return fmt.Errorf("计算时间偏移: %w", err)
	}
	to := bpf.SpaTimeOff{OffNs: off}
	if err := objs.TimeOffset.Put(&zero, &to); err != nil {
		return fmt.Errorf("写 time_offset: %w", err)
	}
	return nil
}

func (m *Manager) closeLinks() {
	for _, l := range m.links {
		l.Close()
	}
	m.links = nil
}

// listPhysicalIfaces 枚举物理网卡（与 firewall 包同逻辑，独立实现避免跨包耦合）。
func listPhysicalIfaces() []string {
	base := "/sys/class/net"
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []string
	prefixes := []string{"docker", "veth", "br-", "virbr", "tun", "tap", "vnet", "wg", "macvtap", "dummy"}
	for _, e := range entries {
		name := e.Name()
		if name == "lo" {
			continue
		}
		virtual := false
		for _, p := range prefixes {
			if len(name) >= len(p) && name[:len(p)] == p {
				virtual = true
				break
			}
		}
		if virtual {
			continue
		}
		if _, err := os.Stat(base + "/" + name + "/device"); err == nil {
			out = append(out, name)
		}
	}
	return out
}

// attachXDP 先试 native，失败退 generic（virtio 等虚拟网卡走 generic）。
func attachXDP(prog *ebpf.Program, iface string) (link.Link, error) {
	idx := ifindex(iface)
	if idx == 0 {
		return nil, fmt.Errorf("无法获取 ifindex")
	}
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: idx,
		Flags:     link.XDPDriverMode,
	})
	if err == nil {
		return l, nil
	}
	return link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: idx,
		Flags:     link.XDPGenericMode,
	})
}

func parseTrusted(list []string) []net.IP {
	var out []net.IP
	for _, s := range list {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}
