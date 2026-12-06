package spa

import (
	"errors"
	"net"
	"syscall"

	"github.com/cilium/ebpf/perf"
	"golang.org/x/sys/unix"
)

// ifindex 取网卡 ifindex。
func ifindex(name string) int {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return ifi.Index
}

// clockOffsetNS 返回 realtime - monotonic 的纳秒偏移，供 XDP 预过滤时间戳。
// 与 C 版 setup_time_offset 等价。
func clockOffsetNS() (int64, error) {
	var mono, real unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return 0, err
	}
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &real); err != nil {
		return 0, err
	}
	return real.Nano() - mono.Nano(), nil
}

// errorsIsClosed 判断 perfbuf reader 是否已关闭（退出信号）。
func errorsIsClosed(err error) bool {
	return errors.Is(err, perf.ErrClosed) || errors.Is(err, syscall.EBADF) || errors.Is(err, net.ErrClosed)
}
