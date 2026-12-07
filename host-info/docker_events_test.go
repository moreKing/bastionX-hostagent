package hostinfo

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

// TestWatchDockerEventsSocketMissing 验证 socket 不存在时探活快速失败，
// 外层重连循环能立即进入下一轮，而不是卡在 Events 上。
func TestWatchDockerEventsSocketMissing(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///tmp/bx-no-such-docker.sock")

	start := time.Now()
	err := watchDockerEvents(context.Background(), 2*time.Second, 2*time.Second)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("daemon 不可用时应返回错误")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("失败耗时 %v，探活没有生效", elapsed)
	}
	t.Logf("返回错误(耗时 %v): %v", elapsed, err)
}

// TestWatchDockerEventsDaemonHung 是本次修复的核心回归：
// socket 文件存在但 daemon 不响应时，moby 的 Events 会同步阻塞在
// 「等待响应头」上永不返回。必须有探活/超时保护，让调用尽快出错返回，
// 否则重连循环永远转不到，DNAT 补偿静默失效。
func TestWatchDockerEventsDaemonHung(t *testing.T) {
	sock := "/tmp/bx-hung-docker.sock"
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("创建测试 socket 失败: %v", err)
	}
	defer func() {
		ln.Close()
		os.Remove(sock)
	}()
	// 故意不 Accept：模拟 dockerd 尚未就绪
	t.Setenv("DOCKER_HOST", "unix://"+sock)

	start := time.Now()
	err = watchDockerEvents(context.Background(), 300*time.Millisecond, 300*time.Millisecond)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("daemon 不响应时应返回错误")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("耗时 %v，仍被 Events 阻塞，超时保护未生效", elapsed)
	}
	t.Logf("返回错误(耗时 %v): %v", elapsed, err)
}
