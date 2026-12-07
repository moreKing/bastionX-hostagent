//go:build linux

package spa

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"host-agent/spa/bpf"
)

// XDP 额度消费的回归测试：用 BPF_PROG_TEST_RUN 直接把 SYN 喂给真实加载的
// XDP 程序，检查「一次 SPA 放行几个 SYN」是否真的生效。
//
// 必须跑在有 BPF 权限的 Linux 上（root 或 --privileged 容器），所以默认跳过：
//
//	SPA_BPF_TEST=1 go test ./spa -run TestXDPGrantQuota -v
//
// 为什么不能只测 Go 侧：额度消费逻辑在 BPF 里，曾经用内联汇编假装
// "原子取旧值"，实际 BPF_XADD 不回写旧值（BPF_FETCH 要 5.12+），
// 只有 seq=1 能被消费 —— 第一次 SPA 能连、第二次连不上。
// 这类错误只有真跑内核才看得见。
const (
	xdpDrop = 1
	xdpPass = 2
)

func synPacketFrom(src [16]byte, sport, dport uint16) []byte {
	pkt := make([]byte, 54)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800) // eth: IPv4
	pkt[14] = 0x45                                 // version=4, ihl=5
	binary.BigEndian.PutUint16(pkt[16:18], 40)     // total length
	pkt[23] = 6                                    // protocol = TCP
	copy(pkt[26:30], src[12:16])                   // saddr（v4 映射地址的低 4 字节）
	binary.BigEndian.PutUint16(pkt[34:36], sport)  // sport
	binary.BigEndian.PutUint16(pkt[36:38], dport)  // dport
	pkt[46] = 0x50                                 // data offset = 5*4
	pkt[47] = 0x02                                 // SYN，不带 ACK
	return pkt
}

func synPacket(src [16]byte, dport uint16) []byte {
	return synPacketFrom(src, 40000, dport)
}

func TestXDPGrantQuota(t *testing.T) {
	if os.Getenv("SPA_BPF_TEST") == "" {
		t.Skip("需要 BPF 权限，设 SPA_BPF_TEST=1 并在 root/--privileged 下运行")
	}

	objs := &bpf.SpaObjects{}
	if err := bpf.LoadSpaObjects(objs, nil); err != nil {
		t.Fatalf("加载 BPF 失败: %v", err)
	}
	defer objs.Close()

	port := uint16(443)
	one := uint8(1)
	if err := objs.ProtectedPorts.Put(&port, &one); err != nil {
		t.Fatalf("写 protected_ports: %v", err)
	}

	v := &verifier{
		objs:  objs,
		quota: map[uint16]int{443: webGrantCount},
		logf:  t.Logf,
	}
	src := toBPFAddr(net.ParseIP("10.211.55.21"))
	pkt := synPacket(src, 443)

	run := func(n int) (pass, drop int) {
		for i := 0; i < n; i++ {
			retval, _, err := objs.SpaXdp.Test(pkt)
			if err != nil {
				t.Fatalf("PROG_TEST_RUN 失败: %v", err)
			}
			switch retval {
			case xdpPass:
				pass++
			case xdpDrop:
				drop++
			default:
				t.Fatalf("非预期返回值 %d", retval)
			}
		}
		return
	}

	// 第一次 SPA：一次给 webGrantCount 个额度
	if got := v.grant(src, 443); got != webGrantCount {
		t.Fatalf("首次 grant 应写 %d 条，实际 %d", webGrantCount, got)
	}
	pass, drop := run(webGrantCount + 1)
	t.Logf("第 1 次 SPA 后连发 %d 个 SYN：pass=%d drop=%d", webGrantCount+1, pass, drop)
	if pass != webGrantCount || drop != 1 {
		t.Errorf("期望 %d 通 1 丢，实际 pass=%d drop=%d", webGrantCount, pass, drop)
	}

	// 第二次 SPA：额度必须能再次生效（回归点）
	if got := v.grant(src, 443); got != webGrantCount {
		t.Fatalf("二次 grant 应写 %d 条，实际 %d", webGrantCount, got)
	}
	pass, drop = run(3)
	t.Logf("第 2 次 SPA 后连发 3 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 3 || drop != 0 {
		t.Errorf("二次授权后应全部放行，实际 pass=%d drop=%d", pass, drop)
	}

	// 未受保护的端口直接放行
	retval, _, err := objs.SpaXdp.Test(synPacket(src, 22))
	if err != nil {
		t.Fatalf("PROG_TEST_RUN 失败: %v", err)
	}
	if retval != xdpPass {
		t.Errorf("未受保护端口应 PASS，实际 %d", retval)
	}
}

// seedAuth 手工写一组额度：seq 从 1 到 len(expires)，每个额度的过期时间由
// expires 指定（unix 纳秒，与 verify.go 的写法一致）。用于绕过 SPA 报文，
// 直接构造"已过期/未过期"的授权状态。
func seedAuth(t *testing.T, objs *bpf.SpaObjects, src [16]byte, port uint16, expires []uint64) {
	t.Helper()
	fk := bpf.SpaFlowKey{Ip: bpf.SpaAddr{V6: src}, Port: uint32(port)}
	min, max := uint64(1), uint64(len(expires))
	if err := objs.CursorTable.Put(&fk, &min); err != nil {
		t.Fatalf("写 cursor_table: %v", err)
	}
	if err := objs.CounterTable.Put(&fk, &max); err != nil {
		t.Fatalf("写 counter_table: %v", err)
	}
	for i, ns := range expires {
		ak := bpf.SpaAuthKey{Ip: bpf.SpaAddr{V6: src}, Port: uint32(port), Seq: uint64(i + 1)}
		ae := bpf.SpaAuthEntry{ExpireNs: ns}
		if err := objs.AuthTable.Put(&ak, &ae); err != nil {
			t.Fatalf("写 auth_table seq=%d: %v", i+1, err)
		}
	}
}

// TestXDPAuthExpiry 验证额度到期后不再放行。
//
// 回归点：XDP 的 consume_auth 曾直接用 bpf_ktime_get_ns()（CLOCK_MONOTONIC，
// 开机以来）去比用户态写的 expire_ns（time.Now().UnixNano()，unix 纪元）。
// 单调时钟跑几天也只有 1e14，远小于 unix 的 1.7e18，过期判断永远不成立，
// 表现为 rdp 端口一次拨号之后可以无限次连接、再也不关闭。
func TestXDPAuthExpiry(t *testing.T) {
	if os.Getenv("SPA_BPF_TEST") == "" {
		t.Skip("需要 BPF 权限，设 SPA_BPF_TEST=1 并在 root/--privileged 下运行")
	}

	objs := &bpf.SpaObjects{}
	if err := bpf.LoadSpaObjects(objs, nil); err != nil {
		t.Fatalf("加载 BPF 失败: %v", err)
	}
	defer objs.Close()

	port := uint16(3389)
	one := uint8(1)
	if err := objs.ProtectedPorts.Put(&port, &one); err != nil {
		t.Fatalf("写 protected_ports: %v", err)
	}
	// consume_auth 依赖 time_offset 把单调时钟换算成 realtime
	off, err := clockOffsetNS()
	if err != nil {
		t.Fatalf("计算时间偏移: %v", err)
	}
	zero := uint32(0)
	if err := objs.TimeOffset.Put(&zero, &bpf.SpaTimeOff{OffNs: off}); err != nil {
		t.Fatalf("写 time_offset: %v", err)
	}

	src := toBPFAddr(net.ParseIP("10.211.55.41"))
	pkt := synPacket(src, port)
	runOnce := func() uint32 {
		retval, _, err := objs.SpaXdp.Test(pkt)
		if err != nil {
			t.Fatalf("PROG_TEST_RUN 失败: %v", err)
		}
		return retval
	}
	now := time.Now()
	past := uint64(now.Add(-time.Hour).UnixNano())
	future := uint64(now.Add(allowSeconds * time.Second).UnixNano())

	// 1) 全部过期：必须丢，且过期记录被清掉
	seedAuth(t, objs, src, port, []uint64{past, past, past})
	if got := runOnce(); got != xdpDrop {
		t.Errorf("额度已过期应当 DROP，实际 %d", got)
	}
	ak := bpf.SpaAuthKey{Ip: bpf.SpaAddr{V6: src}, Port: uint32(port), Seq: 1}
	var ae bpf.SpaAuthEntry
	if err := objs.AuthTable.Lookup(&ak, &ae); err == nil {
		t.Errorf("过期额度应被清除，实际仍在 auth_table")
	}

	// 2) 前面过期、后面仍有效：跳过过期项后必须放行
	seedAuth(t, objs, src, port, []uint64{past, past, future})
	if got := runOnce(); got != xdpPass {
		t.Errorf("窗口内还有有效额度时应 PASS，实际 %d", got)
	}

	// 3) 全部有效：放行
	seedAuth(t, objs, src, port, []uint64{future})
	if got := runOnce(); got != xdpPass {
		t.Errorf("有效额度应 PASS，实际 %d", got)
	}
}

// TestXDPRdpQuota 验证 RDP 端口按次数发额度（和 web 同一套逻辑，只是次数 10）。
// mstsc 在建连阶段会连发多个 SYN（重传、协商失败重建），一次授权要扛得住这段。
func TestXDPRdpQuota(t *testing.T) {
	if os.Getenv("SPA_BPF_TEST") == "" {
		t.Skip("需要 BPF 权限，设 SPA_BPF_TEST=1 并在 root/--privileged 下运行")
	}

	objs := &bpf.SpaObjects{}
	if err := bpf.LoadSpaObjects(objs, nil); err != nil {
		t.Fatalf("加载 BPF 失败: %v", err)
	}
	defer objs.Close()

	rdpPort := uint16(3389)
	one := uint8(1)
	if err := objs.ProtectedPorts.Put(&rdpPort, &one); err != nil {
		t.Fatalf("写 protected_ports: %v", err)
	}

	// 额度必须由 buildQuota 真正算出来 10 个，这里顺带覆盖端口分类逻辑
	quota := buildQuota([]uint16{rdpPort}, nil, []uint16{rdpPort})
	if quota[rdpPort] != rdpGrantCount {
		t.Fatalf("rdp 端口额度应为 %d，实际 %d", rdpGrantCount, quota[rdpPort])
	}

	v := &verifier{objs: objs, quota: quota, logf: t.Logf}
	src := toBPFAddr(net.ParseIP("10.211.55.31"))
	pkt := synPacket(src, rdpPort)

	run := func(n int) (pass, drop int) {
		for i := 0; i < n; i++ {
			retval, _, err := objs.SpaXdp.Test(pkt)
			if err != nil {
				t.Fatalf("PROG_TEST_RUN 失败: %v", err)
			}
			switch retval {
			case xdpPass:
				pass++
			case xdpDrop:
				drop++
			default:
				t.Fatalf("非预期返回值 %d", retval)
			}
		}
		return
	}

	if got := v.grant(src, rdpPort); got != rdpGrantCount {
		t.Fatalf("grant 应写 %d 条，实际 %d", rdpGrantCount, got)
	}
	pass, drop := run(rdpGrantCount + 1)
	t.Logf("第 1 次 SPA 后连发 %d 个 SYN：pass=%d drop=%d", rdpGrantCount+1, pass, drop)
	if pass != rdpGrantCount || drop != 1 {
		t.Errorf("期望 %d 通 1 丢，实际 pass=%d drop=%d", rdpGrantCount, pass, drop)
	}

	// 用完后再授权必须能恢复（额度轮次不被游标卡住）
	if got := v.grant(src, rdpPort); got != rdpGrantCount {
		t.Fatalf("二次 grant 应写 %d 条，实际 %d", rdpGrantCount, got)
	}
	pass, drop = run(3)
	t.Logf("第 2 次 SPA 后连发 3 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 3 || drop != 0 {
		t.Errorf("二次授权后应全部放行，实际 pass=%d drop=%d", pass, drop)
	}
}
