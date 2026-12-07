//go:build linux

package spa

import (
	"encoding/binary"
	"net"
	"os"
	"testing"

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

// TestXDPRdpFlowCache 验证 RDP 端口的「五元组 + 30s」放行策略：
//   - 首个 SYN 消费一次额度并写入五元组缓存；
//   - 同五元组的后续 SYN 在窗口内直接放行，不再消耗额度；
//   - 换个源端口就是新五元组，没有额度必须丢弃；
//   - 缓存过期后同五元组同样要重新授权。
func TestXDPRdpFlowCache(t *testing.T) {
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
	if err := objs.RdpPorts.Put(&rdpPort, &one); err != nil {
		t.Fatalf("写 rdp_ports: %v", err)
	}

	// RDP 只给 1 个额度：能否扛住多次 SYN 全靠五元组缓存
	v := &verifier{
		objs:  objs,
		quota: map[uint16]int{3389: 1},
		logf:  t.Logf,
	}
	src := toBPFAddr(net.ParseIP("10.211.55.31"))

	run := func(sport uint16, n int) (pass, drop int) {
		pkt := synPacketFrom(src, sport, 3389)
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

	if got := v.grant(src, 3389); got != 1 {
		t.Fatalf("grant 应写 1 条，实际 %d", got)
	}

	// 同一五元组的 SYN 重传：全放行，且只花掉那 1 个额度
	pass, drop := run(50000, 4)
	t.Logf("同五元组连发 4 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 4 || drop != 0 {
		t.Errorf("同五元组应全部放行，实际 pass=%d drop=%d", pass, drop)
	}

	// 换源端口 = 新五元组，额度已用完，必须丢弃
	pass, drop = run(50001, 1)
	t.Logf("换源端口 1 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 0 || drop != 1 {
		t.Errorf("新五元组应被丢弃，实际 pass=%d drop=%d", pass, drop)
	}

	// 把缓存改成已过期，同五元组也应重新要额度（额度已耗尽 → 丢弃）
	key := bpf.SpaRdpKey{Ip: bpf.SpaAddr{V6: src}, Sport: 50000, Dport: 3389}
	expired := bpf.SpaRdpEntry{ExpireNs: 1}
	if err := objs.RdpFlowTable.Put(&key, &expired); err != nil {
		t.Fatalf("改写 rdp_flow_table: %v", err)
	}
	pass, drop = run(50000, 1)
	t.Logf("缓存过期后同五元组 1 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 0 || drop != 1 {
		t.Errorf("缓存过期后应要求重新授权，实际 pass=%d drop=%d", pass, drop)
	}

	// 重新授权后同五元组恢复
	if got := v.grant(src, 3389); got != 1 {
		t.Fatalf("二次 grant 应写 1 条，实际 %d", got)
	}
	pass, drop = run(50000, 2)
	t.Logf("重新授权后同五元组 2 个 SYN：pass=%d drop=%d", pass, drop)
	if pass != 2 || drop != 0 {
		t.Errorf("重新授权后应全部放行，实际 pass=%d drop=%d", pass, drop)
	}
}
