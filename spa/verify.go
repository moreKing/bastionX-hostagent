package spa

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"host-agent/spa/bpf"
)

const (
	timestampSkewSec = 30 // 时间戳窗口 ±30s
	allowSeconds     = 60 // 单次授权有效期
	nonceTTL         = 120 * time.Second
	nonceMax         = 8192

	// webGrantCount web 端口一次 SPA 放行的 SYN 个数。
	// 浏览器对同一源站默认并发 6 条 TCP（连接池/预连接），
	// 只放 1 个 SYN 会让首屏之后的资源请求全被 XDP 丢掉。
	// 用不掉的额度到期（allowSeconds）自动失效，不会长期敞口。
	webGrantCount = 6

	// rdpGrantCount rdp 端口一次 SPA 放行的 SYN 个数。
	// mstsc 在建连阶段会连续发起多个 SYN（重传、协商失败重建），
	// 只给 1 个会让连接刚起步就被 XDP 丢掉，所以按 web 的同一套逻辑
	// 多给几次，用不完的到期自动失效。
	rdpGrantCount = 10
)

// nonceCache 环形缓存，防重放。只放验签通过的目标事件。
type nonceCache struct {
	mu    sync.Mutex
	items [nonceMax]nonceEntry
	idx   int
}

type nonceEntry struct {
	nonce  uint64
	expire time.Time
}

// check 返回 true 表示"已见过（重放）"，false 表示首次并登记。
func (c *nonceCache) check(nonce uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for i := range c.items {
		if c.items[i].nonce == nonce && now.Before(c.items[i].expire) {
			return true
		}
	}
	c.items[c.idx] = nonceEntry{nonce: nonce, expire: now.Add(nonceTTL)}
	c.idx = (c.idx + 1) % nonceMax
	return false
}

// buildQuota 计算每个受保护端口的放行额度（一次 SPA 放行几个 SYN）。
// 只有受保护的端口才出现在结果里：web 端口 webGrantCount 个，rdp 端口
// rdpGrantCount 个，其余 1 个。端口如果同时命中两类，取较大的那个。
func buildQuota(ports, webPorts, rdpPorts []uint16) map[uint16]int {
	quota := make(map[uint16]int, len(ports))
	for _, p := range ports {
		quota[p] = 1
	}
	raise := func(list []uint16, n int) {
		for _, p := range list {
			if cur, protected := quota[p]; protected && cur < n {
				quota[p] = n
			}
		}
	}
	raise(webPorts, webGrantCount)
	raise(rdpPorts, rdpGrantCount)
	return quota
}

// verifier 持有验签所需的运行时状态：密钥、白名单、授权端口集合、nonce 缓存。
type verifier struct {
	key     []byte
	ports   map[uint16]bool
	quota   map[uint16]int // 端口 → 一次 SPA 放行的 SYN 数（缺省 1）
	trusted map[[16]byte]bool
	nonces  nonceCache
	objs    *bpf.SpaObjects
	ackConn *net.UDPConn
	ackPort uint16
	logf    func(format string, args ...any)
}

func newVerifier(key []byte, ports []uint16, quota map[uint16]int, trusted []net.IP,
	objs *bpf.SpaObjects, ackConn *net.UDPConn, ackPort uint16,
	logf func(string, ...any)) *verifier {
	v := &verifier{
		key:     key,
		ports:   make(map[uint16]bool, len(ports)),
		quota:   quota,
		trusted: make(map[[16]byte]bool, len(trusted)),
		objs:    objs,
		ackConn: ackConn,
		ackPort: ackPort,
		logf:    logf,
	}
	for _, p := range ports {
		v.ports[p] = true
	}
	for _, ip := range trusted {
		v.trusted[toBPFAddr(ip)] = true
	}
	return v
}

// handleEvent 处理一条 SPA 事件：验签 → 端口校验 → 防重放 → 写授权 → 回 OK。
// 任一环节失败都静默丢弃，不回包（对外隐身）。
func (v *verifier) handleEvent(raw []byte) {
	ev, ok := parseSPAEvent(raw)
	if !ok {
		return
	}
	h := ev.Hdr
	if h.Magic != magicSPA || h.Version != spaVersion {
		return
	}

	// 1) 时间戳窗口（±30s，秒级）
	ts := int64(h.Timestamp)
	now := time.Now().Unix()
	if ts+timestampSkewSec < now || ts > now+timestampSkewSec {
		return
	}

	// 2) HMAC 完整性：签名覆盖 spa_hdr 前 32 字节
	mac := hmacSHA256(v.key, h.signedBytes())
	if !hmac.Equal(mac, h.HMAC[:]) {
		return
	}

	// 3) 目标端口必须在配置白名单内（配置即边界）
	// 字段在 parseSPAEvent 已按网络序读成主机序数值，直接取低 16 位。
	port := uint16(h.TargetPort)
	if port == 0 || !v.ports[port] {
		v.logf("SPA reject: ip=%s port=%d not configured", ipString(ev.SrcAddr), port)
		return
	}

	// 4) nonce 防重放（放在验签与端口校验之后，避免非法包污染缓存）
	if v.nonces.check(h.Nonce) {
		v.logf("SPA replay: ip=%s port=%d nonce=%d", ipString(ev.SrcAddr), port, h.Nonce)
		return
	}

	// 5) 写授权：按端口额度占 seq 区间，初始化 cursor，先写授权记录再发布 max_seq
	slots := v.grant(ev.SrcAddr, port)
	if slots == 0 {
		return
	}
	v.logf("SPA grant: ip=%s port=%d slots=%d", ipString(ev.SrcAddr), port, slots)

	// 6) 授权成功才回带 HMAC 的 OK（nonce 原样回显，网络序字节）
	v.sendACK(ev.SrcAddr, ev.SrcPort, h.Nonce)
}

// grant 按 FIFO 语义新增授权额度，返回实际写入的额度个数（0 表示失败）。
//
// 一个额度对应一个 SYN。web 端口一次写 webGrantCount 个（浏览器并发 6 条连接），
// rdp 端口写 rdpGrantCount 个（mstsc 建连阶段连发多个 SYN），其余端口 1 个。
// 额度共用同一个过期时间，没被用掉的到期后由 XDP 跳过并失效。
func (v *verifier) grant(ip [16]byte, port uint16) int {
	fk := bpf.SpaFlowKey{Ip: bpf.SpaAddr{V6: ip}, Port: uint32(port)}

	var curMax uint64
	found := v.objs.CounterTable.Lookup(&fk, &curMax) == nil
	next := uint64(1)
	if found {
		next = curMax + 1
		v.pruneExpired(&fk, curMax)
	}

	// cursor 已存在则忽略（BPF_NOEXIST 语义）：用 UpdateNoExist 不便，
	// 直接 Put 会覆盖成 1 —— 那会重置 FIFO 游标。故仅在不存在时写：
	var dummy uint64
	if v.objs.CursorTable.Lookup(&fk, &dummy) != nil {
		init := uint64(1)
		if err := v.objs.CursorTable.Put(&fk, &init); err != nil {
			v.logf("SPA grant failed: ip=%s port=%d: init cursor: %v",
				ipString(ip), port, err)
			return 0
		}
	}

	n := v.quota[port]
	if n < 1 {
		n = 1
	}
	expire := uint64(time.Now().UnixNano()) + uint64(allowSeconds)*1e9

	// 顺序关键：先落全部授权记录，最后发布 max_seq，避免 XDP 看到
	// max_seq 已推进却查不到对应记录而白丢一次 SYN。
	for i := 0; i < n; i++ {
		ak := bpf.SpaAuthKey{
			Ip:   bpf.SpaAddr{V6: ip},
			Port: uint32(port),
			Seq:  next + uint64(i),
		}
		ae := bpf.SpaAuthEntry{ExpireNs: expire}
		if err := v.objs.AuthTable.Put(&ak, &ae); err != nil {
			v.logf("SPA grant failed: ip=%s port=%d seq=%d: %v",
				ipString(ip), port, next+uint64(i), err)
			return 0
		}
	}
	last := next + uint64(n) - 1
	// 游标必须落在新窗口 [next, last] 内。XDP 每收到一个 SYN 最多试
	// MAX_CONSUME 个 seq，跳过已消费/已过期的位置时也会把游标推过 max_seq，
	// 游标一旦跑到新窗口之外，刚写的额度就永远查不到——表现为 SPA 回了 OK
	// 但连接被丢。这里把越界游标拉回窗口起点。
	var cur uint64
	if v.objs.CursorTable.Lookup(&fk, &cur) == nil && (cur < next || cur > last) {
		_ = v.objs.CursorTable.Put(&fk, &next)
	}
	if err := v.objs.CounterTable.Put(&fk, &last); err != nil {
		v.logf("SPA grant failed: ip=%s port=%d: publish max_seq: %v",
			ipString(ip), port, err)
		return 0
	}
	return n
}

// pruneExpired 清理游标窗口里已过期、永远不会再被消费的额度。
//
// XDP 的 consume_auth 每收到一个 SYN 最多试 MAX_CONSUME(8) 个 seq，
// 残留在游标前的过期额度会白占这些迭代。一次 web 授权就写 6 个额度，
// 攒两轮就会把后面的新额度挤出窗口，导致明明有授权却丢 SYN。
// 只有在确认窗口内没有有效额度时才把游标推进到 max+1，避免和正在
// 消费的 XDP 抢额度；推进过头只会少放行（fail-closed），不会多放行。
func (v *verifier) pruneExpired(fk *bpf.SpaFlowKey, maxSeq uint64) {
	var min uint64
	if v.objs.CursorTable.Lookup(fk, &min) != nil || min > maxSeq {
		return
	}

	const maxScan = 32
	now := uint64(time.Now().UnixNano())
	valid, scanned := 0, 0
	for seq := min; seq <= maxSeq && scanned < maxScan; seq++ {
		scanned++
		ak := bpf.SpaAuthKey{Ip: fk.Ip, Port: fk.Port, Seq: seq}
		var ae bpf.SpaAuthEntry
		if v.objs.AuthTable.Lookup(&ak, &ae) != nil {
			continue // 已被消费
		}
		if now <= ae.ExpireNs {
			valid++
			continue
		}
		_ = v.objs.AuthTable.Delete(&ak)
	}
	if valid == 0 && scanned < maxScan {
		next := maxSeq + 1
		_ = v.objs.CursorTable.Put(fk, &next)
	}
}

// sendACK 构造 48 字节 OK 包：magic(4)+nonce(8 be)+result(4)+hmac(32)，
// HMAC 覆盖前 16 字节，源端口 = ackPort（与 SPA 收包同端口，egress 不受 XDP 影响）。
func (v *verifier) sendACK(dst [16]byte, srcPortBE uint16, nonceBE uint64) {
	if v.ackConn == nil {
		return
	}
	pkt := make([]byte, ackLen)
	binary.BigEndian.PutUint32(pkt[0:4], magicACK)
	binary.BigEndian.PutUint64(pkt[4:12], nonceBE)
	binary.BigEndian.PutUint32(pkt[12:16], 0) // result=0 成功
	mac := hmacSHA256(v.key, pkt[:ackSignLen])
	copy(pkt[16:48], mac)

	addr := &net.UDPAddr{
		IP:   addrFrom16(dst),
		Port: int(srcPortBE),
	}
	if _, err := v.ackConn.WriteToUDP(pkt, addr); err != nil {
		v.logf("SPA ack send failed: %v", err)
		return
	}
	v.logf("SPA ok sent: ip=%s port=%d", ipString(dst), addr.Port)
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
