package spa

import (
	"encoding/binary"
	"net"
)

const (
	magicSPA   = 0x53504131 // "SPA1"
	magicACK   = 0x53504F4B // "SPOK"
	spaVersion = 1

	spaHdrLen    = 64 // 完整 SPA 头
	hmacOffset   = 32 // hmac 字段在 spa_hdr 里的偏移，签名覆盖前 32 字节
	ackLen       = 48 // magic(4) + nonce(8) + result(4) + hmac(32)
	ackSignLen   = 16 // ACK 签名覆盖前 16 字节
	timestampLen = 8
)

// spaEvent 与内核 struct spa_event 对齐（88 字节）：
//
//	src_addr(16) + src_port(2) + pad(6) + hdr(64)
type spaEvent struct {
	SrcAddr [16]byte
	SrcPort uint16 // 网络序（be16），回 OK 用主机序
	_       [6]byte
	Hdr     spaHeader
}

// spaHeader 与内核 struct spa_hdr / 客户端 struct.pack(">IB3xQIIQ") 对齐。
type spaHeader struct {
	Magic      uint32
	Version    uint8
	_          [3]byte
	Timestamp  uint64 // 网络序秒
	ClientID   uint32
	TargetPort uint32 // 网络序
	Nonce      uint64 // 网络序
	HMAC       [32]byte
}

// parseSPIEvent 把 perfbuf 原始字节解析成 spaEvent。
func parseSPAEvent(raw []byte) (spaEvent, bool) {
	var ev spaEvent
	// spa_event = src_addr(16) + src_port(2) + pad(6) + hdr(64) = 88 字节
	const eventLen = 24 + spaHdrLen
	if len(raw) < eventLen {
		return ev, false
	}
	copy(ev.SrcAddr[:], raw[0:16])
	ev.SrcPort = binary.BigEndian.Uint16(raw[16:18])
	// spa_event 布局：src_addr(16) + src_port(2) + pad(6) + hdr(64)
	h := raw[24 : 24+spaHdrLen]
	ev.Hdr.Magic = binary.BigEndian.Uint32(h[0:4])
	ev.Hdr.Version = h[4]
	ev.Hdr.Timestamp = binary.BigEndian.Uint64(h[8:16])
	ev.Hdr.ClientID = binary.BigEndian.Uint32(h[16:20])
	ev.Hdr.TargetPort = binary.BigEndian.Uint32(h[20:24])
	ev.Hdr.Nonce = binary.BigEndian.Uint64(h[24:32])
	copy(ev.Hdr.HMAC[:], h[32:64])
	return ev, true
}

// signedBytes 返回 spaHeader 参与 HMAC 的字节（前 32 字节，网络序原样）。
// 直接按字段重新打包成网络序，保证与客户端/内核看到的字节一致。
func (h spaHeader) signedBytes() []byte {
	b := make([]byte, hmacOffset)
	binary.BigEndian.PutUint32(b[0:4], h.Magic)
	b[4] = h.Version
	// b[5:8] 是 pad，固定 0
	binary.BigEndian.PutUint64(b[8:16], h.Timestamp)
	binary.BigEndian.PutUint32(b[16:20], h.ClientID)
	binary.BigEndian.PutUint32(b[20:24], h.TargetPort)
	binary.BigEndian.PutUint64(b[24:32], h.Nonce)
	return b
}

// addrFrom16 把 16 字节（可能是 IPv4-mapped IPv6）转成 net.IP。
func addrFrom16(v6 [16]byte) net.IP {
	ip := make(net.IP, 16)
	copy(ip, v6[:])
	return ip
}

// toBPFAddr 把 net.IP 转成内核统一的 16 字节地址
// （IPv4 存为 ::ffff:a.b.c.d，与 XDP 的 v4_to_addr 一致）。
func toBPFAddr(ip net.IP) [16]byte {
	var a [16]byte
	v4 := ip.To4()
	if v4 != nil {
		a[10] = 0xff
		a[11] = 0xff
		copy(a[12:16], v4)
	} else {
		copy(a[:], ip.To16())
	}
	return a
}

// ipString 按 v4/v6 语义输出地址字符串（IPv4-mapped 显示为点分十进制）。
func ipString(v6 [16]byte) string {
	ip := addrFrom16(v6)
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
