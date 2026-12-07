// SPDX-License-Identifier: GPL-2.0
// SPA 单包授权 — XDP 内核态（perfbuf 通道，IPv4/IPv6 双栈）
//
// 与旧版 (ringbuf) 的唯一差别是把 SPA 事件通道从 BPF_MAP_TYPE_RINGBUF
// 换成 BPF_MAP_TYPE_PERF_EVENT_ARRAY，内核门槛从 5.8 降到 4.9（helper）
// 4.12（generic XDP）。XDP 仍对 SPA 包无条件 DROP，隐身语义不变。
//
// 不依赖 vmlinux.h：只用 linux 原生协议头 + libbpf 头文件，
// 因此无需目标机 BTF，跨内核编译更稳（麒麟 V10 等老内核也能编）。
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define SPA_MAGIC   0x53504131
#define SPA_VERSION 1
#define SKEW_NS     (30ULL * 1000000000ULL)
#define RATE_NS     (333000000ULL)   // 每 IP 每秒约 3 个候选包
#define MAX_CONSUME 8
// RDP 连接阶段的放行窗口：首个 SYN 通过后，同五元组的 SYN 在 30s 内
// 直接放行（mstsc 会反复重传 SYN，也可能在窗口内重建连接）。
#define RDP_FLOW_NS (30ULL * 1000000000ULL)

#ifndef ETH_P_IP
#define ETH_P_IP     0x0800
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6   0x86dd
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP  17
#endif
#ifndef IPPROTO_TCP
#define IPPROTO_TCP  6
#endif
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

// 统一地址：v4 存为 ::ffff:a.b.c.d，v6 原样 16 字节
struct addr {
    __u8 v6[16];
};

struct spa_hdr {
    __be32 magic;
    __u8   version;
    __u8   _pad[3];
    __be64 timestamp;
    __be32 client_id;
    __be32 target_port;
    __be64 nonce;
    __u8   hmac[32];
};

// 授权记录：{ip, port, seq} -> expire_ns
struct auth_key {
    struct addr ip;
    __u32 port;
    __u64 seq;
};
struct auth_entry {
    __u64 expire_ns;
};

struct flow_key {
    struct addr ip;
    __u32 port;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct auth_key);
    __type(value, struct auth_entry);
} auth_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, __u64);          // max_seq，用户态写
} counter_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, __u64);          // min_seq，XDP 原子递增
} cursor_table SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct addr);
    __type(value, __u8);
} trusted SEC(".maps");            // 管理 IP 白名单（v4/v6 统一）

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct addr);
    __type(value, __u64);
} rate_table SEC(".maps");

struct time_off {
    __s64 off_ns;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct time_off);
} time_offset SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u16);            // 主机序 TCP 端口
    __type(value, __u8);
} protected_ports SEC(".maps");    // 需要 SPA 授权的端口，其余 PASS 给 nftables

// 走「五元组 + 超时」放行策略的端口（当前只有 RDP）。
// RDP 客户端在连接阶段会连续发起多个 SYN（重传、协商失败重建），
// 每次都要用户态发 SPA 不现实，所以单独给一层连接级缓存。
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u16);            // 主机序 TCP 端口
    __type(value, __u8);
} rdp_ports SEC(".maps");

// 五元组放行缓存：源地址 + 源端口 + 目标端口（目的地址即本机，隐含）。
// value 是过期时刻（monotonic ns）。用 LRU 防止异常流量把 map 撑满。
struct rdp_key {
    struct addr ip;
    __u32 sport;
    __u32 dport;
};
struct rdp_entry {
    __u64 expire_ns;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct rdp_key);
    __type(value, struct rdp_entry);
} rdp_flow_table SEC(".maps");

// SPA 接收 UDP 端口（主机序，用户态从配置写），只留一个
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u16);
} spa_udp_port SEC(".maps");

struct spa_event {
    struct addr src_addr;
    __be16 src_port;            // UDP 源端口，用户态据此回 OK
    __u8  _pad[6];
    struct spa_hdr hdr;
};
// perfbuf：每 CPU 一条 ring；max_entries 必须是可能的 CPU 数，
// libbpf/cilium-ebpf 加载时会用 nproc 覆盖，这里给一个足够大的上限。
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");

// 注意：这里没有"原子取旧值"的 helper。
// BPF_XADD（`lock *(u64 *)p += r`）只做原子加，**不回写旧值**；要把旧值取回来
// 必须带 BPF_FETCH 位，而 BPF_FETCH 是 5.12 才有的，本程序要兼容 4.19。
// 曾经用内联汇编假装能取旧值，实际拿到的是加数本身（永远是 1），
// 于是只有 seq=1 能被消费 —— 第二次 SPA 写的额度全部查不到，表现为
// "第一次能连、第二次连不上"。消费额度改为用 delete 的返回值抢占，见
// consume_auth。

// v4 地址转 IPv4-mapped IPv6（调用前 *a 已清零）
static __always_inline void v4_to_addr(__be32 saddr, struct addr *a)
{
    a->v6[10] = 0xff;
    a->v6[11] = 0xff;
    __builtin_memcpy(&a->v6[12], &saddr, 4);
}

static __always_inline int prefilter(struct addr *ip, struct spa_hdr *hdr)
{
    if (hdr->magic != bpf_htonl(SPA_MAGIC) || hdr->version != SPA_VERSION)
        return 0;

    __u32 zero = 0;
    struct time_off *off = bpf_map_lookup_elem(&time_offset, &zero);
    if (!off)
        return 0;

    __u64 mono = bpf_ktime_get_ns();
    __s64 now_unix = (__s64)mono + off->off_ns;
    __u64 ts = __builtin_bswap64(hdr->timestamp);  // 网络序→主机序（小端）
    __s64 delta = (__s64)(ts * 1000000000ULL) - now_unix;
    if (delta < -(__s64)SKEW_NS || delta > (__s64)SKEW_NS)
        return 0;

    __u64 *last = bpf_map_lookup_elem(&rate_table, ip);
    if (!last) {
        __u64 init = mono;
        bpf_map_update_elem(&rate_table, ip, &init, BPF_NOEXIST);
        return 1;
    }
    if (mono - *last < RATE_NS)
        return 0;
    *last = mono;
    return 1;
}

static __always_inline int consume_auth(struct addr *ip, __u32 port)
{
    struct flow_key fk = { .ip = *ip, .port = port };
    __u64 *min = bpf_map_lookup_elem(&cursor_table, &fk);
    __u64 *max = bpf_map_lookup_elem(&counter_table, &fk);
    if (!min || !max)
        return 0;

    if (*min > *max)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    struct auth_key ak = { .ip = *ip, .port = port, .seq = 0 };

#pragma unroll
    for (int i = 0; i < MAX_CONSUME; i++) {
        if (*min > *max)
            return 0;

        // 普通读改写（不是原子取旧值，BPF 在 4.19 上拿不到旧值）：
        // 并发时两个 SYN 可能读到同一个 seq，靠下面的 delete 抢占去重。
        __u64 seq = *min;
        *min = seq + 1;

        ak.seq = seq;
        struct auth_entry *ae = bpf_map_lookup_elem(&auth_table, &ak);
        if (!ae)
            continue;                       // 已被别的 SYN 消费掉
        if (now > ae->expire_ns) {          // 过期额度，清掉继续找
            bpf_map_delete_elem(&auth_table, &ak);
            continue;
        }
        // delete 是原子的：只有真正删掉的那个 SYN 返回 0，
        // 并发抢同一个 seq 的其它 SYN 返回 -ENOENT 后继续试下一个。
        if (bpf_map_delete_elem(&auth_table, &ak) == 0)
            return 1;
    }
    return 0;
}

// rdp_flow_allow 处理走五元组缓存的端口（RDP）上的 SYN：
//   - 五元组在缓存里且未过期 → 放行，不消耗额度；
//   - 否则消费一次额度，成功则记下五元组（now + RDP_FLOW_NS）后放行；
//   - 额度不足 → 丢弃，等客户端重新发 SPA。
// 这样首个 SYN 之后，同一连接的 SYN 重传不再需要额度，而 30s 窗口外
// 的新连接必须重新授权，敞口有限。
static __always_inline int rdp_flow_allow(struct addr *ip, __u16 sport, __u16 dport)
{
    struct rdp_key k = { .ip = *ip, .sport = sport, .dport = dport };
    __u64 now = bpf_ktime_get_ns();

    struct rdp_entry *e = bpf_map_lookup_elem(&rdp_flow_table, &k);
    if (e) {
        if (now <= e->expire_ns)
            return 1;
        bpf_map_delete_elem(&rdp_flow_table, &k);   // 过期项顺手清掉
    }

    if (!consume_auth(ip, dport))
        return 0;

    struct rdp_entry ne = { .expire_ns = now + RDP_FLOW_NS };
    bpf_map_update_elem(&rdp_flow_table, &k, &ne, BPF_ANY);
    return 1;
}

SEC("xdp")
int spa_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __be16 etype = eth->h_proto;
    struct addr src = {};
    __u8 proto;
    void *l4;

    if (etype == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > data_end)
            return XDP_PASS;
        int ihl = ip->ihl * 4;
        if (ihl < sizeof(*ip))
            return XDP_PASS;
        v4_to_addr(ip->saddr, &src);
        proto = ip->protocol;
        l4 = (void *)ip + ihl;
    } else if (etype == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;
        __builtin_memcpy(&src, &ip6->saddr, 16);
        proto = ip6->nexthdr;
        l4 = (void *)(ip6 + 1);

        // 跳过常见扩展头（Hop-by-Hop=0 / Routing=43 / Destination=60）
#pragma unroll
        for (int i = 0; i < 4; i++) {
            if (proto == IPPROTO_UDP || proto == IPPROTO_TCP ||
                proto == IPPROTO_ICMPV6)
                break;
            if (proto != 0 && proto != 43 && proto != 60)
                return XDP_PASS;     // Fragment 等交给协议栈
            __u8 *ext = l4;
            if ((void *)(ext + 8) > data_end)   // 扩展头最小 8 字节
                return XDP_PASS;
            int extlen = (ext[1] + 1) * 8;
            proto = ext[0];
            l4 = (void *)ext + extlen;
            if (l4 > data_end)
                return XDP_PASS;
        }
    } else {
        return XDP_PASS;             // ARP 等交给协议栈
    }

    if (proto == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;
        __u32 sp_zero = 0;
        __u16 *spa_port = bpf_map_lookup_elem(&spa_udp_port, &sp_zero);
        if (spa_port && udp->dest == bpf_htons(*spa_port)) {
            struct spa_hdr *hdr = (void *)(udp + 1);
            if ((void *)(hdr + 1) > data_end)
                return XDP_DROP;
            if (prefilter(&src, hdr)) {
                // 栈上构造事件（88B），经 perfbuf 旁路给用户态。
                // bpf_perf_event_output 在 4.9+ 可用，XDP 程序自 4.9 起放行。
                struct spa_event ev = {};
                ev.src_addr = src;
                ev.src_port = udp->source;
                __builtin_memcpy(&ev.hdr, hdr, sizeof(*hdr));
                bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                                      &ev, sizeof(ev));
            }
            return XDP_DROP;        // SPA 包对外隐身，不透传
        }
        return XDP_PASS;
    }

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        __u16 dport = bpf_ntohs(tcp->dest);

        // 只守护指定端口，其他端口交给 nftables
        if (!bpf_map_lookup_elem(&protected_ports, &dport))
            return XDP_PASS;

        // 管理 IP 免授权（v4 已映射为 ::ffff:x，与配置里的写法一致）
        if (bpf_map_lookup_elem(&trusted, &src))
            return XDP_PASS;

        // 只拦新建连接：纯 SYN 无授权则 DROP；其余（含已建立连接）一律放行
        if (tcp->syn && !tcp->ack) {
            // RDP 走五元组缓存：同连接 30s 内可反复 SYN，不重复消耗额度
            if (bpf_map_lookup_elem(&rdp_ports, &dport)) {
                if (!rdp_flow_allow(&src, bpf_ntohs(tcp->source), dport))
                    return XDP_DROP;
                return XDP_PASS;
            }
            if (!consume_auth(&src, dport))
                return XDP_DROP;
        }
        return XDP_PASS;
    }

    return XDP_PASS;                // ICMP 等其他协议交给 nftables
}

char _license[] SEC("license") = "GPL";
