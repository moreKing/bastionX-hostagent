package firewall

// 本文件把 nft 结构分成两组，二者的生命周期完全不同：
//
//	 1. bastionxFirewalldTemplate —— 不随策略变化的部分：4 个 ACL set（白/黑名单，
//	    线上可能存几千到几万条）、物理网卡集合，以及 prerouting-filter / postrouting
//	    两条固定链。只在表不存在时创建一次（ensureTable），之后任何策略变更都不删除、
//	    不重建。重建表会把 ACL set 元素一起清掉，需要全量重灌。
//
//	 2. bastionxFirewalldDefaultTemplate —— 随策略变化的部分：DNAT / input / forward
//	    三条 base chain 与 4 个 ACL vmap。策略变更时三条链整链重建
//	    （delete chain + add chain），vmap 只 flush 元素、对象保留；
//	    全部放在同一个 nft batch 内，由内核作为单个事务提交，不存在规则空窗。

// 根表：只创建固定结构与 ACL set（元素由 LoadIPsToNft 灌入）。
// %s 填整行 elements——没有物理网卡时必须留空，nft 不接受 elements = { }。
var bastionxFirewalldTemplate = `
table inet bastionx-firewalld {
	set bastionx-phys-if {
		type ifname
		%s
	}

	set bastionx-whitelist {
		type ipv4_addr
	}

	set bastionx-whitelist6 {
		type ipv6_addr
	}

	set bastionx-blacklist {
		type ipv4_addr
	}

	set bastionx-blacklist6 {
		type ipv6_addr
	}

	chain bastionx-prerouting-filter {
		type filter hook prerouting priority raw; policy accept;
		iifname @bastionx-phys-if ip saddr @bastionx-whitelist accept
		iifname @bastionx-phys-if ip6 saddr @bastionx-whitelist6 accept
		iifname @bastionx-phys-if ip saddr @bastionx-blacklist drop
		iifname @bastionx-phys-if ip6 saddr @bastionx-blacklist6 drop
	}



	chain bastionx-postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname @bastionx-phys-if masquerade
	}
}
`

// 策略链：整链替换的对象。占位符顺序为
// web:443、web:80、tui:22222、rdp:23389、input 的 ssh 规则、forward 的 4 个目标 IP。
//
// dnat 链的 dport 是「对外监听端口」（随 serviceConfig 变化），目标端口写死为容器端口；
// forward 链看到的是 DNAT 之后的流量，匹配的是 DNAT 目标端口（即容器端口），
// 因此同样写死——改对外映射端口时不能跟着变，否则 forward 匹配不到，流量被 policy drop。
var bastionxFirewalldDefaultTemplate = `
table inet bastionx-firewalld {
	chain bastionx-dnat {
		type nat hook prerouting priority -100; policy accept;
		iifname @bastionx-phys-if tcp dport %d dnat ip to %s:443
		iifname @bastionx-phys-if tcp dport %d dnat ip to %s:80
		iifname @bastionx-phys-if tcp dport %d dnat ip to %s:22222
		iifname @bastionx-phys-if tcp dport %d dnat ip to %s:23389
	}

	map ssh_policy {
		type ipv4_addr : verdict
		flags interval
	}

	chain bastionx-input {
		type filter hook input priority 0; policy drop;
		ct state established,related accept
		iifname != @bastionx-phys-if accept
		%s
	}

	map ssh_proxy_policy {
		type ipv4_addr : verdict
		flags interval
	}

	map rdp_proxy_policy {
		type ipv4_addr : verdict
		flags interval
	}

	map web_policy {
		type ipv4_addr : verdict
		flags interval
	}

	chain bastionx-forward {
		type filter hook forward priority 0; policy drop;
		iifname != @bastionx-phys-if accept
		ct state established,related accept
		ip daddr %s tcp dport 443 ip saddr vmap @web_policy
		ip daddr %s tcp dport 80 ip saddr vmap @web_policy
		ip daddr %s tcp dport 22222 ip saddr vmap @ssh_proxy_policy
		ip daddr %s tcp dport 23389 ip saddr vmap @rdp_proxy_policy
	}
}
`
