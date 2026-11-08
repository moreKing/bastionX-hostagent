package firewall

// 根表：只创建默认结构（set / 基础链骨架），%s 填物理网卡
var bastionxFirewalldTemplate = `
table inet bastionx-firewalld {
	set bastionx-phys-if {
		type ifname
        elements = { %s }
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

// 根表内各链的具体规则；配置文件缺省时用这份
// tcp dport 22 ip saddr vmap @ssh_policy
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
		tcp dport 9527 accept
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
		ip daddr %s tcp dport %d ip saddr vmap @web_policy
		ip daddr %s tcp dport %d ip saddr vmap @web_policy
		ip daddr %s tcp dport %d ip saddr vmap @ssh_proxy_policy
		ip daddr %s tcp dport %d ip saddr vmap @rdp_proxy_policy
	}
}
`
