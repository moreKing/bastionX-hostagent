// Package bpf 存放 SPA 的 XDP 程序与 bpf2go 生成物。
// 生成命令（在测试机/构建环境执行）：
//
//	go generate ./spa/bpf
//
// ident 用大写 Spa，使生成的 SpaObjects / loadSpaObjects / SpaAddr 等
// 对包外（spa 用户态包）可见。
package bpf

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -I/usr/local/include -target bpf" Spa spa_xdp.c

// 生成物：Spa_bpfel.go / Spa_bpfeb.go（内嵌 BPF 字节码与 Go 类型）。
// 目标机均为小端，运行时使用 Spa_bpfel.go；bpfeb 一并生成便于归档。
