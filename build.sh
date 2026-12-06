#!/usr/bin/env bash
# hostagent 构建脚本：每架构单独编译，产出静态二进制。
#
# 用法（在构建机上执行，需 clang/llvm/bpftool + Go 1.24+）：
#   ./build.sh                     # 编译本机构架
#   GOARCH=amd64 ./build.sh        # 交叉编译 x86_64
#   GOARCH=arm64 ./build.sh        # 交叉编译 aarch64
#
# SPA 的 BPF 字节码随源码进 git（spa/bpf/spa_bpf*.go + *.o）。
# 默认不重新生成；仅在改动 spa/bpf/spa_xdp.c 后加 REGEN_BPF=1：
#   REGEN_BPF=1 ./build.sh
#
# 说明：BPF 字节码是架构无关的（协议头网络字节序，大小端由 bpfel/bpfeb 覆盖），
# 故一次生成即可用于所有小端架构（x86_64 / aarch64 均为小端）；
# Go 主程序按 GOARCH 分别编译，满足「不同架构单独编译」的要求。

set -euo pipefail
cd "$(dirname "$0")"

GOARCH_VAL="${GOARCH:-$(go env GOARCH)}"
GOOS_VAL="${GOOS:-linux}"
OUT="dist/host-agent-${GOOS_VAL}-${GOARCH_VAL}"

echo "[build] target=${GOOS_VAL}/${GOARCH_VAL}"

if [ "${REGEN_BPF:-0}" = "1" ]; then
    echo "[build] regenerating BPF bytecode from spa/bpf/spa_xdp.c"
    export PATH="$PATH:$(go env GOPATH)/bin"
    go generate ./spa/bpf
fi

mkdir -p dist
# 默认配置模板随包分发（首次部署复制到 /var/bastionx/agent/hostagent.conf）
cp -f hostagent.conf dist/hostagent.conf
echo "[build] compiling static binary -> ${OUT}"
CGO_ENABLED=0 GOOS="${GOOS_VAL}" GOARCH="${GOARCH_VAL}" \
    go build -trimpath -ldflags="-s -w" -o "${OUT}" .

echo "[build] done: ${OUT}"
file "${OUT}" 2>/dev/null || true
