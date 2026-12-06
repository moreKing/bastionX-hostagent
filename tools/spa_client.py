#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SPA 单包授权客户端（UDP 拨号验证工具）。

所有配置集中在下方 CONFIG 字典里，改完直接运行，不依赖任何第三方库：

    python3 tools/spa_client.py

常用验证场景：

    python3 tools/spa_client.py                 # 按 CONFIG.targets 逐个申请授权
    python3 tools/spa_client.py -t 22           # 临时换成指定端口
    python3 tools/spa_client.py --dump          # 打印收发包的十六进制
    python3 tools/spa_client.py --self-test     # 验签/防重放自检
    python3 tools/spa_client.py --pre-probe     # 先证明端口未授权时不可达

报文格式（大端）：
    请求 64B：magic(4) version(1) pad(3) ts(8) client_id(4) target_port(4) nonce(8) hmac(32)
              hmac = HMAC-SHA256(key, 前 32 字节)
    OK   48B：magic(4) nonce(8) result(4) hmac(32)
              hmac = HMAC-SHA256(key, 前 16 字节)

退出码：0 全部授权成功；1 有失败；2 配置/参数错误。
"""

import argparse
import errno
import hashlib
import hmac
import os
import socket
import struct
import subprocess
import sys
import time

# ==========================================================================
# 配置区：与服务端 hostagent.conf 的 [spa] 段对应
# ==========================================================================
CONFIG = {
    # 服务端地址（IPv4 / IPv6 / 主机名均可）
    "server": "10.211.55.13",

    # SPA UDP 端口，对应 [spa] udpPort
    "udp_port": 443,

    # HMAC 密钥：对应 [spa] key 的 64 位 hex 字符串。
    # 也可以写成 "file:/path/to/key.bin" 指向 32 字节二进制文件。
    "key": "3031323334353637383961626364656630313233343536373839616263646566",

    # client_id 字段，服务端当前不校验，固定 1 即可
    "client_id": 1,

    # 服务名 → 本地 TCP 端口，对应 hostagent.conf 的 [service] 段。
    # 服务端 SPA 只保护 [spa] services 里列出的服务端口。
    "services": {
        "tuiproxy": 22222,   # sshProxyPort
        "rdpproxy": 23389,   # rdpProxyPort
        "web": 443,          # webPort
    },

    # 要申请授权的目标：服务名或直接写端口号，可写多个
    "targets": ["tuiproxy"],

    # 等待 OK 的超时（秒）与重试次数
    "timeout": 3.0,
    "retries": 2,
    "retry_interval": 0.5,

    # 拿到 OK 后顺手做一次 TCP 建连，端到端确认授权真的生效
    "probe_tcp": True,
    "tcp_timeout": 3.0,

    # 授权成功后要执行的命令（空表示不执行）
    "exec": "",
}

MAGIC_SPA = 0x53504131     # "SPA1"
MAGIC_ACK = 0x53504F4B     # "SPOK"
VERSION = 1
SPA_LEN = 64
ACK_LEN = 48
ACK_SIGN_LEN = 16


# ==========================================================================
# 密钥与目标解析
# ==========================================================================
def load_key(spec):
    """把配置里的 key 解析成 32 字节。支持 hex 字符串或 file: 前缀。"""
    spec = (spec or "").strip()
    if spec.startswith("file:"):
        path = os.path.expanduser(spec[5:])
        with open(path, "rb") as f:
            key = f.read()
        if len(key) != 32:
            raise ValueError("密钥文件 %s 应为 32 字节，实际 %d 字节" % (path, len(key)))
        return key

    if len(spec) != 64:
        raise ValueError("key 必须是 64 个十六进制字符（32 字节），当前 %d 字符" % len(spec))
    try:
        return bytes.fromhex(spec)
    except ValueError:
        raise ValueError("key 含非十六进制字符")


def resolve_target(spec, services):
    """服务名 → (名称, 端口)；纯数字则原样当端口。"""
    if isinstance(spec, int):
        spec = str(spec)
    spec = str(spec).strip()
    if spec.isdigit():
        port = int(spec)
        if not 1 <= port <= 65535:
            raise ValueError("端口超范围: %d" % port)
        return "tcp/%d" % port, port

    name = spec.lower()
    if name not in services:
        raise ValueError("未知服务 %r，可选: %s" % (spec, ", ".join(sorted(services))))
    port = int(services[name])
    if not 1 <= port <= 65535:
        raise ValueError("服务 %s 的端口非法: %s" % (name, port))
    return name, port


# ==========================================================================
# 报文构造与校验
# ==========================================================================
def build_spa(key, client_id, target_port, nonce=None, ts=None):
    """构造 64 字节 SPA 请求包，返回 (packet, nonce)。"""
    if ts is None:
        ts = int(time.time())
    if nonce is None:
        nonce = int.from_bytes(os.urandom(8), "big")

    head = struct.pack(">IB3xQIIQ", MAGIC_SPA, VERSION, ts, client_id, target_port, nonce)
    assert len(head) == 32, len(head)
    return head + hmac.new(key, head, hashlib.sha256).digest(), nonce


def parse_ack(data, key, nonce):
    """校验 OK 包，返回 (是否通过, 说明)。

    依次检查：长度 → magic → result → nonce 回显 → HMAC。
    """
    if len(data) < ACK_LEN:
        return False, "长度 %d < %d" % (len(data), ACK_LEN)

    magic, ack_nonce, result = struct.unpack(">IQI", data[:16])
    if magic != MAGIC_ACK:
        return False, "magic 不匹配 (0x%08x)" % magic
    if result != 0:
        return False, "服务端返回 result=%d" % result
    if ack_nonce != nonce:
        return False, "nonce 回显不一致"

    expect = hmac.new(key, data[:ACK_SIGN_LEN], hashlib.sha256).digest()
    if not hmac.compare_digest(expect, data[16:ACK_LEN]):
        return False, "HMAC 校验失败（两端密钥可能不一致）"
    return True, "magic/result/nonce/HMAC 全部通过"


def hexdump(data, prefix="      "):
    """打印十六进制 + ASCII，便于对照协议排查。"""
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join("%02x" % b for b in chunk)
        hexpart = "%-23s %s" % (hexpart[:23], hexpart[23:])
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print("%s%04x  %-49s |%s|" % (prefix, off, hexpart, ascii_))


# ==========================================================================
# 收发
# ==========================================================================
def make_socket(server, udp_port):
    """按地址族创建 UDP socket，并 connect 以便过滤其他来源。"""
    family, socktype, proto, _, addr = socket.getaddrinfo(
        server, udp_port, type=socket.SOCK_DGRAM)[0]
    sock = socket.socket(family, socktype, proto)
    sock.connect(addr)
    return sock, addr, family


def recv_ack(sock, key, nonce, timeout, udp_port):
    """在已 connect 的 socket 上等 OK。

    返回 (通过, 说明, 原始数据, 耗时, 是否致命)。
    致命表示重试没有意义（对端端口不可达等），调用方应直接结束。
    """
    start = time.monotonic()
    deadline = start + timeout
    last_reason = "超时未收到回包"

    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return False, last_reason, b"", time.monotonic() - start, False
        sock.settimeout(left)
        try:
            data, src = sock.recvfrom(512)
        except socket.timeout:
            return False, last_reason, b"", time.monotonic() - start, False
        except ConnectionRefusedError:
            # connected UDP socket 会把 ICMP 端口不可达转成 ECONNREFUSED
            return (False, "UDP %d 端口不可达（对端无监听，SPA 可能未启用）" % udp_port,
                    b"", time.monotonic() - start, True)
        except OSError as e:
            if e.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                return (False, "UDP %d 端口不可达（对端无监听，SPA 可能未启用）" % udp_port,
                        b"", time.monotonic() - start, True)
            return False, "接收失败: %s" % e, b"", time.monotonic() - start, True

        # 服务端用同一个 UDP 端口收发，源端口必须对得上
        if src[1] != udp_port:
            last_reason = "收到非 SPA 端口的包 (%s:%d)" % (src[0], src[1])
            continue

        ok, reason = parse_ack(data, key, nonce)
        if ok:
            return True, reason, data, time.monotonic() - start, False
        last_reason = "回包校验失败: %s" % reason


def probe_tcp(server, port, timeout):
    """建连测试，返回 (状态, 说明)。

    状态：ok / refused / timeout / error
    超时说明 SYN 被 XDP 丢弃；refused 说明 SYN 已放行但没有服务监听，
    后者同样证明授权生效。
    """
    start = time.monotonic()
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return "ok", "建连成功，耗时 %.0fms" % ((time.monotonic() - start) * 1000)
    except ConnectionRefusedError:
        return "refused", "收到 RST（SYN 已放行，但端口无监听）"
    except socket.timeout:
        return "timeout", "建连超时（SYN 被丢弃，未授权或授权未生效）"
    except OSError as e:
        if e.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
            return "refused", "收到 RST（SYN 已放行，但端口无监听）"
        if e.errno in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "timeout", "建连超时/不可达（%s）" % e.strerror
        return "error", str(e)


# ==========================================================================
# 单个目标的完整流程
# ==========================================================================
def authorize(cfg, name, port, key, opts):
    """申请一次授权，返回结果字典。

    一次 SPA 放行几个 SYN 由服务端按端口决定：web 端口一次放行 6 个
    （浏览器同源并发 6 条 TCP），其余端口 1 个。客户端不需要发多次。
    """
    result = {"target": name, "port": port, "status": "fail", "detail": "",
              "elapsed": 0.0, "tcp": None}

    pkt, nonce = build_spa(key, cfg["client_id"], port)
    sock, addr, family = make_socket(cfg["server"], cfg["udp_port"])

    try:
        if opts.dump:
            print("      → SPA 请求 %d 字节 (nonce=0x%016x)" % (len(pkt), nonce))
            hexdump(pkt)

        for attempt in range(1, cfg["retries"] + 1):
            sock.send(pkt)
            ok, reason, data, elapsed, fatal = recv_ack(
                sock, key, nonce, cfg["timeout"], cfg["udp_port"])

            if ok:
                result.update(status="ok", detail=reason, elapsed=elapsed)
                if opts.dump:
                    print("      ← OK 回包 %d 字节" % len(data))
                    hexdump(data)
                break

            result["detail"] = reason
            result["elapsed"] = elapsed
            if fatal:
                break
            if attempt < cfg["retries"]:
                print("      ! 第 %d/%d 次未通过（%s），%.1fs 后重试"
                      % (attempt, cfg["retries"], reason, cfg["retry_interval"]))
                time.sleep(cfg["retry_interval"])
    finally:
        sock.close()

    if result["status"] == "ok" and opts.probe_tcp:
        state, msg = probe_tcp(cfg["server"], port, cfg["tcp_timeout"])
        result["tcp"] = (state, msg)
        # 建连成功或 RST 都说明 SYN 已通过 XDP
        if state in ("ok", "refused"):
            result["detail"] += "；" + msg
        else:
            result["status"] = "warn"
            result["detail"] += "；TCP 探测异常：" + msg

    return result


# ==========================================================================
# 自检：验签生效 + 防重放生效
# ==========================================================================
def self_test(cfg, name, port, key, opts):
    """三步验证服务端的安全属性，返回是否全部符合预期。"""
    print("\n自检目标：%s (%d)" % (name, port))
    sock, addr, _ = make_socket(cfg["server"], cfg["udp_port"])
    neg_timeout = min(cfg["timeout"], 2.0)
    passed = True

    try:
        # 1) 篡改 HMAC：服务端必须静默丢弃
        pkt, nonce = build_spa(key, cfg["client_id"], port)
        bad = bytearray(pkt)
        bad[-1] ^= 0xFF
        sock.send(bytes(bad))
        ok, reason, _, _, fatal = recv_ack(sock, key, nonce, neg_timeout, cfg["udp_port"])
        if ok:
            print("  [FAIL] 篡改 HMAC 仍收到 OK —— 服务端验签未生效")
            passed = False
        elif fatal:
            print("  [FAIL] %s" % reason)
            return False
        else:
            print("  [ OK ] 篡改 HMAC 被丢弃（%s）" % reason)

        # 2) 正常包：必须收到 OK
        pkt, nonce = build_spa(key, cfg["client_id"], port)
        sock.send(pkt)
        ok, reason, _, elapsed = recv_ack(
            sock, key, nonce, cfg["timeout"], cfg["udp_port"])[:4]
        if ok:
            print("  [ OK ] 正常签名收到 OK（%.0fms）" % (elapsed * 1000))
        else:
            print("  [FAIL] 正常签名未收到 OK —— %s" % reason)
            return False

        # 3) 原样重放同一个包：nonce 已入缓存，必须被拒
        sock.send(pkt)
        ok, reason, _, _, _ = recv_ack(sock, key, nonce, neg_timeout, cfg["udp_port"])
        if ok:
            print("  [FAIL] 重放同一个包仍收到 OK —— 防重放未生效")
            passed = False
        else:
            print("  [ OK ] 重放被丢弃（%s）" % reason)
    finally:
        sock.close()

    return passed


# ==========================================================================
# main
# ==========================================================================
def build_parser(cfg):
    p = argparse.ArgumentParser(
        description="SPA 单包授权客户端（默认读取脚本内 CONFIG）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例：\n"
               "  python3 spa_client.py\n"
               "  python3 spa_client.py -s 10.0.0.5 -t 22 -t web --dump\n"
               "  python3 spa_client.py --self-test\n")
    p.add_argument("-s", "--server", default=cfg["server"], help="服务端地址")
    p.add_argument("-p", "--udp-port", type=int, default=cfg["udp_port"], help="SPA UDP 端口")
    p.add_argument("-k", "--key", default=cfg["key"], help="64 位 hex 密钥，或 file:/path/key.bin")
    p.add_argument("-t", "--target", action="append", metavar="SVC|PORT",
                   help="目标服务名或端口，可重复；不传则用 CONFIG.targets")
    p.add_argument("--timeout", type=float, default=cfg["timeout"], help="等待 OK 超时（秒）")
    p.add_argument("--retries", type=int, default=cfg["retries"], help="重试次数")
    p.add_argument("--probe-tcp", dest="probe_tcp", action="store_true",
                   default=cfg["probe_tcp"], help="授权后做 TCP 建连探测（默认开）")
    p.add_argument("--no-probe", dest="probe_tcp", action="store_false", help="跳过 TCP 探测")
    p.add_argument("--pre-probe", action="store_true",
                   help="发送 SPA 前先探测一次 TCP，证明未授权时端口不可达")
    p.add_argument("--dump", action="store_true", help="打印收发包十六进制")
    p.add_argument("--self-test", action="store_true",
                   help="自检：篡改签名 / 正常签名 / 重放 三种情况")
    p.add_argument("--list-services", action="store_true", help="列出配置里的服务名与端口")
    p.add_argument("--exec", dest="exec_cmd", default=cfg["exec"],
                   help="全部授权成功后执行的命令")
    return p


def print_summary(results):
    print("\n" + "=" * 72)
    print("%-10s %-6s %-7s %-10s %s" % ("TARGET", "PORT", "RESULT", "耗时", "说明"))
    print("-" * 72)
    for r in results:
        print("%-10s %-6d %-7s %-10s %s" % (
            r["target"], r["port"],
            {"ok": "OK", "warn": "WARN", "fail": "FAIL"}[r["status"]],
            "%.0fms" % (r["elapsed"] * 1000), r["detail"]))
    print("=" * 72)

    failed = [r for r in results if r["status"] == "fail"]
    warned = [r for r in results if r["status"] == "warn"]
    if failed:
        print("失败 %d 个。排查顺序：" % len(failed))
        print("  1. 两端时间差是否在 ±30s 内（date 对比）")
        print("  2. udp_port 是否与服务端 [spa] udpPort 一致")
        print("  3. key 是否与服务端 [spa] key 完全一致（hex 字符串逐字节比较）")
        print("  4. 目标端口是否属于服务端 [spa] services 里的服务端口")
        print("  5. 服务端 SPA 是否已启用（[spa] enabled = true）")
        print("  6. UDP 入站是否被防火墙拦截")
    elif warned:
        print("授权已通过，但 TCP 探测异常，检查服务是否监听、nft 是否放行。")
    else:
        print("全部授权成功。")


def main():
    cfg = dict(CONFIG)
    opts = build_parser(cfg).parse_args()

    cfg["server"] = opts.server
    cfg["udp_port"] = opts.udp_port
    cfg["key"] = opts.key
    cfg["timeout"] = opts.timeout
    cfg["retries"] = max(1, opts.retries)
    cfg["probe_tcp"] = opts.probe_tcp

    if opts.list_services:
        for name in sorted(cfg["services"]):
            print("%-10s %d" % (name, cfg["services"][name]))
        return 0

    try:
        key = load_key(cfg["key"])
        specs = opts.target or cfg["targets"]
        targets = [resolve_target(s, cfg["services"]) for s in specs]
    except ValueError as e:
        print("配置错误: %s" % e, file=sys.stderr)
        return 2

    if not targets:
        print("配置错误: 至少需要一个 target", file=sys.stderr)
        return 2

    print("SPA 客户端 → %s:%d  (key=%s..., %d 个目标)"
          % (cfg["server"], cfg["udp_port"], key.hex()[:8], len(targets)))

    if opts.self_test:
        all_ok = True
        for name, port in targets:
            all_ok = self_test(cfg, name, port, key, opts) and all_ok
        print("\n自检结果: %s" % ("全部符合预期" if all_ok else "存在不符合预期的项"))
        return 0 if all_ok else 1

    if opts.pre_probe and cfg["probe_tcp"]:
        print("\n授权前 TCP 探测（应失败，证明端口对外不可见）：")
        for name, port in targets:
            state, msg = probe_tcp(cfg["server"], port, cfg["tcp_timeout"])
            mark = "符合预期" if state == "timeout" else "注意"
            print("  %-10s %-6d %-8s %s [%s]" % (name, port, state, msg, mark))

    results = []
    for idx, (name, port) in enumerate(targets, 1):
        print("\n[%d/%d] %s (%d) → 发送 SPA" % (idx, len(targets), name, port))
        r = authorize(cfg, name, port, key, opts)
        results.append(r)
        if r["status"] == "ok":
            print("      [ OK ] 授权成功（%.0fms）：%s" % (r["elapsed"] * 1000, r["detail"]))
        elif r["status"] == "warn":
            print("      [WARN] 已收到 OK，但 %s" % r["detail"])
        else:
            print("      [FAIL] 未获得授权（%.1fs）：%s" % (r["elapsed"], r["detail"]))

    print_summary(results)

    if any(r["status"] == "fail" for r in results):
        return 1

    if opts.exec_cmd:
        print("\n执行: %s" % opts.exec_cmd)
        return subprocess.call(opts.exec_cmd, shell=True)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        sys.exit(130)
