# bastionX hostagent

宿主机侧代理，负责三件事：

- **nftables 防火墙**：按源 IP 策略放行/拒绝，并把对外端口 DNAT 到容器；
- **XDP 单包授权（SPA）**：受保护端口在网卡层就丢弃未授权的 SYN，授权后才放行；
- **配置下发**：读写 `hostagent.conf`，接受 Web 控制台的接口调用。

## 网络逻辑

![hostagent 网络逻辑：XDP 单包授权 + nftables 防火墙](docs/architecture.svg)

### 四层各管什么

1. **XDP（内核态，最早生效）**
   挂在物理网卡的 ingress 上（驱动模式，失败退通用模式），此时包还没进协议栈，也没做 DNAT，看到的是**客户端原始的目的端口**。
   - UDP 命中 SPA 端口：预过滤通过就复制一份事件到 perfbuf，然后**无论是否通过都 DROP**，所以 SPA 端口对外完全不可见。
   - TCP 命中受保护端口：`trusted` 里的源 IP 直接放行；纯 SYN 必须消费到一个未过期额度，否则 DROP；非 SYN（含已建立连接的后续报文）一律放行，不参与判定。
   - 其余流量原样 PASS 给协议栈。

2. **nftables（内核态，协议栈内）**
   - `prerouting/raw`：全局黑白名单，比 DNAT 更早；
   - `prerouting/-100`：DNAT，把宿主机对外端口转到容器；
   - `input`/`forward`：默认 `drop`，用 `vmap` 按源 IP 判定，非物理网卡（容器、网桥）直接放行。

3. **服务**：宿主机 sshd 留在本机；web / tui-proxy / rdp-proxy 跑在容器里，靠 DNAT + forward 进入。

4. **hostagent 用户态**：从 perfbuf 取 SPA 事件，验签通过后写 `auth_table`（web 端口一次写 6 个额度，rdp 端口 10 个，其余 1 个），再从同一 UDP 端口回 OK。OK 是 egress，不经过 XDP。

### 两条防线是叠加的，不是二选一

- **XDP 决定「能不能发起连接」**：没有额度，SYN 到不了协议栈，端口扫描看不到任何响应；
- **nftables 决定「这个源 IP 被不被策略允许」**：SPA 通过后仍要过 `vmap` 的黑白名单。

所以出现「SPA 收到 OK 但连不上」时，先看 `auth_table` 额度是否被消费掉（`SPA grant: ... slots=N` 日志），再看 nftables 的 `vmap` 是否把这个源 IP 判成了 `drop`。

### 端口与防护归属

| 端口（默认值） | 去向 | XDP 是否保护 | nftables 判定 |
|---|---|---|---|
| 62222 | hostagent（SPA 接收） | 消费，不回协议栈 | 不经过 |
| 443 | web 容器 | 是，一次 6 个额度 | `web_policy` |
| 80 | web 容器 | 否 | `web_policy` |
| 22222 | tui-proxy 容器 | 是，一次 1 个额度 | `ssh_proxy_policy` |
| 23389 | rdp-proxy 容器 | 是，一次 10 个额度 | `rdp_proxy_policy` |
| 22 | 宿主机 sshd | 否 | `ssh_policy` |
| `[agent] httpPort` | hostagent HTTP API | 否 | 仅非物理网卡放行（模板另放行 9527） |

端口都来自 `hostagent.conf` 的 `[service]` 段，XDP 的受保护列表由 `[spa] services` 里的服务名解析得到，改端口后重启 hostagent 即跟随。

### 几个容易踩的顺序问题

- **XDP 在 DNAT 之前**，所以 `[spa] services` 配的是**宿主机对外端口**，不是容器内端口。两者目前相同，但改 DNAT 映射时要注意。
- **宿主机 SSH 不受 SPA 保护**，只受 nftables 黑白名单控制。`services` 只接受 `tuiproxy` / `rdpproxy` / `web` 三个服务名。
- **80 端口不在 SPA 保护范围**（`web` 服务只解析 `webPort`）。只对外提供 443 时，建议不要保留 80 的 DNAT。
- **SPA 端口不需要在 nftables 里放行**：包在 XDP 就被 DROP 并旁路了，回包是 egress，不经过 input 链。

## 构建

```bash
CGO_ENABLED=0 go build -o host-agent
```

BPF 字节码在构建期通过 `//go:embed` 打进二进制，部署只需要一个可执行文件。只有改了 `spa/bpf/spa_xdp.c` 才需要重新生成 `.o`（`REGEN_BPF=1 ./build.sh`），普通业务改动不用管。

交叉编译：

```bash
for a in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -o dist/host-agent-$a
done
```

Docker 构建：

```bash
docker build --output type=local,dest=./dist .
```

## 部署

`-config` 是必填参数，指向 INI 配置文件，默认模板见仓库根的 `hostagent.conf`：

```bash
./host-agent -config /var/bastionx/agent/hostagent.conf
```

装成 systemd 服务：

```bash
sudo cp host-agent.service /etc/systemd/system/host-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now host-agent.service
```

配置解析失败会直接退出，不会退回默认策略 —— 这是有意的，避免配置写坏后防火墙规则被静默替换成别的样子。手工编辑配置文件时，注释会被保留（保存走「读回原文件、只改键值」的路径）。
