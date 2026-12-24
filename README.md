<h1 align="center">
  <img src="Meta.png" alt="Meta Kennel" width="200">
  <br>Meta Kernel<br>
</h1>

<h3 align="center">HUMANTIEN’s Mihomo fork — optional Linux eBPF transparent proxy / 可选 Linux eBPF 透明代理</h3>

GitHub and local Gitea mirrors:
- GitHub: https://github.com/HUMANTIEN/mihomo
- Gitea: http://192.168.50.50:3300/HTT0715/Mihomo-ebpf

本工作树设置 `remote.pushDefault=gitea`、`core.hooksPath=.githooks`，每次正常提交后自动推送 Gitea 同名分支；上游拉取配置保持不变。钩子只推送已有提交，不自动暂存、不强推；失败时本地提交仍保留并显示重试命令。新克隆需显式设置 `gitea` 远端及上述 Git 配置。

<p align="center">
  <a href="https://goreportcard.com/report/github.com/MetaCubeX/mihomo">
    <img src="https://goreportcard.com/badge/github.com/MetaCubeX/mihomo?style=flat-square">
  </a>
  <img src="https://img.shields.io/github/go-mod/go-version/MetaCubeX/mihomo/Alpha?style=flat-square">
  <a href="https://github.com/MetaCubeX/mihomo/releases">
    <img src="https://img.shields.io/github/release/MetaCubeX/mihomo/all.svg?style=flat-square">
  </a>
  <a href="https://github.com/MetaCubeX/mihomo">
    <img src="https://img.shields.io/badge/release-Meta-00b4f0?style=flat-square">
  </a>
</p>

## Features

- Local HTTP/HTTPS/SOCKS server with authentication support
- VMess, VLESS, Shadowsocks, Trojan, Snell, TUIC, Hysteria protocol support
- Built-in DNS server that aims to minimize DNS pollution attack impact, supports DoH/DoT upstream and fake IP.
- Rules based off domains, GEOIP, IPCIDR or Process to forward packets to different nodes
- Remote groups allow users to implement powerful rules. Supports automatic fallback, load balancing or auto select node
  based off latency
- Remote providers, allowing users to get node lists remotely instead of hard-coding in config
- Netfilter TCP redirecting. Deploy Mihomo on your Internet gateway with `iptables`.
- Comprehensive HTTP RESTful API controller

## eBPF transparent proxy / eBPF 透明代理

This [HUMANTIEN fork](https://github.com/HUMANTIEN/mihomo) builds on [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) and adds an optional eBPF transparent inbound. Choose local TC or cgroup interception, shared TC interception for a LAN, container network or hotspot, or both. Shared interception can be limited by downstream interface and source CIDR. The current backend passed isolated raw TUN IPv4/IPv6 TCP, UDP, DNS, strict-source and Ethernet coexistence tests on ImmortalWrt. This does not establish compatibility with other devices or kernels.

本项目是基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 的 HUMANTIEN 分支，增加可选的 eBPF 透明入站。支持本机 TC 或 cgroup、LAN／容器网络／热点的共享 TC，以及两者同时启用的混合模式；共享流量可按下游接口和源网段限定。当前后端已在 ImmortalWrt 隔离环境验证三层 TUN IPv4/IPv6 TCP、UDP、DNS、严格来源和 Ethernet 共存，不代表其他设备或内核均兼容。

- **Upstream backend / 上游后端：** This fork pins [CHIZI-0618/sing-ebpf `v0.1.0-beta.8`](https://github.com/CHIZI-0618/sing-ebpf/tree/v0.1.0-beta.8), which adds ordered UDP release reclamation, a shared flow grace-deadline queue, nested PID bypass handling, internal-route isolation, and redirect-peer/private-netkit-mirror optimizations. Mihomo consumes route-release deadlines and keeps its scoped cleanup behavior on shared interfaces. The Linux/Android native UDP receive path adapts sagernet/sing's `recvmmsg` batching to Mihomo's packet API, preserving order, buffer ownership, deadlines and close semantics. / 本分支固定到 [CHIZI-0618/sing-ebpf `v0.1.0-beta.8`](https://github.com/CHIZI-0618/sing-ebpf/tree/v0.1.0-beta.8)，包含 UDP 有序释放回收、共享 flow 宽限期队列、嵌套 PID bypass 修复、内部路由隔离，以及 redirect_peer 和 private netkit mirror 优化。Mihomo 按回收期限处理路由，并在共享接口上保持限定范围的清理策略。Linux/Android 原生 UDP 接收路径将 sagernet/sing 的 `recvmmsg` 批处理接入 Mihomo 报文接口，保留顺序、缓冲区归属、超时与关闭语义。
- **Mainline baseline / 主线基线：** The fork began at Alpha merge `03739401357a872eb4712c9a0131547a56016115`, containing MetaCubeX/mihomo v1.19.34 plus 27 later Alpha commits. That merge is four commits behind v1.19.35. / **主线基线：** 分支起点为 Alpha 合并提交 `03739401357a872eb4712c9a0131547a56016115`，包含主线 v1.19.34 和后续 27 个 Alpha 提交；该点比 v1.19.35 少 4 个提交。
- **DNS policy / DNS 策略：** Local and shared traffic can use different DNS modes: `hijack` (default), `respect_policy` (also `respect_bypass`), or `off`. For example, leave host port 53 alone with `local.dns-mode: off` while using `shared.dns-mode: respect_policy` to intercept selected clients. Shared source-CIDR rules can choose real or fake A replies and suppress AAAA or return synthetic AAAA when prerequisites are met. These answer policies do not control encrypted DNS or direct IPv6 connections. / 本机与共享流量可分别选择 `hijack`（默认）、`respect_policy`（也可写作 `respect_bypass`）或 `off`。例如，本机使用 `off` 保留原有 53 端口 DNS，共享侧使用 `respect_policy` 接管符合条件的客户端查询。共享侧可按源网段选择真实或 Fake-IP A 记录，并禁止 AAAA 返回，或在满足条件时返回合成 AAAA。应答策略不限制加密 DNS 或直接 IPv6 连接。

See [eBPF inbound / eBPF 入站文档](docs/ebpf-inbound.md) for runtime requirements and configuration details.

### Platform direct outbound / 平台优化直连出口

`type: platform-direct` has no relay server. For named TCP 443 destinations, it tries addresses from the direct resolver and up to two optional HTTPS DNS (`doh`) endpoints, accepting only a successful TLS handshake verified for the original hostname. The application then negotiates its own TLS on a fresh direct connection. UDP and other ports use ordinary direct behavior. The probe cannot verify page loads or game login; no proxy is selected automatically.

`type: platform-direct` 不使用中转节点。对带域名的 TCP 443 连接，它从直连解析和最多两个可选的 `doh` 地址收集候选，并校验原域名的 TLS 握手，再为应用建立独立的直连连接。UDP 和其他端口按普通直连处理。探测不代表页面或游戏登录一定可用，也不会自动切换到代理。

```yaml
proxies:
  - name: SC-PLATFORM-OPTIMIZED
    type: platform-direct
    doh: [https://doh.pub/dns-query, https://doh.360.cn/dns-query]
proxy-groups:
  - name: SC-PLATFORM
    type: select
    proxies: [SC-PLATFORM-OPTIMIZED, DIRECT]
rules:
  - DOMAIN,store.steampowered.com,SC-PLATFORM
  - MATCH,DIRECT
```

For manual proxy fallback, add an existing proxy group to `SC-PLATFORM` and choose it in the dashboard. Explicitly reference this outbound: it is excluded from `include-all` groups so unrelated traffic does not silently go direct. / 如需备用节点，在 `SC-PLATFORM` 加入现有策略组并在面板手动切换。该出口不会被 `include-all` 自动收录。

### Install with ShellCrash / 通过 ShellCrash 安装（推荐）

Follow the [HUMANTIEN ShellCrash `dev` installation guide](https://github.com/HUMANTIEN/ShellCrash/blob/dev/README_CN.md#ebpf-版本安装). Select the Meta core and the eBPF routing mode in ShellCrash, then configure local, LAN/container, or hybrid interception. On Linux amd64/arm64 ShellCrash downloads and verifies the matching dedicated core automatically if one is not already installed. The regular core is kept separate.

请按 [HUMANTIEN ShellCrash `dev` 分支安装指南](https://github.com/HUMANTIEN/ShellCrash/blob/dev/README_CN.md#ebpf-版本安装) 安装，选择 Meta 内核及 eBPF 路由模式，再配置仅本机、仅 LAN/容器或混合模式。Linux amd64/arm64 上若尚未安装专用内核，ShellCrash 会自动下载并校验对应架构的专用内核，原有普通内核保持独立。

### Manual installation / 手动安装

Download the standalone Linux amd64 or arm64 binary from the [HUMANTIEN ShellCrash eBPF release `ebpf-core-ab6796512330`](https://github.com/HUMANTIEN/ShellCrash/releases/tag/ebpf-core-ab6796512330), not the upstream Mihomo releases. The command selects the architecture and checks the compressed binary against the pinned SHA-256 before extracting it. Run it in a new writable directory with `curl`, `sha256sum` and `gzip` installed.

请从 [HUMANTIEN ShellCrash 的 `ebpf-core-ab6796512330` 发布页](https://github.com/HUMANTIEN/ShellCrash/releases/tag/ebpf-core-ab6796512330) 下载 Linux amd64／arm64 独立内核，而非上游 Mihomo 发布页。以下命令自动识别架构，并在解压前按固定的 SHA-256 校验压缩包。请在空白可写目录执行，需安装 `curl`、`sha256sum` 和 `gzip`。

```sh
(
  set -eu
  [ "$(uname -s)" = Linux ] || { echo 'Linux only / 仅支持 Linux' >&2; exit 1; }
  case "$(uname -m)" in
    x86_64|amd64)
      arch=amd64
      sha256=c5647ec0fe5a730999d9413fd6698d8b326db0b08b4f94b256da9545f51be302 ;;
    aarch64|arm64)
      arch=arm64
      sha256=9c6c5f7062899a7f62201c4d88b5bd38e752cf814cc6171afd7b11e4ff6f94f9 ;;
    *) echo 'Unsupported architecture / 不支持的架构' >&2; exit 1 ;;
  esac
  asset="CrashCore.ebpf-linux-$arch.gz"
  url="https://github.com/HUMANTIEN/ShellCrash/releases/download/ebpf-core-ab6796512330/$asset"
  curl -fSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 -o "$asset" "$url"
  printf '%s  %s\n' "$sha256" "$asset" | sha256sum -c -
  gzip -dc "$asset" > mihomo-ebpf
  chmod 755 mihomo-ebpf
)
```

### Standalone example / 独立运行示例

For Linux IPv4 hybrid interception, the following minimal configuration uses local TC and shared `packet_rewrite`. Replace `br-lan` and `192.168.1.0/24` with an existing downstream interface and the actual client source subnet. Add the listener to your own config and retain your proxy and routing rules; the standalone example uses `DIRECT` and leaves DNS port 53 untouched (`dns-mode: off`). It does not set up LAN forwarding, NAT, or firewall policies for you.

以下为 Linux IPv4 混合模式的最小配置：本机 TC + 共享 `packet_rewrite`。请将 `br-lan` 和 `192.168.1.0/24` 替换为实际已存在的下游接口及客户端源网段。实际使用时将入站加入自己的配置并保留节点与分流规则；独立示例仅走 `DIRECT`，不接管 DNS 53 端口。系统仍需自行配置 LAN 转发、NAT 及防火墙策略。

Save as `config.yaml` in the same directory as `mihomo-ebpf` / 将配置保存为与 `mihomo-ebpf` 同目录的 `config.yaml`：

```yaml
ipv6: false
listeners:
  - name: ebpf-inbound
    type: ebpf
    local:
      enable: true
      data-plane: tc
      dns-mode: off
      ipv6: false
      bypass-private-address: true
    shared:
      enable: true
      data-plane: packet_rewrite
      interface: [br-lan]
      include-source-cidr: [192.168.1.0/24]
      dns-mode: off
      ipv6: false
      bypass-private-address: true
rules:
  - MATCH,DIRECT
```

Test the configuration and launch as root (if already root, omit `sudo`). The configuration check does not test kernel attachment. eBPF needs a compatible kernel with BPF and TC classifier support, sufficient privileges and memlock; cgroup interception additionally requires cgroup v2. Do not run another transparent proxy over the same traffic scope.

检测配置后以 root 权限启动（已经是 root 时无需 `sudo`）。配置检测并不验证实际内核挂载。运行需要内核 BPF/TC 分类器支持、足够的权限及 memlock；若改用 cgroup 入站，还需要 cgroup v2。避免同一流量范围内重复启用其他透明代理。

```sh
sudo ./mihomo-ebpf -t -d . -f ./config.yaml &&
  sudo ./mihomo-ebpf -d . -f ./config.yaml
```

See [eBPF inbound documentation](docs/ebpf-inbound.md) for full configuration, kernel requirements, DNS modes and troubleshooting. / 完整配置、内核要求、DNS 模式及故障排查请参阅 [eBPF 入站文档](docs/ebpf-inbound.md)。

## Dashboard

A web dashboard with first-class support for this project has been created; it can be checked out at [metacubexd](https://github.com/MetaCubeX/metacubexd).

## Configuration example

Configuration example is located at [/docs/config.yaml](docs/config.yaml).

## Docs

Documentation can be found in [mihomo Docs](https://wiki.metacubex.one/).

## For development

Requirements:
[Go 1.26.11 or newer](https://go.dev/dl/) (as specified in `go.mod`).

Build the HUMANTIEN fork from its `Alpha` branch, not from upstream MetaCubeX / 请从 HUMANTIEN 分支的 `Alpha` 构建，不要克隆 MetaCubeX 上游仓库：

```shell
git clone -b Alpha https://github.com/HUMANTIEN/mihomo.git
cd mihomo && go mod download
go build
```

Set go proxy if a connection to GitHub is not possible:

```shell
go env -w GOPROXY=https://goproxy.io,direct
```

Build with gVisor TUN stack:

```shell
go build -tags with_gvisor
```

Build the Linux eBPF core / 编译 Linux eBPF 专用内核：

```sh
CGO_ENABLED=0 GOOS=linux go build -tags with_gvisor,with_ebpf -o mihomo-ebpf .
```

Build on the target architecture or set `GOARCH=amd64` or `GOARCH=arm64` before the build to cross-compile. No separate clang/BPF compilation step is needed. For ShellCrash, keep the Go build information and name the resulting binary `CrashCore.ebpf` in the ShellCrash installation directory.

可在目标架构上编译，或设置 `GOARCH=amd64` / `GOARCH=arm64` 交叉编译；无需额外的 clang/BPF 编译步骤。供 ShellCrash 使用时，请保留 Go 构建信息，并将编译结果命名为 `CrashCore.ebpf` 放入 ShellCrash 安装目录。

### IPTABLES configuration

Work on Linux OS which supported `iptables`

```yaml
# Enable the TPROXY listener
tproxy-port: 9898

iptables:
  enable: true # default is false
  inbound-interface: eth0 # detect the inbound interface, default is 'lo'
```

## Debugging

Check [wiki](https://wiki.metacubex.one/api/#debug) to get an instruction on using debug
API.

## Credits

- [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (upstream core / 上游核心)
- [CHIZI-0618/sing-ebpf](https://github.com/CHIZI-0618/sing-ebpf) (upstream eBPF backend / 上游 eBPF 后端)
- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [riobard/go-shadowsocks2](https://github.com/riobard/go-shadowsocks2)
- [v2ray/v2ray-core](https://github.com/v2ray/v2ray-core)
- [WireGuard/wireguard-go](https://github.com/WireGuard/wireguard-go)
- [yaling888/clash-plus-pro](https://github.com/yaling888/clash)

## License

This software is released under the GPL-3.0 license.

**In addition, any downstream projects not affiliated with `MetaCubeX` shall not contain the word `mihomo` in their names.**