# v2rayN Rust — Tauri 2 应用

一套 React + TypeScript 前端 + Rust 后端（Tauri 2），覆盖 Windows / Android / iOS，后端直接复用仓库根目录的 `crates/v2rayn-core`。

## 功能

- **节点导入**：`vless://` / `trojan://` / `ss://` 分享链接（每行一个），或订阅 URL。订阅内容支持 Base64 / 明文链接列表，以及 Clash YAML、Surge、sing-box JSON、Shadowrocket（非链接列表由 `v2rayn_core::parse_subscription_lenient` 解析后回写为规范链接保存）；`vmess://` 等核心暂未实现的协议会列出并标注原因，不可连接。协议支持由 `v2rayn_core::parse_share_link` 决定，核心新增协议后 UI 自动放开。
- **协议与传输**：VLESS / Trojan / Shadowsocks（`aes-128-gcm` / `aes-256-gcm`，含 `vless://…&enc=` 形式）over WebSocket（含 early data）/ XHTTP（stream-one）/ gRPC；ECH（`ech=SNI+DoH`，连接/测速前经 `ProxyOutbound::prepare_ech()` 解析 ECHConfigList）。
- **节点列表**：选择 / 删除 / 去重 / 持久化；协议、传输（WS / XHTTP / gRPC）、TLS、cipher、ECH 徽标；**节点延迟测试**（经节点建立隧道并请求可配置的 HTTP 测速地址，记录毫秒耗时；支持单节点测速与「全部测速」，并发 6，超时 1-60 秒可配；XHTTP/gRPC/SS/ECH 节点同样可测）。
- **连接开关**：启动本地 SOCKS5 入站（默认 `127.0.0.1:1080`，可选 RFC 1929 用户名/密码认证）与 HTTP 代理入站（默认 `127.0.0.1:1081`，支持 CONNECT 隧道与普通 HTTP 转发，端口填 0 关闭），经 VLESS/Trojan over WebSocket + TLS 转发；已连接时顶部横幅显示两类代理地址并可一键复制。
- **页面**：节点页（导入 + 列表 + 当前节点详情含优选 IP 选择 + 最近日志）、路由页（规则编辑、启用开关、校验预览、预设、已解析规则列表）、设置页（入站端口/认证、测速地址与超时、出站链式/回退、DoH 解析、优选 IP 列表、Windows 系统代理、托盘与开机自启、关于）、日志页（级别过滤、关键字搜索、自动滚动、复制筛选结果、清空）。
- **出站链式 / DoH / 优选 IP**（设置页）：
  - 前置链式代理：`socks5://[user:pass@]host:port`、`http://`（HTTP CONNECT）、`https://`（HTTPS CONNECT）。连接节点服务器时经该代理转发（应用内启动 127.0.0.1 临时中继，保持节点原始 TLS SNI 与 Host/authority 不变）。
  - 回退链：每个连接依次尝试 节点出站 → Trojan 回落（`trojan://密码@host:port`，原始 Trojan 服务器）→ ProxyIP 回退（`host[:port]` 候选列表，直连目标失败时改连候选，可用 DoH 解析候选域名；对应核心 `TrojanFallbackOutbound` / `ProxyIpOutbound`）。
  - DoH 解析：自定义 DoH 服务器（留空用核心默认 223.5.5.5 / 1.1.1.1 / alidns）；「用 DoH 解析节点域名」在连接/测速前解析节点服务器域名并直连解析出的 IP（保持 SNI/Host，失败回退系统 DNS）；设置页可一键测试 DoH 解析。
  - 优选 IP 列表：按 Worker 格式 `IP:port#备注` 解析（核心 `parse_preferred_ip_list`），备注可带 `$socks5://user:pass@host:port`（也支持 `http://` / `https://`）链式代理；设置页实时预览解析结果，节点详情里可为节点选择优选 IP——连接时以优选 IP:port 作为节点服务器地址、保持节点原 SNI/Host，若条目带链式则经该链式代理连接（优先于全局前置代理）。
- **路由规则（分流）**：`路由` 标签页编辑规则，启用后每个连接（SOCKS5 / HTTP 入站与延迟测试）先按目标地址匹配，自上而下第一条命中生效，未命中走代理。支持 `domain:`（后缀，含子域）/ `full:`（完全匹配）/ `keyword:`（包含）/ `ip:` 与裸 IP / CIDR（IPv4 与 IPv6）→ `direct`（直连）/ `proxy`（代理）/ `block`（阻止）；`#` 注释、行号报错、校验预览、内置「局域网直连」「广告拦截」预设。应用层 `RoutingOutbound` 包装出站链实现，规则存于设置。
- **TUN 模式（Windows，设置页开关）**：连接时创建 Wintun 虚拟网卡（`198.18.0.1/24`，DNS `198.18.0.2`，MTU 1500）并启动用户态 TCP/IP 协议栈（`netstack-smoltcp` / smoltcp，any-IP 透明代理）：所有 IPv4 TCP 连接按原始目标地址经节点出站链转发，UDP 53（DNS）经节点 `dns_query` 转发，其它 UDP 与 IPv6 不经过 TUN；自动添加默认路由（metric 1）并把节点服务器 / 链式代理地址用主机路由排除在隧道外，断开 / 退出时删除路由并禁用虚拟网卡。需要管理员身份运行且程序目录带 `wintun.dll`（CI 自动从 wintun.net 下载并随安装包分发；也可用环境变量 `V2RAYN_WINTUN_DLL` 指定）。TUN 启动失败时连接仍会建立（仅本地入站），失败原因显示在日志与横幅。协议栈层（`src-tauri/src/tun/mod.rs` 的 `TunDevice` + `start_tun_stack`）与平台无关，并已用 Linux TUN 设备做端到端集成测试（`tests/tun_linux.rs`：真实 TCP 客户端 → TUN → 协议栈 → VLESS/TLS/WS 出站 → mock Worker → 回显；UDP DNS 往返）。
- **桌面增强**：系统托盘（显示主窗口 / 连接·断开 / 退出，左键点击显示窗口）、关闭窗口最小化到托盘、开机自启（tauri-plugin-autostart）。
- **Windows 系统代理**：连接时写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable=1`、`ProxyServer=http=127.0.0.1:HTTP端口;https=...;socks=127.0.0.1:SOCKS端口`、`ProxyOverride=<local>`）并通知 WinINET 刷新；断开连接或退出程序时自动关闭。其他平台暂不支持（后续做 Android VpnService / iOS NetworkExtension / TUN）。

## 目录

- `src/` — React + TS 前端（Vite）：`App.tsx`（外壳/标签页/连接控制）、`NodesTab.tsx`、`RoutingTab.tsx`、`SettingsTab.tsx`、`LogsTab.tsx`、`api.ts`、`styles.css`
- `src-tauri/` — Rust 后端与 Tauri 配置（`src/lib.rs` 命令与状态、`src/http_inbound.rs` HTTP 代理入站、`src/routing.rs` 路由规则解析与 `RoutingOutbound`、`src/tun/` TUN 协议栈与平台设备（`mod.rs` 通用协议栈、`win.rs` Wintun、`linux.rs` 本地验证用 TUN）、`tests/http_inbound.rs` 与 `tests/tun_linux.rs` 集成测试），命令：`get_snapshot` / `import_links` / `import_subscription` / `remove_node` / `select_node` / `connect` / `disconnect` / `update_settings` / `test_nodes` / `clear_latency` / `get_autostart` / `set_autostart` / `clear_logs` / `parse_preferred_ips` / `set_node_preferred_ip` / `test_doh` / `preview_routing_rules`
- `tun-probe/` — 在非 Windows 主机上对 `src-tauri/src/tun/win.rs` 做 `cargo check --target x86_64-pc-windows-msvc` 的类型检查用探针工程（stub core）
- `src-tauri/gen/android/` — 已生成的 Android 工程（Tauri CLI 2.13.1 模板），CI 直接构建
- `.github/workflows/build.yml` — 三端 CI（位于仓库根）

## 尚未在 UI 暴露 / 未实现的能力

- Android TUN（VpnService）与 iOS TUN（NetworkExtension）尚未接入：共用协议栈（`tun::start_tun_stack`）已就绪，Android 还需 Kotlin `VpnService`（`VpnService.prepare` 授权 → `Builder.addAddress/addRoute/addDnsServer/addDisallowedApplication(packageName)` → `establish()` 的 fd 经 JNI 交给 Rust 启动协议栈，并加前台服务通知与 `BIND_VPN_SERVICE` 声明）；iOS 需单独的 `NEPacketTunnelProvider` 扩展 target 与 Apple 开发者签名 entitlements（未签名 IPA 无法启用）。两者当前只能使用本地 SOCKS5 / HTTP 入站代理。
- 出站链式的「前置代理」作用于连接节点服务器；核心 `ProxyOutbound` 不接受自定义拨号器，因此应用层用本地 TCP 中继（127.0.0.1 临时端口）+ 保持 SNI/Host 的方式实现；`turn://` / `sstp://` 链式不在支持范围（用户已确认不做）。

## 本地开发

```bash
cd app
pnpm install
pnpm tauri dev      # 需要 Tauri 系统依赖
pnpm build          # 仅前端类型检查 + 打包
cd src-tauri && cargo test        # 后端单元测试 + HTTP 入站集成测试（经 mock Worker 端到端）
```

## CI 产物

推送 `main` / `app`、打 tag `v*` 或手动触发都会运行 `.github/workflows/build.yml`：

| 平台 | Runner | 产物 |
| --- | --- | --- |
| Windows x64 | windows-latest | NSIS `*-setup.exe` + `*.msi` |
| Android arm64 | ubuntu-latest | 可安装 APK（debug keystore 签名） |
| iOS arm64 | macos-15-intel | 未签名 IPA（需自行签名后侧载） |

tag `v*` 时自动创建 GitHub Release 并上传三端产物。
