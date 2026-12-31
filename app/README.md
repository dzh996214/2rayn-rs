# v2rayN Rust — Tauri 2 应用

一套 React + TypeScript 前端 + Rust 后端（Tauri 2），覆盖 Windows / Android / iOS，后端直接复用仓库根目录的 `crates/v2rayn-core`。

## 功能

- **节点导入**：`vless://` / `trojan://` 等核心支持的分享链接（每行一个），或订阅 URL（自动识别 Base64 订阅内容）；核心暂未实现的协议（如当前阶段的 `ss://` / `vmess://`）会列出并标注原因，不可连接。协议支持由 `v2rayn_core::parse_share_link` 决定，核心新增协议后 UI 自动放开。
- **节点列表**：选择 / 删除 / 去重 / 持久化；协议、TLS、WS 路径徽标；**节点延迟测试**（经节点建立隧道并请求可配置的 HTTP 测速地址，记录毫秒耗时；支持单节点测速与「全部测速」，并发 6，超时 1-60 秒可配）。
- **连接开关**：启动本地 SOCKS5 入站（默认 `127.0.0.1:1080`，可选 RFC 1929 用户名/密码认证）与 HTTP 代理入站（默认 `127.0.0.1:1081`，支持 CONNECT 隧道与普通 HTTP 转发，端口填 0 关闭），经 VLESS/Trojan over WebSocket + TLS 转发；已连接时顶部横幅显示两类代理地址并可一键复制。
- **页面**：节点页（导入 + 列表 + 当前节点详情 + 最近日志）、设置页（入站端口/认证、测速地址与超时、Windows 系统代理、托盘与开机自启、关于）、日志页（级别过滤、关键字搜索、自动滚动、复制筛选结果、清空）。
- **桌面增强**：系统托盘（显示主窗口 / 连接·断开 / 退出，左键点击显示窗口）、关闭窗口最小化到托盘、开机自启（tauri-plugin-autostart）。
- **Windows 系统代理**：连接时写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable=1`、`ProxyServer=http=127.0.0.1:HTTP端口;https=...;socks=127.0.0.1:SOCKS端口`、`ProxyOverride=<local>`）并通知 WinINET 刷新；断开连接或退出程序时自动关闭。其他平台暂不支持（后续做 Android VpnService / iOS NetworkExtension / TUN）。

## 目录

- `src/` — React + TS 前端（Vite）：`App.tsx`（外壳/标签页/连接控制）、`NodesTab.tsx`、`SettingsTab.tsx`、`LogsTab.tsx`、`api.ts`、`styles.css`
- `src-tauri/` — Rust 后端与 Tauri 配置（`src/lib.rs` 命令与状态、`src/http_inbound.rs` HTTP 代理入站、`tests/http_inbound.rs` 集成测试），命令：`get_snapshot` / `import_links` / `import_subscription` / `remove_node` / `select_node` / `connect` / `disconnect` / `update_settings` / `test_nodes` / `clear_latency` / `get_autostart` / `set_autostart` / `clear_logs`
- `src-tauri/gen/android/` — 已生成的 Android 工程（Tauri CLI 2.13.1 模板），CI 直接构建
- `.github/workflows/build.yml` — 三端 CI（位于仓库根）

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
