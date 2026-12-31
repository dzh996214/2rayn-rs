# v2rayN Rust — Tauri 2 应用

一套 React + TypeScript 前端 + Rust 后端（Tauri 2），覆盖 Windows / Android / iOS，后端直接复用仓库根目录的 `crates/v2rayn-core`。

## 功能（当前阶段）

- 导入 `vless://` / `trojan://` 分享链接（每行一个），或从订阅 URL 导入（自动识别 Base64 订阅内容）
- `ss://` / `vmess://` 等核心暂未支持的链接会列在节点列表中并标注原因，不可连接
- 节点列表与选择、删除、本地持久化（`store.json`）
- 连接开关：通过 v2rayn-core 启动本地 SOCKS5 入站（默认 `127.0.0.1:1080`），经 VLESS/Trojan over WebSocket + TLS 转发到节点
- 状态与实时日志、SOCKS5 入站端口设置

TUN / 系统代理 / 托盘模式留待后续。

## 目录

- `src/` — React + TS 前端（Vite）
- `src-tauri/` — Rust 后端与 Tauri 配置，命令：`get_snapshot` / `import_links` / `import_subscription` / `remove_node` / `select_node` / `connect` / `disconnect` / `update_settings` / `clear_logs`
- `src-tauri/gen/android/` — 已生成的 Android 工程（Tauri CLI 2.13.1 模板），CI 直接构建
- `.github/workflows/build.yml` — 三端 CI（位于仓库根）

## 本地开发

```bash
cd app
pnpm install
pnpm tauri dev      # 需要 Tauri 系统依赖
pnpm build          # 仅前端类型检查 + 打包
```

## CI 产物

推送 `main` / `app`、打 tag `v*` 或手动触发都会运行 `.github/workflows/build.yml`：

| 平台 | Runner | 产物 |
| --- | --- | --- |
| Windows x64 | windows-latest | NSIS `*-setup.exe` + `*.msi` |
| Android arm64 | ubuntu-latest | 可安装 APK（debug keystore 签名） |
| iOS arm64 | macos-latest | 未签名 IPA（需自行签名后侧载） |

tag `v*` 时自动创建 GitHub Release 并上传三端产物。
