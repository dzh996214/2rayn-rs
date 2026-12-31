# iOS TUN（NetworkExtension）接入说明与阻塞原因

当前发布流水线产出的 iOS 包是 **未签名 IPA**（`tauri ios build --no-sign`），无法启用 NetworkExtension，因此 iOS 端 TUN 本阶段**未接入**；Windows（Wintun）与 Android（VpnService）已接入并共用同一套用户态协议栈（`src-tauri/src/tun/mod.rs` 的 `TunDevice` + `start_tun_stack`）。

## 为什么未签名 IPA 跑不了

- NetworkExtension 需要 `com.apple.developer.networking.networkextension`（`packet-tunnel-provider`）entitlement，只有带该 entitlement 的 provisioning profile（Apple 开发者账号 + App ID 配置）签名的 App 才能调用 `NETunnelProviderManager` / 启动 `NEPacketTunnelProvider`。
- `--no-sign` 构建不嵌入 entitlements，也不做代码签名；未签名的 `.appex` 不会被系统加载。
- 需要在 `gen/apple` 工程里新增一个 App Extension target（`PacketTunnelProvider`），把 `v2rayn-core` + TUN 协议栈编译进扩展，并配置 App Group 共享容器；这些都需要真实签名环境验证。

## 接入点（已准备好的部分）

1. **协议栈已与平台解耦**：`tun::start_tun_stack(device: Arc<dyn TunDevice>, outbound: Arc<dyn Outbound>, mtu, on_stop)` 不依赖平台；只需实现一个 fd-backed `TunDevice`（参考 `tun/android.rs`：`poll()` + 读取线程 → mpsc；`write_packet` 直接写 fd）。
2. **参考 Swift 实现**：`PacketTunnelProvider.swift` 演示了 `NEPacketTunnelNetworkSettings`（198.18.0.1/30、默认路由、DNS 198.18.0.2、MTU 1500）与 `packetFlow` ↔ `socketpair` 的桥接骨架。
3. **配置共享**：扩展是独立进程，需通过 App Group（`UserDefaults(suiteName:)` 或共享容器文件）读取 App 写入的节点配置/出站链/路由规则，在扩展内自行构建 `ProxyOutbound` 并调用 `start_tun_stack`。
4. **工程改造（需签名环境）**：
   - 在 `gen/apple/project.yml` 增加 `PacketTunnelProvider` target（`type: app-extension`、`platform: iOS`、依赖 Rust 静态库与 `NetworkExtension.framework`），并把 `.appex` 嵌入主 App 的 `PlugIns`。
   - 主 App 与扩展各自的 entitlements 增加 App Group 与 `packet-tunnel-provider`。
   - 主 App 侧用 `NETunnelProviderManager.loadAllFromPreferences` + `saveToPreferences` 安装 VPN 配置，`startVPNTunnel()` 启动扩展。
   - 流水线需从 `--no-sign` 切换为带证书/描述文件的签名构建（GitHub Secrets 注入 p12 + mobileprovision），否则扩展无法运行。
5. **Rust 侧导出**：在 `tun/ios.rs`（`#[cfg(target_os = "ios")]`）提供 `#[no_mangle] extern "C" fn v2rayn_ios_start_tun(fd: i32, config_json: *const c_char) -> i32` 之类的 C ABI，供 Swift 调用；本阶段未加入（本机无 macOS/iOS 工具链，无法编译验证，避免破坏现有未签名 iOS 构建）。

## 当前 iOS 端可用的代理方式

- 本地 SOCKS5 入站（默认 `127.0.0.1:1080`）与 HTTP 代理入站（默认 `127.0.0.1:1081`），在支持代理设置的 App（或通过 Shadowrocket 等工具的本地转发）中手动指向即可。
