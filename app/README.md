# v2rayN Rust — Tauri 2 应用

一套 React + TypeScript 前端 + Rust 后端（Tauri 2），覆盖 Windows / Linux / Android / iOS，后端直接复用仓库根目录的 `crates/v2rayn-core`。

## 功能

- **节点导入**：`vless://` / `trojan://` / `ss://` 分享链接（每行一个），或订阅 URL。订阅内容支持 Base64 / 明文链接列表，以及 Clash YAML、Surge、sing-box JSON、Shadowrocket（非链接列表由 `v2rayn_core::parse_subscription_lenient` 解析后经 `v2rayn_core::format_share_link` 回写为规范链接保存，保留 `allowInsecure` 与 ECH 配置）；`vmess://` 等核心暂未实现的协议会列出并标注原因，不可连接。协议支持由 `v2rayn_core::parse_share_link` 决定，核心新增协议后 UI 自动放开。
- **协议与传输**：VLESS / Trojan / Shadowsocks（`aes-128-gcm` / `aes-256-gcm`，含 `vless://…&enc=` 形式）over WebSocket（含 early data）/ XHTTP（stream-one）/ gRPC；ECH（`ech=SNI+DoH`，连接/测速前经 `ProxyOutbound::prepare_ech()` 解析 ECHConfigList；也支持 `ech_config=<base64 ECHConfigList>`、Clash `ech-opts.config`、sing-box `tls.ech.config` 直接携带 ECHConfigList）；TLS 跳过证书校验（`allowInsecure=1`、Clash/Surge `skip-cert-verify`、sing-box `tls.insecure`）。
- **界面（1:1 复刻 v2rayN 8.x 主窗口，参照 2dust/v2rayN Avalonia 源码与 Semi.Avalonia 主题）**：
  - **顶部菜单栏**：「配置项」（从剪贴板导入分享链接 Ctrl+V、扫描图片中的二维码、添加自定义配置、添加策略组、添加链式代理、添加自定义出站、添加 [VMess]/[VLESS]/[Shadowsocks]/[Trojan] 等各协议入口）、「订阅分组」（订阅分组设置、更新全部订阅(不通过代理/通过代理)、更新当前订阅、订阅更新工作流）、「设置」（参数设置、路由设置、DNS 设置、全局热键设置、以管理员身份重启、备份和还原、连接列表、流量历史、打开存储所在的位置）、「帮助」（检查更新、V2rayN / V2rayN Rust / Xray / Sing box / Mihomo 链接）、「重启服务」「推广」「退出」（退出前确认）；最右侧竖三点打开主题面板（主题 跟随系统/浅色/深色、主色预设、字体大小 8–24 共 13 档、语言 简体中文/English、系统通知开关（与设置项 `notifications_enabled` 同步））。
  - **主区**：默认上下布局——节点列表在上、信息（日志）面板在下，中间可拖拽分隔条（与 v2rayN 一致）；参数设置 → 主界面布局可切换 垂直（默认）/ 水平 / 标签页。
  - **字号与等比缩放**（v0.14.0 引入，v0.15.0 扩充）：`src/fontSize.ts` 提供 8/9/10/11/12/13/14/15/16/18/20/22/24 共 13 档字号，**默认 10（标准）**；设置菜单「字体大小 ▸」、主题面板与参数设置 → v2rayN 设置 → 字体大小三处均可切换（即时生效并自动保存）；`styles.css` 末尾的等比缩放块以 `--u = 字号 / 12` 统一缩放菜单栏、工具栏、表格行高与列宽、状态栏、日志面板与对话框（`ui.tsx` 的 `fontScale()` 同步缩放图标/控件/弹窗尺寸；节点表虚拟化行高按字号计算；状态栏在大字号下自动换行不溢出）。localStorage 键 `v2rayn.fontsize.v3`：首次启动会从 v2 键迁移——v0.14.0 的旧默认值 12 视为未自定义并迁移为 10，用户选过的其他值保留；兼容更旧的 `v2rayn.fontsize`。
  - **节点列表**：顶部订阅分组 chips（「所有」+ 各订阅分组名，当前分组带编辑/添加图标，右键菜单 编辑/添加/删除/更新）；工具栏 编辑、添加、过滤器（回车执行）、自动调整列宽、一键测试真连接延迟、一键多线程测试延迟和速度。DataGrid 列：序号、类型、别名（活动红 tag、⚠ 不支持协议标记）、地址、端口、传输协议、TLS、订阅分组、延迟(ms)（失败红色 / ≤500ms 绿色 / 其余棕红）、速度(MB/s)、IP 信息、今日上传/下载、总上传/下载；表头吸顶、列排序、类型/别名/地址/传输协议/TLS/订阅分组 6 列带漏斗多选筛选（含计数）；支持 Ctrl/Shift 多选、双击（参数设置 `double_click_activate` 可切换为编辑）、Enter 设为活动、Delete 移除、T 上移至顶 / U 上移 / D 下移 / B 下移至底、Ctrl+A 全选、Ctrl+C 复制、Ctrl+D 编辑、Ctrl+F 过滤器、Ctrl+O 导出、Ctrl+R / Ctrl+E 测速；右键菜单与 v2rayN 一致：设为活动、编辑、克隆所选、移除所选、移除重复、移除不安全的配置、按测试结果移除无效、测试延迟 Tcping、测试真连接延迟、测试速度、测试 UDP 延迟、按测试结果排序、移至订阅分组 ▸、移至上下 ▸、全选、分享（二维码）、导出 ▸（复制分享链接 / 复制配置 / 导出配置到文件）、一键生成策略组。
  - **信息面板**：正则过滤器、复制、清除、自动刷新、自动滚动到末尾开关；日志格式 `YYYY-MM-DD HH:mm:ss.SSS0 - LEVEL message`；右键 全选/复制/复制所有/清除所有。
  - **底部状态栏**：本地混合入站 `本地:[mixed:10808,10809]` / `局域网:none`、启用 Tun 开关、系统代理下拉（清除/自动配置/Pac 模式/不改变，Windows 与 Linux 桌面环境可用，写入失败时 toast 提示）、路由下拉（绕过大陆(Whitelist) / 黑名单(Blacklist) / 全局(Global)，切换自动套用对应预设并重连）、活动服务器摘要 + 延迟行（测试中… / 当前延迟 / 测试失败）、proxy/direct 实时速率占位。
  - **对话框**：备份和还原（导出 zip 备份、列出 `backups/` 已有备份、按合并/覆盖模式恢复）、连接列表（实时刷新、单条/全部关闭）、流量历史（按天柱状图）、参数设置（基础设置 / v2rayN 设置 / 测速设置 / 系统代理设置 / Tun 模式设置 / Core 类型设置 / 高级设置）、路由设置（路由规则 / 规则列表，规则编辑、追加预设、规则集状态与更新、解析预览）、DNS 设置（DoH 开关/服务器/测试）、添加/编辑服务器（配置项 / 传输层安全 (TLS) / 传输协议 (network) 三页，VLESS/Trojan/Shadowsocks + ws/xhttp/grpc，解析与构造分享链接）、订阅分组设置（添加/删除/编辑/分享/关闭 + 表格）与订阅编辑（别名、可选地址、启用更新、自动更新间隔、别名正则过滤、User Agent、备注备忘等）、二维码分享、检查更新（GitHub Releases 最新版比对与更新日志）。
- **节点选择策略 / 按分组路由**（v0.13.0）：
  - 参数设置 → 测速设置：`节点选择策略`（不启用 / 自动选择最快节点 / 负载均衡轮询）与 `策略分组`（所有节点或某个订阅分组）。自动选择在连接时取延迟最低的节点（无延迟数据时先做 Tcping 探测）；负载均衡构建 `PolicyOutbound` 在每个连接上轮询分组内节点，失败自动换下一个并逐个计数流量。
  - 路由规则动作新增 `group:<订阅分组名或 id>`（也支持 `group:all` / `group:所有`）：命中后经该分组的节点轮询转发（`PolicyOutbound`），分组不存在或没有可用节点时回退到活动节点；连接时日志显示「已加载路由分组「X」（N 个节点，轮询）」。
- **流量统计与实时速率**（v0.13.0）：`src-tauri/src/traffic.rs` 的 `CountingOutbound` 包装出站并逐字节统计上传/下载（节点出站记 proxy 与按节点统计，路由直连记 direct）；`traffic.json` 持久化今日/总流量（跨天自动清零今日）；状态栏显示 `proxy : X/s↑ | Y/s↓` 与 `direct : X/s↑ | Y/s↓` 实时速率，节点表「今日上传 / 今日下载 / 总上传 / 总下载」显示每节点流量。
- **订阅定时自动更新**（v0.13.0）：`Subscription` 增 `last_update`；后台任务每 20 秒检查一次启用的订阅，`auto_update_interval`（分钟）到点自动拉取并记录日志（失败也记 WARN 并等到下个间隔再试）；订阅编辑里可直接设置间隔。
- **二维码扫描**（v0.13.0）：`scan_qr_image` 用 `image` + `rqrr` 解码图片中的二维码，不传路径时读取剪贴板图片（Linux `xclip -t image/png -o`、Windows PowerShell `Get-Clipboard -Format Image`）；「配置项 → 扫描图片中的二维码」识别后自动导入其中的分享链接。
- **自定义规则集 URL**（v0.13.0）：设置项 `geoip_urls` / `geosite_urls`（每行一个 http(s) 地址）优先于内置源，在路由设置底部「自定义规则集地址（可选）」编辑；「更新规则集」按新地址下载、校验后写入本地缓存。
- **内存与性能优化**（v0.15.0，合并自 `perf/memory`）：
  - Windows WebView2：`tauri.conf.json` 的 `additionalBrowserArgs` 关闭 GPU 合成/加速画布/视频解码、后台网络、组件更新、同步、崩溃上报，缓存置 1、单渲染进程、`--js-flags=--max-old-space-size=64`（保留 wry 默认的 `msWebOOUI,msPdfOOUI,msSmartScreenProtection`）；`browserAcceleratorKeys:false`、`zoomHotkeysEnabled:false`；Rust 侧（`cfg(windows)`）通过 `webview2-com` 调用 `ICoreWebView2_19::SetMemoryUsageTargetLevel(Low)` 并关闭 WebView2 默认右键菜单/状态栏。
  - 分配器与编译选项：Windows 目标使用 mimalloc 全局分配器（`cfg(target_os = "windows")`）；release profile `opt-level="s"`、`lto="thin"`、`codegen-units=1`、`panic="abort"`、`strip`。
  - 增量快照：`get_snapshot(since_store_rev, since_logs_rev)` 在 store/log 未变化时不再克隆节点/设置/订阅、跳过 `parse_rules`、日志仅变化时下发（`store_rev` 在 `AppState::save()` 递增，`logs_rev` 在日志 push/clear 递增）；前端 `mergeSnapshot` 合并并比较 `snapshotKey`（含 `traffic`/`node_traffic`/`latency`/连接状态）跳过无变化的 `setState`；流量与延迟每次仍实时计算/下发。
  - 断开连接或路由不需要 geo 规则时释放 GeoIP/GeoSite 缓存；节点表超过 80 行启用虚拟滚动；日志面板最多渲染最近 500 行（内存保留 400 条）。
- **多语言 / 主题主色 / 通知 / 快捷键 / 列管理**（v0.16.0，合并自 `feat/ux-polish`）：
  - 多语言：`src/i18n.ts` 的 `useT()` 提供 简体中文 / English 切换（`localStorage` 键 `v2rayn.lang`），菜单栏、工具栏、右键菜单、对话框、状态栏、列头与提示文本经 `t("中文原文", vars)` 翻译，未收录的键回退中文原文；主题面板或参数设置 → v2rayN 设置可切换语言。
  - 主题主色：主题面板提供 6 个主色预设（默认蓝 / 翠绿 / 紫罗兰 / 琥珀 / 玫红 / 青色，`src/theme.ts` 的 `ACCENT_PRESETS`），选中后写入 CSS 变量 `--accent` 及其衍生色（`localStorage` 键 `v2rayn.accent`），按钮、选中行、活动标签、链接等统一跟随。
  - 系统通知：`src/notify.ts` 用 Web Notification 在订阅更新完成 / 失败等事件发系统通知（开关 `localStorage` 键 `v2rayn.notify.system`，默认开启，首次触发时请求权限）。
  - 列管理：节点表表头可拖动分隔线调整列宽、通过列管理弹层勾选显隐列（`ColumnPrefs` 存 `localStorage`，按列 key 记录 `hidden` 与 `widths`，可一键恢复默认）；列宽与显隐与 4 个流量列、虚拟滚动共同生效。
  - 快捷键：`Ctrl+,` 参数设置、`Ctrl+U` 检查更新、`Ctrl+Shift+R` 重启服务、`Ctrl+V` 从剪贴板导入、`F5` 刷新快照、`Esc` 关闭菜单；节点表内 `Ctrl+A` 全选、`Ctrl+C` 复制、`Ctrl+D` 编辑、`Ctrl+F` 过滤器、`Ctrl+O` 导出、`Ctrl+R` / `Ctrl+E` Tcping、`Ctrl+T` 测速、`Delete` 移除、`Enter` 设为活动、`T/U/D/B` 移动节点。
- **订阅增强 / 测速 / UDP / 连接列表 / 流量历史**（v0.16.0，合并自 `feat/subscription-stats`）：
  - 订阅编辑：新增 `预解析节点域名`（更新订阅时把节点域名解析为 IP 保存，保留原 Host / SNI）、`HTTP 请求头 (JSON)`（`headers`，更新时随请求发送，后端校验 JSON）、`订阅转换目标类型`（`sub_type`：V2rayN / 原样 / Clash / Sing-box / 通用，选择对应解析器）；`add_subscription` 改为接收完整 `Subscription`（保存别名、间隔、UA、请求头、预解析、转换类型等全部字段后再抓取）。
  - 通过代理更新订阅：`update_subscription_via_proxy` / `update_all_subscriptions_via_proxy` 经当前活动节点拉取订阅（未连接时菜单项禁用并提示），成功后刷新节点并写日志。
  - 多线程下载测速：`test_speed`（参数设置 → 测速设置 `测速文件地址`，支持 http/https，`多线程测试时的并发数量` 1-16 默认 4，单次最长 10 秒）经节点多线程下载测速，结果（MB/s、字节数、耗时、错误）写入快照 `speed`，节点表「速度(MB/s)」列显示并带悬浮详情（`probe.rs` 解析测速地址并计算速率）。
  - UDP 延迟测试：`test_udp`（`UDP 测试地址` 如 `dns:8.8.8.8` 或 `dns:1.1.1.1:53`）经节点发送 DNS 查询测 RTT，结果写入延迟列（`probe.rs` 构造/校验 DNS 报文）。
  - 策略组测试：`test_policy_group("latency" | "speed")` 对自动选择 / 负载均衡策略组内的节点批量测延迟或测速（参数设置 → 测速设置，需先启用策略并保存）。
  - 内部分享链接：`export_inner_links` 把所选节点导出为 v2rayN 内部格式链接（`inner_share.rs`）到剪贴板。
  - 备份与还原：`export_backup`（生成 zip 写入应用数据目录 `backups/`，含 `manifest.json` + `store.json`）、`list_backups`、`import_backup`（校验 zip 与版本后按 `merge` / `replace` 模式恢复，返回 `RestoreStats`），对应「设置 → 备份和还原」对话框（`statsDialogs.tsx` 的 `BackupDialog`，可导出、列出已有备份并选择恢复）。
  - 连接列表：`list_connections` / `close_connection` / `close_all_connections`，`connections.rs` 的 `ConnectionRegistry` 记录混合入站每个连接的来源、目标、节点、协议、开始时间、时长与上下行字节，菜单「设置 → 连接列表」对话框实时刷新（`snapshotKey` 含 `connections`）。
  - 流量历史：`traffic.rs` 按天记录 proxy / direct 上下行（`traffic_history` 进快照），菜单「设置 → 流量历史」以柱状图展示最近若干天流量（`TrafficHistoryDialog`）。
- **路由规则表格 / 端口与正则匹配 / DNS 分流 / 规则集自动更新**（v0.17.0，合并自 `feat/routing-dns`）：
  - 规则匹配扩展：新增 `regexp:<正则>`、端口匹配（`port=80`、`port=80/443/1000-2000`）、网络匹配（`network=tcp/udp/tcp/udp`）、规则启用开关（`enabled=false`/`disabled`），出站动作新增 `node:<节点名或ID>`（指定节点出站）与 `chain:<名称>`（链式出站，同名节点沿用其前置链式代理，否则用全局 `chain_proxy`）；原有 `domain:`/`full:`/`keyword:`/`geosite:`/`geoip:`/`ip:`/CIDR、`direct`/`proxy`/`block`/`group:` 与 geo 预设、自定义规则集共存，仍按行顺序首个命中生效。文本语法：`pattern,action[,port=…][,network=…][,enabled=false]`。
  - 路由设置页改为三页签：**规则表格**（默认；增删改、上移/下移、启用/停用、匹配类型下拉、端口/网络/出站编辑、保留 `#` 注释；导入支持规则文本与 v2rayN JSON（`field`/`domain`/`ip`/`port`/`network`/`outboundTag`，替换或追加）；导出规则文本或 v2rayN JSON）、规则文本、规则列表。新增命令 `routing_rules_to_specs`、`specs_to_routing_rules`、`import_routing_rules_text`、`export_routing_rules_text`，`preview_routing_rules` 返回 `port`/`network`/`enabled`/`text`。
  - DNS 分流：核心 `v2rayn_core::dns` 新增 `DnsResolver`（多服务器 `[名称@]udp://ip:port` / `doh:https://…` / `system`、按 `domain:`/`full:`/`keyword:` 分流的 `DnsRule`、hosts（`example.com=1.2.3.4` / `1.2.3.4 example.com`）、TTL 缓存与大小上限、失败回退）；应用设置新增 `dns_enabled`、`dns_servers`、`dns_rules`、`dns_hosts`、`dns_cache_enabled`、`dns_cache_min_ttl`、`dns_cache_max_ttl`、`dns_cache_size`、`dns_domain_strategy`（`AsIs` / `IPIfNonMatch` / `IPOnDemand`）；解析器接入节点域名解析、直连、路由域名解析策略、测速/Tcping/自动选择；新增命令 `test_dns`；前端 DNS 设置对话框重写（`DnsSettingsFields`：服务器列表、分流规则、hosts、缓存与「测试解析」），参数设置新增「DNS 设置」页签。
  - 规则集自动更新：设置 `ruleset_auto_update_hours`（默认 24，0 关闭）复用后台 20 秒 tick 按间隔更新规则集，自定义 URL 优先、失败保留旧缓存并记日志；`Store.ruleset_last_update` 记录上次成功更新时间，`RulesetBadge` 显示上次更新时间与自动间隔。
- **系统集成**（v0.17.0，合并自 `feat/platform-integration`）：
  - Linux 系统代理：`src-tauri/src/platform.rs` 自动识别 GNOME 系（`gsettings`：`org.gnome.system.proxy` mode/http/https/socks/ignore-hosts）或 KDE（`kwriteconfig6/5` 写 `kioslaverc [Proxy Settings]` ProxyType/httpProxy/httpsProxy/socksProxy/NoProxyFor），连接时写入、断开/退出恢复；无桌面环境（`XDG_CURRENT_DESKTOP` 等不可用）时跳过并提示（`Snapshot.sys_proxy_error` + 状态栏 toast）。
  - PAC 模式：`build_pac` 生成 `FindProxyForURL`（本地/私网直连，其余 `PROXY 127.0.0.1:<http_port>; SOCKS5 127.0.0.1:<socks>; …; DIRECT`），本地 HTTP 服务监听 `127.0.0.1:(listen_port+3)/pac`；Windows 写注册表 `AutoConfigURL` 并关闭 `ProxyEnable`，Linux GNOME `mode auto`+`autoconfig-url`、KDE `ProxyType=2`+`Proxy Config Script`，与手动代理互斥切换；状态栏系统代理下拉在 Windows 与 Linux 均提供「Pac 模式」。
  - 全局热键（`tauri-plugin-global-shortcut`）：设置 → 热键设置页签可配 4 个热键——显示/隐藏主窗口（默认 `CommandOrControl+Shift+V`）、切换活动节点、切换路由模式、开关系统代理（其余留空禁用）；保存设置后立即重新注册；设置菜单「全局热键设置」直达该页签。
  - 单例运行（`tauri-plugin-single-instance`，二次启动聚焦主窗口）与静默自启（`silent_start` 或 `--silent` 参数：Linux 写 `~/.config/autostart/v2rayn-rs.desktop`，Windows 写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 带 `--silent`）。
  - 托盘菜单：显示主窗口、连接/断开、切换节点子菜单、路由模式子菜单、系统代理开关、以管理员身份重启、退出，每 2 秒刷新；设置菜单「以管理员身份重启」对桌面端可用（Windows `ShellExecuteW("runas")` 先释放单例锁，Linux `pkexec`，重启前断开连接并恢复系统代理）。
  - 应用内更新：`check_update` 返回 `download_url`/`download_name`/`download_size`；`download_update` 流式下载到 `<数据目录>/updates/<name>`（`.part` 临时文件 + 长度校验）并通过 `update-progress` 事件推送进度；`install_update` Windows 运行 NSIS `/S` 或 `msiexec /qb`、Linux 原子替换 `$APPIMAGE`；检查更新对话框新增进度条与「下载并安装」「打开发布页」按钮。
  - 系统通知统一（后端为主）：`tauri-plugin-notification` 经 `platform::notify_state` 在连接成功/断开、订阅更新（手动/全部/自动定时/代理更新）、更新下载失败/安装失败/已就绪时发送通知；前端 `src/notify.ts` 的 `notifySystem` 改为调用后端命令 `notify_user`（延迟测试完成、发现新版本），仅在后端命令不可用时回退 Web Notification；前端 toast 全部保留；开关统一为设置项 `notifications_enabled`（参数设置 → v2rayN 设置 与主题面板「系统通知」共用同一开关）。
- **日志落盘**（v0.13.0）：参数设置 → 基础设置「启用日志存到文件」按天写入应用数据目录 `logs/YYYY-MM-DD.log`（`YYYY-MM-DD HH:MM:SS.mmm - LEVEL message`），界面仍保留最近 400 条。
- **混合入站**：`listen_port`（默认 10808）与可选第二个本地监听 `http_port`（默认 10809）均为 SOCKS5 + HTTP 混合端口（按首字节 0x05 自动区分 SOCKS5 与 HTTP），分别记为 `mixed://…`；Windows 系统代理按 `sys_proxy_mode`（set / clear / nothing / pac）写入或清除。
- **节点延迟测试**：经节点建立隧道并请求可配置的 HTTP 测速地址，记录毫秒耗时；支持单节点测速与「全部测速」，并发 6，超时 1-60 秒可配；XHTTP/gRPC/SS/ECH 节点同样可测。v0.14.0 起真连接延迟按 v2rayN 语义测量：同一 keep-alive 隧道连续发 2 次 GET 取较小 TTFB（支持 204/304/1xx/Content-Length/chunked/Connection: close 回退）；Tcping 的 DNS 解析不计入耗时；核心 TLS 客户端改为缓存 ring provider 并优先 X25519 key share（避免 Cloudflare 回 HelloRetryRequest 多 1 个 RTT）。
- **连接开关**：启动本地 SOCKS5 入站（默认 `127.0.0.1:10808`，可选 RFC 1929 用户名/密码认证）与 HTTP 代理入站（默认 `127.0.0.1:10809`，支持 CONNECT 隧道与普通 HTTP 转发，端口填 0 关闭），经 VLESS/Trojan over WebSocket + TLS 转发；状态栏实时显示端口与监听状态。
- **订阅分组 / 剪贴板导入**：订阅分组为独立实体（`Subscription`：别名、地址、启用、自动更新间隔、别名正则过滤、User Agent、预解析、HTTP 请求头、备注备忘、转换类型），节点以 `source` 指向订阅分组 id；`add_subscription` 先保存再抓取、`edit_subscription`、`update_subscription`（重新拉取并保留仍存在节点的选中状态与测速结果）、`update_all_subscriptions`、`remove_subscription`（连同其下节点一并删除）、`move_node_to_sub`、`import_clipboard`（Linux xclip/xsel/wl-paste、Windows PowerShell Get-Clipboard、macOS pbpaste）、`remove_nodes`；旧版 `store.json` 启动时自动迁移（按原 source URL / clipboard 生成订阅分组并重写节点 source）。节点操作命令：`update_node`、`clone_node`、`move_node`（top/up/down/bottom）、`remove_duplicate_nodes`、`remove_insecure_nodes`、`remove_invalid_nodes`、`sort_nodes_by_delay`、`test_tcping`、`export_node_config` / `export_node_config_to_file`、`export_links_base64`、`qr_svg`；应用命令：`check_update`（GitHub Releases 最新版比对）、`open_data_dir`、`open_url`、`set_sys_proxy_mode`、`exit_app`。
- **出站链式 / DoH / 优选 IP**（设置页）：
  - 前置链式代理：`socks5://[user:pass@]host:port`、`http://`（HTTP CONNECT）、`https://`（HTTPS CONNECT）。连接节点服务器时经该代理转发（应用内启动 127.0.0.1 临时中继，保持节点原始 TLS SNI 与 Host/authority 不变）。
  - 回退链：每个连接依次尝试 节点出站 → Trojan 回落（`trojan://密码@host:port`，原始 Trojan 服务器）→ ProxyIP 回退（`host[:port]` 候选列表，直连目标失败时改连候选，可用 DoH 解析候选域名；对应核心 `TrojanFallbackOutbound` / `ProxyIpOutbound`）。
  - DoH 解析：自定义 DoH 服务器（留空用核心默认 223.5.5.5 / 1.1.1.1 / alidns）；「用 DoH 解析节点域名」在连接/测速前解析节点服务器域名并直连解析出的 IP（保持 SNI/Host，失败回退系统 DNS）；设置页可一键测试 DoH 解析。
  - 优选 IP 列表：按 Worker 格式 `IP:port#备注` 解析（核心 `parse_preferred_ip_list`），备注可带 `$socks5://user:pass@host:port`（也支持 `http://` / `https://`）链式代理；设置页实时预览解析结果，节点详情里可为节点选择优选 IP——连接时以优选 IP:port 作为节点服务器地址、保持节点原 SNI/Host，若条目带链式则经该链式代理连接（优先于全局前置代理）。
- **路由规则（分流）**：`路由` 页 / 状态栏路由模式下拉提供三种模式：**绕过大陆**（白名单：未命中走代理；默认规则 = 局域网/回环直连 + `geoip:private`/`geoip:cn`/`geosite:private`/`geosite:cn` 直连 + 静态国内域名回退）、**黑名单**（未命中走直连；预设 = `geosite:gfw` 走代理、`geosite:category-ads-all` 阻止、`geoip:private` 直连）、**全局**（全部走代理，不应用规则）。每个连接（SOCKS5 / HTTP 入站、TUN 与延迟测试）先按目标地址匹配，自上而下第一条命中生效；支持 `domain:`（后缀，含子域）/ `full:`（完全匹配）/ `keyword:`（包含）/ `ip:` 与裸 IP / CIDR（IPv4 与 IPv6）/ **`geoip:<code>`**（按目标 IP 查 GeoIP 数据库）/ **`geosite:<code>`**（按目标域名查 GeoSite 数据库）→ `direct`（直连）/ `proxy`（代理）/ `block`（阻止）；`#` 注释、行号报错、校验预览，内置「绕过大陆规则」「黑名单规则」「广告拦截」「国内域名直连」预设。状态栏切换模式时若规则为空或仍是另一模式的预设会自动换成对应预设；连接中切换会自动重连生效。新安装默认「绕过大陆」模式。应用层 `RoutingOutbound`（`new_with_default` + `with_geo`）包装出站链实现（TUN 共用同一出站链），规则与模式存于设置（`routing_mode` / `routing_enabled` / `routing_rules`）。
- **GeoIP / GeoSite 规则集**：使用核心 `geodata`（`GeoIpDatabase` / `GeoSiteDatabase`）与 `v2rayn_core::ruleset` 的默认下载源，缓存到应用数据目录 `rulesets/geoip.dat`、`rulesets/geosite.dat`（Loyalsoldier/v2ray-rules-dat，约 16.1 MB / 12.2 MB，不入仓库）。应用层按当前规则实际引用的代码**选择性解析**（`src-tauri/src/geo.rs`：只把 `geoip:`/`geosite:` 用到的代码构建成内存中的 IP 前缀树/域名集合，其余条目仅扫描代码名，用于状态统计），避免把全部 261/1577 个代码常驻内存；规则引用的代码集合变化时自动重新加载。规则集下载由应用层 `ureq` 完成（超时/大小上限沿用 `RulesetCache` 配置，校验即选择性解析，成功后原子写缓存），首次连接/测速时若规则包含 `geoip:`/`geosite:` 且缓存不存在会自动下载（缓存优先，离线回退缓存）；设置页与路由页显示缓存大小、代码数量与 `cn`/`gfw`/`category-ads-all` 可用性，提供「更新规则集」按钮（`update_rulesets`，下载优先、失败回退缓存并把 `warning` 显示在 UI 与日志）；加载失败时 geo 规则不命中但不影响连接（绕过大陆预设中的静态国内域名列表仍生效）。
- **TUN 模式（Windows / Linux / Android，设置页开关）**：共享用户态 TCP/IP 协议栈（`netstack-smoltcp` / smoltcp，any-IP 透明代理，`src-tauri/src/tun/mod.rs`）：所有 IPv4 TCP 连接按原始目标地址经节点出站链转发，UDP 53（DNS）经节点 `dns_query` 转发，其它 UDP 与 IPv6 不经过 TUN；TUN 启动失败时连接仍会建立（仅本地入站），失败原因显示在日志与横幅。
  - **Windows（Wintun）**：连接时创建/复用 Wintun 虚拟网卡（`198.18.0.1/24`，DNS `198.18.0.2`，MTU 1500），自动添加默认路由（metric 1），并把节点服务器 / 链式代理地址用 /32 主机路由排除在隧道外；断开 / 退出时删除路由并禁用虚拟网卡。需要以管理员身份运行且程序目录带 `wintun.dll`（CI 自动从 wintun.net 下载并随安装包分发；也可用环境变量 `V2RAYN_WINTUN_DLL` 指定）。
  - **Android（VpnService）**：`gen/android` 内置 `V2rayVpnService`（`BIND_VPN_SERVICE` + `foregroundServiceType=specialUse` 前台服务通知）、`VpnPlugin`（Tauri Android 插件：`VpnService.prepare` 请求授权 → 启动服务）与 `VpnBridge.nativeStartTun(fd)`（JNI 把 `Builder.establish()` 的 tun fd 交给 Rust）；隧道为 `198.18.0.1/30`、DNS `198.18.0.2`、路由 `0.0.0.0/0`，`addDisallowedApplication(packageName)` 把应用自身排除在 VPN 外（出站不回环）；断开连接时停止 VPN 服务并关闭 fd。首次连接会弹出系统 VPN 授权对话框。CI 构建后会校验 APK manifest 声明了 `V2rayVpnService` / `android.net.VpnService` / `BIND_VPN_SERVICE` / `FOREGROUND_SERVICE_SPECIAL_USE`，并校验 `.so` 中存在 `Java_com_v2rayn_rs_VpnBridge_nativeStartTun` 符号。
  - **Linux（`/dev/net/tun` + `ip`）**：连接时创建 `v2tun0`（`198.18.0.1/30`、MTU 1500），`/etc/resolv.conf` 为普通文件时改为 `nameserver 198.18.0.2`，用 `ip route add <ip>/32 via <原网关> dev <原网卡>` 把节点服务器 / 链式代理地址排除在隧道外，然后 `ip route replace default dev v2tun0` 把默认路由指向 TUN；断开 / 退出（`TunStack::stop` / Drop）时恢复默认路由与 `/etc/resolv.conf`、删除排除路由与 `v2tun0`。需要以 root 运行（或 `CAP_NET_ADMIN`）；`/etc/resolv.conf` 非普通文件（如指向 systemd-resolved 的符号链接）时不会自动改 DNS，需手动指向 `198.18.0.2`。
  - **Linux 集成测试**：`tests/tun_linux.rs`（以 root 运行）覆盖真实 TUN 设备端到端：主机 TCP 客户端 → TUN → 协议栈 → VLESS/TLS/WS 出站 → mock Worker → 回显、UDP DNS 往返，以及 `start_linux_tun` 接管默认路由 → 流量经 TUN → `stop()` 恢复默认路由与 `/etc/resolv.conf`。
  - **iOS**：未接入（未签名 IPA 无法启用 NetworkExtension），接入点与阻塞原因见 `ios-tunnel/README.md`（含 `PacketTunnelProvider.swift` 参考实现）。
- **桌面增强**：系统托盘（显示主窗口 / 连接·断开 / 退出，左键点击显示窗口）、关闭窗口最小化到托盘、开机自启（tauri-plugin-autostart）。
- **Windows 系统代理**（默认开启，对应 v2rayN「自动配置系统代理」）：连接时写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`（`ProxyEnable=1`、`ProxyServer=http=127.0.0.1:HTTP端口;https=...;socks=127.0.0.1:SOCKS端口`、`ProxyOverride=<local>`）并通知 WinINET 刷新；断开连接或退出程序时自动关闭。其他平台不做系统代理自动配置（Linux / Android 用 TUN 全局接管，或手动把应用代理指向本机入站端口）。

## 目录

- `src/` — React + TS 前端（Vite）：`App.tsx`（顶部菜单栏、主题面板、布局、对话框调度、自动连接）、`ProfilesView.tsx`（分组 chips、工具栏、DataGrid、列筛选、右键菜单与快捷键）、`MsgView.tsx`（信息面板）、`StatusBar.tsx`（状态栏）、`dialogs.tsx`（添加/编辑服务器、订阅分组设置与编辑、二维码、检查更新、确认/提示、DNS 设置）、`settingDialogs.tsx`（参数设置、路由设置）、`statsDialogs.tsx`（备份和还原、连接列表、流量历史）、`notify.ts`（系统通知，经后端 `notify_user`）、`i18n.ts`（简体中文 / English 与 `useT`）、`fontSize.ts`（13 档字号与迁移）、`theme.ts`（主题与主色预设）、`notify.ts`（系统通知）、`presets.ts`（路由预设）、`ui.tsx`（Icon/Switch/Combo/PopupMenu/Dialog）、`icons.ts`（Semi.Avalonia FillIcons 与 v2rayN building_* 图标路径，来源已在文件头注明）、`api.ts`、`styles.css`（Semi.Avalonia 浅色/深色变量）
- `src-tauri/` — Rust 后端与 Tauri 配置（`src/lib.rs` 命令与状态、`src/traffic.rs` 流量统计与计数出站及按天历史、`src/http_inbound.rs` 混合入站与连接跟踪、`src/connections.rs` 连接注册表、`src/backup.rs` 备份 zip 读写与恢复、`src/inner_share.rs` 内部分享链接、`src/probe.rs` 测速地址与 DNS/UDP 探测、`src/platform.rs` 系统代理/PAC/热键/托盘/通知/提权重启/更新安装、`src/routing.rs` 路由规则解析与 `RoutingOutbound`、`src/tun/` TUN 协议栈与平台设备（`mod.rs` 通用协议栈、`win.rs` Wintun、`linux.rs` 本地验证用 TUN）、`tests/http_inbound.rs` 与 `tests/tun_linux.rs` 集成测试），命令：`get_snapshot` / `import_links` / `import_clipboard` / `add_subscription` / `edit_subscription` / `update_subscription` / `update_all_subscriptions` / `remove_subscription` / `import_clipboard` / `remove_nodes` / `remove_node` / `update_node` / `clone_node` / `move_node` / `move_node_to_sub` / `remove_duplicate_nodes` / `remove_insecure_nodes` / `remove_invalid_nodes` / `sort_nodes_by_delay` / `select_node` / `connect` / `disconnect` / `update_settings` / `set_sys_proxy_mode` / `test_nodes` / `test_tcping` / `clear_latency` / `get_autostart` / `set_autostart` / `clear_logs` / `parse_preferred_ips` / `set_node_preferred_ip` / `test_doh` / `update_rulesets` / `preview_routing_rules` / `export_node_config` / `export_node_config_to_file` / `export_links_base64` / `qr_svg` / `scan_qr_image` / `check_update` / `open_data_dir` / `open_url` / `exit_app` / `test_udp` / `test_speed` / `test_policy_group` / `update_subscription_via_proxy` / `update_all_subscriptions_via_proxy` / `export_inner_links` / `export_backup` / `list_backups` / `import_backup` / `list_connections` / `close_connection` / `close_all_connections` / `test_dns` / `routing_rules_to_specs` / `specs_to_routing_rules` / `import_routing_rules_text` / `export_routing_rules_text` / `download_update` / `install_update` / `restart_as_admin` / `notify_user`
- `tun-probe/` — 在非 Windows 主机上对 `src-tauri/src/tun/win.rs` 做 `cargo check --target x86_64-pc-windows-msvc` 的类型检查用探针工程（stub core）
- `ios-tunnel/` — iOS NetworkExtension（NEPacketTunnelProvider）参考实现与接入说明（未接入未签名流水线）
- `src-tauri/gen/android/app/src/main/java/com/v2rayn/rs/` — `MainActivity.kt`、`V2rayVpnService.kt`、`VpnPlugin.kt`、`VpnBridge.kt`
- `src-tauri/gen/android/` — 已生成的 Android 工程（Tauri CLI 2.13.1 模板），CI 直接构建
- `.github/workflows/build.yml` — 四端 CI（Windows / Linux / Android / iOS，位于仓库根）；Linux 产出 `.deb`、`.rpm`、`.AppImage`。

## 尚未在 UI 暴露 / 未实现的能力

- v2rayN 8.x 界面中**保留位置但禁用**（带 title/说明）的项：添加 [VMess]/[Hysteria2]/[WireGuard]/[MASQUE]/[SOCKS]/[HTTP]/[TUIC]/[Anytls]/[NaiveProxy]（核心未实现）、添加策略组 / 添加链式代理 / 添加自定义出站 / 一键生成策略组、订阅更新工作流、完整配置模板设置、解除 Win10 UWP 应用回环代理限制、区域预置、扫描屏幕二维码（仅 Windows 菜单项）；流量探测、局域网监听、认证用户名/密码当前仅展示（未生效）；「开启 UDP」当前始终开启；策略组/负载均衡为应用层轮询实现，无健康检查与按延迟加权；内部分享链接仅支持导出、暂不支持导入；测速结果仅保存在内存快照中（重启后清空）；独立策略组 profile 与 TUN 连接入列未实现；Fake-IP 未实现（TUN 仍透传 UDP 53）；Linux 系统代理依赖 GNOME/KDE 桌面工具，无桌面环境时跳过并提示。
- iOS TUN（NetworkExtension）尚未接入：未签名 IPA 无法加载 App Extension，需要 Apple 开发者签名 entitlements + 单独的 `NEPacketTunnelProvider` 扩展 target + App Group 共享配置；接入点与参考实现见 `ios-tunnel/`。当前 iOS 端可使用本地 SOCKS5 / HTTP 入站代理。
- Windows / Linux / Android 的 TUN 仅接管 IPv4 TCP 与 UDP 53（其它 UDP 与 IPv6 不经过 TUN）；Android VpnService 路径未在真机/模拟器上运行验证（本机无 Android 环境），已通过编译、manifest 声明与 JNI 符号校验；Windows TUN 未在真实 Windows 运行验证；Linux TUN 已在本机以 root 用真实 `/dev/net/tun` + 默认路由接管验证（见 `tests/tun_linux.rs`）。
- 出站链式的「前置代理」作用于连接节点服务器；核心 `ProxyOutbound` 不接受自定义拨号器，因此应用层用本地 TCP 中继（127.0.0.1 临时端口）+ 保持 SNI/Host 的方式实现；`turn://` / `sstp://` 链式不在支持范围（用户已确认不做）。

## 本地开发

```bash
cd app
pnpm install
pnpm tauri dev      # 需要 Tauri 系统依赖
pnpm build          # 仅前端类型检查 + 打包
cd src-tauri && cargo test        # 后端单元测试 + HTTP 入站集成测试（经 mock Worker 端到端；tun_linux 需 root）
sudo target/debug/deps/tun_linux-* --nocapture   # 真实 TUN 设备端到端（先 cargo test --no-run）
cd tun-probe && cargo check --target x86_64-pc-windows-msvc   # Windows Wintun 模块类型检查
```

## CI 产物

推送 `main` / `app`、打 tag `v*` 或手动触发都会运行 `.github/workflows/build.yml`：

| 平台 | Runner | 产物 |
| --- | --- | --- |
| Windows x64 | windows-latest | NSIS `*-setup.exe` + `*.msi` |
| Linux x64 | ubuntu-22.04 | `.deb`、`.rpm`、`.AppImage` |
| Android arm64（可选） | ubuntu-latest | 可安装 APK（debug keystore 签名） |
| iOS arm64（可选） | macos-15-intel | 未签名 IPA（需自行签名后侧载） |

默认只构建 Windows + Linux；Android / iOS job 仅在手动触发 `workflow_dispatch` 且勾选 `build_mobile` 时运行（代码保持三端兼容）。tag `v*` 时自动创建 GitHub Release 并上传产物。
