import { useSyncExternalStore } from "react";

export type Lang = "zh-Hans" | "en";

export const LANGUAGES: { value: Lang; label: string }[] = [
  { value: "zh-Hans", label: "简体中文" },
  { value: "en", label: "English" },
];

const LANG_KEY = "v2rayn.lang";

function normalizeLang(raw: string | null): Lang {
  if (raw === "en" || raw === "en-US" || raw === "en-GB") return "en";
  return "zh-Hans";
}

function loadLang(): Lang {
  try {
    return normalizeLang(localStorage.getItem(LANG_KEY));
  } catch {
    return "zh-Hans";
  }
}

let current: Lang = loadLang();
const listeners = new Set<() => void>();

if (typeof document !== "undefined") {
  document.documentElement.lang = current;
}

export function getLang(): Lang {
  return current;
}

export function setLang(lang: Lang): void {
  const next = normalizeLang(lang);
  if (next === current) return;
  current = next;
  try {
    localStorage.setItem(LANG_KEY, next);
  } catch {
    /* ignore */
  }
  if (typeof document !== "undefined") {
    document.documentElement.lang = next;
  }
  listeners.forEach((cb) => cb());
}

function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

export function t(zh: string, vars?: Record<string, string | number>): string {
  let s = current === "en" ? EN[zh] ?? zh : zh;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      s = s.split(`{${k}}`).join(String(v));
    }
  }
  return s;
}

export function useT(): { lang: Lang; setLang: (l: Lang) => void; t: typeof t } {
  const lang = useSyncExternalStore(subscribe, getLang, getLang);
  return { lang, setLang, t };
}

const EN: Record<string, string> = {
  // ---------- common ----------
  "确定": "OK",
  "取消": "Cancel",
  "关闭": "Close",
  "是": "Yes",
  "否": "No",
  "添加": "Add",
  "编辑": "Edit",
  "删除": "Delete",
  "分享": "Share",
  "清除": "Clear",
  "重置": "Reset",
  "复制": "Copy",
  "复制所有": "Copy all",
  "全选": "Select all",
  "清除所有": "Clear all",
  "筛选": "Filter",
  "(空)": "(empty)",
  "无": "None",
  "已启用": "Enabled",
  "当前版本不支持": "Not supported in this version",
  "当前版本暂不支持": "Not supported in this version",
  "操作": "Actions",
  "复制到剪贴板失败": "Copy to clipboard failed",
  "已复制到剪贴板": "Copied to clipboard",
  "复制失败": "Copy failed",

  // ---------- App / menus ----------
  "配置项": "Profiles",
  "订阅分组": "Subscription group",
  "分组": "Group",
  "设置": "Setting",
  "帮助": "Help",
  "重启服务": "Restart service",
  "推广": "Promotion",
  "退出": "Exit",
  "信息": "Logs",
  "正在加载…": "Loading…",
  "无法连接后端: {err}": "Cannot connect to backend: {err}",
  "已识别二维码：{msg}": "QR code scanned: {msg}",
  "从剪贴板导入分享链接": "Import share links from clipboard",
  "扫描屏幕上的二维码": "Scan QR code on screen",
  "当前版本不支持二维码扫描": "QR code screen scanning is not supported in this version",
  "扫描图片中的二维码": "Scan QR code from image",
  "添加自定义配置": "Add custom profile",
  "添加策略组": "Add policy group",
  "当前版本不支持策略组": "Policy groups are not supported in this version",
  "添加链式代理": "Add chain proxy",
  "请在 参数设置 → 高级设置 中配置前置链式代理": "Configure the front chain proxy in Options → Advanced",
  "添加自定义出站": "Add custom outbound",
  "当前核心不支持 VMess": "VMess is not supported by the current core",
  "添加 [VMess]": "Add [VMess]",
  "添加 [VLESS]": "Add [VLESS]",
  "添加 [Shadowsocks]": "Add [Shadowsocks]",
  "添加 [Trojan]": "Add [Trojan]",
  "添加 [Hysteria2]": "Add [Hysteria2]",
  "添加 [WireGuard]": "Add [WireGuard]",
  "添加 [MASQUE]": "Add [MASQUE]",
  "添加 [SOCKS]": "Add [SOCKS]",
  "添加 [HTTP]": "Add [HTTP]",
  "添加 [TUIC]": "Add [TUIC]",
  "添加 [Anytls]": "Add [AnyTLS]",
  "添加 [NaïveProxy]": "Add [NaïveProxy]",
  "当前核心不支持 Hysteria2": "Hysteria2 is not supported by the current core",
  "当前核心不支持 WireGuard": "WireGuard is not supported by the current core",
  "当前核心不支持 MASQUE": "MASQUE is not supported by the current core",
  "当前核心不支持 SOCKS 出站节点": "SOCKS outbound is not supported by the current core",
  "当前核心不支持 HTTP 出站节点": "HTTP outbound is not supported by the current core",
  "当前核心不支持 TUIC": "TUIC is not supported by the current core",
  "当前核心不支持 AnyTLS": "AnyTLS is not supported by the current core",
  "当前核心不支持 NaïveProxy": "NaïveProxy is not supported by the current core",
  "订阅分组设置": "Subscription group settings",
  "更新全部订阅 (不通过代理)": "Update all subscriptions (direct)",
  "更新全部订阅 (通过代理)": "Update all subscriptions (via proxy)",
  "当前版本订阅更新始终直连": "Subscription updates always go direct in this version",
  "更新当前订阅 (不通过代理)": "Update current subscription (direct)",
  "更新当前订阅 (通过代理)": "Update current subscription (via proxy)",
  "当前订阅已更新": "Current subscription updated",
  "订阅更新工作流": "Subscription update workflow",
  "参数设置": "Options",
  "字体大小": "Font size",
  "路由设置": "Routing settings",
  "DNS 设置": "DNS settings",
  "完整配置模板设置": "Full config template settings",
  "全局热键设置": "Global hotkey settings",
  "以管理员身份重启": "Restart as administrator",
  "解除 Win10 UWP 应用回环代理限制": "Remove Win10 UWP loopback proxy restriction",
  "清除所有服务统计数据": "Clear all statistics",
  "已清除所有服务统计数据": "All statistics cleared",
  "区域预置设置": "Regional presets",
  "默认区域": "Default region",
  "俄罗斯": "Russia",
  "伊朗": "Iran",
  "备份和还原": "Backup and restore",
  "当前版本暂未实现备份和还原。\n配置文件位于应用数据目录的 store.json，可通过「设置 → 打开存储所在的位置」查看。":
    "Backup and restore is not implemented yet.\nConfiguration lives in store.json in the app data directory; open it via Setting → Open storage location.",
  "打开存储所在的位置": "Open storage location",
  "已打开存储目录：{path}": "Opened storage directory: {path}",
  "检查更新": "Check for updates",
  "已重启服务": "Service restarted",
  "服务已重启": "Service restarted",
  "退出提示": "Exit",
  "确定要退出 v2rayN 吗？": "Are you sure you want to exit v2rayN?",
  "主题设置": "Theme settings",
  "主题": "Theme",
  "跟随系统": "Follow system",
  "浅色": "Light",
  "深色": "Dark",
  "主色": "Accent color",
  "语言": "Language",
  "立即生效并自动保存": "Applies immediately and saves automatically",
  "系统通知": "System notifications",
  "连接成功": "Connected",
  "已连接到 {name}": "Connected to {name}",
  "连接已断开": "Disconnected",
  "连接已断开，请检查网络或节点": "Disconnected. Check your network or profile.",
  "延迟测试完成": "Latency test finished",
  "测试完成：{ok} 成功，{fail} 失败": "Test finished: {ok} succeeded, {fail} failed",
  "发现新版本 v{ver}": "New version v{ver} available",
  "当前已是最新版本 v{ver}": "You are on the latest version v{ver}",
  "删除订阅分组": "Delete subscription group",
  "确定删除订阅分组「{name}」及其下所有节点？": "Delete subscription group \"{name}\" and all its profiles?",
  "已删除订阅分组「{name}」": "Deleted subscription group \"{name}\"",
  "分享订阅": "Share subscription",

  // ---------- ProfilesView ----------
  "类型": "Type",
  "别名": "Remarks",
  "地址": "Address",
  "端口": "Port",
  "传输协议": "Network",
  "延迟 (ms)": "Delay",
  "速度 (MB/s)": "Speed",
  "IP 信息": "IP info",
  "今日上传": "Today ↑",
  "今日下载": "Today ↓",
  "总上传": "Total ↑",
  "总下载": "Total ↓",
  "所有": "All",
  "过滤器，按回车执行": "Filter, press Enter",
  "自动调整列宽": "Auto-fit column widths",
  "一键测试真连接延迟": "Test real ping for all visible (Ctrl+R)",
  "一键多线程 Tcping 测试延迟 (Ctrl+E)": "Test Tcping for all visible (Ctrl+E)",
  "列管理": "Manage columns",
  "列管理…": "Manage columns…",
  "显示列": "Visible columns",
  "拖拽调整顺序": "Drag to reorder",
  "重置列宽": "Reset column widths",
  "恢复默认列": "Reset columns",
  "拖动调整列宽": "Drag to resize column",
  "活动": "Active",
  "当前核心不支持": "Not supported by the current core",
  "设为活动": "Set as active",
  "克隆所选": "Clone selected",
  "移除所选 (多选)": "Remove selected (multi)",
  "移除重复": "Remove duplicates",
  "移除不安全的配置": "Remove insecure profiles",
  "按测试结果移除无效": "Remove invalid by test result",
  "测试延迟 Tcping (多选)": "Test Tcping latency (multi)",
  "测试真连接延迟 (多选)": "Test real ping latency (multi)",
  "测试速度 (多选)": "Test speed (multi)",
  "当前版本暂不支持测速": "Speed test is not supported in this version",
  "测试 UDP 延迟 (多选)": "Test UDP latency (multi)",
  "当前版本暂不支持 UDP 测试": "UDP test is not supported in this version",
  "按测试结果排序": "Sort by test result",
  "移至订阅分组": "Move to subscription group",
  "无分组": "No group",
  "移至上下": "Move up/down",
  "上移至顶": "Move to top",
  "上移": "Move up",
  "下移": "Move down",
  "下移至底": "Move to bottom",
  "导出": "Export",
  "导出所选完整配置": "Export full config of selected",
  "导出所选完整配置至剪贴板": "Copy full config of selected to clipboard",
  "导出分享链接至剪贴板 (多选)": "Copy share links to clipboard (multi)",
  "导出分享链接至剪贴板 (多选) Base64 编码": "Copy share links to clipboard (multi, Base64)",
  "导出 v2rayN 内部分享链接至剪贴板 (多选)": "Copy v2rayN internal share links to clipboard (multi)",
  "一键生成策略组": "Generate policy group",
  "全部配置项": "All profiles",
  "按地区分组": "Group by region",
  "已复制分享链接至剪贴板": "Share links copied to clipboard",
  "已导出完整配置到 {path}": "Exported full config to {path}",
  "已导出完整配置至剪贴板": "Full config copied to clipboard",
  "已移除 {count} 个节点": "Removed {count} profiles",
  "已按测试结果排序": "Sorted by test result",
  "已按测试结果移除无效节点": "Removed invalid profiles by test result",
  "暂无配置项，可通过「配置项」菜单从剪贴板导入分享链接或添加节点":
    "No profiles yet. Import share links from the clipboard or add a profile from the Profiles menu.",
  "没有匹配的配置项": "No matching profiles",
  "开始 Tcping 测试 {count} 个节点": "Starting Tcping test for {count} profiles",
  "无匹配的配置项": "No matching profiles",

  // ---------- MsgView ----------
  "已复制所有日志": "All logs copied",
  "过滤器 (支持正则)": "Filter (regex supported)",
  "自动刷新": "Auto refresh",
  "自动滚动到末尾": "Auto scroll to end",
  "全部": "All",
  "警告": "Warning",
  "错误": "Error",
  "级别": "Level",
  "暂无日志": "No logs",
  "{count} 行": "{count} lines",
  "清除日志": "Clear logs",
  "复制所有日志": "Copy all logs",

  // ---------- StatusBar ----------
  "本地:[mixed:{ports}]": "Local:[mixed:{ports}]",
  "局域网:none": "LAN:none",
  "启用 Tun": "Enable TUN",
  "当前平台不支持 TUN": "TUN is not supported on this platform",
  "清除系统代理": "Clear system proxy",
  "自动配置系统代理": "Set system proxy",
  "不改变系统代理": "Keep system proxy",
  "Pac 模式": "PAC mode",
  "系统代理": "System proxy",
  "系统代理（仅 Windows 自动配置）": "System proxy (auto-config on Windows only)",
  "路由": "Routing",
  "配置项无效，请检查或重新选择": "Invalid profile, please check or reselect",
  "测试中...": "Testing...",
  "当前延迟: {ms} ms，{server}": "Latency: {ms} ms, {server}",
  "测试失败: {err}": "Test failed: {err}",
  "今日上传 {up} / 下载 {down}": "Today up {up} / down {down}",

  // ---------- dialogs.tsx ----------
  "编辑服务器": "Edit server",
  "添加服务器": "Add server",
  "传输层安全 (TLS)": "Transport security (TLS)",
  "传输协议 (network)": "Transport (network)",
  "别名 (remarks)": "Remarks",
  "节点备注名称": "Profile name",
  "地址 (address)": "Address",
  "服务器地址或 IP": "Server address or IP",
  "端口 (port)": "Port",
  "用户 ID (id)": "User ID (id)",
  "流控 (flow)": "Flow",
  "留空（当前核心不支持 Vision 流控）": "Empty (Vision flow is not supported by the core)",
  "加密方式 (security)": "Encryption (security)",
  "密码 (password)": "Password",
  "密码": "Password",
  "加密方式 (encryption)": "Encryption (encryption)",
  "密码（核心要求为 UUID 格式）": "Password (core requires UUID format)",
  "当前核心支持 VLESS / Trojan / Shadowsocks": "Current core supports VLESS / Trojan / Shadowsocks",
  "请填写地址": "Please enter the address",
  "请填写用户 ID (id)": "Please enter the user ID",
  "请填写密码 (password)": "Please enter the password",
  "请填写密码": "Please enter the password",
  "端口需为 1-65535 之间的整数": "Port must be an integer between 1 and 65535",
  "节点已更新": "Profile updated",
  "留空则使用地址": "Empty uses address",
  "当前核心使用 rustls，忽略 uTLS 指纹": "Current core uses rustls and ignores uTLS fingerprints",
  "如 h2,http/1.1": "e.g. h2,http/1.1",
  "跳过证书验证 (allowInsecure)": "Skip certificate verification (allowInsecure)",
  "允许不安全的证书": "Allow insecure certificate",
  "请通过分享链接导入 ECH 配置": "Import ECH config via a share link",
  "伪装域名": "Camouflage domain",
  "路径 (path)": "Path",
  "XHTTP 模式": "XHTTP mode",
  "请填写订阅地址": "Please enter the subscription URL",
  "订阅分组已修改": "Subscription group updated",
  "订阅分组已添加": "Subscription group added",
  "订阅分组名称": "Subscription group name",
  "通用（自动识别）": "Generic (auto-detect)",
  "通用": "Generic",
  "不转换": "No conversion",
  "可选地址 (Url)": "URL (optional)",
  "订阅地址，如 https://example.com/sub": "Subscription URL, e.g. https://example.com/sub",
  "启用更新": "Enable update",
  "启用": "Enable",
  "自动更新间隔 (分钟)": "Auto update interval (minutes)",
  "分钟；到点自动更新（每 20 秒检查一次），0 表示不自动更新":
    "minutes; updates automatically when due (checked every 20s); 0 disables",
  "别名正则过滤": "Remarks regex filter",
  "仅保留别名匹配该正则的节点，留空不过滤": "Keep only profiles whose remarks match this regex; empty keeps all",
  "如 香港|HK": "e.g. HK|Hong Kong",
  "订阅转换目标类型": "Subscription conversion target",
  "User Agent (可选)": "User Agent (optional)",
  "预解析节点域名": "Pre-resolve node domains",
  "当前版本不支持预解析": "Pre-resolution is not supported in this version",
  "HTTP 请求头 (JSON)": "HTTP headers (JSON)",
  "可选，示例：{\"X-hwid\": \"my_device\"}": "Optional, e.g. {\"X-hwid\": \"my_device\"}",
  "当前版本不支持自定义请求头": "Custom headers are not supported in this version",
  "备注备忘": "Memo",
  "已删除订阅分组": "Subscription group deleted",
  "暂无订阅分组，点击「添加」新增": "No subscription groups yet. Click Add to create one.",
  "自动更新间隔": "Auto update interval",
  "正在生成二维码…": "Generating QR code…",
  "仅检查": "Check only",
  "检查并更新": "Check and update",
  "已在浏览器打开下载页面": "Opened the download page in your browser",
  "通过代理更新": "Update via proxy",
  "当前版本直接连接 GitHub": "This version connects to GitHub directly",
  "检查 Pre-Release": "Include pre-releases",
  "当前版本仅检查正式版本": "This version checks stable releases only",
  "正在检查更新…": "Checking for updates…",
  "当前版本：": "Current version:",
  "已是最新版本": "Up to date",
  "发布时间：{time}": "Published: {time}",
  "DNS 设置已保存": "DNS settings saved",
  "启用 DoH 解析": "Enable DoH resolution",
  "节点服务器地址由 DoH 解析，避免本地 DNS 污染":
    "Resolve node server addresses via DoH to avoid local DNS pollution",
  "使用 DoH 解析节点域名": "Resolve node domains via DoH",
  "DoH 服务器": "DoH servers",
  "每行一个 URL，留空使用核心默认（https://223.5.5.5/dns-query 等）":
    "One URL per line; empty uses core defaults (e.g. https://223.5.5.5/dns-query)",
  "测试 DoH": "Test DoH",
  "DoH 测试完成：{res}": "DoH test finished: {res}",
  "无结果": "no result",
  "未下载": "not downloaded",
  "更新中…": "Updating…",
  "更新规则集": "Update rulesets",
  "规则集警告": "Ruleset warning",

  // ---------- settingDialogs.tsx ----------
  "路由设置已保存": "Routing settings saved",
  "规则集已更新": "Rulesets updated",
  "规则解析错误：{err}": "Rule parse error: {err}",
  "已解析 {count} 条规则": "{count} rules parsed",
  "路由规则": "Routing rules",
  "规则列表 ({count})": "Rule list ({count})",
  "启用路由": "Enable routing",
  "启用后每个连接（本地混合入站、TUN 与延迟测试）先按规则匹配目标地址；未命中时按模式决定走代理或直连":
    "When enabled, every connection (local mixed inbound, TUN and latency tests) matches the target against these rules first; unmatched traffic follows the routing mode.",
  "域名解析策略": "Domain resolution strategy",
  "当前版本固定按目标地址匹配": "Fixed to target-address matching in this version",
  "路由模式": "Routing mode",
  "绕过大陆(Whitelist)": "Bypass mainland (Whitelist)",
  "黑名单(Blacklist)": "Blacklist",
  "全局(Global)": "Global",
  "规则": "Rules",
  "追加：绕过大陆规则": "Append: bypass mainland",
  "追加：黑名单规则": "Append: blacklist",
  "追加：广告拦截": "Append: ad blocking",
  "追加：国内域名直连": "Append: direct CN domains",
  "GeoIP / GeoSite 规则集": "GeoIP / GeoSite rulesets",
  "语法：domain:example.com,direct（后缀，含子域）、full:www.example.com,proxy（完全匹配）、keyword:ads,block（包含）、ip:1.2.3.4 或 CIDR、geoip:cn / geosite:gfw（规则集代码）；动作：direct（直连）/ proxy（活动节点）/ block（阻止）/ group:<订阅分组名>（按分组节点轮询路由）；# 开头为注释。":
    "Syntax: domain:example.com,direct (suffix, includes subdomains), full:www.example.com,proxy (exact match), keyword:ads,block (contains), ip:1.2.3.4 or CIDR, geoip:cn / geosite:gfw (ruleset codes). Actions: direct / proxy (active profile) / block / group:<subscription group> (round-robin within the group). Lines starting with # are comments.",
  "按分组路由示例：domain:example.com,group:香港节点（分组名或 id，轮询该订阅下的节点；分组不存在时回退到活动节点）。":
    "Group routing example: domain:example.com,group:HongKong (group name or id; round-robins the profiles in that subscription and falls back to the active profile when the group does not exist).",
  "自定义规则集地址（可选）": "Custom ruleset URLs (optional)",
  "GeoIP 下载地址（每行一个，优先于内置源；留空用默认）":
    "GeoIP download URLs (one per line, takes precedence over built-in sources; empty uses defaults)",
  "GeoSite 下载地址（每行一个，优先于内置源；留空用默认）":
    "GeoSite download URLs (one per line, takes precedence over built-in sources; empty uses defaults)",
  "规则集文件为 v2ray 格式的 geoip.dat / geosite.dat；修改地址后点击「更新规则集」按新地址重新下载并校验（下载成功后写入本地缓存）。":
    "Ruleset files use the v2ray geoip.dat / geosite.dat format. After changing the URLs, click Update rulesets to download and verify them again (valid downloads are cached locally).",
  "暂无规则": "No rules",
  "直连": "Direct",
  "代理": "Proxy",
  "阻止": "Block",
  "分组:{name}": "Group:{name}",
  "基础设置": "Basic",
  "v2rayN 设置": "v2rayN",
  "测速设置": "Speed test",
  "系统代理设置": "System proxy",
  "Tun 模式设置": "TUN mode",
  "Core 类型设置": "Core type",
  "高级设置": "Advanced",
  "本地混合监听端口需为 1-65535 之间的整数": "Local mixed listen port must be an integer between 1 and 65535",
  "第二个本地监听端口需为 1-65535 之间的整数": "Second local listen port must be an integer between 1 and 65535",
  "第二个本地监听端口不能与本地混合监听端口相同": "The second local listen port must differ from the mixed listen port",
  "开机启动设置失败: {err}": "Failed to set autostart: {err}",
  "设置已保存": "Settings saved",
  "本地混合监听端口": "Local mixed listen port",
  "Pac 端口 = +3；Xray API 端口 = +4；mihomo API 端口 = +5；（SOCKS5 与 HTTP 共用混合端口）":
    "PAC port = +3; Xray API port = +4; mihomo API port = +5; (SOCKS5 and HTTP share the mixed port)",
  "开启第二个本地监听端口": "Enable second local listen port",
  "开启（默认 10809）": "Enable (default 10809)",
  "开启 UDP": "Enable UDP",
  "开启（混合入站支持 SOCKS5 UDP）": "Enabled (mixed inbound supports SOCKS5 UDP)",
  "开启流量探测": "Enable traffic sniffing",
  "当前版本不支持流量探测": "Traffic sniffing is not supported in this version",
  "允许来自局域网的连接": "Allow LAN connections",
  "当前版本仅监听 127.0.0.1": "This version only listens on 127.0.0.1",
  "认证用户名": "Auth username",
  "留空表示无认证": "Empty means no authentication",
  "认证密码": "Auth password",
  "启用日志存到文件": "Save logs to file",
  "按天写入应用数据目录 logs/YYYY-MM-DD.log；界面仍保留最近 400 条":
    "Writes logs/YYYY-MM-DD.log in the app data directory daily; the UI still keeps the latest 400 entries",
  "日志写入 logs 目录": "Write logs to the logs directory",
  "日志等级": "Log level",
  "默认 TLS 指纹 (fingerprint)": "Default TLS fingerprint",
  "开机启动 (可能会不成功)": "Launch at startup (may not always work)",
  "开机自动启动": "Launch automatically at startup",
  "启用流量统计": "Enable traffic statistics",
  "已启用：节点表显示今日/总上传下载，状态栏显示 proxy/direct 实时速率":
    "Enabled: the profile grid shows today/total up & down; the status bar shows live proxy/direct speed",
  "显示实时速度": "Show live speed",
  "启动后隐藏窗口": "Hide window on startup",
  "关闭窗口时隐藏至托盘": "Minimize to tray when closing the window",
  "如果系统没有托盘功能，请不要开启": "Do not enable if the system has no tray support",
  "关闭窗口时最小化到托盘": "Minimize to tray when closing",
  "主界面双击设为活动": "Double-click sets active",
  "关闭后双击节点将打开编辑窗口": "When off, double-clicking a profile opens the edit dialog",
  "双击设为活动": "Double-click sets active",
  "主界面布局方向 (需重启)": "Main layout direction (restart required)",
  "水平": "Horizontal",
  "垂直": "Vertical",
  "标签": "Tabs",
  "即时生效并自动保存；界面各区域尺寸随字号等比缩放":
    "Applies immediately and saves automatically; all UI dimensions scale with the font size",
  "自动更新 Geo 文件的间隔 (小时)": "Geo auto-update interval (hours)",
  "0 表示不自动更新（可在路由设置中手动更新规则集）":
    "0 disables auto-update (update rulesets manually in Routing settings)",
  "订阅转换网址 (可选)": "Subscription conversion URL (optional)",
  "当前版本不支持订阅转换": "Subscription conversion is not supported in this version",
  "节点选择策略": "Node selection policy",
  "自动选择：连接时选延迟最低的节点（无延迟数据时先 Tcping 探测）；负载均衡：每个连接在分组内轮询，失败自动换下一个":
    "Auto: connect to the lowest-latency profile (Tcping first when no latency data exists); Load balance: round-robin each connection within the group, falling back on failure",
  "不启用（使用活动节点）": "Off (use active profile)",
  "自动选择最快节点": "Auto select fastest profile",
  "负载均衡（轮询）": "Load balance (round-robin)",
  "策略分组": "Policy group",
  "参与自动选择 / 负载均衡的节点范围": "Profile scope for auto-select / load balancing",
  "所有节点": "All profiles",
  "多线程测试时的并发数量": "Concurrency for parallel tests",
  "测速单个超时值": "Per-test timeout",
  "1-60 秒": "1-60 seconds",
  "测速文件地址": "Speed test file URL",
  "当前版本不支持速度测试": "Speed test is not supported in this version",
  "真连接测试地址": "Real ping test URL",
  "仅支持 http:// 地址（通过代理请求 HTTP 响应测速）": "Only http:// URLs are supported (HTTP requests through the proxy)",
  "UDP 测试地址": "UDP test URL",
  "当前版本不支持 UDP 测试": "UDP test is not supported in this version",
  "系统代理模式": "System proxy mode",
  "在底部状态栏的「系统代理」下拉框中切换（仅 Windows 自动写入系统代理）":
    "Switch in the System proxy dropdown in the bottom status bar (auto-config on Windows only)",
  "自定义系统代理脚本文件路径": "Custom system proxy script path",
  "例外地址": "Bypass addresses",
  "高级代理设置，协议选择 (可选)": "Advanced proxy settings, protocol (optional)",
  "自动路由": "Auto route",
  "已固定为接管默认路由": "Fixed to take over the default route",
  "启用 IPv6": "Enable IPv6",
  "TUN 仅接管 IPv4 TCP 与 UDP 53": "TUN only handles IPv4 TCP and UDP 53",
  "Ipv4 地址": "IPv4 address",
  "DNS 模式": "DNS mode",
  "路由排除地址": "Route exclusions",
  "节点服务器、链式代理与回落地址会自动加入排除路由":
    "Node servers, chain proxy and fallback addresses are automatically excluded",
  "当前版本自动处理": "Handled automatically in this version",
  "启用 Tun：Windows 需管理员权限并携带 wintun.dll；Linux 需 root（/dev/net/tun + ip 命令）；Android 通过 VpnService；iOS 需 NetworkExtension 签名扩展（当前不可用）。可在底部状态栏开关。":
    "Enable TUN: Windows requires administrator rights and wintun.dll; Linux requires root (/dev/net/tun + ip); Android uses VpnService; iOS requires a signed NetworkExtension (currently unavailable). Toggle it in the bottom status bar.",
  "核心类型": "Core type",
  "内置 Rust 核心 (v2rayN-Rust)": "Built-in Rust core (v2rayN-Rust)",
  "当前使用内置 Rust 核心（v2rayN-Rust {ver}），无需外部 xray.exe / sing-box 进程，节省独立核心进程内存。支持协议：VLESS / Trojan / Shadowsocks（aes-128-gcm、aes-256-gcm，over WS）；传输：ws / xhttp (stream-one) / grpc；TLS（rustls）/ ECH / allowInsecure；SOCKS5 + HTTP 混合入站、TUN（Windows/Linux/Android）、路由规则与 GeoIP/GeoSite 规则集。":
    "Using the built-in Rust core (v2rayN-Rust {ver}); no external xray.exe / sing-box process is needed, saving the memory of a separate core process. Supported protocols: VLESS / Trojan / Shadowsocks (aes-128-gcm, aes-256-gcm over WS); transports: ws / xhttp (stream-one) / grpc; TLS (rustls) / ECH / allowInsecure; SOCKS5 + HTTP mixed inbound, TUN (Windows/Linux/Android), routing rules and GeoIP/GeoSite rulesets.",
  "出站链式与回落（Rust 核心）": "Outbound chain & fallback (Rust core)",
  "前置链式代理": "Front chain proxy",
  "socks5://user:pass@127.0.0.1:1080（留空不用）": "socks5://user:pass@127.0.0.1:1080 (empty disables)",
  "Trojan 回落": "Trojan fallback",
  "ProxyIP 列表": "ProxyIP list",
  "每行一个 host:port，节点失败时回退": "One host:port per line; used as fallback when a profile fails",
  "优选 IP": "Preferred IP",
  "每行一个 节点关键字=地址:端口 或 地址:端口": "One entry per line: profile-keyword=address:port or address:port",
  "DoH 解析": "DoH resolution",
  "启用 DoH": "Enable DoH",
  "每行一个 URL，留空使用核心默认": "One URL per line; empty uses core defaults",

  // ---------- theme accents ----------
  "默认蓝": "Default blue",
  "翠绿": "Green",
  "紫罗兰": "Violet",
  "琥珀": "Amber",
  "玫红": "Rose",
  "青色": "Teal",
};
