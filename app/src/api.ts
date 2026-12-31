import { invoke } from "@tauri-apps/api/core";

export interface NodeInfo {
  id: string;
  name: string;
  link: string;
  protocol: string;
  transport: string;
  cipher: string | null;
  ech: string | null;
  server: string;
  port: number;
  tls: boolean;
  sni: string | null;
  ws_path: string;
  ws_host: string | null;
  early_data: number | null;
  supported: boolean;
  error: string | null;
  source: string | null;
  preferred_ip: string | null;
}

export interface Subscription {
  id: string;
  remarks: string;
  url: string;
  enabled: boolean;
  auto_update_interval: number;
  alias_filter: string;
  user_agent: string;
  pre_resolve: boolean;
  headers: string;
  memo: string;
  sub_type: string;
  last_update: number;
}

export interface TrafficView {
  today_up: number;
  today_down: number;
  total_up: number;
  total_down: number;
  proxy_up: number;
  proxy_down: number;
  direct_up: number;
  direct_down: number;
  proxy_speed_up: number;
  proxy_speed_down: number;
  direct_speed_up: number;
  direct_speed_down: number;
}

export interface NodeTrafficView {
  today_up: number;
  today_down: number;
  up_total: number;
  down_total: number;
}

export interface DayTrafficView {
  date: string;
  proxy_up: number;
  proxy_down: number;
  direct_up: number;
  direct_down: number;
}

export interface SpeedResult {
  id: string;
  ok: boolean;
  mbps: number | null;
  bytes: number;
  elapsed_ms: number;
  error: string | null;
  ts: number;
}

export interface ConnectionView {
  id: number;
  source: string;
  target: string;
  node: string;
  node_id: string;
  protocol: string;
  started_ms: number;
  duration_ms: number;
  up: number;
  down: number;
}

export interface BackupFileView {
  name: string;
  path: string;
  size: number;
  modified_ms: number;
}

export interface BackupImportResult {
  mode: string;
  added_nodes: number;
  skipped_nodes: number;
  added_subs: number;
  skipped_subs: number;
  settings_restored: boolean;
  message: string;
}

export interface RoutingItemView {
  id: string;
  remarks: string;
  active: boolean;
}

export interface UpdateInfo {
  current: string;
  latest: string;
  has_update: boolean;
  url: string;
  published_at: string;
  notes: string;
  download_name: string | null;
  download_url: string | null;
  download_size: number;
}

export interface UpdateProgress {
  phase: string;
  downloaded: number;
  total: number;
  message: string;
  path: string | null;
}

export interface InstallOutcome {
  message: string;
  exit_app: boolean;
  restart_required: boolean;
}

export interface PreferredIpView {
  key: string;
  address: string;
  port: number;
  name: string;
  chain: string | null;
}

export interface RouteRuleView {
  line: number;
  kind: string;
  pattern: string;
  port: string;
  network: string;
  action: string;
  enabled: boolean;
  text: string;
}

export interface RuleSpec {
  kind: string;
  pattern: string;
  port: string;
  network: string;
  action: string;
  enabled: boolean;
  comment: string;
}

export interface LogEntry {
  ts: number;
  level: string;
  message: string;
}

export interface Settings {
  listen_port: number;
  http_port: number;
  socks_username: string;
  socks_password: string;
  test_url: string;
  test_timeout_secs: number;
  system_proxy: boolean;
  sys_proxy_mode: string;
  minimize_to_tray: boolean;
  chain_proxy: string;
  trojan_fallback: string;
  proxy_ips: string;
  doh_servers: string;
  use_doh: boolean;
  dns_enabled: boolean;
  dns_servers: string;
  dns_rules: string;
  dns_hosts: string;
  dns_cache_enabled: boolean;
  dns_cache_min_ttl: number;
  dns_cache_max_ttl: number;
  dns_cache_size: number;
  dns_domain_strategy: string;
  preferred_ips: string;
  routing_enabled: boolean;
  routing_rules: string;
  routing_mode: string;
  ruleset_auto_update_hours: number;
  tun_enabled: boolean;
  double_click_activate: boolean;
  main_layout: string;
  log_to_file: boolean;
  geoip_urls: string;
  geosite_urls: string;
  policy_mode: string;
  policy_group: string;
  speed_test_url: string;
  speed_test_concurrency: number;
  udp_test_target: string;
  hotkey_show_window: string;
  hotkey_toggle_node: string;
  hotkey_toggle_routing: string;
  hotkey_toggle_sysproxy: string;
  silent_start: boolean;
  notifications_enabled: boolean;
}

export interface LatencyResult {
  id: string;
  ok: boolean;
  ms: number | null;
  error: string | null;
  ts: number;
}

export interface RulesetStatus {
  geoip_cached: boolean;
  geosite_cached: boolean;
  geoip_size: number;
  geosite_size: number;
  geoip_codes: number;
  geosite_codes: number;
  geoip_cn: boolean;
  geosite_cn: boolean;
  geosite_gfw: boolean;
  geosite_ads: boolean;
  loaded: boolean;
  warning: string | null;
  last_update: number;
  auto_update_hours: number;
}

export interface Snapshot {
  nodes: NodeInfo[];
  selected_id: string | null;
  settings: Settings;
  connected: boolean;
  listen_addr: string | null;
  http_listen_addr: string | null;
  connected_node: string | null;
  connected_id: string | null;
  logs: LogEntry[];
  version: string;
  platform: string;
  desktop: boolean;
  latency: Record<string, LatencyResult>;
  testing: string[];
  system_proxy_active: boolean;
  sys_proxy_error: string | null;
  preferred_entries: PreferredIpView[];
  routing_rules_parsed: RouteRuleView[];
  routing_error: string | null;
  tun_active: boolean;
  tun_error: string | null;
  ruleset: RulesetStatus;
  subscriptions: Subscription[];
  routing_items: RoutingItemView[];
  traffic: TrafficView;
  node_traffic: Record<string, NodeTrafficView>;
  traffic_history: DayTrafficView[];
  speed: Record<string, SpeedResult>;
  connections: ConnectionView[];
  store_rev: number;
  logs_rev: number;
}

export interface ImportResult {
  added: number;
  duplicates: number;
  unsupported: number;
  message: string;
}

export const api = {
  snapshot: (sinceStoreRev?: number | null, sinceLogsRev?: number | null) =>
    invoke<Snapshot>("get_snapshot", {
      since_store_rev: sinceStoreRev ?? null,
      since_logs_rev: sinceLogsRev ?? null,
    }),
  importLinks: (text: string, source?: string | null) =>
    invoke<ImportResult>("import_links", { text, source: source ?? null }),
  importClipboard: () => invoke<ImportResult>("import_clipboard"),
  addSubscription: (sub: Subscription) =>
    invoke<Snapshot>("add_subscription", { remarks: sub.remarks, url: sub.url, sub }),
  editSubscription: (sub: Subscription) => invoke<Snapshot>("edit_subscription", { sub }),
  updateSubscription: (id: string) => invoke<Snapshot>("update_subscription", { id }),
  updateSubscriptionViaProxy: (id: string) => invoke<Snapshot>("update_subscription_via_proxy", { id }),
  updateAllSubscriptions: () => invoke<string>("update_all_subscriptions"),
  updateAllSubscriptionsViaProxy: () => invoke<string>("update_all_subscriptions_via_proxy"),
  removeSubscription: (id: string) => invoke<Snapshot>("remove_subscription", { id }),
  removeNodes: (ids: string[]) => invoke<Snapshot>("remove_nodes", { ids }),
  removeNode: (id: string) => invoke<Snapshot>("remove_node", { id }),
  updateNode: (id: string, link: string, source: string | null) =>
    invoke<Snapshot>("update_node", { id, link, source }),
  cloneNode: (id: string) => invoke<Snapshot>("clone_node", { id }),
  moveNode: (id: string, to: "top" | "up" | "down" | "bottom") =>
    invoke<Snapshot>("move_node", { id, to }),
  moveNodeToSub: (id: string, subId: string | null) =>
    invoke<Snapshot>("move_node_to_sub", { id, subId }),
  removeDuplicateNodes: () => invoke<Snapshot>("remove_duplicate_nodes"),
  removeInsecureNodes: () => invoke<Snapshot>("remove_insecure_nodes"),
  removeInvalidNodes: () => invoke<Snapshot>("remove_invalid_nodes"),
  sortNodesByDelay: () => invoke<Snapshot>("sort_nodes_by_delay"),
  selectNode: (id: string | null) => invoke<Snapshot>("select_node", { id }),
  connect: (id?: string, port?: number) =>
    invoke<Snapshot>("connect", { id: id ?? null, port: port ?? null }),
  disconnect: () => invoke<Snapshot>("disconnect"),
  updateSettings: (settings: Settings) => invoke<Snapshot>("update_settings", { settings }),
  setSysProxyMode: (mode: string) => invoke<Snapshot>("set_sys_proxy_mode", { mode }),
  testNodes: (ids?: string[]) => invoke<number>("test_nodes", { ids: ids ?? null }),
  testTcping: (ids?: string[]) => invoke<number>("test_tcping", { ids: ids ?? null }),
  testUdp: (ids?: string[]) => invoke<number>("test_udp", { ids: ids ?? null }),
  testSpeed: (ids?: string[], concurrency?: number, url?: string) =>
    invoke<number>("test_speed", {
      ids: ids ?? null,
      concurrency: concurrency ?? null,
      url: url ?? null,
    }),
  testPolicyGroup: (mode?: "latency" | "speed") =>
    invoke<number>("test_policy_group", { mode: mode ?? "latency" }),
  clearLatency: () => invoke<void>("clear_latency"),
  getAutostart: () => invoke<boolean>("get_autostart"),
  setAutostart: (enabled: boolean) => invoke<boolean>("set_autostart", { enabled }),
  clearLogs: () => invoke<void>("clear_logs"),
  parsePreferredIps: (text: string) => invoke<PreferredIpView[]>("parse_preferred_ips", { text }),
  setNodePreferredIp: (id: string, key: string | null) =>
    invoke<Snapshot>("set_node_preferred_ip", { id, key }),
  testDoh: (domain?: string) => invoke<string[]>("test_doh", { domain: domain ?? null }),
  testDns: (domain?: string) => invoke<string[]>("test_dns", { domain: domain ?? null }),
  previewRoutingRules: (text: string) => invoke<RouteRuleView[]>("preview_routing_rules", { text }),
  routingRulesToSpecs: (text: string) => invoke<RuleSpec[]>("routing_rules_to_specs", { text }),
  specsToRoutingRules: (specs: RuleSpec[]) => invoke<string>("specs_to_routing_rules", { specs }),
  importRoutingRulesText: (text: string) => invoke<RuleSpec[]>("import_routing_rules_text", { text }),
  exportRoutingRulesText: (specs: RuleSpec[], format: string) =>
    invoke<string>("export_routing_rules_text", { specs, format }),
  updateRulesets: () => invoke<Snapshot>("update_rulesets"),
  exportNodeConfig: (id: string) => invoke<string>("export_node_config", { id }),
  exportNodeConfigToFile: (id: string) => invoke<string>("export_node_config_to_file", { id }),
  exportLinksBase64: (ids: string[]) => invoke<string>("export_links_base64", { ids }),
  exportInnerLinks: (ids: string[]) => invoke<string>("export_inner_links", { ids }),
  exportBackup: () => invoke<string>("export_backup"),
  listBackups: () => invoke<BackupFileView[]>("list_backups"),
  importBackup: (path: string, mode: "overwrite" | "merge") =>
    invoke<BackupImportResult>("import_backup", { path, mode }),
  listConnections: () => invoke<ConnectionView[]>("list_connections"),
  closeConnection: (id: number) => invoke<boolean>("close_connection", { id }),
  closeAllConnections: () => invoke<number>("close_all_connections"),
  qrSvg: (text: string) => invoke<string>("qr_svg", { text }),
  scanQrImage: (path?: string | null) => invoke<string>("scan_qr_image", { path: path ?? null }),
  checkUpdate: () => invoke<UpdateInfo>("check_update"),
  downloadUpdate: () => invoke<UpdateProgress>("download_update"),
  installUpdate: (path: string) => invoke<InstallOutcome>("install_update", { path }),
  restartAsAdmin: () => invoke<void>("restart_as_admin"),
  notifyUser: (title: string, body: string) => invoke<void>("notify_user", { title, body }),
  openDataDir: () => invoke<string>("open_data_dir"),
  openUrl: (url: string) => invoke<void>("open_url", { url }),
  exitApp: () => invoke<void>("exit_app"),
};

export function errorText(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const el = document.createElement("textarea");
      el.value = text;
      el.style.position = "fixed";
      el.style.opacity = "0";
      document.body.appendChild(el);
      el.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(el);
      return ok;
    } catch {
      return false;
    }
  }
}

const PROTOCOL_LABEL: Record<string, string> = {
  vless: "VLESS",
  trojan: "Trojan",
  ss: "Shadowsocks",
  vmess: "VMess",
  hy2: "Hysteria2",
  tuic: "TUIC",
  wireguard: "WireGuard",
  wg: "WireGuard",
  anytls: "AnyTLS",
};

export function configTypeLabel(protocol: string): string {
  return PROTOCOL_LABEL[protocol] ?? protocol.toUpperCase();
}

export function protocolLabel(p: string): string {
  return PROTOCOL_LABEL[p] ?? p.toUpperCase();
}

export function humanBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const text = idx === 0 ? value.toFixed(0) : value.toFixed(2);
  return `${text}${units[idx]}`;
}

export function nodeSummary(node: NodeInfo): string {
  const type = configTypeLabel(node.protocol);
  const parts = node.server.includes(":")
    ? node.server.split(":")
    : node.server.split(".");
  const addr =
    parts.length > 2
      ? `${parts[0]}***${parts[parts.length - 1]}`
      : parts.length > 1
        ? `***${parts[parts.length - 1]}`
        : node.server;
  return `[${type}] ${node.name}(${addr}:${node.port})`;
}
