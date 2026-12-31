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
  action: string;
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
  minimize_to_tray: boolean;
  chain_proxy: string;
  trojan_fallback: string;
  proxy_ips: string;
  doh_servers: string;
  use_doh: boolean;
  preferred_ips: string;
  routing_enabled: boolean;
  routing_rules: string;
  routing_mode: string;
  tun_enabled: boolean;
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
  preferred_entries: PreferredIpView[];
  routing_rules_parsed: RouteRuleView[];
  routing_error: string | null;
  tun_active: boolean;
  tun_error: string | null;
  ruleset: RulesetStatus;
}

export interface ImportResult {
  added: number;
  duplicates: number;
  unsupported: number;
  message: string;
}

export const api = {
  snapshot: () => invoke<Snapshot>("get_snapshot"),
  importLinks: (text: string, source?: string) =>
    invoke<ImportResult>("import_links", { text, source: source ?? null }),
  importSubscription: (url: string) => invoke<ImportResult>("import_subscription", { url }),
  importClipboard: () => invoke<ImportResult>("import_clipboard"),
  updateSubscription: (url: string) => invoke<ImportResult>("update_subscription", { url }),
  removeSubscription: (url: string) => invoke<Snapshot>("remove_subscription", { url }),
  removeNodes: (ids: string[]) => invoke<Snapshot>("remove_nodes", { ids }),
  removeNode: (id: string) => invoke<Snapshot>("remove_node", { id }),
  selectNode: (id: string | null) => invoke<Snapshot>("select_node", { id }),
  connect: (id?: string, port?: number) =>
    invoke<Snapshot>("connect", { id: id ?? null, port: port ?? null }),
  disconnect: () => invoke<Snapshot>("disconnect"),
  updateSettings: (settings: Settings) => invoke<Snapshot>("update_settings", { settings }),
  testNodes: (ids?: string[]) => invoke<number>("test_nodes", { ids: ids ?? null }),
  clearLatency: () => invoke<void>("clear_latency"),
  getAutostart: () => invoke<boolean>("get_autostart"),
  setAutostart: (enabled: boolean) => invoke<boolean>("set_autostart", { enabled }),
  clearLogs: () => invoke<void>("clear_logs"),
  parsePreferredIps: (text: string) =>
    invoke<PreferredIpView[]>("parse_preferred_ips", { text }),
  setNodePreferredIp: (id: string, key: string | null) =>
    invoke<Snapshot>("set_node_preferred_ip", { id, key }),
  testDoh: (domain?: string) => invoke<string[]>("test_doh", { domain: domain ?? null }),
  previewRoutingRules: (text: string) =>
    invoke<RouteRuleView[]>("preview_routing_rules", { text }),
  updateRulesets: () => invoke<Snapshot>("update_rulesets"),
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

export function formatTime(ts: number): string {
  const d = new Date(ts);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

const PROTOCOL_LABEL: Record<string, string> = {
  vless: "VLESS",
  trojan: "Trojan",
  ss: "SS",
  vmess: "VMess",
  hy2: "Hysteria2",
  tuic: "TUIC",
  wireguard: "WireGuard",
  wg: "WireGuard",
  anytls: "AnyTLS",
};

export function protocolLabel(p: string): string {
  return PROTOCOL_LABEL[p] ?? p.toUpperCase();
}

export function platformLabel(platform: string): string {
  switch (platform) {
    case "windows":
      return "Windows";
    case "macos":
      return "macOS";
    case "linux":
      return "Linux";
    case "android":
      return "Android";
    case "ios":
      return "iOS";
    default:
      return platform;
  }
}

export interface Notice {
  kind: "ok" | "err" | "info";
  text: string;
}
