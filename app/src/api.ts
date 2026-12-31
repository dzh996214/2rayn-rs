import { invoke } from "@tauri-apps/api/core";

export interface NodeInfo {
  id: string;
  name: string;
  link: string;
  protocol: string;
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
}

export interface LogEntry {
  ts: number;
  level: string;
  message: string;
}

export interface Settings {
  listen_port: number;
}

export interface Snapshot {
  nodes: NodeInfo[];
  selected_id: string | null;
  settings: Settings;
  connected: boolean;
  listen_addr: string | null;
  connected_node: string | null;
  logs: LogEntry[];
  version: string;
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
  removeNode: (id: string) => invoke<Snapshot>("remove_node", { id }),
  selectNode: (id: string | null) => invoke<Snapshot>("select_node", { id }),
  connect: (id?: string, port?: number) =>
    invoke<Snapshot>("connect", { id: id ?? null, port: port ?? null }),
  disconnect: () => invoke<Snapshot>("disconnect"),
  updateSettings: (settings: Settings) => invoke<Snapshot>("update_settings", { settings }),
  clearLogs: () => invoke<void>("clear_logs"),
};

export function errorText(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return String(err);
}
