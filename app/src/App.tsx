import { useCallback, useEffect, useRef, useState } from "react";
import { api, copyText, errorText, Notice, platformLabel, Snapshot } from "./api";
import LogsTab from "./LogsTab";
import NodesTab from "./NodesTab";
import RoutingTab from "./RoutingTab";
import SettingsTab from "./SettingsTab";

type Tab = "nodes" | "routing" | "settings" | "logs";

export default function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [tab, setTab] = useState<Tab>("nodes");
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const pollRef = useRef(false);

  const refresh = useCallback(async () => {
    if (pollRef.current) return;
    pollRef.current = true;
    try {
      const next = await api.snapshot();
      setSnap(next);
    } catch (err) {
      setNotice({ kind: "err", text: `无法连接后端: ${errorText(err)}` });
    } finally {
      pollRef.current = false;
    }
  }, []);

  const refreshAutostart = useCallback(async () => {
    try {
      setAutostart(await api.getAutostart());
    } catch {
      setAutostart(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const doToggle = async () => {
    if (!snap) return;
    if (snap.connected) {
      setBusy("disconnect");
      try {
        setSnap(await api.disconnect());
        setNotice({ kind: "info", text: "已断开连接" });
      } catch (err) {
        setNotice({ kind: "err", text: errorText(err) });
      } finally {
        setBusy(null);
      }
      return;
    }
    const selected = snap.nodes.find((n) => n.id === snap.selected_id);
    if (!selected) {
      setNotice({ kind: "err", text: "请先导入并选择一个节点" });
      setTab("nodes");
      return;
    }
    if (!selected.supported) {
      setNotice({ kind: "err", text: selected.error ?? "该节点当前无法连接" });
      setTab("nodes");
      return;
    }
    setBusy("connect");
    try {
      const next = await api.connect(selected.id);
      setSnap(next);
      setNotice({ kind: "ok", text: `已连接，SOCKS5 代理监听在 ${next.listen_addr}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doCopyAddr = async (kind: "socks" | "http") => {
    const raw = kind === "socks" ? snap?.listen_addr : snap?.http_listen_addr;
    if (!raw) return;
    const ok = await copyText(raw.replace(/^(socks5|http):\/\//, ""));
    if (ok) {
      setCopied(kind);
      window.setTimeout(() => setCopied(null), 1500);
    }
  };

  const doClearLogs = async () => {
    try {
      await api.clearLogs();
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const connected = snap?.connected ?? false;
  const selectedNode = snap?.nodes.find((n) => n.id === snap?.selected_id) ?? null;
  const canConnect = !!selectedNode?.supported;
  const listenAddr = snap?.listen_addr ?? `socks5://127.0.0.1:${snap?.settings.listen_port ?? 10808}`;
  const authOn = !!snap?.settings.socks_username;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="logo" aria-hidden="true">
            <svg viewBox="0 0 48 48" width="32" height="32">
              <defs>
                <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor="#818cf8" />
                  <stop offset="100%" stopColor="#22d3ee" />
                </linearGradient>
              </defs>
              <rect x="2" y="2" width="44" height="44" rx="12" fill="url(#g)" />
              <path d="M13 15 L24 34 L35 15 L29.5 15 L24 25.5 L18.5 15 Z" fill="#0b1020" />
            </svg>
          </div>
          <div>
            <h1>
              v2rayN <span>Rust</span>
            </h1>
            <p>VLESS / Trojan / SS · WS / XHTTP / gRPC · 本地 SOCKS5 + HTTP 入站</p>
          </div>
        </div>

        <nav className="tabs" aria-label="页面切换">
          <button className={`tab${tab === "nodes" ? " active" : ""}`} onClick={() => setTab("nodes")}>
            节点
            {snap && snap.nodes.length > 0 && <span className="tab-count">{snap.nodes.length}</span>}
          </button>
          <button
            className={`tab${tab === "routing" ? " active" : ""}`}
            onClick={() => setTab("routing")}
          >
            路由
            {snap?.settings.routing_enabled && snap.routing_rules_parsed.length > 0 && (
              <span className="tab-count">{snap.routing_rules_parsed.length}</span>
            )}
          </button>
          <button
            className={`tab${tab === "settings" ? " active" : ""}`}
            onClick={() => setTab("settings")}
          >
            设置
          </button>
          <button className={`tab${tab === "logs" ? " active" : ""}`} onClick={() => setTab("logs")}>
            日志
            {snap && snap.logs.length > 0 && <span className="tab-count">{snap.logs.length}</span>}
          </button>
        </nav>

        <div className="conn-area">
          <div className={`status-pill${connected ? " on" : ""}`}>
            <span className="dot" />
            <div>
              <div className="status-title">{connected ? "已连接" : "未连接"}</div>
              <div className="status-sub">
                {connected ? snap?.connected_node ?? "" : selectedNode ? selectedNode.name : "未选择节点"}
              </div>
            </div>
          </div>
          <button
            className={`power${connected ? " on" : ""}`}
            onClick={doToggle}
            disabled={busy !== null || (!connected && !canConnect)}
            title={!connected && !canConnect ? "请先选择可用的节点" : undefined}
          >
            {busy === "connect" ? "连接中…" : busy === "disconnect" ? "断开中…" : connected ? "断开" : "连接"}
          </button>
        </div>
      </header>

      {connected && (
        <div className="banner">
          <div className="banner-left">
            <span className="banner-label">本地代理</span>
            <span className="proxy-chip">
              <span className="proxy-kind">SOCKS5</span>
              <code className="mono">{listenAddr}</code>
              <button className="ghost-btn tiny" onClick={() => void doCopyAddr("socks")}>
                {copied === "socks" ? "已复制" : "复制"}
              </button>
            </span>
            {snap?.http_listen_addr && (
              <span className="proxy-chip">
                <span className="proxy-kind">HTTP</span>
                <code className="mono">{snap.http_listen_addr}</code>
                <button className="ghost-btn tiny" onClick={() => void doCopyAddr("http")}>
                  {copied === "http" ? "已复制" : "复制"}
                </button>
              </span>
            )}
            {authOn && <span className="badge ws">SOCKS5 需用户名密码认证</span>}
            {snap?.system_proxy_active && <span className="badge tls">系统代理已启用</span>}
            {snap?.tun_active && <span className="badge tls">TUN 已启用</span>}
            {!snap?.tun_active && snap?.tun_error && (
              <span className="badge bad" title={snap.tun_error}>
                TUN 启动失败
              </span>
            )}
          </div>
          <div className="banner-right">
            <span className="banner-hint">在系统 / 浏览器 / 应用中配置 SOCKS5 或 HTTP 代理指向上述地址</span>
          </div>
        </div>
      )}

      {notice && (
        <div className={`notice ${notice.kind}`}>
          <span>{notice.text}</span>
          <button className="icon-btn" onClick={() => setNotice(null)}>
            ×
          </button>
        </div>
      )}

      <main className="content">
        {tab === "nodes" && (
          <NodesTab
            snap={snap}
            setSnap={setSnap}
            refresh={refresh}
            setNotice={setNotice}
            busy={busy}
            setBusy={setBusy}
            onOpenLogs={() => setTab("logs")}
          />
        )}
        {tab === "routing" && (
          <RoutingTab snap={snap} setSnap={setSnap} setNotice={setNotice} />
        )}
        {tab === "settings" && (
          <SettingsTab
            snap={snap}
            setSnap={setSnap}
            setNotice={setNotice}
            autostart={autostart}
            setAutostart={setAutostart}
            onRefreshAutostart={refreshAutostart}
          />
        )}
        {tab === "logs" && <LogsTab logs={snap?.logs ?? []} onClear={doClearLogs} />}
      </main>

      <footer className="footer">
        <span>
          v2rayN Rust v{snap?.version ?? "0.2.0"} · {snap ? platformLabel(snap.platform) : "…"} · Tauri 2
        </span>
        <span>
          TUN：Windows Wintun · Android VpnService · Linux /dev/net/tun 已支持 · iOS NetworkExtension 需签名扩展 · 路由规则 / 出站链式 /
          DoH / 优选 IP 已支持
        </span>
      </footer>
    </div>
  );
}
