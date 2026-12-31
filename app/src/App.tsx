import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorText, ImportResult, LogEntry, NodeInfo, Snapshot } from "./api";

const PROTOCOL_LABEL: Record<string, string> = {
  vless: "VLESS",
  trojan: "Trojan",
  ss: "SS",
  vmess: "VMess",
};

function protocolLabel(p: string): string {
  return PROTOCOL_LABEL[p] ?? p.toUpperCase();
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  const pad = (n: number) => n.toString().padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

async function copyText(text: string): Promise<boolean> {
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

function NodeRow({
  node,
  selected,
  connected,
  onSelect,
  onRemove,
}: {
  node: NodeInfo;
  selected: boolean;
  connected: boolean;
  onSelect: () => void;
  onRemove: () => void;
}) {
  return (
    <div
      className={`node-row${selected ? " selected" : ""}${node.supported ? "" : " unsupported"}`}
      onClick={onSelect}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") onSelect();
      }}
    >
      <span className={`radio${selected ? " on" : ""}`} aria-hidden="true" />
      <div className="node-main">
        <div className="node-name">
          <span className="node-title" title={node.name}>
            {node.name}
          </span>
          {connected && <span className="live-dot" title="当前已连接" />}
        </div>
        <div className="node-meta">
          <span className={`badge proto-${node.protocol}`}>{protocolLabel(node.protocol)}</span>
          <span className="mono">
            {node.server}:{node.port}
          </span>
          {node.tls && <span className="badge tls">TLS</span>}
          {node.supported ? (
            <span className="badge ws" title={node.ws_path}>
              WS {node.ws_path.length > 22 ? node.ws_path.slice(0, 22) + "…" : node.ws_path}
            </span>
          ) : (
            <span className="badge bad" title={node.error ?? ""}>
              暂不支持
            </span>
          )}
        </div>
        {!node.supported && node.error && <div className="node-error">{node.error}</div>}
      </div>
      <button
        className="icon-btn"
        title="删除节点"
        onClick={(e) => {
          e.stopPropagation();
          onRemove();
        }}
      >
        ×
      </button>
    </div>
  );
}

export default function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [linkText, setLinkText] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [notice, setNotice] = useState<{ kind: "ok" | "err" | "info"; text: string } | null>(null);
  const [busy, setBusy] = useState<"import" | "sub" | "connect" | "disconnect" | "settings" | null>(null);
  const [portText, setPortText] = useState("1080");
  const [copied, setCopied] = useState(false);
  const logRef = useRef<HTMLDivElement | null>(null);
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

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (snap && busy === null) setPortText(String(snap.settings.listen_port));
  }, [snap?.settings.listen_port]);

  const logs: LogEntry[] = snap?.logs ?? [];
  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length, logs[logs.length - 1]?.ts]);

  const selectedNode = useMemo(
    () => snap?.nodes.find((n) => n.id === snap.selected_id) ?? null,
    [snap],
  );
  const supportedCount = snap?.nodes.filter((n) => n.supported).length ?? 0;

  const reportImport = (res: ImportResult) => {
    setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
  };

  const doImportLinks = async () => {
    const text = linkText.trim();
    if (!text) {
      setNotice({ kind: "info", text: "请粘贴 vless:// 或 trojan:// 分享链接（每行一个）" });
      return;
    }
    setBusy("import");
    try {
      const res = await api.importLinks(text, "manual");
      reportImport(res);
      if (res.added > 0) setLinkText("");
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doImportSub = async () => {
    const url = subUrl.trim();
    if (!url) {
      setNotice({ kind: "info", text: "请输入订阅 URL" });
      return;
    }
    setBusy("sub");
    setNotice({ kind: "info", text: "正在获取订阅…" });
    try {
      const res = await api.importSubscription(url);
      reportImport(res);
      if (res.added > 0) setSubUrl("");
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doSelect = async (id: string) => {
    try {
      setSnap(await api.selectNode(id));
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doRemove = async (id: string) => {
    try {
      const next = await api.removeNode(id);
      setSnap(next);
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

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
    if (!selectedNode) {
      setNotice({ kind: "err", text: "请先导入并选择一个节点" });
      return;
    }
    if (!selectedNode.supported) {
      setNotice({ kind: "err", text: selectedNode.error ?? "该节点协议暂不支持" });
      return;
    }
    setBusy("connect");
    try {
      const next = await api.connect(selectedNode.id);
      setSnap(next);
      setNotice({ kind: "ok", text: `已连接，SOCKS5 代理监听在 ${next.listen_addr}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doSaveSettings = async () => {
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setNotice({ kind: "err", text: "端口需为 1-65535 之间的整数" });
      return;
    }
    setBusy("settings");
    try {
      const next = await api.updateSettings({ listen_port: port });
      setSnap(next);
      setNotice({ kind: "ok", text: `SOCKS5 入站端口已设为 ${port}（重新连接后生效）` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doCopyAddr = async () => {
    if (!snap?.listen_addr) return;
    const ok = await copyText(snap.listen_addr.replace(/^socks5:\/\//, ""));
    setCopied(ok);
    window.setTimeout(() => setCopied(false), 1500);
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
  const listenAddr = snap?.listen_addr ?? `socks5://127.0.0.1:${snap?.settings.listen_port ?? 1080}`;
  const canConnect = !!selectedNode?.supported;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="logo" aria-hidden="true">
            <svg viewBox="0 0 48 48" width="34" height="34">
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
            <p>VLESS / Trojan · WebSocket + TLS · 本地 SOCKS5 入站</p>
          </div>
        </div>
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
            title={!connected && !canConnect ? "请先选择受支持的节点" : undefined}
          >
            {busy === "connect" ? "连接中…" : busy === "disconnect" ? "断开中…" : connected ? "断开" : "连接"}
          </button>
        </div>
      </header>

      {connected && (
        <div className="banner">
          <div className="banner-left">
            <span className="banner-label">本地 SOCKS5 代理</span>
            <code className="mono">{listenAddr}</code>
          </div>
          <div className="banner-right">
            <button className="ghost-btn" onClick={doCopyAddr}>
              {copied ? "已复制" : "复制地址"}
            </button>
            <span className="banner-hint">在系统 / 浏览器 / 应用中把 SOCKS5 代理指向此地址即可</span>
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

      <main className="grid">
        <section className="col">
          <div className="card import-card">
            <div className="card-head">
              <h2>导入节点</h2>
              <span className="muted">vless:// · trojan://（ss:// 暂不支持连接）</span>
            </div>
            <textarea
              className="link-input"
              placeholder={"粘贴分享链接，每行一个：\nvless://uuid@host:443?security=tls&type=ws&path=%2Fws#节点名称\ntrojan://password@host:443?security=tls&type=ws&path=%2Fws#节点名称"}
              value={linkText}
              onChange={(e) => setLinkText(e.target.value)}
              spellCheck={false}
            />
            <button className="primary-btn" onClick={doImportLinks} disabled={busy !== null}>
              {busy === "import" ? "导入中…" : "导入链接"}
            </button>
            <div className="divider">
              <span>或从订阅 URL 导入</span>
            </div>
            <div className="row">
              <input
                className="text-input"
                placeholder="https://example.com/subscription"
                value={subUrl}
                onChange={(e) => setSubUrl(e.target.value)}
                spellCheck={false}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void doImportSub();
                }}
              />
              <button className="primary-btn" onClick={doImportSub} disabled={busy !== null}>
                {busy === "sub" ? "获取中…" : "导入订阅"}
              </button>
            </div>
          </div>

          <div className="card nodes-card">
            <div className="card-head">
              <h2>
                节点 <span className="count">{snap?.nodes.length ?? 0}</span>
              </h2>
              <span className="muted">可用 {supportedCount}</span>
            </div>
            <div className="node-list">
              {snap && snap.nodes.length === 0 && (
                <div className="empty">
                  <div className="empty-icon">◇</div>
                  <p>还没有节点</p>
                  <span>在上方粘贴分享链接或输入订阅地址开始</span>
                </div>
              )}
              {snap?.nodes.map((node) => (
                <NodeRow
                  key={node.id}
                  node={node}
                  selected={node.id === snap.selected_id}
                  connected={connected && snap.connected_node === node.name}
                  onSelect={() => void doSelect(node.id)}
                  onRemove={() => void doRemove(node.id)}
                />
              ))}
            </div>
          </div>
        </section>

        <section className="col">
          <div className="card detail-card">
            <div className="card-head">
              <h2>当前节点</h2>
              {selectedNode && <span className="muted">{selectedNode.source === "manual" ? "手动导入" : selectedNode.source ?? ""}</span>}
            </div>
            {selectedNode ? (
              <div className="detail-grid">
                <div className="detail-item wide">
                  <label>名称</label>
                  <div className="detail-value">{selectedNode.name}</div>
                </div>
                <div className="detail-item">
                  <label>协议</label>
                  <div className="detail-value">{protocolLabel(selectedNode.protocol)}</div>
                </div>
                <div className="detail-item">
                  <label>服务器</label>
                  <div className="detail-value mono">
                    {selectedNode.server}:{selectedNode.port}
                  </div>
                </div>
                <div className="detail-item">
                  <label>TLS / SNI</label>
                  <div className="detail-value">{selectedNode.tls ? selectedNode.sni ?? selectedNode.server : "关闭"}</div>
                </div>
                <div className="detail-item">
                  <label>WebSocket 路径</label>
                  <div className="detail-value mono">{selectedNode.ws_path}</div>
                </div>
                <div className="detail-item">
                  <label>Host / Early Data</label>
                  <div className="detail-value mono">
                    {selectedNode.ws_host ?? "—"} / {selectedNode.early_data ?? "—"}
                  </div>
                </div>
                <div className="detail-item">
                  <label>状态</label>
                  <div className="detail-value">
                    {selectedNode.supported ? (
                      <span className="ok-text">可连接</span>
                    ) : (
                      <span className="err-text">{selectedNode.error ?? "暂不支持"}</span>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="empty small">
                <p>未选择节点</p>
                <span>在左侧列表中点击一个节点</span>
              </div>
            )}
            <div className="settings-row">
              <label htmlFor="port-input">SOCKS5 入站端口</label>
              <div className="row tight">
                <input
                  id="port-input"
                  className="text-input port-input"
                  type="number"
                  min={1}
                  max={65535}
                  value={portText}
                  onChange={(e) => setPortText(e.target.value)}
                />
                <button className="ghost-btn" onClick={doSaveSettings} disabled={busy !== null}>
                  {busy === "settings" ? "保存中…" : "保存"}
                </button>
              </div>
            </div>
          </div>

          <div className="card logs-card">
            <div className="card-head">
              <h2>运行日志</h2>
              <button className="ghost-btn small" onClick={doClearLogs}>
                清空
              </button>
            </div>
            <div className="log-view" ref={logRef}>
              {logs.length === 0 && <div className="log-empty">暂无日志</div>}
              {logs.map((entry, i) => (
                <div key={`${entry.ts}-${i}`} className={`log-line ${entry.level}`}>
                  <span className="log-time">{formatTime(entry.ts)}</span>
                  <span className="log-level">{entry.level.toUpperCase()}</span>
                  <span className="log-msg">{entry.message}</span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>
      <footer className="footer">
        <span>v2rayN Rust {snap?.version ?? "0.1.0"} · Tauri 2</span>
        <span>TUN / 系统代理 / 托盘模式将在后续版本加入</span>
      </footer>
    </div>
  );
}
