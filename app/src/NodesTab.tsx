import { useCallback, useMemo, useState } from "react";
import {
  api,
  errorText,
  formatTime,
  ImportResult,
  LatencyResult,
  NodeInfo,
  Notice,
  protocolLabel,
  Snapshot,
} from "./api";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  refresh: () => Promise<void>;
  setNotice: (n: Notice | null) => void;
  busy: string | null;
  setBusy: (b: string | null) => void;
  onOpenLogs: () => void;
}

function LatencyBadge({
  node,
  testing,
  latency,
}: {
  node: NodeInfo;
  testing: boolean;
  latency: LatencyResult | undefined;
}) {
  if (testing) return <span className="latency testing">测速中…</span>;
  if (!latency) return null;
  if (latency.ok && latency.ms != null) {
    const cls = latency.ms < 300 ? "fast" : latency.ms < 800 ? "mid" : "slow";
    return (
      <span className={`latency ${cls}`} title={`实测 ${formatTime(latency.ts)}`}>
        {latency.ms} ms
      </span>
    );
  }
  return (
    <span className="latency fail" title={latency.error ?? "测速失败"}>
      失败
    </span>
  );
}

function NodeRow({
  node,
  selected,
  connected,
  testing,
  latency,
  onSelect,
  onRemove,
  onTest,
}: {
  node: NodeInfo;
  selected: boolean;
  connected: boolean;
  testing: boolean;
  latency: LatencyResult | undefined;
  onSelect: () => void;
  onRemove: () => void;
  onTest: () => void;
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
          <LatencyBadge node={node} testing={testing} latency={latency} />
        </div>
        <div className="node-meta">
          <span className={`badge proto-${node.protocol}`}>{protocolLabel(node.protocol)}</span>
          <span className="mono">
            {node.server}:{node.port}
          </span>
          {node.tls && <span className="badge tls">TLS</span>}
          {node.supported ? (
            <>
              <span className={`badge transport-${node.transport}`}>
                {node.transport === "grpc" ? "gRPC" : node.transport.toUpperCase()}
                {node.ws_path && node.ws_path !== "/"
                  ? " " + (node.ws_path.length > 20 ? node.ws_path.slice(0, 20) + "…" : node.ws_path)
                  : ""}
              </span>
              {node.cipher && <span className="badge cipher">{node.cipher}</span>}
              {node.ech && (
                <span className="badge ech" title={node.ech}>
                  ECH
                </span>
              )}
              {node.preferred_ip && (
                <span className="badge chain" title={`优选 IP ${node.preferred_ip}`}>
                  优选 IP
                </span>
              )}
            </>
          ) : (
            <span className="badge bad" title={node.error ?? ""}>
              不可用
            </span>
          )}
        </div>
        {!node.supported && node.error && <div className="node-error">{node.error}</div>}
      </div>
      <div className="node-actions">
        {node.supported && (
          <button
            className="mini-btn"
            title="测试延迟（通过节点请求测速地址）"
            disabled={testing}
            onClick={(e) => {
              e.stopPropagation();
              onTest();
            }}
          >
            {testing ? "…" : "测速"}
          </button>
        )}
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
    </div>
  );
}

export default function NodesTab({
  snap,
  setSnap,
  refresh,
  setNotice,
  busy,
  setBusy,
  onOpenLogs,
}: Props) {
  const [linkText, setLinkText] = useState("");
  const [subUrl, setSubUrl] = useState("");

  const selectedNode = useMemo(
    () => snap?.nodes.find((n) => n.id === snap.selected_id) ?? null,
    [snap],
  );
  const supportedNodes = useMemo(() => snap?.nodes.filter((n) => n.supported) ?? [], [snap]);
  const testingSet = useMemo(() => new Set(snap?.testing ?? []), [snap]);
  const latency = snap?.latency ?? {};
  const anyLatency = Object.keys(latency).length > 0;
  const allTesting =
    supportedNodes.length > 0 && supportedNodes.every((n) => testingSet.has(n.id));

  const reportImport = (res: ImportResult) => {
    setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
  };

  const doImportLinks = async () => {
    const text = linkText.trim();
    if (!text) {
      setNotice({
        kind: "info",
        text: "请粘贴分享链接（每行一个，支持 vless:// / trojan:// / ss://，含 WS / XHTTP / gRPC / ECH）",
      });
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
      setSnap(await api.removeNode(id));
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doTest = useCallback(
    async (ids?: string[]) => {
      try {
        const started = await api.testNodes(ids);
        if (started === 0) {
          setNotice({ kind: "info", text: "节点正在测速中，请稍候" });
        }
      } catch (err) {
        setNotice({ kind: "err", text: errorText(err) });
      }
    },
    [setNotice],
  );

  const doSetPreferred = async (nodeId: string, key: string | null) => {
    try {
      setSnap(await api.setNodePreferredIp(nodeId, key));
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doClearLatency = async () => {
    try {
      await api.clearLatency();
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const recentLogs = (snap?.logs ?? []).slice(-60);

  return (
    <div className="grid nodes-grid">
      <section className="col">
        <div className="card import-card">
          <div className="card-head">
            <h2>导入节点</h2>
            <span className="muted">vless:// · trojan:// · ss://（WS / XHTTP / gRPC / ECH）</span>
          </div>
          <textarea
            className="link-input"
            placeholder={"粘贴分享链接，每行一个（也支持 Base64 / Clash / Surge / sing-box / Shadowrocket 订阅内容）：\nvless://uuid@host:443?security=tls&type=ws&path=%2Fws#节点名称\ntrojan://password@host:443?security=tls&type=xhttp&path=%2F#节点名称\nss://base64(method:password)@host:443?type=ws&security=tls&path=%2Fws#节点名称"}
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
            <div className="head-actions">
              <span className="muted">可用 {supportedNodes.length}</span>
              {anyLatency && (
                <button className="ghost-btn small" onClick={doClearLatency}>
                  清除结果
                </button>
              )}
              <button
                className="ghost-btn small"
                onClick={() => void doTest()}
                disabled={supportedNodes.length === 0 || allTesting}
              >
                {allTesting ? "测速中…" : "全部测速"}
              </button>
            </div>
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
                connected={snap.connected && snap.connected_id === node.id}
                testing={testingSet.has(node.id)}
                latency={latency[node.id]}
                onSelect={() => void doSelect(node.id)}
                onRemove={() => void doRemove(node.id)}
                onTest={() => void doTest([node.id])}
              />
            ))}
          </div>
        </div>
      </section>

      <section className="col">
        <div className="card detail-card">
          <div className="card-head">
            <h2>当前节点</h2>
            {selectedNode && (
              <span className="muted">
                {selectedNode.source === "manual" ? "手动导入" : selectedNode.source ?? ""}
              </span>
            )}
          </div>
          {selectedNode ? (
            <div className="detail-grid">
              <div className="detail-item wide">
                <label>名称</label>
                <div className="detail-value">{selectedNode.name}</div>
              </div>
              <div className="detail-item">
                <label>协议 / 传输</label>
                <div className="detail-value">
                  {protocolLabel(selectedNode.protocol)} ·{" "}
                  {selectedNode.transport === "grpc" ? "gRPC" : selectedNode.transport.toUpperCase()}
                  {selectedNode.cipher ? ` · ${selectedNode.cipher}` : ""}
                </div>
              </div>
              <div className="detail-item">
                <label>服务器</label>
                <div className="detail-value mono">
                  {selectedNode.server}:{selectedNode.port}
                </div>
              </div>
              <div className="detail-item">
                <label>TLS / SNI</label>
                <div className="detail-value">
                  {selectedNode.tls ? selectedNode.sni ?? selectedNode.server : "关闭"}
                </div>
              </div>
              <div className="detail-item">
                <label>{selectedNode.transport === "grpc" ? "Service Name" : "路径"}</label>
                <div className="detail-value mono">{selectedNode.ws_path || "—"}</div>
              </div>
              <div className="detail-item">
                <label>Host / Early Data</label>
                <div className="detail-value mono">
                  {selectedNode.ws_host ?? "—"} / {selectedNode.early_data ?? "—"}
                </div>
              </div>
              <div className="detail-item">
                <label>ECH</label>
                <div className="detail-value mono" title={selectedNode.ech ?? ""}>
                  {selectedNode.ech ?? "未启用"}
                </div>
              </div>
              <div className="detail-item">
                <label>延迟</label>
                <div className="detail-value">
                  {testingSet.has(selectedNode.id) ? (
                    <span className="latency testing">测速中…</span>
                  ) : latency[selectedNode.id] ? (
                    latency[selectedNode.id].ok ? (
                      <span
                        className={`latency ${
                          (latency[selectedNode.id].ms ?? 9999) < 300
                            ? "fast"
                            : (latency[selectedNode.id].ms ?? 9999) < 800
                              ? "mid"
                              : "slow"
                        }`}
                      >
                        {latency[selectedNode.id].ms} ms
                      </span>
                    ) : (
                      <span className="err-text" title={latency[selectedNode.id].error ?? ""}>
                        {latency[selectedNode.id].error ?? "测速失败"}
                      </span>
                    )
                  ) : (
                    <span className="muted">未测试</span>
                  )}
                </div>
              </div>
              <div className="detail-item wide">
                <label>优选 IP</label>
                <div className="detail-value">
                  <select
                    className="text-input"
                    value={selectedNode.preferred_ip ?? ""}
                    onChange={(e) => void doSetPreferred(selectedNode.id, e.target.value || null)}
                  >
                    <option value="">不使用（使用节点原地址 {selectedNode.server}:{selectedNode.port}）</option>
                    {(snap?.preferred_entries ?? []).map((entry) => (
                      <option key={entry.key} value={entry.key}>
                        {entry.name} · {entry.address}:{entry.port}
                        {entry.chain ? ` · 链式 ${entry.chain}` : ""}
                      </option>
                    ))}
                  </select>
                  {(snap?.preferred_entries ?? []).length === 0 && (
                    <span className="muted">
                      尚无优选 IP：在「设置 → 优选 IP 列表」粘贴列表并保存后，可在这里为节点选择。
                    </span>
                  )}
                </div>
              </div>
              <div className="detail-item wide">
                <label>状态</label>
                <div className="detail-value">
                  {selectedNode.supported ? (
                    <span className="ok-text">可连接</span>
                  ) : (
                    <span className="err-text">{selectedNode.error ?? "当前不可用"}</span>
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
        </div>

        <div className="card logs-card">
          <div className="card-head">
            <h2>最近日志</h2>
            <button className="ghost-btn small" onClick={onOpenLogs}>
              查看全部 →
            </button>
          </div>
          <div className="log-view">
            {recentLogs.length === 0 && <div className="log-empty">暂无日志</div>}
            {recentLogs.map((entry, i) => (
              <div key={`${entry.ts}-${i}`} className={`log-line ${entry.level}`}>
                <span className="log-time">{formatTime(entry.ts)}</span>
                <span className="log-level">{entry.level.toUpperCase()}</span>
                <span className="log-msg">{entry.message}</span>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
