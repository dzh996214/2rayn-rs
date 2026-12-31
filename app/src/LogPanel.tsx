import { useEffect, useMemo, useRef, useState } from "react";
import { api, errorText, formatTime, LogEntry, Notice, protocolLabel, Snapshot } from "./api";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  setNotice: (n: Notice | null) => void;
  onClear: () => Promise<void>;
  onOpenSettings: () => void;
}

const LEVELS = ["ALL", "INFO", "WARN", "ERROR", "DEBUG"];

export default function LogPanel({ snap, setSnap, setNotice, onClear, onOpenSettings }: Props) {
  const [collapsed, setCollapsed] = useState(false);
  const [tab, setTab] = useState<"logs" | "detail">("logs");
  const [level, setLevel] = useState("ALL");
  const [autoScroll, setAutoScroll] = useState(true);
  const logRef = useRef<HTMLDivElement | null>(null);

  const logs = snap?.logs ?? [];
  const filtered = useMemo(() => {
    if (level === "ALL") return logs;
    return logs.filter((l) => l.level.toUpperCase() === level);
  }, [logs, level]);

  useEffect(() => {
    if (tab === "logs" && autoScroll && logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [filtered.length, tab, autoScroll, collapsed]);

  const activeNode = snap?.nodes.find((n) => n.id === snap?.selected_id) ?? null;
  const latency = activeNode ? snap?.latency[activeNode.id] : undefined;
  const testing = activeNode ? (snap?.testing ?? []).includes(activeNode.id) : false;

  const doSetPreferred = async (nodeId: string, key: string | null) => {
    try {
      setSnap(await api.setNodePreferredIp(nodeId, key));
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  return (
    <section className={`log-panel${collapsed ? " collapsed" : ""}`}>
      <div className="log-head">
        <div className="log-tabs">
          <button
            className={`log-tab${tab === "logs" ? " active" : ""}`}
            onClick={() => {
              setTab("logs");
              setCollapsed(false);
            }}
          >
            日志
            <span className="tab-count">{logs.length}</span>
          </button>
          <button
            className={`log-tab${tab === "detail" ? " active" : ""}`}
            onClick={() => {
              setTab("detail");
              setCollapsed(false);
            }}
          >
            活动节点详情
          </button>
        </div>
        {tab === "logs" && !collapsed && (
          <div className="log-tools">
            <select className="text-input tiny" value={level} onChange={(e) => setLevel(e.target.value)}>
              {LEVELS.map((l) => (
                <option key={l} value={l}>
                  {l === "ALL" ? "全部级别" : l}
                </option>
              ))}
            </select>
            <label className="check-label">
              <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
              自动滚动
            </label>
            <button className="ghost-btn tiny" onClick={() => void onClear()}>
              清空日志
            </button>
          </div>
        )}
        <span className="toolbar-spacer" />
        <button
          className="ghost-btn tiny"
          onClick={() => setCollapsed(!collapsed)}
          title={collapsed ? "展开面板" : "折叠面板"}
        >
          {collapsed ? "展开 ▴" : "折叠 ▾"}
        </button>
      </div>

      {!collapsed && tab === "logs" && (
        <div className="log-body" ref={logRef}>
          {filtered.length === 0 ? (
            <div className="log-empty">暂无日志</div>
          ) : (
            filtered.map((entry: LogEntry, idx: number) => (
              <div key={`${entry.ts}-${idx}`} className={`log-line level-${entry.level.toLowerCase()}`}>
                <span className="log-time">{formatTime(entry.ts)}</span>
                <span className={`log-level lvl-${entry.level.toLowerCase()}`}>{entry.level.toUpperCase()}</span>
                <span className="log-msg">{entry.message}</span>
              </div>
            ))
          )}
        </div>
      )}

      {!collapsed && tab === "detail" && (
        <div className="detail-body">
          {!activeNode ? (
            <div className="log-empty">未选择活动节点：在节点表格中单击或双击选择节点</div>
          ) : (
            <div className="detail-grid">
              <div className="detail-item wide">
                <label>备注</label>
                <div className="detail-value">{activeNode.name}</div>
              </div>
              <div className="detail-item">
                <label>类型 / 传输</label>
                <div className="detail-value">
                  {protocolLabel(activeNode.protocol)} ·{" "}
                  {activeNode.transport === "grpc" ? "gRPC" : activeNode.transport.toUpperCase()}
                  {activeNode.cipher ? ` · ${activeNode.cipher}` : ""}
                </div>
              </div>
              <div className="detail-item">
                <label>地址</label>
                <div className="detail-value mono">
                  {activeNode.server}:{activeNode.port}
                </div>
              </div>
              <div className="detail-item">
                <label>TLS / SNI</label>
                <div className="detail-value">
                  {activeNode.tls ? activeNode.sni ?? activeNode.server : "关闭"}
                </div>
              </div>
              <div className="detail-item">
                <label>{activeNode.transport === "grpc" ? "Service Name" : "路径"}</label>
                <div className="detail-value mono">{activeNode.ws_path || "—"}</div>
              </div>
              <div className="detail-item">
                <label>Host / Early Data</label>
                <div className="detail-value mono">
                  {activeNode.ws_host ?? "—"} / {activeNode.early_data ?? "—"}
                </div>
              </div>
              <div className="detail-item">
                <label>ECH</label>
                <div className="detail-value mono" title={activeNode.ech ?? ""}>
                  {activeNode.ech ?? "未启用"}
                </div>
              </div>
              <div className="detail-item">
                <label>延迟</label>
                <div className="detail-value">
                  {testing ? (
                    <span className="cell-muted">测速中…</span>
                  ) : latency?.ok && latency.ms != null ? (
                    <span className="latency">{latency.ms} ms</span>
                  ) : latency ? (
                    <span className="cell-err" title={latency.error ?? ""}>
                      {latency.error ?? "测速失败"}
                    </span>
                  ) : (
                    <span className="cell-muted">未测试</span>
                  )}
                </div>
              </div>
              <div className="detail-item wide">
                <label>优选 IP</label>
                <div className="detail-value">
                  <select
                    className="text-input"
                    value={activeNode.preferred_ip ?? ""}
                    onChange={(e) => void doSetPreferred(activeNode.id, e.target.value || null)}
                  >
                    <option value="">
                      不使用（节点原地址 {activeNode.server}:{activeNode.port}）
                    </option>
                    {(snap?.preferred_entries ?? []).map((entry) => (
                      <option key={entry.key} value={entry.key}>
                        {entry.address}:{entry.port}
                        {entry.name ? ` · ${entry.name}` : ""}
                        {entry.chain ? " · 链式" : ""}
                      </option>
                    ))}
                  </select>
                  <button className="ghost-btn tiny" onClick={onOpenSettings}>
                    配置优选 IP
                  </button>
                </div>
              </div>
              <div className="detail-item">
                <label>状态</label>
                <div className="detail-value">
                  {activeNode.supported ? (
                    snap?.connected && snap.connected_id === activeNode.id ? (
                      <span className="ok-text">已连接</span>
                    ) : (
                      <span className="ok-text">可连接</span>
                    )
                  ) : (
                    <span className="cell-err">{activeNode.error ?? "不可用"}</span>
                  )}
                </div>
              </div>
              <div className="detail-item">
                <label>来源</label>
                <div className="detail-value mono" title={activeNode.source ?? ""}>
                  {activeNode.source ?? "manual"}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
