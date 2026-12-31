import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  BackupFileView,
  errorText,
  humanBytes,
  Snapshot,
} from "./api";
import { Dialog } from "./ui";
import { ToastFn } from "./dialogs";

function formatDuration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export function TrafficHistoryDialog({
  snap,
  onClose,
}: {
  snap: Snapshot;
  onClose: () => void;
}) {
  const history = snap.traffic_history ?? [];
  const maxValue = useMemo(() => {
    let max = 1;
    for (const day of history) {
      max = Math.max(max, day.proxy_up, day.proxy_down, day.direct_up, day.direct_down);
    }
    return max;
  }, [history]);
  const today = history[history.length - 1];
  const series: { key: "proxy_up" | "proxy_down" | "direct_up" | "direct_down"; label: string; color: string }[] = [
    { key: "proxy_up", label: "代理上传", color: "#4f8ef7" },
    { key: "proxy_down", label: "代理下载", color: "#2ecc71" },
    { key: "direct_up", label: "直连上传", color: "#f5a623" },
    { key: "direct_down", label: "直连下载", color: "#9b59b6" },
  ];
  return (
    <Dialog
      title="流量统计（今日 / 最近 7 天）"
      width={860}
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
          关闭
        </button>
      }
    >
      <div className="row wrap" style={{ gap: 12, marginBottom: 10 }}>
        <div className="card" style={{ flex: 1, minWidth: 180, margin: 0 }}>
          <div className="muted small">今日代理流量</div>
          <div style={{ fontSize: "calc(15 * var(--u))" }}>
            ↑ {humanBytes(today?.proxy_up ?? snap.traffic.today_up)} / ↓ {humanBytes(today?.proxy_down ?? snap.traffic.today_down)}
          </div>
        </div>
        <div className="card" style={{ flex: 1, minWidth: 180, margin: 0 }}>
          <div className="muted small">今日直连流量</div>
          <div style={{ fontSize: "calc(15 * var(--u))" }}>
            ↑ {humanBytes(today?.direct_up ?? 0)} / ↓ {humanBytes(today?.direct_down ?? 0)}
          </div>
        </div>
        <div className="card" style={{ flex: 1, minWidth: 180, margin: 0 }}>
          <div className="muted small">累计流量</div>
          <div style={{ fontSize: "calc(15 * var(--u))" }}>
            ↑ {humanBytes(snap.traffic.total_up)} / ↓ {humanBytes(snap.traffic.total_down)}
          </div>
        </div>
      </div>

      <div className="row wrap" style={{ gap: 12, marginBottom: 6 }}>
        {series.map((s) => (
          <span key={s.key} className="row" style={{ gap: 4 }}>
            <span
              style={{
                display: "inline-block",
                width: "calc(10 * var(--u))",
                height: "calc(10 * var(--u))",
                background: s.color,
                borderRadius: 2,
              }}
            />
            <span className="muted small">{s.label}</span>
          </span>
        ))}
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "flex-end",
          gap: "calc(10 * var(--u))",
          height: "calc(170 * var(--u))",
          padding: "calc(8 * var(--u))",
          border: "1px solid var(--border)",
          borderRadius: 4,
          marginBottom: 10,
        }}
      >
        {history.map((day) => (
          <div key={day.date} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", height: "100%" }}>
            <div style={{ flex: 1, width: "100%", display: "flex", alignItems: "flex-end", justifyContent: "center", gap: "calc(2 * var(--u))" }}>
              {series.map((s) => {
                const value = day[s.key];
                const heightPct = value > 0 ? Math.max(1.5, (value / maxValue) * 100) : 0;
                return (
                  <div
                    key={s.key}
                    title={`${day.date} ${s.label}: ${humanBytes(value)}`}
                    style={{
                      width: "18%",
                      maxWidth: "calc(14 * var(--u))",
                      height: `${heightPct}%`,
                      background: s.color,
                      borderRadius: "2px 2px 0 0",
                    }}
                  />
                );
              })}
            </div>
            <div className="muted small" style={{ marginTop: 4, whiteSpace: "nowrap" }}>
              {day.date.slice(5)}
            </div>
          </div>
        ))}
        {history.length === 0 && (
          <div className="empty-grid" style={{ flex: 1 }}>
            暂无流量数据
          </div>
        )}
      </div>

      <div style={{ border: "1px solid var(--border)", borderRadius: 4, overflow: "auto", maxHeight: "32vh" }}>
        <table className="table-simple" style={{ width: "100%" }}>
          <thead>
            <tr>
              <th>日期</th>
              <th>代理上传</th>
              <th>代理下载</th>
              <th>直连上传</th>
              <th>直连下载</th>
              <th>合计</th>
            </tr>
          </thead>
          <tbody>
            {[...history].reverse().map((day) => {
              const total = day.proxy_up + day.proxy_down + day.direct_up + day.direct_down;
              return (
                <tr key={day.date}>
                  <td>{day.date}{day === today ? "（今日）" : ""}</td>
                  <td>{humanBytes(day.proxy_up)}</td>
                  <td>{humanBytes(day.proxy_down)}</td>
                  <td>{humanBytes(day.direct_up)}</td>
                  <td>{humanBytes(day.direct_down)}</td>
                  <td>{humanBytes(total)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Dialog>
  );
}

export function ConnectionsDialog({
  snap,
  refresh,
  toast,
  onClose,
}: {
  snap: Snapshot;
  refresh: () => Promise<void>;
  toast: ToastFn;
  onClose: () => void;
}) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const connections = snap.connections ?? [];

  const closeOne = async (id: number) => {
    setBusyId(id);
    try {
      await api.closeConnection(id);
      await refresh();
      toast("ok", `已关闭连接 #${id}`);
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setBusyId(null);
    }
  };

  const closeAll = async () => {
    try {
      const count = await api.closeAllConnections();
      await refresh();
      toast("ok", `已关闭 ${count} 个连接`);
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  return (
    <Dialog
      title="连接列表"
      width={960}
      onClose={onClose}
      footer={
        <>
          <span className="hint">活动连接 {connections.length} 个（每秒自动刷新）</span>
          <button type="button" className="btn btn-default" disabled={connections.length === 0} onClick={() => void closeAll()}>
            关闭全部
          </button>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} onClick={onClose}>
            关闭
          </button>
        </>
      }
    >
      <div style={{ border: "1px solid var(--border)", borderRadius: 4, overflow: "auto", maxHeight: "58vh" }}>
        <table className="table-simple" style={{ width: "100%" }}>
          <thead>
            <tr>
              <th>源地址</th>
              <th>目标</th>
              <th>节点</th>
              <th>协议</th>
              <th>上传</th>
              <th>下载</th>
              <th>时长</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {connections.map((c) => (
              <tr key={c.id}>
                <td>{c.source}</td>
                <td>{c.target}</td>
                <td title={c.node_id}>{c.node || "-"}</td>
                <td>{c.protocol}</td>
                <td>{humanBytes(c.up)}</td>
                <td>{humanBytes(c.down)}</td>
                <td>{formatDuration(c.duration_ms)}</td>
                <td>
                  <button
                    type="button"
                    className="btn btn-default"
                    disabled={busyId === c.id}
                    onClick={() => void closeOne(c.id)}
                  >
                    关闭
                  </button>
                </td>
              </tr>
            ))}
            {connections.length === 0 && (
              <tr>
                <td colSpan={8} style={{ textAlign: "center", color: "var(--text-2)", padding: 24 }}>
                  暂无活动连接（本地混合入站 / SOCKS5 连接会显示在这里）
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </Dialog>
  );
}

export function BackupDialog({
  refresh,
  toast,
  onClose,
}: {
  refresh: () => Promise<void>;
  toast: ToastFn;
  onClose: () => void;
}) {
  const [backups, setBackups] = useState<BackupFileView[]>([]);
  const [selectedPath, setSelectedPath] = useState("");
  const [mode, setMode] = useState<"overwrite" | "merge">("overwrite");
  const [customPath, setCustomPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [pending, setPending] = useState<{ path: string; mode: "overwrite" | "merge" } | null>(null);
  const [message, setMessage] = useState("");

  const load = useCallback(async () => {
    try {
      const list = await api.listBackups();
      setBackups(list);
      setSelectedPath((prev) => {
        if (prev && list.some((b) => b.path === prev)) return prev;
        return list[0]?.path ?? "";
      });
    } catch (e) {
      toast("err", errorText(e));
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const exportBackup = async () => {
    setExporting(true);
    try {
      const path = await api.exportBackup();
      toast("ok", `已导出备份：${path}`);
      setMessage(`已导出备份：${path}`);
      await load();
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setExporting(false);
    }
  };

  const doImport = async (path: string, importMode: "overwrite" | "merge") => {
    if (!path.trim()) {
      toast("err", "请先选择备份文件或填写备份路径");
      return;
    }
    setBusy(true);
    try {
      const result = await api.importBackup(path.trim(), importMode);
      setMessage(result.message);
      toast("ok", result.message);
      setPending(null);
      await refresh();
      await load();
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const requestImport = (path: string) => {
    if (!path.trim()) {
      toast("err", "请先选择备份文件或填写备份路径");
      return;
    }
    if (mode === "overwrite") {
      setPending({ path, mode });
    } else {
      void doImport(path, "merge");
    }
  };

  return (
    <Dialog
      title="备份和还原"
      width={820}
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
          关闭
        </button>
      }
    >
      <div className="card">
        <div className="card-title">导出备份</div>
        <div className="muted small" style={{ marginBottom: 8 }}>
          导出 zip 备份（manifest.json、store.json、nodes.json、subscriptions.json、settings.json、routing.json、dns.json），
          包含节点、订阅分组、路由与 DNS 设置。备份保存在应用数据目录的 backups/ 下。
        </div>
        <button type="button" className="btn btn-primary" disabled={exporting} onClick={() => void exportBackup()}>
          {exporting ? "正在导出…" : "导出当前配置备份"}
        </button>
      </div>

      <div className="card">
        <div className="card-title">从备份恢复</div>
        <div className="row wrap" style={{ gap: 16, marginBottom: 8 }}>
          <label className="checkbox">
            <input type="radio" checked={mode === "overwrite"} onChange={() => setMode("overwrite")} />
            <span>覆盖当前配置（恢复备份中的设置、节点与订阅）</span>
          </label>
          <label className="checkbox">
            <input type="radio" checked={mode === "merge"} onChange={() => setMode("merge")} />
            <span>合并（追加不重复的节点与订阅，保留当前设置）</span>
          </label>
        </div>

        <div style={{ border: "1px solid var(--border)", borderRadius: 4, overflow: "auto", maxHeight: "26vh", marginBottom: 8 }}>
          <table className="table-simple" style={{ width: "100%" }}>
            <thead>
              <tr>
                <th>备份文件</th>
                <th>大小</th>
                <th>修改时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {backups.map((b) => (
                <tr
                  key={b.path}
                  className={selectedPath === b.path ? "selected" : ""}
                  onClick={() => setSelectedPath(b.path)}
                >
                  <td title={b.path}>{b.name}</td>
                  <td>{humanBytes(b.size)}</td>
                  <td>{new Date(b.modified_ms).toLocaleString()}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-default"
                      disabled={busy}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedPath(b.path);
                        requestImport(b.path);
                      }}
                    >
                      导入
                    </button>
                  </td>
                </tr>
              ))}
              {backups.length === 0 && (
                <tr>
                  <td colSpan={4} style={{ textAlign: "center", color: "var(--text-2)", padding: 18 }}>
                    暂无备份文件，点击上方「导出当前配置备份」生成
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="row" style={{ gap: 8, marginBottom: 8 }}>
          <input
            className="tbx"
            style={{ flex: 1 }}
            placeholder="或输入备份 zip 的完整路径"
            value={customPath}
            onChange={(e) => setCustomPath(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-default"
            disabled={busy || !customPath.trim()}
            onClick={() => requestImport(customPath)}
          >
            导入该路径
          </button>
        </div>

        {pending && (
          <div className="notice" style={{ marginBottom: 8 }}>
            <div style={{ marginBottom: 6 }}>
              覆盖模式将断开当前连接，并用备份「{pending.path}」替换当前全部节点、订阅分组与设置，确定继续？
            </div>
            <div className="row" style={{ gap: 8 }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void doImport(pending.path, pending.mode)}
              >
                {busy ? "正在导入…" : "确认覆盖导入"}
              </button>
              <button type="button" className="btn btn-default" disabled={busy} onClick={() => setPending(null)}>
                取消
              </button>
            </div>
          </div>
        )}
        {message && <div className="notice ok" style={{ marginBottom: 0 }}>{message}</div>}
      </div>
    </Dialog>
  );
}
