import { useEffect, useMemo, useRef, useState } from "react";
import { copyText, formatTime, LogEntry } from "./api";

interface Props {
  logs: LogEntry[];
  onClear: () => void;
}

const LEVELS = ["all", "info", "warn", "error", "debug"] as const;
type LevelFilter = (typeof LEVELS)[number];

const LEVEL_LABEL: Record<LevelFilter, string> = {
  all: "全部",
  info: "INFO",
  warn: "WARN",
  error: "ERROR",
  debug: "DEBUG",
};

export default function LogsTab({ logs, onClear }: Props) {
  const [level, setLevel] = useState<LevelFilter>("all");
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(() => {
    try {
      return localStorage.getItem("v2rayn.logAutoScroll") !== "0";
    } catch {
      return true;
    }
  });
  const [copied, setCopied] = useState(false);
  const viewRef = useRef<HTMLDivElement | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((entry) => {
      if (level !== "all" && entry.level !== level) return false;
      if (q && !entry.message.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, level, query]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { info: 0, warn: 0, error: 0, debug: 0 };
    for (const entry of logs) c[entry.level] = (c[entry.level] ?? 0) + 1;
    return c;
  }, [logs]);

  useEffect(() => {
    try {
      localStorage.setItem("v2rayn.logAutoScroll", autoScroll ? "1" : "0");
    } catch {
      /* ignore */
    }
  }, [autoScroll]);

  useEffect(() => {
    if (!autoScroll) return;
    const el = viewRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [filtered.length, filtered[filtered.length - 1]?.ts, autoScroll]);

  const doCopy = async () => {
    const text = filtered
      .map((e) => `${formatTime(e.ts)} [${e.level.toUpperCase()}] ${e.message}`)
      .join("\n");
    if (await copyText(text)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  };

  return (
    <div className="card logs-page">
      <div className="logs-toolbar">
        <div className="level-filter">
          {LEVELS.map((lv) => (
            <button
              key={lv}
              className={`filter-chip${level === lv ? " active" : ""}`}
              onClick={() => setLevel(lv)}
            >
              {LEVEL_LABEL[lv]}
              {lv !== "all" && <span className="chip-count">{counts[lv] ?? 0}</span>}
            </button>
          ))}
        </div>
        <input
          className="text-input search-input"
          placeholder="搜索日志内容…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          spellCheck={false}
        />
        <label className="check-label">
          <input
            type="checkbox"
            checked={autoScroll}
            onChange={(e) => setAutoScroll(e.target.checked)}
          />
          自动滚动
        </label>
        <button className="ghost-btn small" onClick={doCopy} disabled={filtered.length === 0}>
          {copied ? "已复制" : "复制筛选结果"}
        </button>
        <button className="ghost-btn small danger" onClick={onClear} disabled={logs.length === 0}>
          清空日志
        </button>
      </div>
      <div className="logs-count muted">
        显示 {filtered.length} / {logs.length} 条（缓冲最多保留 400 条）
      </div>
      <div className="log-view logs-full" ref={viewRef}>
        {filtered.length === 0 && (
          <div className="log-empty">{logs.length === 0 ? "暂无日志" : "没有匹配的日志"}</div>
        )}
        {filtered.map((entry, i) => (
          <div key={`${entry.ts}-${i}`} className={`log-line ${entry.level}`}>
            <span className="log-time">{formatTime(entry.ts)}</span>
            <span className="log-level">{entry.level.toUpperCase()}</span>
            <span className="log-msg">{entry.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
