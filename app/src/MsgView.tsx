import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, errorText, LogEntry, Snapshot } from "./api";
import { Icon, MenuItemDef, PopupMenu } from "./ui";
import { useT } from "./i18n";

const MAX_RENDERED_LOGS = 500;

function pad(n: number, w = 2): string {
  return String(n).padStart(w, "0");
}

function formatLog(e: LogEntry): string {
  const d = new Date(e.ts);
  const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}0`;
  const level = (e.level || "info").toUpperCase();
  return `${date} ${time} - ${level} ${e.message}`;
}

const LEVELS = ["all", "info", "warning", "error"] as const;
type LevelFilter = (typeof LEVELS)[number];

export function MsgView({
  snap,
  refresh,
  toast,
}: {
  snap: Snapshot;
  refresh: () => Promise<void>;
  toast: (kind: "ok" | "err" | "info", text: string) => void;
}) {
  const { t } = useT();
  const [filter, setFilter] = useState(() => localStorage.getItem("v2rayn.msg.filter") ?? "");
  const [level, setLevel] = useState<LevelFilter>(() => {
    const saved = localStorage.getItem("v2rayn.msg.level");
    return LEVELS.includes(saved as LevelFilter) ? (saved as LevelFilter) : "all";
  });
  const [autoRefresh, setAutoRefresh] = useState(
    () => localStorage.getItem("v2rayn.msg.autorefresh") !== "0",
  );
  const [autoScroll, setAutoScroll] = useState(
    () => localStorage.getItem("v2rayn.msg.autoscroll") !== "0",
  );
  const [menu, setMenu] = useState<{ x: number; y: number; items: MenuItemDef[] } | null>(null);
  const textRef = useRef<HTMLDivElement>(null);
  const frozenRef = useRef<string>("");

  useEffect(() => {
    localStorage.setItem("v2rayn.msg.filter", filter);
  }, [filter]);
  useEffect(() => {
    localStorage.setItem("v2rayn.msg.level", level);
  }, [level]);
  useEffect(() => {
    localStorage.setItem("v2rayn.msg.autorefresh", autoRefresh ? "1" : "0");
  }, [autoRefresh]);
  useEffect(() => {
    localStorage.setItem("v2rayn.msg.autoscroll", autoScroll ? "1" : "0");
  }, [autoScroll]);

  const lines = useMemo(() => {
    const entries = level === "all" ? snap.logs : snap.logs.filter((e) => (e.level || "info").toLowerCase() === level);
    return entries.slice(-MAX_RENDERED_LOGS).map(formatLog);
  }, [snap.logs, level]);

  const filteredText = useMemo(() => {
    const pattern = filter.trim();
    if (!pattern) return lines.join("\n");
    let re: RegExp | null = null;
    try {
      re = new RegExp(pattern);
    } catch {
      re = null;
    }
    return lines
      .filter((line) => (re ? re.test(line) : line.toLowerCase().includes(pattern.toLowerCase())))
      .join("\n");
  }, [lines, filter]);

  const shown = autoRefresh ? filteredText : frozenRef.current || filteredText;
  const lineCount = shown ? shown.split("\n").length : 0;

  useEffect(() => {
    if (!autoRefresh) frozenRef.current = filteredText;
  }, [autoRefresh, filteredText]);

  useEffect(() => {
    if (!autoScroll || !textRef.current) return;
    textRef.current.scrollTop = textRef.current.scrollHeight;
  }, [shown, autoScroll]);

  const copyAll = useCallback(async () => {
    const ok = await copyText(shown);
    toast(ok ? "ok" : "err", ok ? t("已复制所有日志") : t("复制到剪贴板失败"));
  }, [shown, toast, t]);

  const clearAll = useCallback(async () => {
    try {
      await api.clearLogs();
      frozenRef.current = "";
      await refresh();
    } catch (e) {
      toast("err", errorText(e));
    }
  }, [refresh, toast]);

  const openMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    const selection = window.getSelection()?.toString() ?? "";
    setMenu({
      x: e.clientX,
      y: e.clientY,
      items: [
        {
          key: "selectAll",
          label: t("全选"),
          icon: "List",
          shortcut: "Ctrl+A",
          onClick: () => {
            if (!textRef.current) return;
            const range = document.createRange();
            range.selectNodeContents(textRef.current);
            const sel = window.getSelection();
            sel?.removeAllRanges();
            sel?.addRange(range);
          },
        },
        {
          key: "copy",
          label: t("复制"),
          icon: "Copy",
          shortcut: "Ctrl+C",
          disabled: !selection,
          onClick: () => void copyText(selection),
        },
        { key: "copyAll", label: t("复制所有"), icon: "Copy", onClick: () => void copyAll() },
        { key: "sep", separator: true },
        { key: "clear", label: t("清除所有"), icon: "Delete", danger: true, onClick: () => void clearAll() },
      ],
    });
  };

  const levelLabel: Record<LevelFilter, string> = {
    all: t("全部"),
    info: "INFO",
    warning: t("警告"),
    error: t("错误"),
  };

  return (
    <div className="msg">
      <div className="msg-toolbar">
        <div className="msg-filter-wrap">
          <span className="msg-filter-icon">
            <Icon name="Search" size={13} />
          </span>
          <input
            className="tbx msg-filter"
            placeholder={t("过滤器 (支持正则)")}
            title={t("过滤器 (支持正则)")}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
        <div className="msg-levels" role="group" title={t("级别")}>
          {LEVELS.map((lv) => (
            <button
              key={lv}
              type="button"
              className={`msg-level ${level === lv ? "active" : ""} lv-${lv}`}
              onClick={() => setLevel(lv)}
            >
              {levelLabel[lv]}
            </button>
          ))}
        </div>
        <span className="msg-toolbar-sep" />
        <button type="button" className="icon-btn" title={t("复制所有日志")} onClick={() => void copyAll()}>
          <Icon name="Copy" />
        </button>
        <button type="button" className="icon-btn" title={t("清除日志")} onClick={() => void clearAll()}>
          <Icon name="Delete" />
        </button>
        <span className="msg-toolbar-sep" />
        <label className="msg-toggle">
          <button
            type="button"
            role="switch"
            aria-checked={autoRefresh}
            className={`switch ${autoRefresh ? "on" : ""}`}
            onClick={() => setAutoRefresh((v) => !v)}
          />
          <span className="label">{t("自动刷新")}</span>
        </label>
        <label className="msg-toggle">
          <button
            type="button"
            role="switch"
            aria-checked={autoScroll}
            className={`switch ${autoScroll ? "on" : ""}`}
            onClick={() => setAutoScroll((v) => !v)}
          />
          <span className="label">{t("自动滚动到末尾")}</span>
        </label>
        <span className="spacer" />
        <span className="msg-count">{t("{count} 行", { count: lineCount })}</span>
      </div>
      <div
        className="msg-text"
        ref={textRef}
        onContextMenu={openMenu}
        onKeyDown={(e) => {
          if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") {
            e.preventDefault();
            if (!textRef.current) return;
            const range = document.createRange();
            range.selectNodeContents(textRef.current);
            const sel = window.getSelection();
            sel?.removeAllRanges();
            sel?.addRange(range);
          }
        }}
        tabIndex={0}
      >
        {shown || (
          <div className="msg-empty">
            <Icon name="List" size={18} />
            <span>{t("暂无日志")}</span>
          </div>
        )}
      </div>
      {menu && <PopupMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
}
