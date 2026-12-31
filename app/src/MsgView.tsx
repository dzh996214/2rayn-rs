import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, errorText, LogEntry, Snapshot } from "./api";
import { Icon, MenuItemDef, PopupMenu } from "./ui";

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

export function MsgView({
  snap,
  refresh,
  toast,
}: {
  snap: Snapshot;
  refresh: () => Promise<void>;
  toast: (kind: "ok" | "err" | "info", text: string) => void;
}) {
  const [filter, setFilter] = useState(() => localStorage.getItem("v2rayn.msg.filter") ?? "");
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
    localStorage.setItem("v2rayn.msg.autorefresh", autoRefresh ? "1" : "0");
  }, [autoRefresh]);
  useEffect(() => {
    localStorage.setItem("v2rayn.msg.autoscroll", autoScroll ? "1" : "0");
  }, [autoScroll]);

  const lines = useMemo(
    () => snap.logs.slice(-MAX_RENDERED_LOGS).map(formatLog),
    [snap.logs],
  );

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

  useEffect(() => {
    if (!autoRefresh) frozenRef.current = filteredText;
  }, [autoRefresh, filteredText]);

  useEffect(() => {
    if (!autoScroll || !textRef.current) return;
    textRef.current.scrollTop = textRef.current.scrollHeight;
  }, [shown, autoScroll]);

  const copyAll = useCallback(async () => {
    const ok = await copyText(shown);
    toast(ok ? "ok" : "err", ok ? "已复制所有日志" : "复制到剪贴板失败");
  }, [shown, toast]);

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
          label: "全选",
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
          label: "复制",
          shortcut: "Ctrl+C",
          disabled: !selection,
          onClick: () => void copyText(selection),
        },
        { key: "copyAll", label: "复制所有", onClick: () => void copyAll() },
        { key: "clear", label: "清除所有", onClick: () => void clearAll() },
      ],
    });
  };

  return (
    <div className="msg">
      <div className="msg-toolbar">
        <input
          className="tbx"
          style={{ width: "calc(170 * var(--u))" }}
          placeholder="过滤器 (支持正则)"
          title="过滤器 (支持正则)"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <button type="button" className="icon-btn" title="复制所有" onClick={() => void copyAll()}>
          <Icon name="Copy" />
        </button>
        <button type="button" className="icon-btn" title="清除所有" onClick={() => void clearAll()}>
          <Icon name="Delete" />
        </button>
        <span className="label">自动刷新</span>
        <button
          type="button"
          role="switch"
          aria-checked={autoRefresh}
          className={`switch ${autoRefresh ? "on" : ""}`}
          onClick={() => setAutoRefresh((v) => !v)}
        />
        <span className="label">自动滚动到末尾</span>
        <button
          type="button"
          role="switch"
          aria-checked={autoScroll}
          className={`switch ${autoScroll ? "on" : ""}`}
          onClick={() => setAutoScroll((v) => !v)}
        />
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
        {shown}
      </div>
      {menu && <PopupMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
    </div>
  );
}
