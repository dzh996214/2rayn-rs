import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorText, Notice, platformLabel, Settings, Snapshot } from "./api";
import LogPanel from "./LogPanel";
import NodeTable from "./NodeTable";
import RoutingTab from "./RoutingTab";
import SettingsTab from "./SettingsTab";
import SubscriptionsView from "./SubscriptionsView";
import {
  normalizeRoutingMode,
  ROUTING_MODE_DESC,
  ROUTING_MODE_LABEL,
  ROUTING_PRESET_BLACKLIST,
  ROUTING_PRESET_BYPASS,
} from "./presets";

type View = "main" | "settings" | "routing" | "subscriptions";

const VIEW_TITLE: Record<View, string> = {
  main: "节点",
  settings: "设置",
  routing: "路由规则",
  subscriptions: "订阅分组",
};

export default function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [view, setView] = useState<View>("main");
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [openMenu, setOpenMenu] = useState<"config" | "subs" | null>(null);
  const pollRef = useRef(false);
  const menuRef = useRef<HTMLDivElement | null>(null);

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
    void refreshAutostart();
    const timer = window.setInterval(() => {
      void refresh();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [refresh, refreshAutostart]);

  useEffect(() => {
    if (!openMenu) return;
    const close = (e: MouseEvent) => {
      if (menuRef.current && menuRef.current.contains(e.target as Node)) return;
      setOpenMenu(null);
    };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [openMenu]);

  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);

  const activeNode = useMemo(
    () => snap?.nodes.find((n) => n.id === snap?.selected_id) ?? null,
    [snap],
  );

  const doConnect = async (nodeId?: string) => {
    const id = nodeId ?? activeNode?.id;
    if (!id) {
      setNotice({ kind: "err", text: "请先在节点列表中选择一个节点" });
      return;
    }
    const node = snap?.nodes.find((n) => n.id === id);
    if (node && !node.supported) {
      setNotice({ kind: "err", text: node.error ?? "该节点当前无法连接" });
      return;
    }
    setBusy("connect");
    try {
      const next = await api.connect(id);
      setSnap(next);
      setNotice({ kind: "ok", text: `已连接：${node?.name ?? ""}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doDisconnect = async () => {
    setBusy("disconnect");
    try {
      setSnap(await api.disconnect());
      setNotice({ kind: "info", text: "已断开连接" });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doToggle = async () => {
    if (snap?.connected) await doDisconnect();
    else await doConnect();
  };

  const doRestartService = async () => {
    if (!activeNode) {
      setNotice({ kind: "err", text: "请先选择一个活动节点" });
      return;
    }
    setBusy("connect");
    try {
      if (snap?.connected) await api.disconnect();
      const next = await api.connect(activeNode.id);
      setSnap(next);
      setNotice({ kind: "ok", text: `服务已重启：${activeNode.name}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doImportClipboard = async () => {
    setOpenMenu(null);
    setBusy("import");
    try {
      const res = await api.importClipboard();
      setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doDeleteActive = async () => {
    setOpenMenu(null);
    if (!activeNode) {
      setNotice({ kind: "info", text: "没有活动节点可删除" });
      return;
    }
    try {
      setSnap(await api.removeNode(activeNode.id));
      setNotice({ kind: "info", text: `已删除节点：${activeNode.name}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doTestAll = async () => {
    setOpenMenu(null);
    try {
      const started = await api.testNodes();
      if (started === 0) setNotice({ kind: "info", text: "没有可测速的节点" });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doClearLatency = async () => {
    setOpenMenu(null);
    try {
      await api.clearLatency();
      await refresh();
      setNotice({ kind: "info", text: "已清除测速结果" });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doUpdateAllSubs = async () => {
    setOpenMenu(null);
    const urls = (snap?.nodes ?? [])
      .map((n) => n.source)
      .filter((s): s is string => !!s && (s.startsWith("http://") || s.startsWith("https://")));
    const unique = [...new Set(urls)];
    if (unique.length === 0) {
      setNotice({ kind: "info", text: "没有订阅分组可更新" });
      setView("subscriptions");
      return;
    }
    setBusy("sub");
    let ok = 0;
    let fail = 0;
    for (const url of unique) {
      setNotice({ kind: "info", text: `正在更新订阅（${ok + fail + 1}/${unique.length}）…` });
      try {
        await api.updateSubscription(url);
        ok += 1;
      } catch {
        fail += 1;
      }
    }
    await refresh();
    setBusy(null);
    setNotice({
      kind: fail > 0 ? "err" : "ok",
      text: `订阅更新完成：成功 ${ok} 个${fail > 0 ? `，失败 ${fail} 个` : ""}`,
    });
  };

  const saveSettings = async (next: Settings, message?: string) => {
    const updated = await api.updateSettings(next);
    setSnap(updated);
    if (message) setNotice({ kind: "ok", text: message });
    return updated;
  };

  const doToggleSystemProxy = async () => {
    if (!snap) return;
    const next: Settings = { ...snap.settings, system_proxy: !snap.settings.system_proxy };
    try {
      await saveSettings(
        next,
        next.system_proxy
          ? snap.connected && snap.platform === "windows"
            ? "系统代理已开启（重新连接后生效）"
            : "系统代理已开启"
          : "系统代理已关闭",
      );
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doChangeRoutingMode = async (mode: string) => {
    if (!snap) return;
    const normalized = normalizeRoutingMode(mode);
    const currentRules = snap.settings.routing_rules.trim();
    const isBypassPreset = currentRules === ROUTING_PRESET_BYPASS.trim();
    const isBlacklistPreset = currentRules === ROUTING_PRESET_BLACKLIST.trim();
    let rules = snap.settings.routing_rules;
    if (normalized === "bypass" && (currentRules === "" || isBlacklistPreset)) {
      rules = ROUTING_PRESET_BYPASS;
    } else if (normalized === "blacklist" && (currentRules === "" || isBypassPreset)) {
      rules = ROUTING_PRESET_BLACKLIST;
    }
    const next: Settings = {
      ...snap.settings,
      routing_mode: normalized,
      routing_enabled: normalized !== "global",
      routing_rules: rules,
    };
    try {
      const updated = await saveSettings(next);
      if (updated.connected && activeNode) {
        setBusy("connect");
        try {
          await api.disconnect();
          setSnap(await api.connect(activeNode.id));
          setNotice({ kind: "ok", text: `路由模式已切换为「${ROUTING_MODE_LABEL[normalized]}」并重新连接` });
        } finally {
          setBusy(null);
        }
      } else {
        setNotice({ kind: "ok", text: `路由模式已切换为「${ROUTING_MODE_LABEL[normalized]}」` });
      }
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const connected = snap?.connected ?? false;
  const mode = normalizeRoutingMode(snap?.settings.routing_mode);
  const isWindows = snap?.platform === "windows";

  return (
    <div className="app">
      <header className="menubar" ref={menuRef}>
        <div className="brand-inline">
          <span className="brand-dot">V</span>
          <span className="brand-name">v2rayN Rust</span>
        </div>

        <div className="menu-wrap">
          <button
            className={`menu-btn${openMenu === "config" ? " open" : ""}`}
            onClick={() => setOpenMenu(openMenu === "config" ? null : "config")}
          >
            配置项 ▾
          </button>
          {openMenu === "config" && (
            <div className="menu-drop">
              <button onClick={() => void doImportClipboard()} disabled={busy !== null}>
                从剪贴板导入
              </button>
              <button
                onClick={() => {
                  setOpenMenu(null);
                  setView("subscriptions");
                }}
              >
                手动添加节点…
              </button>
              <button
                onClick={() => {
                  setOpenMenu(null);
                  setView("subscriptions");
                }}
              >
                从订阅导入…
              </button>
              <hr />
              <button onClick={() => void doDeleteActive()} disabled={!activeNode}>
                删除活动节点
              </button>
              <button onClick={() => void doTestAll()}>全部测速</button>
              <button onClick={() => void doClearLatency()}>清除测速结果</button>
            </div>
          )}
        </div>

        <div className="menu-wrap">
          <button
            className={`menu-btn${openMenu === "subs" ? " open" : ""}`}
            onClick={() => setOpenMenu(openMenu === "subs" ? null : "subs")}
          >
            订阅分组 ▾
          </button>
          {openMenu === "subs" && (
            <div className="menu-drop">
              <button onClick={() => void doUpdateAllSubs()} disabled={busy !== null}>
                更新全部订阅
              </button>
              <button
                onClick={() => {
                  setOpenMenu(null);
                  setView("subscriptions");
                }}
              >
                管理订阅分组…
              </button>
            </div>
          )}
        </div>

        <button className="menu-btn" onClick={() => setView("routing")}>
          路由规则
        </button>
        <button className="menu-btn" onClick={() => setView("settings")}>
          设置
        </button>
        <button className="menu-btn" onClick={() => void doRestartService()} disabled={busy !== null}>
          {busy === "connect" ? "连接中…" : "重启服务"}
        </button>

        <span className="toolbar-spacer" />

        <div className={`status-pill${connected ? " on" : ""}`}>
          <span className="dot" />
          <span>{connected ? `已连接 · ${snap?.connected_node ?? ""}` : "未连接"}</span>
        </div>
        <button
          className={`connect-btn${connected ? " disconnect" : ""}`}
          onClick={() => void doToggle()}
          disabled={busy !== null || (!connected && (!activeNode || !activeNode.supported))}
          title={
            connected
              ? "断开连接"
              : activeNode && activeNode.supported
                ? `连接到 ${activeNode.name}`
                : "请先选择可用节点"
          }
        >
          {busy === "connect" ? "连接中…" : busy === "disconnect" ? "断开中…" : connected ? "断开" : "连接"}
        </button>
      </header>

      {notice && (
        <div className={`toast ${notice.kind}`}>
          <span>{notice.text}</span>
          <button className="icon-btn" onClick={() => setNotice(null)}>
            ×
          </button>
        </div>
      )}

      {view === "main" && (
        <main className="main-area">
          <NodeTable
            snap={snap}
            setSnap={setSnap}
            refresh={refresh}
            setNotice={setNotice}
            onOpenSettings={() => setView("settings")}
            busy={busy}
            setBusy={setBusy}
          />
          <LogPanel
            snap={snap}
            setSnap={setSnap}
            setNotice={setNotice}
            onClear={async () => {
              try {
                await api.clearLogs();
                await refresh();
              } catch (err) {
                setNotice({ kind: "err", text: errorText(err) });
              }
            }}
            onOpenSettings={() => setView("settings")}
          />
        </main>
      )}

      {view !== "main" && (
        <main className="main-area sub-view">
          <div className="view-header">
            <button className="ghost-btn small" onClick={() => setView("main")}>
              ← 返回节点列表
            </button>
            <h2>{VIEW_TITLE[view]}</h2>
            <span className="toolbar-spacer" />
            <span className="muted">
              v2rayN Rust v{snap?.version ?? ""} · {snap ? platformLabel(snap.platform) : "…"}
            </span>
          </div>
          <div className="view-body">
            {view === "settings" && (
              <SettingsTab
                snap={snap}
                setSnap={setSnap}
                setNotice={setNotice}
                autostart={autostart}
                setAutostart={setAutostart}
                onRefreshAutostart={refreshAutostart}
              />
            )}
            {view === "routing" && <RoutingTab snap={snap} setSnap={setSnap} setNotice={setNotice} />}
            {view === "subscriptions" && (
              <SubscriptionsView
                snap={snap}
                setSnap={setSnap}
                refresh={refresh}
                setNotice={setNotice}
                busy={busy}
                setBusy={setBusy}
              />
            )}
          </div>
        </main>
      )}

      <footer className="statusbar">
        <span className="status-item" title={connected ? "本地代理入站正在监听" : "连接后开始监听"}>
          <span className={`sdot${connected ? " on" : ""}`} />
          本地端口
          <code className="mono">socks5 127.0.0.1:{snap?.settings.listen_port ?? 10808}</code>
          <code className="mono">http 127.0.0.1:{snap?.settings.http_port ?? 10809}</code>
        </span>
        <span className="status-sep" />
        <span className="status-item" title={isWindows ? "连接时自动写入 Windows 系统代理" : "仅 Windows 支持自动设置系统代理"}>
          系统代理
          <button
            type="button"
            role="switch"
            aria-checked={isWindows && !!snap?.settings.system_proxy}
            className={`mini-switch${isWindows && snap?.settings.system_proxy ? " on" : ""}`}
            disabled={!isWindows}
            onClick={() => void doToggleSystemProxy()}
          >
            <span className="knob" />
          </button>
          <span className="status-muted">{snap?.system_proxy_active ? "已启用" : isWindows ? (snap?.settings.system_proxy ? "自动配置" : "未启用") : "仅 Windows"}</span>
        </span>
        <span className="status-sep" />
        <span className="status-item" title={ROUTING_MODE_DESC[mode]}>
          路由
          <select
            className="status-select"
            value={mode}
            onChange={(e) => void doChangeRoutingMode(e.target.value)}
            disabled={busy !== null}
          >
            <option value="bypass">绕过大陆</option>
            <option value="blacklist">黑名单</option>
            <option value="global">全局</option>
          </select>
        </span>
        <span className="status-sep" />
        <span className="status-item" title={activeNode ? activeNode.name : "未选择节点"}>
          活动节点
          <span className="status-strong">{activeNode ? activeNode.name : "未选择"}</span>
        </span>
        <span className="status-sep" />
        <span className="status-item" title={snap?.tun_error ?? "TUN 模式状态"}>
          TUN
          {snap?.tun_active ? (
            <span className="status-ok">已启用</span>
          ) : snap?.tun_error ? (
            <span className="status-err">启动失败</span>
          ) : (
            <span className="status-muted">未启用</span>
          )}
        </span>
        <span className="toolbar-spacer" />
        <span className="status-item status-muted">
          v{snap?.version ?? ""} · {snap ? platformLabel(snap.platform) : "…"}
        </span>
      </footer>
    </div>
  );
}
