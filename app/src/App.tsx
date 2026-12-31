import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorText, NodeInfo, Snapshot } from "./api";
import { Icon, MenuItemDef, MenuList } from "./ui";
import { ProfilesView } from "./ProfilesView";
import { MsgView } from "./MsgView";
import { StatusBar } from "./StatusBar";
import {
  AddServerDialog,
  CheckUpdateDialog,
  ConfirmDialog,
  DnsSettingDialog,
  InfoDialog,
  QrDialog,
  SubSettingDialog,
} from "./dialogs";
import { OptionSettingDialog, RoutingSettingDialog } from "./settingDialogs";
import {
  DEFAULT_FONT_SIZE,
  FONT_SIZE_LABELS,
  FONT_SIZE_OPTIONS,
  FONT_SIZES,
  loadFontSize,
  saveFontSize,
} from "./fontSize";

type DialogState =
  | { kind: "addServer"; protocol: string; editing?: NodeInfo }
  | { kind: "subSetting" }
  | { kind: "routingSetting" }
  | { kind: "optionSetting" }
  | { kind: "dnsSetting" }
  | { kind: "qr"; title: string; text: string }
  | { kind: "checkUpdate" }
  | { kind: "confirm"; title: string; text: string; onYes: () => void }
  | { kind: "info"; title: string; text: string };

interface ToastItem {
  id: number;
  kind: "ok" | "err" | "info";
  text: string;
}

function resolveTheme(mode: string): "light" | "dark" {
  if (mode === "light" || mode === "dark") return mode;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function mergeSnapshot(prev: Snapshot | null, next: Snapshot): Snapshot {
  if (!prev) return next;
  const merged: Snapshot = { ...next };
  if (prev.store_rev === next.store_rev) {
    merged.nodes = prev.nodes;
    merged.selected_id = prev.selected_id;
    merged.settings = prev.settings;
    merged.subscriptions = prev.subscriptions;
    merged.preferred_entries = prev.preferred_entries;
    merged.routing_rules_parsed = prev.routing_rules_parsed;
    merged.routing_error = prev.routing_error;
    merged.routing_items = prev.routing_items;
  }
  if (next.logs.length === 0 && prev.logs_rev === next.logs_rev) {
    merged.logs = prev.logs;
  }
  return merged;
}

function snapshotKey(s: Snapshot): string {
  return [
    s.store_rev,
    s.logs_rev,
    s.connected ? 1 : 0,
    s.listen_addr ?? "",
    s.http_listen_addr ?? "",
    s.connected_node ?? "",
    s.connected_id ?? "",
    s.tun_active ? 1 : 0,
    s.tun_error ?? "",
    s.system_proxy_active ? 1 : 0,
    s.testing.join(","),
    JSON.stringify(s.ruleset),
    JSON.stringify(s.latency),
    JSON.stringify(s.traffic),
    JSON.stringify(s.node_traffic),
  ].join("|");
}

export default function App() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const snapRef = useRef<Snapshot | null>(null);
  const snapKeyRef = useRef<string>("");
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [selectedSub, setSelectedSub] = useState<string>("all");
  const [openMenu, setOpenMenu] = useState<{ id: string; x: number; y: number; items: MenuItemDef[] } | null>(null);
  const [themeMenu, setThemeMenu] = useState<{ x: number; y: number } | null>(null);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [themeMode, setThemeMode] = useState(() => localStorage.getItem("v2rayn.theme") ?? "system");
  const [fontSize, setFontSize] = useState(loadFontSize);
  const [split, setSplit] = useState(() => Number(localStorage.getItem("v2rayn.split") ?? "62") || 62);
  const [tabPage, setTabPage] = useState<"profiles" | "msg">("profiles");
  const pollRef = useRef(false);
  const toastSeq = useRef(1);
  const splitRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<DialogState | null>(null);
  dialogRef.current = dialog;

  const toast = useCallback((kind: "ok" | "err" | "info", text: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const refresh = useCallback(async () => {
    if (pollRef.current) return;
    pollRef.current = true;
    try {
      const prev = snapRef.current;
      const next = await api.snapshot(prev?.store_rev ?? null, prev?.logs_rev ?? null);
      const merged = mergeSnapshot(prev, next);
      const key = snapshotKey(merged);
      if (merged !== prev && key !== snapKeyRef.current) {
        snapRef.current = merged;
        snapKeyRef.current = key;
        setSnap(merged);
      }
    } catch (err) {
      toast("err", `无法连接后端: ${errorText(err)}`);
    } finally {
      pollRef.current = false;
    }
  }, [toast]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    const apply = () => {
      document.documentElement.setAttribute("data-theme", resolveTheme(themeMode));
    };
    apply();
    localStorage.setItem("v2rayn.theme", themeMode);
    const mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    if (themeMode === "system" && mq) {
      mq.addEventListener?.("change", apply);
      return () => mq.removeEventListener?.("change", apply);
    }
  }, [themeMode]);

  useEffect(() => {
    document.documentElement.style.setProperty("--font-size", `${fontSize}px`);
    saveFontSize(fontSize);
  }, [fontSize]);

  useEffect(() => {
    localStorage.setItem("v2rayn.split", String(split));
  }, [split]);

  useEffect(() => {
    if (snap && selectedSub !== "all" && !snap.subscriptions.some((s) => s.id === selectedSub)) {
      setSelectedSub("all");
    }
  }, [snap, selectedSub]);

  const autoConnectedRef = useRef(false);
  useEffect(() => {
    if (!snap || autoConnectedRef.current) return;
    if (snap.selected_id && !snap.connected) {
      const node = snap.nodes.find((n) => n.id === snap.selected_id);
      if (node?.supported) {
        autoConnectedRef.current = true;
        api
          .connect(snap.selected_id)
          .then(() => refresh())
          .catch(() => refresh());
      }
    }
  }, [snap, refresh]);

  const run = useCallback(
    async (fn: () => Promise<unknown>, okMsg?: string) => {
      try {
        await fn();
        await refresh();
        if (okMsg) toast("ok", okMsg);
      } catch (e) {
        toast("err", errorText(e));
        await refresh();
      }
    },
    [refresh, toast],
  );

  const importClipboard = useCallback(async () => {
    try {
      const res = await api.importClipboard();
      toast(res.added > 0 ? "ok" : "info", res.message);
    } catch (e) {
      toast("err", errorText(e));
    }
    await refresh();
  }, [refresh, toast]);

  const scanQr = useCallback(async () => {
    try {
      const text = await api.scanQrImage(null);
      const res = await api.importLinks(text, null);
      toast(res.added > 0 ? "ok" : "info", `已识别二维码：${res.message}`);
    } catch (e) {
      toast("err", errorText(e));
    }
    await refresh();
  }, [refresh, toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing =
        !!target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v" && !typing && !dialogRef.current) {
        e.preventDefault();
        void importClipboard();
      } else if (e.key === "F5" && !typing) {
        e.preventDefault();
        void refresh();
      } else if (e.key === "Escape") {
        setOpenMenu(null);
        setThemeMenu(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [importClipboard, refresh]);

  const startSplitDrag = (e: React.MouseEvent) => {
    e.preventDefault();
    const area = splitRef.current?.parentElement;
    if (!area) return;
    const vertical = snap?.settings.main_layout === "vertical";
    const rect = area.getBoundingClientRect();
    const onMove = (ev: MouseEvent) => {
      const pct = vertical
        ? ((ev.clientY - rect.top) / rect.height) * 100
        : ((ev.clientX - rect.left) / rect.width) * 100;
      setSplit(Math.min(85, Math.max(15, pct)));
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const openTopMenu = (e: React.MouseEvent, id: string, items: MenuItemDef[]) => {
    e.stopPropagation();
    if (openMenu?.id === id) {
      setOpenMenu(null);
      return;
    }
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setThemeMenu(null);
    setOpenMenu({ id, x: r.left, y: r.bottom + 2, items });
  };

  const buildMenus = (): { id: string; label: string; items?: MenuItemDef[]; onClick?: () => void }[] => {
    if (!snap) return [];
    const s = snap.settings;
    const isWindows = snap.platform === "windows";
    const hasSelectionSub = selectedSub !== "all";
    const configMenu: MenuItemDef[] = [
      { key: "importClipboard", label: "从剪贴板导入分享链接", shortcut: "Ctrl+V", onClick: () => void importClipboard() },
      ...(isWindows
        ? [
            {
              key: "scanScreen",
              label: "扫描屏幕上的二维码",
              shortcut: "Ctrl+S",
              disabled: true,
              title: "当前版本不支持二维码扫描",
            } as MenuItemDef,
          ]
        : []),
      { key: "scanImage", label: "扫描图片中的二维码", onClick: () => void scanQr() },
      { key: "sep1", separator: true },
      {
        key: "custom",
        label: "添加自定义配置",
        onClick: () => setDialog({ kind: "addServer", protocol: "vless" }),
      },
      { key: "policyGroup", label: "添加策略组", disabled: true, title: "当前版本不支持策略组" },
      { key: "chain", label: "添加链式代理", disabled: true, title: "请在 参数设置 → 高级设置 中配置前置链式代理" },
      { key: "customOutbound", label: "添加自定义出站", disabled: true, title: "当前版本不支持" },
      { key: "sep2", separator: true },
      { key: "addVmess", label: "添加 [VMess]", disabled: true, title: "当前核心不支持 VMess" },
      { key: "addVless", label: "添加 [VLESS]", onClick: () => setDialog({ kind: "addServer", protocol: "vless" }) },
      { key: "addSS", label: "添加 [Shadowsocks]", onClick: () => setDialog({ kind: "addServer", protocol: "ss" }) },
      { key: "addTrojan", label: "添加 [Trojan]", onClick: () => setDialog({ kind: "addServer", protocol: "trojan" }) },
      { key: "addHy2", label: "添加 [Hysteria2]", disabled: true, title: "当前核心不支持 Hysteria2" },
      { key: "addWG", label: "添加 [WireGuard]", disabled: true, title: "当前核心不支持 WireGuard" },
      { key: "addMasque", label: "添加 [MASQUE]", disabled: true, title: "当前核心不支持 MASQUE" },
      { key: "addSocks", label: "添加 [SOCKS]", disabled: true, title: "当前核心不支持 SOCKS 出站节点" },
      { key: "addHttp", label: "添加 [HTTP]", disabled: true, title: "当前核心不支持 HTTP 出站节点" },
      { key: "sep3", separator: true },
      { key: "addTuic", label: "添加 [TUIC]", disabled: true, title: "当前核心不支持 TUIC" },
      { key: "addAnytls", label: "添加 [Anytls]", disabled: true, title: "当前核心不支持 AnyTLS" },
      { key: "addNaive", label: "添加 [NaïveProxy]", disabled: true, title: "当前核心不支持 NaïveProxy" },
    ];

    const subMenu: MenuItemDef[] = [
      { key: "subSetting", label: "订阅分组设置", onClick: () => setDialog({ kind: "subSetting" }) },
      { key: "sep", separator: true },
      {
        key: "subUpdate",
        label: "更新全部订阅 (不通过代理)",
        onClick: async () => {
          try {
            const msg = await api.updateAllSubscriptions();
            toast("ok", msg);
          } catch (e) {
            toast("err", errorText(e));
          }
          await refresh();
        },
      },
      { key: "subUpdateProxy", label: "更新全部订阅 (通过代理)", disabled: true, title: "当前版本订阅更新始终直连" },
      {
        key: "subGroupUpdate",
        label: "更新当前订阅 (不通过代理)",
        disabled: !hasSelectionSub,
        onClick: async () => {
          if (!hasSelectionSub) return;
          try {
            await api.updateSubscription(selectedSub);
            toast("ok", "当前订阅已更新");
          } catch (e) {
            toast("err", errorText(e));
          }
          await refresh();
        },
      },
      { key: "subGroupUpdateProxy", label: "更新当前订阅 (通过代理)", disabled: true, title: "当前版本订阅更新始终直连" },
      { key: "sep2", separator: true },
      { key: "workflow", label: "订阅更新工作流", disabled: true, title: "当前版本不支持" },
    ];

    const settingMenu: MenuItemDef[] = [
      { key: "option", label: "参数设置", onClick: () => setDialog({ kind: "optionSetting" }) },
      {
        key: "fontSize",
        label: "字体大小",
        submenu: FONT_SIZES.map((n) => ({
          key: `fontSize-${n}`,
          label: `${n}（${FONT_SIZE_LABELS[n]}）`,
          checked: fontSize === n,
          onClick: () => setFontSize(n),
        })),
      },
      { key: "routing", label: "路由设置", onClick: () => setDialog({ kind: "routingSetting" }) },
      { key: "dns", label: "DNS 设置", onClick: () => setDialog({ kind: "dnsSetting" }) },
      { key: "template", label: "完整配置模板设置", disabled: true, title: "当前版本不支持" },
      ...(isWindows
        ? [
            { key: "hotkey", label: "全局热键设置", disabled: true, title: "当前版本不支持" } as MenuItemDef,
          ]
        : []),
      { key: "sep1", separator: true },
      ...(isWindows
        ? [
            { key: "admin", label: "以管理员身份重启", disabled: true, title: "当前版本不支持" } as MenuItemDef,
            { key: "uwp", label: "解除 Win10 UWP 应用回环代理限制", disabled: true, title: "当前版本不支持" } as MenuItemDef,
          ]
        : []),
      {
        key: "clearStats",
        label: "清除所有服务统计数据",
        onClick: () => void run(() => api.clearLatency(), "已清除所有服务统计数据"),
      },
      { key: "sep2", separator: true },
      {
        key: "regional",
        label: "区域预置设置",
        disabled: true,
        title: "当前版本不支持",
        submenu: [
          { key: "rDefault", label: "默认区域", disabled: true },
          { key: "rRussia", label: "俄罗斯", disabled: true },
          { key: "rIran", label: "伊朗", disabled: true },
        ],
      },
      {
        key: "backup",
        label: "备份和还原",
        onClick: () =>
          setDialog({
            kind: "info",
            title: "备份和还原",
            text: "当前版本暂未实现备份和还原。\n配置文件位于应用数据目录的 store.json，可通过「设置 → 打开存储所在的位置」查看。",
          }),
      },
      {
        key: "openDir",
        label: "打开存储所在的位置",
        onClick: async () => {
          try {
            const path = await api.openDataDir();
            toast("info", `已打开存储目录：${path}`);
          } catch (e) {
            toast("err", errorText(e));
          }
        },
      },
    ];

    const helpMenu: MenuItemDef[] = [
      { key: "checkUpdate", label: "检查更新", onClick: () => setDialog({ kind: "checkUpdate" }) },
      { key: "sep", separator: true },
      { key: "webV2rayn", label: "V2rayN", onClick: () => void api.openUrl("https://github.com/2dust/v2rayN").catch((e) => toast("err", errorText(e))) },
      { key: "webRust", label: "V2rayN Rust", onClick: () => void api.openUrl("https://github.com/dzh996214/2rayn-rs").catch((e) => toast("err", errorText(e))) },
      { key: "webXray", label: "Xray", onClick: () => void api.openUrl("https://github.com/XTLS/Xray-core").catch((e) => toast("err", errorText(e))) },
      { key: "webSingbox", label: "Sing box", onClick: () => void api.openUrl("https://github.com/SagerNet/sing-box").catch((e) => toast("err", errorText(e))) },
      { key: "webMihomo", label: "Mihomo", onClick: () => void api.openUrl("https://github.com/MetaCubeX/mihomo").catch((e) => toast("err", errorText(e))) },
    ];

    return [
      { id: "config", label: "配置项", items: configMenu },
      { id: "sub", label: "订阅分组", items: subMenu },
      { id: "setting", label: "设置", items: settingMenu },
      { id: "help", label: "帮助", items: helpMenu },
      {
        id: "reload",
        label: "重启服务",
        onClick: async () => {
          if (snap.selected_id) {
            try {
              await api.connect(snap.selected_id);
              await refresh();
              toast("ok", "已重启服务");
            } catch (e) {
              toast("err", errorText(e));
              await refresh();
            }
          } else {
            await refresh();
            toast("info", "服务已重启");
          }
        },
      },
      {
        id: "promotion",
        label: "推广",
        onClick: () => void api.openUrl("https://github.com/dzh996214/2rayn-rs").catch((e) => toast("err", errorText(e))),
      },
      {
        id: "exit",
        label: "退出",
        onClick: () =>
          setDialog({
            kind: "confirm",
            title: "退出提示",
            text: "确定要退出 v2rayN 吗？",
            onYes: () => {
              setDialog(null);
              void api.exitApp();
            },
          }),
      },
    ];
  };

  const menus = buildMenus();
  const layout = snap?.settings.main_layout ?? "vertical";
  const themeOptions = [
    { value: "system", label: "跟随系统" },
    { value: "light", label: "浅色" },
    { value: "dark", label: "深色" },
  ];
  const fontOptions = FONT_SIZE_OPTIONS;


  return (
    <div className="app">
      <div className="topbar">
        <div className="menu-bar">
          {menus.map((m) => (
            <button
              key={m.id}
              type="button"
              className={`menu-trigger ${openMenu?.id === m.id ? "open" : ""}`}
              onClick={(e) => {
                if (m.items) openTopMenu(e, m.id, m.items);
                else {
                  e.stopPropagation();
                  setOpenMenu(null);
                  m.onClick?.();
                }
              }}
            >
              {m.label}
            </button>
          ))}
        </div>
        <div className="theme-btn-wrap">
          <button
            type="button"
            className="icon-btn"
            title="主题设置"
            onClick={(e) => {
              e.stopPropagation();
              const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
              setOpenMenu(null);
              setThemeMenu((prev) => (prev ? null : { x: Math.max(8, r.right - 260), y: r.bottom + 2 }));
            }}
          >
            <Icon name="More" style={{ transform: "rotate(90deg)" }} />
          </button>
        </div>
      </div>

      {snap ? (
        <>
          <div className={`main-area ${layout === "vertical" ? "vertical" : ""}`} ref={splitRef}>
            {layout === "tab" ? (
              <div className="pane">
                <div className="tabs" style={{ margin: "0 8px" }}>
                  <button
                    type="button"
                    className={`tab ${tabPage === "profiles" ? "active" : ""}`}
                    onClick={() => setTabPage("profiles")}
                  >
                    配置项
                  </button>
                  <button
                    type="button"
                    className={`tab ${tabPage === "msg" ? "active" : ""}`}
                    onClick={() => setTabPage("msg")}
                  >
                    信息
                  </button>
                </div>
                {tabPage === "profiles" ? (
                  <ProfilesView
                    snap={snap}
                    refresh={refresh}
                    toast={toast}
                    selectedSub={selectedSub}
                    setSelectedSub={setSelectedSub}
                    onAddServer={(protocol) => setDialog({ kind: "addServer", protocol })}
                    onEditServer={(node) => setDialog({ kind: "addServer", protocol: node.protocol, editing: node })}
                    onEditSub={() => setDialog({ kind: "subSetting" })}
                    onAddSub={() => setDialog({ kind: "subSetting" })}
                    onDeleteSub={(subId) => {
                      const sub = snap.subscriptions.find((s) => s.id === subId);
                      if (!sub) return;
                      setDialog({
                        kind: "confirm",
                        title: "删除订阅分组",
                        text: `确定删除订阅分组「${sub.remarks}」及其下所有节点？`,
                        onYes: () => {
                          setDialog(null);
                          void run(() => api.removeSubscription(sub.id), `已删除订阅分组「${sub.remarks}」`);
                        },
                      });
                    }}
                    onShare={(node) => setDialog({ kind: "qr", title: "分享", text: node.link })}
                  />
                ) : (
                  <MsgView snap={snap} refresh={refresh} toast={toast} />
                )}
              </div>
            ) : (
              <>
                <div className="pane" style={{ flexBasis: `${split}%`, flexGrow: 0 }}>
                  <ProfilesView
                    snap={snap}
                    refresh={refresh}
                    toast={toast}
                    selectedSub={selectedSub}
                    setSelectedSub={setSelectedSub}
                    onAddServer={(protocol) => setDialog({ kind: "addServer", protocol })}
                    onEditServer={(node) => setDialog({ kind: "addServer", protocol: node.protocol, editing: node })}
                    onEditSub={() => setDialog({ kind: "subSetting" })}
                    onAddSub={() => setDialog({ kind: "subSetting" })}
                    onDeleteSub={(subId) => {
                      const sub = snap.subscriptions.find((s) => s.id === subId);
                      if (!sub) return;
                      setDialog({
                        kind: "confirm",
                        title: "删除订阅分组",
                        text: `确定删除订阅分组「${sub.remarks}」及其下所有节点？`,
                        onYes: () => {
                          setDialog(null);
                          void run(() => api.removeSubscription(sub.id), `已删除订阅分组「${sub.remarks}」`);
                        },
                      });
                    }}
                    onShare={(node) => setDialog({ kind: "qr", title: "分享", text: node.link })}
                  />
                </div>
                <div className="splitter" onMouseDown={startSplitDrag} />
                <div className="pane" style={{ flexBasis: `${100 - split}%`, flexGrow: 0 }}>
                  <MsgView snap={snap} refresh={refresh} toast={toast} />
                </div>
              </>
            )}
          </div>
          <StatusBar snap={snap} refresh={refresh} toast={toast} />
        </>
      ) : (
        <div className="empty-grid" style={{ flex: 1 }}>
          正在加载…
        </div>
      )}

      {openMenu && (
        <>
          <div
            className="menu-backdrop"
            style={{ position: "fixed", inset: 0, zIndex: 1400 }}
            onMouseDown={() => setOpenMenu(null)}
            onContextMenu={(e) => {
              e.preventDefault();
              setOpenMenu(null);
            }}
          />
          <MenuList
            items={openMenu.items}
            onClose={() => setOpenMenu(null)}
            style={{ position: "fixed", left: openMenu.x, top: openMenu.y, zIndex: 1500 }}
          />
        </>
      )}

      {themeMenu && (
        <>
          <div
            style={{ position: "fixed", inset: 0, zIndex: 1400 }}
            onMouseDown={() => setThemeMenu(null)}
          />
          <div
            className="menu-pop"
            style={{
              position: "fixed",
              left: themeMenu.x,
              top: themeMenu.y,
              zIndex: 1500,
              width: "calc(240 * var(--u))",
              padding: "calc(8 * var(--u))",
            }}
            onMouseDown={(e) => e.stopPropagation()}
          >
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(70 * var(--u))" }}>
                主题
              </div>
              <div className="form-control">
                <div style={{ flex: 1 }}>
                  <ThemeSelect value={themeMode} options={themeOptions} onChange={setThemeMode} />
                </div>
              </div>
            </div>
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(70 * var(--u))" }}>
                字体大小
              </div>
              <div className="form-control">
                <div style={{ flex: 1 }}>
                  <ThemeSelect
                    value={String(fontSize)}
                    options={fontOptions}
                    onChange={(v) => setFontSize(Number(v) || DEFAULT_FONT_SIZE)}
                  />
                </div>
              </div>
            </div>
            <div className="form-row" style={{ marginBottom: 0 }}>
              <div className="form-label" style={{ width: "calc(70 * var(--u))" }}>
                语言
              </div>
              <div className="form-control">
                <div style={{ flex: 1 }}>
                  <ThemeSelect
                    value="zh-Hans"
                    options={[{ value: "zh-Hans", label: "简体中文" }]}
                    onChange={() => {}}
                  />
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {dialog && snap && (
        <>
          {dialog.kind === "addServer" && (
            <AddServerDialog
              snap={snap}
              protocol={dialog.protocol}
              editing={dialog.editing}
              onClose={() => setDialog(null)}
              refresh={refresh}
              toast={toast}
            />
          )}
          {dialog.kind === "subSetting" && (
            <SubSettingDialog
              snap={snap}
              onClose={() => setDialog(null)}
              refresh={refresh}
              toast={toast}
              onQr={(text) => setDialog({ kind: "qr", title: "分享订阅", text })}
            />
          )}
          {dialog.kind === "routingSetting" && (
            <RoutingSettingDialog snap={snap} onClose={() => setDialog(null)} refresh={refresh} toast={toast} />
          )}
          {dialog.kind === "optionSetting" && (
            <OptionSettingDialog
              snap={snap}
              fontSize={fontSize}
              onFontSizeChange={setFontSize}
              onClose={() => setDialog(null)}
              refresh={refresh}
              toast={toast}
            />
          )}
          {dialog.kind === "dnsSetting" && (
            <DnsSettingDialog snap={snap} onClose={() => setDialog(null)} refresh={refresh} toast={toast} />
          )}
          {dialog.kind === "qr" && (
            <QrDialog text={dialog.text} title={dialog.title} onClose={() => setDialog(null)} toast={toast} />
          )}
          {dialog.kind === "checkUpdate" && <CheckUpdateDialog onClose={() => setDialog(null)} toast={toast} />}
          {dialog.kind === "confirm" && (
            <ConfirmDialog
              title={dialog.title}
              text={dialog.text}
              onYes={dialog.onYes}
              onClose={() => setDialog(null)}
            />
          )}
          {dialog.kind === "info" && (
            <InfoDialog title={dialog.title} text={dialog.text} onClose={() => setDialog(null)} />
          )}
        </>
      )}

      <div className="toast-stack">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <Icon name={t.kind === "ok" ? "Tick" : t.kind === "err" ? "InfoCircle" : "InfoCircle"} size={16} />
            <span>{t.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ThemeSelect({
  value,
  options,
  onChange,
}: {
  value: string;
  options: { value: string; label: string }[];
  onChange: (v: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [rect, setRect] = useState<{ left: number; top: number; width: number } | null>(null);
  const toggle = (e: React.MouseEvent<HTMLDivElement>) => {
    if (open) {
      setOpen(false);
      return;
    }
    const r = e.currentTarget.getBoundingClientRect();
    setRect({ left: r.left, top: r.bottom + 2, width: r.width });
    setOpen(true);
  };
  return (
    <div style={{ position: "relative" }}>
      <div className="combo" style={{ width: "100%" }} tabIndex={0} onClick={toggle}>
        <span className="combo-value">{options.find((o) => o.value === value)?.label ?? ""}</span>
        <span className="combo-arrow">
          <Icon name="ChevronDown" size={12} />
        </span>
      </div>
      {open && rect && (
        <div
          className="menu-pop"
          style={{ position: "fixed", left: rect.left, top: rect.top, width: rect.width, zIndex: 1700 }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          {options.map((o) => (
            <div
              key={o.value}
              className={`menu-row ${o.value === value ? "open" : ""}`}
              onClick={() => {
                setOpen(false);
                onChange(o.value);
              }}
            >
              {o.value === value && (
                <span className="menu-check">
                  <Icon name="Tick" size={12} />
                </span>
              )}
              <span>{o.label}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
