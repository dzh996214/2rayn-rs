import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorText, NodeInfo, Snapshot } from "./api";
import { Icon, MenuItemDef, MenuList, Switch } from "./ui";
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
import { BackupDialog, ConnectionsDialog, TrafficHistoryDialog } from "./statsDialogs";
import {
  DEFAULT_FONT_SIZE,
  FONT_SIZE_LABELS,
  FONT_SIZE_OPTIONS,
  FONT_SIZES,
  loadFontSize,
  saveFontSize,
} from "./fontSize";
import { LANGUAGES, useT, type Lang } from "./i18n";
import { ACCENT_PRESETS, loadAccent, loadThemeMode, saveAccent, saveThemeMode } from "./theme";
import { notifySystem } from "./notify";

type DialogState =
  | { kind: "addServer"; protocol: string; editing?: NodeInfo }
  | { kind: "subSetting" }
  | { kind: "routingSetting" }
  | { kind: "optionSetting"; tab?: string }
  | { kind: "dnsSetting" }
  | { kind: "backup" }
  | { kind: "connections" }
  | { kind: "traffic" }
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
    JSON.stringify(s.traffic_history),
    JSON.stringify(s.speed),
    JSON.stringify(s.connections),
  ].join("|");
}

const UPDATE_NOTIFIED_KEY = "v2rayn.updateNotified";

export default function App() {
  const { lang, setLang, t } = useT();
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const snapRef = useRef<Snapshot | null>(null);
  const snapKeyRef = useRef<string>("");
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [selectedSub, setSelectedSub] = useState<string>("all");
  const [openMenu, setOpenMenu] = useState<{ id: string; x: number; y: number; items: MenuItemDef[] } | null>(null);
  const [themeMenu, setThemeMenu] = useState<{ x: number; y: number } | null>(null);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [themeMode, setThemeMode] = useState(loadThemeMode);
  const [accent, setAccent] = useState(loadAccent);
  const [fontSize, setFontSize] = useState(loadFontSize);
  const [split, setSplit] = useState(() => Number(localStorage.getItem("v2rayn.split") ?? "62") || 62);
  const [tabPage, setTabPage] = useState<"profiles" | "msg">("profiles");
  const pollRef = useRef(false);
  const toastSeq = useRef(1);
  const splitRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<DialogState | null>(null);
  const updateCheckedRef = useRef(false);
  dialogRef.current = dialog;

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((x) => x.id !== id));
  }, []);

  const toast = useCallback((kind: "ok" | "err" | "info", text: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 5000);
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
      toast("err", t("无法连接后端: {err}", { err: errorText(err) }));
    } finally {
      pollRef.current = false;
    }
  }, [toast, t]);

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
    saveThemeMode(themeMode);
    const mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    if (themeMode === "system" && mq) {
      mq.addEventListener?.("change", apply);
      return () => mq.removeEventListener?.("change", apply);
    }
  }, [themeMode]);

  useEffect(() => {
    document.documentElement.setAttribute("data-accent", accent);
    saveAccent(accent);
  }, [accent]);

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

  const connected = snap?.connected ?? false;
  const prevConnectedRef = useRef<boolean | null>(null);
  useEffect(() => {
    const s = snapRef.current;
    if (!s) return;
    const prev = prevConnectedRef.current;
    prevConnectedRef.current = connected;
    if (prev === null || prev === connected) return;
    if (connected) {
      const node = s?.nodes.find((n) => n.id === s.selected_id);
      const name = node?.name ?? "";
      toast("ok", t("已连接到 {name}", { name }));
    } else {
      toast("info", t("连接已断开"));
    }
  }, [connected, toast, t]);

  const testingCount = snap?.testing.length ?? 0;
  const prevTestingRef = useRef(0);
  useEffect(() => {
    const prev = prevTestingRef.current;
    prevTestingRef.current = testingCount;
    if (prev > 0 && testingCount === 0) {
      const s = snapRef.current;
      if (!s) return;
      const results = Object.values(s.latency);
      const ok = results.filter((r) => r.ok).length;
      const fail = results.length - ok;
      const body = t("测试完成：{ok} 成功，{fail} 失败", { ok, fail });
      toast("info", `${t("延迟测试完成")} · ${body}`);
      notifySystem(t("延迟测试完成"), body);
    }
  }, [testingCount, toast, t]);

  useEffect(() => {
    if (updateCheckedRef.current) return;
    updateCheckedRef.current = true;
    const timer = window.setTimeout(async () => {
      try {
        const info = await api.checkUpdate();
        if (!info.has_update) return;
        if (localStorage.getItem(UPDATE_NOTIFIED_KEY) === info.latest) return;
        localStorage.setItem(UPDATE_NOTIFIED_KEY, info.latest);
        const title = t("发现新版本 v{ver}", { ver: info.latest });
        toast("info", title);
        notifySystem(title, t("当前版本：") + `v${info.current}`);
      } catch {
        /* offline or check failed: stay silent */
      }
    }, 2500);
    return () => window.clearTimeout(timer);
  }, [toast, t]);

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
      toast(res.added > 0 ? "ok" : "info", t("已识别二维码：{msg}", { msg: res.message }));
    } catch (e) {
      toast("err", errorText(e));
    }
    await refresh();
  }, [refresh, toast, t]);

  const restartService = useCallback(async () => {
    const s = snapRef.current;
    if (!s) return;
    if (s.selected_id) {
      try {
        await api.connect(s.selected_id);
        await refresh();
        toast("ok", t("已重启服务"));
      } catch (e) {
        toast("err", errorText(e));
        await refresh();
      }
    } else {
      await refresh();
      toast("info", t("服务已重启"));
    }
  }, [refresh, toast, t]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing =
        !!target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "v" && !typing && !dialogRef.current) {
        e.preventDefault();
        void importClipboard();
      } else if (mod && e.key === "," && !typing) {
        e.preventDefault();
        setOpenMenu(null);
        setThemeMenu(null);
        setDialog({ kind: "optionSetting" });
      } else if (mod && e.shiftKey && e.key.toLowerCase() === "r" && !typing && !dialogRef.current) {
        e.preventDefault();
        void restartService();
      } else if (mod && e.key.toLowerCase() === "u" && !typing && !dialogRef.current) {
        e.preventDefault();
        setOpenMenu(null);
        setThemeMenu(null);
        setDialog({ kind: "checkUpdate" });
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
  }, [importClipboard, refresh, restartService]);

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

  const buildMenus = (): {
    id: string;
    label: string;
    title?: string;
    items?: MenuItemDef[];
    onClick?: () => void;
  }[] => {
    if (!snap) return [];
    const s = snap.settings;
    const isWindows = snap.platform === "windows";
    const hasSelectionSub = selectedSub !== "all";
    const configMenu: MenuItemDef[] = [
      {
        key: "importClipboard",
        label: t("从剪贴板导入分享链接"),
        icon: "Download",
        shortcut: "Ctrl+V",
        onClick: () => void importClipboard(),
      },
      ...(isWindows
        ? [
            {
              key: "scanScreen",
              label: t("扫描屏幕上的二维码"),
              icon: "Search",
              shortcut: "Ctrl+S",
              disabled: true,
              title: t("当前版本不支持二维码扫描"),
            } as MenuItemDef,
          ]
        : []),
      { key: "scanImage", label: t("扫描图片中的二维码"), icon: "Search", onClick: () => void scanQr() },
      { key: "sep1", separator: true },
      {
        key: "custom",
        label: t("添加自定义配置"),
        icon: "Plus",
        onClick: () => setDialog({ kind: "addServer", protocol: "vless" }),
      },
      {
        key: "policyGroup",
        label: t("添加策略组"),
        icon: "Layers",
        disabled: true,
        title: t("当前版本不支持策略组"),
      },
      {
        key: "chain",
        label: t("添加链式代理"),
        icon: "Link",
        disabled: true,
        title: t("请在 参数设置 → 高级设置 中配置前置链式代理"),
      },
      { key: "customOutbound", label: t("添加自定义出站"), icon: "Link", disabled: true, title: t("当前版本不支持") },
      { key: "sep2", separator: true },
      { key: "addVmess", label: t("添加 [VMess]"), disabled: true, title: t("当前核心不支持 VMess") },
      {
        key: "addVless",
        label: t("添加 [VLESS]"),
        onClick: () => setDialog({ kind: "addServer", protocol: "vless" }),
      },
      {
        key: "addSS",
        label: t("添加 [Shadowsocks]"),
        onClick: () => setDialog({ kind: "addServer", protocol: "ss" }),
      },
      {
        key: "addTrojan",
        label: t("添加 [Trojan]"),
        onClick: () => setDialog({ kind: "addServer", protocol: "trojan" }),
      },
      { key: "addHy2", label: t("添加 [Hysteria2]"), disabled: true, title: t("当前核心不支持 Hysteria2") },
      { key: "addWG", label: t("添加 [WireGuard]"), disabled: true, title: t("当前核心不支持 WireGuard") },
      { key: "addMasque", label: t("添加 [MASQUE]"), disabled: true, title: t("当前核心不支持 MASQUE") },
      { key: "addSocks", label: t("添加 [SOCKS]"), disabled: true, title: t("当前核心不支持 SOCKS 出站节点") },
      { key: "addHttp", label: t("添加 [HTTP]"), disabled: true, title: t("当前核心不支持 HTTP 出站节点") },
      { key: "sep3", separator: true },
      { key: "addTuic", label: t("添加 [TUIC]"), disabled: true, title: t("当前核心不支持 TUIC") },
      { key: "addAnytls", label: t("添加 [Anytls]"), disabled: true, title: t("当前核心不支持 AnyTLS") },
      { key: "addNaive", label: t("添加 [NaïveProxy]"), disabled: true, title: t("当前核心不支持 NaïveProxy") },
    ];

    const subMenu: MenuItemDef[] = [
      { key: "subSetting", label: t("订阅分组设置"), icon: "Setting", onClick: () => setDialog({ kind: "subSetting" }) },
      { key: "sep", separator: true },
      {
        key: "subUpdate",
        label: t("更新全部订阅 (不通过代理)"),
        icon: "Sync",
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
      {
        key: "subUpdateProxy",
        label: t("更新全部订阅 (通过代理)"),
        disabled: !snap.connected,
        title: snap.connected ? t("通过当前活动节点拉取全部订阅") : t("请先连接节点"),
        onClick: async () => {
          try {
            const msg = await api.updateAllSubscriptionsViaProxy();
            toast("ok", msg);
          } catch (e) {
            toast("err", errorText(e));
          }
          await refresh();
        },
      },
      {
        key: "subGroupUpdate",
        label: t("更新当前订阅 (不通过代理)"),
        icon: "Refresh",
        disabled: !hasSelectionSub,
        onClick: async () => {
          if (!hasSelectionSub) return;
          try {
            await api.updateSubscription(selectedSub);
            toast("ok", t("当前订阅已更新"));
          } catch (e) {
            toast("err", errorText(e));
          }
          await refresh();
        },
      },
      {
        key: "subGroupUpdateProxy",
        label: t("更新当前订阅 (通过代理)"),
        disabled: !hasSelectionSub || !snap.connected,
        title: !hasSelectionSub
          ? t("请先选择一个订阅分组")
          : snap.connected
            ? t("通过当前活动节点拉取当前订阅")
            : t("请先连接节点"),
        onClick: async () => {
          if (!hasSelectionSub) return;
          try {
            await api.updateSubscriptionViaProxy(selectedSub);
            toast("ok", t("当前订阅已更新（通过代理）"));
          } catch (e) {
            toast("err", errorText(e));
          }
          await refresh();
        },
      },
      { key: "sep2", separator: true },
      { key: "workflow", label: t("订阅更新工作流"), disabled: true, title: t("当前版本不支持") },
    ];

    const settingMenu: MenuItemDef[] = [
      {
        key: "option",
        label: t("参数设置"),
        icon: "Setting",
        shortcut: "Ctrl+,",
        onClick: () => setDialog({ kind: "optionSetting" }),
      },
      {
        key: "fontSize",
        label: t("字体大小"),
        icon: "List",
        submenu: FONT_SIZES.map((n) => ({
          key: `fontSize-${n}`,
          label: `${n}（${FONT_SIZE_LABELS[n]}）`,
          checked: fontSize === n,
          onClick: () => setFontSize(n),
        })),
      },
      {
        key: "language",
        label: t("语言"),
        icon: "Globe",
        submenu: LANGUAGES.map((l) => ({
          key: `lang-${l.value}`,
          label: l.label,
          checked: lang === l.value,
          onClick: () => setLang(l.value),
        })),
      },
      {
        key: "routing",
        label: t("路由设置"),
        icon: "Layers",
        onClick: () => setDialog({ kind: "routingSetting" }),
      },
      { key: "dns", label: t("DNS 设置"), icon: "Globe", onClick: () => setDialog({ kind: "dnsSetting" }) },
      { key: "template", label: t("完整配置模板设置"), disabled: true, title: t("当前版本不支持") },
      ...(snap.desktop
        ? [
            {
              key: "hotkey",
              label: t("全局热键设置"),
              icon: "Star",
              onClick: () => setDialog({ kind: "optionSetting", tab: "hotkey" }),
            } as MenuItemDef,
          ]
        : []),
      { key: "sep1", separator: true },
      ...(snap.desktop
        ? [
            {
              key: "admin",
              label: t("以管理员身份重启"),
              icon: "Restart",
              onClick: async () => {
                try {
                  await api.restartAsAdmin();
                } catch (e) {
                  toast("err", errorText(e));
                }
              },
            } as MenuItemDef,
            {
              key: "uwp",
              label: t("解除 Win10 UWP 应用回环代理限制"),
              disabled: true,
              title: t("当前版本不支持"),
            } as MenuItemDef,
          ]
        : []),
      {
        key: "connections",
        label: `连接列表 (${snap.connections.length})`,
        onClick: () => setDialog({ kind: "connections" }),
      },
      {
        key: "traffic",
        label: "流量统计（今日 / 最近 7 天）",
        onClick: () => setDialog({ kind: "traffic" }),
      },
      {
        key: "clearStats",
        label: t("清除所有服务统计数据"),
        icon: "Clear",
        onClick: () => void run(() => api.clearLatency(), t("已清除所有服务统计数据")),
      },
      { key: "sep2", separator: true },
      {
        key: "regional",
        label: t("区域预置设置"),
        disabled: true,
        title: t("当前版本不支持"),
        submenu: [
          { key: "rDefault", label: t("默认区域"), disabled: true },
          { key: "rRussia", label: t("俄罗斯"), disabled: true },
          { key: "rIran", label: t("伊朗"), disabled: true },
        ],
      },
      {
        key: "backup",
        label: t("备份和还原"),
        icon: "Save",
        onClick: () => setDialog({ kind: "backup" }),
      },
      {
        key: "openDir",
        label: t("打开存储所在的位置"),
        icon: "Folder",
        onClick: async () => {
          try {
            const path = await api.openDataDir();
            toast("info", t("已打开存储目录：{path}", { path }));
          } catch (e) {
            toast("err", errorText(e));
          }
        },
      },
    ];

    const helpMenu: MenuItemDef[] = [
      {
        key: "checkUpdate",
        label: t("检查更新"),
        icon: "Refresh",
        shortcut: "Ctrl+U",
        onClick: () => setDialog({ kind: "checkUpdate" }),
      },
      { key: "sep", separator: true },
      {
        key: "webV2rayn",
        label: "V2rayN",
        icon: "Link",
        onClick: () => void api.openUrl("https://github.com/2dust/v2rayN").catch((e) => toast("err", errorText(e))),
      },
      {
        key: "webRust",
        label: "V2rayN Rust",
        icon: "Link",
        onClick: () => void api.openUrl("https://github.com/dzh996214/2rayn-rs").catch((e) => toast("err", errorText(e))),
      },
      {
        key: "webXray",
        label: "Xray",
        icon: "Link",
        onClick: () => void api.openUrl("https://github.com/XTLS/Xray-core").catch((e) => toast("err", errorText(e))),
      },
      {
        key: "webSingbox",
        label: "Sing box",
        icon: "Link",
        onClick: () => void api.openUrl("https://github.com/SagerNet/sing-box").catch((e) => toast("err", errorText(e))),
      },
      {
        key: "webMihomo",
        label: "Mihomo",
        icon: "Link",
        onClick: () => void api.openUrl("https://github.com/MetaCubeX/mihomo").catch((e) => toast("err", errorText(e))),
      },
    ];

    return [
      { id: "config", label: t("配置项"), items: configMenu },
      { id: "sub", label: t("订阅分组"), items: subMenu },
      { id: "setting", label: t("设置"), items: settingMenu },
      { id: "help", label: t("帮助"), items: helpMenu },
      { id: "reload", label: t("重启服务"), title: "Ctrl+Shift+R", onClick: () => void restartService() },
      {
        id: "promotion",
        label: t("推广"),
        onClick: () => void api.openUrl("https://github.com/dzh996214/2rayn-rs").catch((e) => toast("err", errorText(e))),
      },
      {
        id: "exit",
        label: t("退出"),
        onClick: () =>
          setDialog({
            kind: "confirm",
            title: t("退出提示"),
            text: t("确定要退出 v2rayN 吗？"),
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
    { value: "system", label: t("跟随系统") },
    { value: "light", label: t("浅色") },
    { value: "dark", label: t("深色") },
  ];
  const fontOptions = FONT_SIZE_OPTIONS;

  const renderProfiles = (s: Snapshot) => (
    <ProfilesView
      snap={s}
      refresh={refresh}
      toast={toast}
      selectedSub={selectedSub}
      setSelectedSub={setSelectedSub}
      onAddServer={(protocol) => setDialog({ kind: "addServer", protocol })}
      onEditServer={(node) => setDialog({ kind: "addServer", protocol: node.protocol, editing: node })}
      onEditSub={() => setDialog({ kind: "subSetting" })}
      onAddSub={() => setDialog({ kind: "subSetting" })}
      onDeleteSub={(subId) => {
        const sub = s.subscriptions.find((x) => x.id === subId);
        if (!sub) return;
        setDialog({
          kind: "confirm",
          title: t("删除订阅分组"),
          text: t("确定删除订阅分组「{name}」及其下所有节点？", { name: sub.remarks }),
          onYes: () => {
            setDialog(null);
            void run(
              () => api.removeSubscription(sub.id),
              t("已删除订阅分组「{name}」", { name: sub.remarks }),
            );
          },
        });
      }}
      onShare={(node) => setDialog({ kind: "qr", title: t("分享"), text: node.link })}
    />
  );

  return (
    <div className="app">
      <div className="topbar">
        <div className="menu-bar">
          {menus.map((m) => (
            <button
              key={m.id}
              type="button"
              className={`menu-trigger ${openMenu?.id === m.id ? "open" : ""}`}
              title={m.title}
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
            className={`icon-btn ${themeMenu ? "active" : ""}`}
            title={t("主题设置")}
            onClick={(e) => {
              e.stopPropagation();
              const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
              setOpenMenu(null);
              setThemeMenu((prev) =>
                prev ? null : { x: Math.max(8, r.right - 290), y: r.bottom + 2 },
              );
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
                    {t("配置项")}
                  </button>
                  <button
                    type="button"
                    className={`tab ${tabPage === "msg" ? "active" : ""}`}
                    onClick={() => setTabPage("msg")}
                  >
                    {t("信息")}
                  </button>
                </div>
                {tabPage === "profiles" ? renderProfiles(snap) : <MsgView snap={snap} refresh={refresh} toast={toast} />}
              </div>
            ) : (
              <>
                <div className="pane" style={{ flexBasis: `${split}%`, flexGrow: 0 }}>
                  {renderProfiles(snap)}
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
        <div className="empty-grid loading-state" style={{ flex: 1 }}>
          <span className="spinner" aria-hidden="true" />
          <span>{t("正在加载…")}</span>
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
            className="menu-pop theme-panel"
            style={{
              position: "fixed",
              left: themeMenu.x,
              top: themeMenu.y,
              zIndex: 1500,
              width: "calc(270 * var(--u))",
              padding: "calc(8 * var(--u))",
            }}
            onMouseDown={(e) => e.stopPropagation()}
          >
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(74 * var(--u))" }}>
                {t("主题")}
              </div>
              <div className="form-control">
                <div style={{ flex: 1 }}>
                  <ThemeSelect value={themeMode} options={themeOptions} onChange={setThemeMode} />
                </div>
              </div>
            </div>
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(74 * var(--u))" }}>
                {t("主色")}
              </div>
              <div className="form-control">
                <div className="accent-row" role="radiogroup" aria-label={t("主色")}>
                  {ACCENT_PRESETS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      role="radio"
                      aria-checked={accent === p.id}
                      className={`accent-dot ${accent === p.id ? "active" : ""}`}
                      style={{ background: p.color }}
                      title={t(p.label)}
                      onClick={() => setAccent(p.id)}
                    >
                      {accent === p.id && <Icon name="Tick" size={11} />}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(74 * var(--u))" }}>
                {t("字体大小")}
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
            <div className="form-row" style={{ marginBottom: "calc(6 * var(--u))" }}>
              <div className="form-label" style={{ width: "calc(74 * var(--u))" }}>
                {t("语言")}
              </div>
              <div className="form-control">
                <div style={{ flex: 1 }}>
                  <ThemeSelect
                    value={lang}
                    options={LANGUAGES}
                    onChange={(v) => setLang(v as Lang)}
                  />
                </div>
              </div>
            </div>
            <div className="form-row" style={{ marginBottom: 0 }}>
              <div className="form-label" style={{ width: "calc(74 * var(--u))" }}>
                {t("系统通知")}
              </div>
              <div className="form-control">
                <Switch
                  checked={snap?.settings.notifications_enabled ?? true}
                  onChange={(on) => {
                    const settings = snap?.settings;
                    if (!settings) return;
                    void (async () => {
                      try {
                        await api.updateSettings({ ...settings, notifications_enabled: on });
                        await refresh();
                      } catch (e) {
                        toast("err", errorText(e));
                      }
                    })();
                  }}
                  title={t("系统通知")}
                />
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
              onQr={(text) => setDialog({ kind: "qr", title: t("分享订阅"), text })}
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
              language={lang}
              onLanguageChange={setLang}
              initialTab={dialog.tab}
              onClose={() => setDialog(null)}
              refresh={refresh}
              toast={toast}
            />
          )}
          {dialog.kind === "dnsSetting" && (
            <DnsSettingDialog snap={snap} onClose={() => setDialog(null)} refresh={refresh} toast={toast} />
          )}
          {dialog.kind === "backup" && (
            <BackupDialog refresh={refresh} toast={toast} onClose={() => setDialog(null)} />
          )}
          {dialog.kind === "connections" && (
            <ConnectionsDialog snap={snap} refresh={refresh} toast={toast} onClose={() => setDialog(null)} />
          )}
          {dialog.kind === "traffic" && (
            <TrafficHistoryDialog snap={snap} onClose={() => setDialog(null)} />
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
        {toasts.map((item) => (
          <div
            key={item.id}
            className={`toast ${item.kind}`}
            role="status"
            title={t("关闭")}
            onClick={() => dismissToast(item.id)}
          >
            <Icon name={item.kind === "ok" ? "Tick" : item.kind === "err" ? "InfoCircle" : "InfoCircle"} size={16} />
            <span>{item.text}</span>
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
