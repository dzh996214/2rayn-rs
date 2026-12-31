import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  api,
  copyText,
  configTypeLabel,
  errorText,
  humanBytes,
  Snapshot,
  NodeInfo,
} from "./api";
import { Combo, Icon, MenuItemDef, PopupMenu, fontScale } from "./ui";
import { useT } from "./i18n";

export type ToastFn = (kind: "ok" | "err" | "info", text: string) => void;

interface ColumnDef {
  key: string;
  label: string;
  width: number;
  filterable?: boolean;
  sortable?: boolean;
  align?: "left" | "right";
  filterText?: boolean;
}

const ROWNUM_WIDTH = 38;

const COLUMNS: ColumnDef[] = [
  { key: "configType", label: "类型", width: 96, filterable: true, sortable: true },
  { key: "remarks", label: "别名", width: 164, filterable: true, sortable: true },
  { key: "address", label: "地址", width: 118, filterable: true, sortable: true },
  { key: "port", label: "端口", width: 44, sortable: true },
  { key: "network", label: "传输协议", width: 82, filterable: true, sortable: true },
  { key: "streamSecurity", label: "TLS", width: 54, filterable: true, sortable: true },
  { key: "subRemarks", label: "分组", width: 86, filterable: true, sortable: true },
  { key: "delay", label: "延迟 (ms)", width: 72, sortable: true, align: "right" },
  { key: "speed", label: "速度 (MB/s)", width: 80 },
  { key: "ipInfo", label: "IP 信息", width: 104 },
  { key: "todayUp", label: "今日上传", width: 62 },
  { key: "todayDown", label: "今日下载", width: 62 },
  { key: "totalUp", label: "总上传", width: 58 },
  { key: "totalDown", label: "总下载", width: 58 },
];

const VIRTUAL_THRESHOLD = 80;
const OVERSCAN = 8;

const DEFAULT_COLUMN_ORDER = COLUMNS.map((c) => c.key);
const COLUMN_PREFS_KEY = "v2rayn.columns.v1";

interface ColumnPrefs {
  order: string[];
  hidden: string[];
  widths: Record<string, number>;
}

function normalizeColumnPrefs(raw: unknown): ColumnPrefs {
  const p = (raw ?? {}) as Partial<ColumnPrefs>;
  const rawOrder = Array.isArray(p.order) ? p.order.filter((k): k is string => typeof k === "string") : [];
  const order = [
    ...rawOrder.filter((k) => DEFAULT_COLUMN_ORDER.includes(k)),
    ...DEFAULT_COLUMN_ORDER.filter((k) => !rawOrder.includes(k)),
  ];
  const hidden = Array.isArray(p.hidden)
    ? p.hidden.filter((k): k is string => typeof k === "string" && DEFAULT_COLUMN_ORDER.includes(k))
    : [];
  const widths: Record<string, number> = {};
  if (p.widths && typeof p.widths === "object") {
    for (const [k, v] of Object.entries(p.widths)) {
      const n = Number(v);
      if (DEFAULT_COLUMN_ORDER.includes(k) && Number.isFinite(n)) {
        widths[k] = Math.round(Math.min(800, Math.max(28, n)));
      }
    }
  }
  return { order, hidden, widths };
}

function loadColumnPrefs(): ColumnPrefs {
  try {
    const raw = localStorage.getItem(COLUMN_PREFS_KEY);
    if (raw) return normalizeColumnPrefs(JSON.parse(raw));
  } catch {
    /* ignore */
  }
  return { order: DEFAULT_COLUMN_ORDER, hidden: [], widths: {} };
}

function saveColumnPrefs(prefs: ColumnPrefs): void {
  try {
    localStorage.setItem(COLUMN_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    /* ignore */
  }
}

interface Row {
  node: NodeInfo;
  active: boolean;
  configType: string;
  remarks: string;
  address: string;
  port: number;
  network: string;
  streamSecurity: string;
  subRemarks: string;
  delay: number | null;
  delayFailed: boolean;
  delayVal: string;
  testing: boolean;
  speedVal: string;
  speedTitle: string;
  ipInfo: string;
  todayUp: string;
  todayDown: string;
  totalUp: string;
  totalDown: string;
}

function buildRow(
  node: NodeInfo,
  snap: Snapshot,
  subNames: Map<string, string>,
): Row {
  const lat = snap.latency[node.id];
  const speed = snap.speed?.[node.id];
  const traffic = snap.node_traffic[node.id];
  const testing = snap.testing.includes(node.id);
  const delayFailed = !!lat && (!lat.ok || lat.ms == null || lat.ms === 0);
  const delay = lat && !delayFailed ? lat.ms ?? null : lat ? -1 : null;
  const delayVal = testing ? "" : lat ? (delayFailed ? "-1" : String(lat.ms ?? "")) : "";
  return {
    node,
    active: snap.selected_id === node.id,
    configType: configTypeLabel(node.protocol),
    remarks: node.name,
    address: node.server,
    port: node.port,
    network: node.transport,
    streamSecurity: node.tls ? "tls" : "",
    subRemarks: node.source ? subNames.get(node.source) ?? "" : "",
    delay,
    delayFailed,
    delayVal,
    testing,
    speedVal: speed ? (speed.ok && speed.mbps != null ? speed.mbps.toFixed(2) : "0") : "",
    speedTitle: speed
      ? speed.ok
        ? `下载 ${humanBytes(speed.bytes)} / ${speed.elapsed_ms} ms`
        : speed.error ?? "测速失败"
      : "",
    ipInfo: node.preferred_ip ? `${node.preferred_ip}` : "",
    todayUp: humanBytes(traffic?.today_up ?? 0),
    todayDown: humanBytes(traffic?.today_down ?? 0),
    totalUp: humanBytes(traffic?.up_total ?? 0),
    totalDown: humanBytes(traffic?.down_total ?? 0),
  };
}

function delayColor(row: Row): string | undefined {
  if (row.delayVal === "") return undefined;
  if (row.delayFailed || (row.delay ?? 0) <= 0) return "#ff0000";
  if ((row.delay ?? 0) <= 500) return "#008000";
  return "#cd5c5c";
}

function sortRows(rows: Row[], key: string, dir: "asc" | "desc"): Row[] {
  const factor = dir === "asc" ? 1 : -1;
  const cmp = (a: Row, b: Row): number => {
    switch (key) {
      case "configType":
        return a.configType.localeCompare(b.configType);
      case "remarks":
        return a.remarks.localeCompare(b.remarks, "zh-CN", { numeric: true });
      case "address":
        return a.address.localeCompare(b.address);
      case "port":
        return a.port - b.port;
      case "network":
        return a.network.localeCompare(b.network);
      case "streamSecurity":
        return a.streamSecurity.localeCompare(b.streamSecurity);
      case "subRemarks":
        return a.subRemarks.localeCompare(b.subRemarks, "zh-CN");
      case "delay": {
        const av = a.delay == null ? Number.MAX_SAFE_INTEGER : a.delay;
        const bv = b.delay == null ? Number.MAX_SAFE_INTEGER : b.delay;
        return av - bv;
      }
      default:
        return 0;
    }
  };
  return [...rows].sort((a, b) => cmp(a, b) * factor);
}

export function ProfilesView({
  snap,
  refresh,
  toast,
  selectedSub,
  setSelectedSub,
  onAddServer,
  onEditServer,
  onEditSub,
  onAddSub,
  onDeleteSub,
  onShare,
  showTesting,
}: {
  snap: Snapshot;
  refresh: () => Promise<void>;
  toast: ToastFn;
  selectedSub: string;
  setSelectedSub: (id: string) => void;
  onAddServer: (protocol: string) => void;
  onEditServer: (node: NodeInfo) => void;
  onEditSub: (subId: string) => void;
  onAddSub: () => void;
  onDeleteSub: (subId: string) => void;
  onShare: (node: NodeInfo) => void;
  showTesting?: boolean;
}) {
  const { t } = useT();
  const [filterDraft, setFilterDraft] = useState("");
  const [filterText, setFilterText] = useState("");
  const [colFilters, setColFilters] = useState<Record<string, Set<string>>>({});
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" } | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: MenuItemDef[] } | null>(null);
  const [groupMenu, setGroupMenu] = useState<{ x: number; y: number; items: MenuItemDef[] } | null>(null);
  const [colFilterPopup, setColFilterPopup] = useState<{
    key: string;
    x: number;
    y: number;
  } | null>(null);
  const [colPrefs, setColPrefs] = useState<ColumnPrefs>(loadColumnPrefs);
  const [colManagerAnchor, setColManagerAnchor] = useState<{ left: number; top: number } | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(0);
  const gridRef = useRef<HTMLDivElement>(null);
  const filterRef = useRef<HTMLInputElement>(null);
  const lastClickedRef = useRef<string | null>(null);

  useEffect(() => {
    const el = gridRef.current;
    if (!el) return;
    const update = () => setViewportH(el.clientHeight);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    saveColumnPrefs(colPrefs);
  }, [colPrefs]);

  const orderedColumns = useMemo(
    () =>
      colPrefs.order
        .map((k) => COLUMNS.find((c) => c.key === k))
        .filter((c): c is ColumnDef => !!c),
    [colPrefs.order],
  );
  const visibleColumns = useMemo(
    () => orderedColumns.filter((c) => !colPrefs.hidden.includes(c.key)),
    [orderedColumns, colPrefs.hidden],
  );
  const columnWidth = useCallback(
    (c: ColumnDef) => colPrefs.widths[c.key] ?? c.width,
    [colPrefs.widths],
  );

  const subNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of snap.subscriptions) map.set(s.id, s.remarks);
    return map;
  }, [snap.subscriptions]);

  const allRows = useMemo(
    () => snap.nodes.map((n) => buildRow(n, snap, subNames)),
    [snap.nodes, snap.latency, snap.testing, snap.selected_id, subNames],
  );

  const groupRows = useMemo(
    () => (selectedSub === "all" ? allRows : allRows.filter((r) => r.node.source === selectedSub)),
    [allRows, selectedSub],
  );

  const visibleRows = useMemo(() => {
    let rows = groupRows;
    const text = filterText.trim().toLowerCase();
    if (text) {
      rows = rows.filter((r) =>
        [r.remarks, r.address, r.configType, r.network, r.subRemarks, String(r.port)]
          .join("\n")
          .toLowerCase()
          .includes(text),
      );
    }
    for (const [key, set] of Object.entries(colFilters)) {
      if (!set || set.size === 0) continue;
      rows = rows.filter((r) => set.has(String((r as unknown as Record<string, unknown>)[key] ?? "")));
    }
    if (sort) rows = sortRows(rows, sort.key, sort.dir);
    return rows;
  }, [groupRows, filterText, colFilters, sort]);

  useEffect(() => {
    const ids = new Set(snap.nodes.map((n) => n.id));
    setSelectedIds((prev) => {
      const next = new Set([...prev].filter((id) => ids.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [snap.nodes]);

  const selectedRows = useMemo(
    () => visibleRows.filter((r) => selectedIds.has(r.node.id)),
    [visibleRows, selectedIds],
  );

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

  const setActive = useCallback(
    async (id: string) => {
      try {
        await api.selectNode(id);
        await api.connect(id);
        await refresh();
      } catch (e) {
        toast("err", errorText(e));
        await refresh();
      }
    },
    [refresh, toast],
  );

  const testRealPing = useCallback(
    async (ids: string[]) => {
      try {
        await api.testNodes(ids);
        await refresh();
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [refresh, toast],
  );

  const testTcping = useCallback(
    async (ids: string[]) => {
      try {
        await api.testTcping(ids);
        await refresh();
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [refresh, toast],
  );

  const testSpeed = useCallback(
    async (ids: string[]) => {
      try {
        const count = await api.testSpeed(ids);
        await refresh();
        toast("info", `开始速度测试 ${count} 个节点`);
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [refresh, toast],
  );

  const testUdp = useCallback(
    async (ids: string[]) => {
      try {
        const count = await api.testUdp(ids);
        await refresh();
        toast("info", `开始 UDP 延迟测试 ${count} 个节点`);
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [refresh, toast],
  );

  const copyInnerShareLinks = useCallback(
    async (ids: string[]) => {
      if (ids.length === 0) return;
      try {
        const text = await api.exportInnerLinks(ids);
        const ok = await copyText(text);
        toast(ok ? "ok" : "err", ok ? "已复制 v2rayN 内部分享链接至剪贴板" : "复制到剪贴板失败");
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [toast],
  );

  const targetIds = useCallback(
    (preferred?: string[]) => {
      if (preferred && preferred.length > 0) return preferred;
      if (selectedRows.length > 0) return selectedRows.map((r) => r.node.id);
      return [];
    },
    [selectedRows],
  );

  const copyShareLinks = useCallback(
    async (ids: string[], base64: boolean) => {
      const rows = allRows.filter((r) => ids.includes(r.node.id));
      if (rows.length === 0) return;
      const text = rows.map((r) => r.node.link).join("\n");
      let payload = text;
      if (base64) {
        try {
          payload = await api.exportLinksBase64(rows.map((r) => r.node.id));
        } catch (e) {
          toast("err", errorText(e));
          return;
        }
      }
      const ok = await copyText(payload);
      toast(ok ? "ok" : "err", ok ? t("已复制分享链接至剪贴板") : t("复制到剪贴板失败"));
    },
    [allRows, toast, t],
  );

  const exportFullConfig = useCallback(
    async (id: string, toFile: boolean) => {
      try {
        if (toFile) {
          const path = await api.exportNodeConfigToFile(id);
          toast("ok", t("已导出完整配置到 {path}", { path }));
        } else {
          const text = await api.exportNodeConfig(id);
          const ok = await copyText(text);
          toast(ok ? "ok" : "err", ok ? t("已导出完整配置至剪贴板") : t("复制到剪贴板失败"));
        }
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [toast, t],
  );

  const removeSelected = useCallback(
    async (ids: string[]) => {
      if (ids.length === 0) return;
      await run(() => api.removeNodes(ids), t("已移除 {count} 个节点", { count: ids.length }));
      setSelectedIds(new Set());
    },
    [run, t],
  );

  const moveNode = useCallback(
    async (id: string, to: "top" | "up" | "down" | "bottom") => {
      await run(() => api.moveNode(id, to));
    },
    [run],
  );

  const sortByDelay = useCallback(async () => {
    await run(() => api.sortNodesByDelay(), t("已按测试结果排序"));
  }, [run, t]);

  const removeInvalid = useCallback(async () => {
    await run(() => api.removeInvalidNodes(), t("已按测试结果移除无效节点"));
  }, [run, t]);

  const openRowMenu = useCallback(
    (e: React.MouseEvent, row: Row | null) => {
      e.preventDefault();
      let ids: string[];
      if (row) {
        if (!selectedIds.has(row.node.id)) {
          ids = [row.node.id];
          setSelectedIds(new Set(ids));
          setCurrentId(row.node.id);
        } else {
          ids = selectedRows.map((r) => r.node.id);
          setCurrentId(row.node.id);
        }
      } else {
        ids = selectedRows.map((r) => r.node.id);
      }
      const firstId = row?.node.id ?? ids[0];
      const anySelected = ids.length > 0;
      const single = ids.length === 1;
      const hasLatency = Object.keys(snap.latency).length > 0;
      const subMenu: MenuItemDef[] = [
        ...snap.subscriptions.map((s) => ({
          key: `sub-${s.id}`,
          label: s.remarks,
          disabled: !single,
          onClick: () => firstId && void run(() => api.moveNodeToSub(firstId, s.id)),
        })),
        {
          key: "sub-none",
          label: t("无分组"),
          disabled: !single,
          onClick: () => firstId && void run(() => api.moveNodeToSub(firstId, null)),
        },
      ];
      const items: MenuItemDef[] = [
        {
          key: "setDefault",
          label: t("设为活动"),
          icon: "Play",
          shortcut: "Enter",
          disabled: !single,
          onClick: () => firstId && void setActive(firstId),
        },
        {
          key: "edit",
          label: t("编辑"),
          icon: "Edit",
          shortcut: "Ctrl+D",
          disabled: !single,
          onClick: () => {
            const r = allRows.find((x) => x.node.id === firstId);
            if (r) onEditServer(r.node);
          },
        },
        {
          key: "clone",
          label: t("克隆所选"),
          icon: "Copy",
          disabled: !anySelected,
          onClick: () => firstId && void run(() => api.cloneNode(firstId)),
        },
        {
          key: "remove",
          label: t("移除所选 (多选)"),
          icon: "Delete",
          shortcut: "Del",
          danger: true,
          disabled: !anySelected,
          onClick: () => void removeSelected(ids),
        },
        { key: "dedup", label: t("移除重复"), icon: "MinusCircle", onClick: () => void run(() => api.removeDuplicateNodes()) },
        {
          key: "insecure",
          label: t("移除不安全的配置"),
          icon: "MinusCircle",
          onClick: () => void run(() => api.removeInsecureNodes()),
        },
        {
          key: "invalid",
          label: t("按测试结果移除无效"),
          icon: "MinusCircle",
          disabled: !hasLatency,
          onClick: () => void removeInvalid(),
        },
        { key: "s1", separator: true },
        {
          key: "tcping",
          label: t("测试延迟 Tcping (多选)"),
          icon: "building_ping",
          shortcut: "Ctrl+O",
          disabled: !anySelected,
          onClick: () => void testTcping(ids),
        },
        {
          key: "realping",
          label: t("测试真连接延迟 (多选)"),
          icon: "Bolt",
          shortcut: "Ctrl+R",
          disabled: !anySelected,
          onClick: () => void testRealPing(ids),
        },
        {
          key: "speed",
          label: t("测试速度 (多选)"),
          icon: "Wifi",
          shortcut: "Ctrl+T",
          disabled: !anySelected,
          onClick: () => void testSpeed(ids),
        },
        {
          key: "udp",
          label: t("测试 UDP 延迟 (多选)"),
          icon: "Wifi",
          disabled: !anySelected,
          onClick: () => void testUdp(ids),
        },
        {
          key: "sortResult",
          label: t("按测试结果排序"),
          icon: "Sort",
          disabled: !hasLatency,
          onClick: () => void sortByDelay(),
        },
        { key: "s2", separator: true },
        { key: "moveGroup", label: t("移至订阅分组"), icon: "Folder", submenu: subMenu },
        {
          key: "moveTo",
          label: t("移至上下"),
          icon: "ArrowUp",
          disabled: !single,
          submenu: [
            { key: "top", label: t("上移至顶"), shortcut: "T", onClick: () => firstId && void moveNode(firstId, "top") },
            { key: "up", label: t("上移"), shortcut: "U", onClick: () => firstId && void moveNode(firstId, "up") },
            { key: "down", label: t("下移"), shortcut: "D", onClick: () => firstId && void moveNode(firstId, "down") },
            { key: "bottom", label: t("下移至底"), shortcut: "B", onClick: () => firstId && void moveNode(firstId, "bottom") },
          ],
        },
        {
          key: "selectAll",
          label: t("全选"),
          icon: "List",
          shortcut: "Ctrl+A",
          onClick: () => setSelectedIds(new Set(visibleRows.map((r) => r.node.id))),
        },
        { key: "s3", separator: true },
        {
          key: "share",
          label: t("分享"),
          icon: "Share",
          shortcut: "Ctrl+F",
          disabled: !single,
          onClick: () => {
            const r = allRows.find((x) => x.node.id === firstId);
            if (r) onShare(r.node);
          },
        },
        {
          key: "export",
          label: t("导出"),
          icon: "Download",
          disabled: !anySelected,
          submenu: [
            {
              key: "exportFile",
              label: t("导出所选完整配置"),
              disabled: !single,
              onClick: () => firstId && void exportFullConfig(firstId, true),
            },
            {
              key: "exportClip",
              label: t("导出所选完整配置至剪贴板"),
              disabled: !single,
              onClick: () => firstId && void exportFullConfig(firstId, false),
            },
            { key: "s", separator: true },
            {
              key: "shareLinks",
              label: t("导出分享链接至剪贴板 (多选)"),
              shortcut: "Ctrl+C",
              onClick: () => void copyShareLinks(ids, false),
            },
            {
              key: "shareLinksB64",
              label: t("导出分享链接至剪贴板 (多选) Base64 编码"),
              onClick: () => void copyShareLinks(ids, true),
            },
            {
              key: "inner",
              label: t("导出 v2rayN 内部分享链接至剪贴板 (多选)"),
              onClick: () => void copyInnerShareLinks(ids),
            },
          ],
        },
        { key: "s4", separator: true },
        {
          key: "genGroup",
          label: t("一键生成策略组"),
          icon: "Layers",
          disabled: true,
          title: t("当前版本暂不支持策略组"),
          submenu: [
            { key: "genAll", label: t("全部配置项"), disabled: true },
            { key: "genRegion", label: t("按地区分组"), disabled: true },
          ],
        },
      ];
      setCtxMenu({ x: e.clientX, y: e.clientY, items });
    },
    [
      selectedIds,
      selectedRows,
      snap.latency,
      snap.subscriptions,
      allRows,
      visibleRows,
      run,
      setActive,
      onEditServer,
      removeSelected,
      removeInvalid,
      sortByDelay,
      testTcping,
      testRealPing,
      testSpeed,
      testUdp,
      moveNode,
      onShare,
      exportFullConfig,
      copyShareLinks,
      t,
      copyInnerShareLinks,
    ],
  );

  const onRowMouseDown = (e: React.MouseEvent, row: Row) => {
    const id = row.node.id;
    if (e.button === 2) {
      lastClickedRef.current = id;
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      const next = new Set(selectedIds);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      setSelectedIds(next);
      setCurrentId(id);
      lastClickedRef.current = id;
      return;
    }
    if (e.shiftKey && lastClickedRef.current) {
      const ids = visibleRows.map((r) => r.node.id);
      const a = ids.indexOf(lastClickedRef.current);
      const b = ids.indexOf(id);
      if (a >= 0 && b >= 0) {
        const [lo, hi] = a < b ? [a, b] : [b, a];
        setSelectedIds(new Set(ids.slice(lo, hi + 1)));
        setCurrentId(id);
        return;
      }
    }
    setSelectedIds(new Set([id]));
    setCurrentId(id);
    lastClickedRef.current = id;
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    const cur = currentId ?? visibleRows[0]?.node.id ?? null;
    const ids = targetIds(cur ? [cur] : []);
    if (e.ctrlKey || e.metaKey) {
      if (e.shiftKey) {
        if (e.key.toLowerCase() === "f") {
          e.preventDefault();
          filterRef.current?.focus();
          filterRef.current?.select();
        }
        return;
      }
      switch (e.key.toLowerCase()) {
        case "a":
          e.preventDefault();
          setSelectedIds(new Set(visibleRows.map((r) => r.node.id)));
          break;
        case "c":
          e.preventDefault();
          void copyShareLinks(ids.length ? ids : selectedRows.map((r) => r.node.id), false);
          break;
        case "d":
          e.preventDefault();
          if (cur) {
            const r = allRows.find((x) => x.node.id === cur);
            if (r) onEditServer(r.node);
          }
          break;
        case "f":
          e.preventDefault();
          if (cur) {
            const r = allRows.find((x) => x.node.id === cur);
            if (r) onShare(r.node);
          }
          break;
        case "o":
          e.preventDefault();
          if (ids.length) void testTcping(ids);
          break;
        case "r":
          e.preventDefault();
          if (ids.length) void testRealPing(ids);
          break;
        case "t":
          e.preventDefault();
          if (ids.length) void testSpeed(ids);
          break;
        case "e":
          e.preventDefault();
          if (visibleRows.length) void testRealPing(visibleRows.map((r) => r.node.id));
          break;
        default:
          break;
      }
      return;
    }
    switch (e.key) {
      case "Enter":
        e.preventDefault();
        if (cur) void setActive(cur);
        break;
      case "Delete":
      case "Backspace":
        e.preventDefault();
        if (selectedRows.length) void removeSelected(selectedRows.map((r) => r.node.id));
        break;
      case "t":
      case "T":
        if (cur) void moveNode(cur, "top");
        break;
      case "u":
      case "U":
        if (cur) void moveNode(cur, "up");
        break;
      case "d":
      case "D":
        if (cur) void moveNode(cur, "down");
        break;
      case "b":
      case "B":
        if (cur) void moveNode(cur, "bottom");
        break;
      default:
        break;
    }
  };

  const filterValues = useMemo(() => {
    if (!colFilterPopup) return [];
    const key = colFilterPopup.key;
    const counts = new Map<string, number>();
    for (const r of groupRows) {
      const val = String((r as unknown as Record<string, unknown>)[key] ?? "");
      counts.set(val, (counts.get(val) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0], "zh-CN", { numeric: true }));
  }, [colFilterPopup, groupRows]);

  const toggleColFilter = (key: string, value: string) => {
    setColFilters((prev) => {
      const cur = new Set(prev[key] ?? []);
      if (cur.has(value)) cur.delete(value);
      else cur.add(value);
      const next = { ...prev };
      if (cur.size === 0) delete next[key];
      else next[key] = cur;
      return next;
    });
  };

  const toggleSort = (key: string) => {
    setSort((prev) => {
      if (!prev || prev.key !== key) return { key, dir: "asc" };
      if (prev.dir === "asc") return { key, dir: "desc" };
      return null;
    });
  };

  const testAllVisible = () => {
    if (visibleRows.length === 0) return;
    void testRealPing(visibleRows.map((r) => r.node.id));
  };

  const testAllVisibleTcping = () => {
    if (visibleRows.length === 0) return;
    void run(async () => {
      const count = await api.testTcping(visibleRows.map((r) => r.node.id));
      toast("info", t("开始 Tcping 测试 {count} 个节点", { count }));
    });
  };

  const startColResize = (e: React.MouseEvent, col: ColumnDef) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const startW = colPrefs.widths[col.key] ?? col.width;
    const scale = fontScale() || 1;
    document.body.classList.add("col-resizing");
    const onMove = (ev: MouseEvent) => {
      const next = Math.round(Math.min(800, Math.max(28, startW + (ev.clientX - startX) / scale)));
      setColPrefs((prev) => ({ ...prev, widths: { ...prev.widths, [col.key]: next } }));
    };
    const onUp = () => {
      document.body.classList.remove("col-resizing");
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const toggleColumn = (key: string) => {
    setColPrefs((prev) => {
      const hidden = prev.hidden.includes(key)
        ? prev.hidden.filter((k) => k !== key)
        : [...prev.hidden, key];
      return { ...prev, hidden };
    });
  };

  const reorderColumn = (fromKey: string, toKey: string) => {
    if (fromKey === toKey) return;
    setColPrefs((prev) => {
      const order = [...prev.order];
      const from = order.indexOf(fromKey);
      const to = order.indexOf(toKey);
      if (from < 0 || to < 0) return prev;
      order.splice(from, 1);
      order.splice(to, 0, fromKey);
      return { ...prev, order };
    });
  };

  const moveColumnBy = (key: string, delta: number) => {
    setColPrefs((prev) => {
      const order = [...prev.order];
      const idx = order.indexOf(key);
      const next = idx + delta;
      if (idx < 0 || next < 0 || next >= order.length) return prev;
      [order[idx], order[next]] = [order[next], order[idx]];
      return { ...prev, order };
    });
  };

  const resetColumns = () => {
    setColPrefs({ order: DEFAULT_COLUMN_ORDER, hidden: [], widths: {} });
  };

  const totalWidth = ROWNUM_WIDTH + visibleColumns.reduce((s, c) => s + columnWidth(c), 0);

  const renderCell = (key: string, row: Row) => {
    switch (key) {
      case "configType":
        return (
          <td key={key} title={row.configType}>
            {row.configType}
          </td>
        );
      case "remarks":
        return (
          <td key={key} title={row.remarks}>
            <div className="remarks-cell">
              {row.active && <span className="tag">{t("活动")}</span>}
              {!row.node.supported && (
                <span className="unsupported-dot" title={row.node.error ?? t("当前核心不支持")}>
                  ⚠
                </span>
              )}
              <span className="remarks-text">{row.remarks}</span>
            </div>
          </td>
        );
      case "address":
        return (
          <td key={key} title={row.address}>
            {row.address}
          </td>
        );
      case "port":
        return <td key={key} className="num-inline">{row.port}</td>;
      case "network":
        return (
          <td key={key} title={row.network}>
            {row.network}
          </td>
        );
      case "streamSecurity":
        return <td key={key}>{row.streamSecurity}</td>;
      case "subRemarks":
        return (
          <td key={key} title={row.subRemarks}>
            {row.subRemarks}
          </td>
        );
      case "delay":
        return (
          <td key={key} className="delay" style={{ color: delayColor(row) }}>
            {row.testing ? "…" : row.delayVal}
          </td>
        );
      case "speed":
        return (
          <td key={key} title={row.speedTitle}>
            {row.speedVal}
          </td>
        );
      case "ipInfo":
        return (
          <td key={key} title={row.ipInfo}>
            {row.ipInfo}
          </td>
        );
      case "todayUp":
        return <td key={key} className="num">{row.todayUp}</td>;
      case "todayDown":
        return <td key={key} className="num">{row.todayDown}</td>;
      case "totalUp":
        return <td key={key} className="num">{row.totalUp}</td>;
      case "totalDown":
        return <td key={key} className="num">{row.totalDown}</td>;
      default:
        return <td key={key} />;
    }
  };

  const scale = fontScale();
  const ROW_HEIGHT = Math.max(1, Math.round(26 * scale));
  const HEADER_HEIGHT = ROW_HEIGHT;
  const virtualized = visibleRows.length > VIRTUAL_THRESHOLD;
  const viewH = viewportH || 600;
  const firstVisible = virtualized
    ? Math.min(
        visibleRows.length,
        Math.max(0, Math.floor(Math.max(0, scrollTop - HEADER_HEIGHT) / ROW_HEIGHT) - OVERSCAN),
      )
    : 0;
  const lastVisible = virtualized
    ? Math.max(
        firstVisible,
        Math.min(
          visibleRows.length,
          Math.ceil((Math.max(0, scrollTop - HEADER_HEIGHT) + viewH) / ROW_HEIGHT) + OVERSCAN,
        ),
      )
    : visibleRows.length;
  const renderedRows = virtualized ? visibleRows.slice(firstVisible, lastVisible) : visibleRows;
  const topSpacer = firstVisible * ROW_HEIGHT;
  const bottomSpacer = (visibleRows.length - lastVisible) * ROW_HEIGHT;

  const testAllVisibleSpeed = () => {
    if (visibleRows.length === 0) return;
    void testSpeed(visibleRows.map((r) => r.node.id));
  };

  return (
    <div className="profiles">
      <div className="profiles-toolbar">
        <div
          className="group-chips"
          onContextMenu={(e) => {
            e.preventDefault();
            setGroupMenu({
              x: e.clientX,
              y: e.clientY,
              items: [
                {
                  key: "editSub",
                  label: t("编辑"),
                  icon: "Edit",
                  disabled: selectedSub === "all",
                  onClick: () => onEditSub(selectedSub),
                },
                { key: "addSub", label: t("添加"), icon: "Plus", onClick: onAddSub },
                {
                  key: "delSub",
                  label: t("删除"),
                  icon: "Delete",
                  danger: true,
                  disabled: selectedSub === "all",
                  onClick: () => onDeleteSub(selectedSub),
                },
              ],
            });
          }}
        >
          <button
            type="button"
            className={`group-chip ${selectedSub === "all" ? "active" : ""}`}
            onClick={() => setSelectedSub("all")}
          >
            {t("所有")}
          </button>
          {snap.subscriptions.map((s) => (
            <button
              key={s.id}
              type="button"
              className={`group-chip ${selectedSub === s.id ? "active" : ""}`}
              onClick={() => setSelectedSub(s.id)}
              title={s.url}
            >
              {s.remarks}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="icon-btn"
          title={t("编辑")}
          disabled={selectedSub === "all"}
          onClick={() => selectedSub !== "all" && onEditSub(selectedSub)}
        >
          <Icon name="Edit" />
        </button>
        <button type="button" className="icon-btn" title={t("添加")} onClick={onAddSub}>
          <Icon name="Plus" />
        </button>
        <div className="filter-wrap">
          <span className="filter-icon">
            <Icon name="Search" size={13} />
          </span>
          <input
            ref={filterRef}
            className="tbx filter-input"
            style={{ width: "calc(190 * var(--u))" }}
            placeholder={t("过滤器，按回车执行")}
            title={`${t("过滤器，按回车执行")} (Ctrl+Shift+F)`}
            value={filterDraft}
            onChange={(e) => {
              setFilterDraft(e.target.value);
              if (e.target.value === "") setFilterText("");
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setFilterText(filterDraft);
                gridRef.current?.focus();
              }
            }}
          />
        </div>
        <span className="toolbar-sep" />
        <button
          type="button"
          className="icon-btn"
          title={t("自动调整列宽")}
          onClick={() => setColPrefs((prev) => ({ ...prev, widths: {} }))}
        >
          <Icon name="Expand" />
        </button>
        <button
          type="button"
          className={`icon-btn ${colManagerAnchor ? "active" : ""}`}
          title={t("列管理")}
          onClick={(e) => {
            const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
            setColManagerAnchor((prev) =>
              prev ? null : { left: Math.max(8, r.right - 270), top: r.bottom + 2 },
            );
          }}
        >
          <Icon name="Menu" />
        </button>
        <button type="button" className="icon-btn" title={t("一键测试真连接延迟")} onClick={testAllVisible}>
          <Icon name="Bolt" />
        </button>
        <button
          type="button"
          className="icon-btn"
          title={t("一键多线程 Tcping 测试延迟 (Ctrl+E)")}
          onClick={testAllVisibleTcping}
        >
          <Icon name="building_ping" />
        </button>
        <button
          type="button"
          className="icon-btn"
          title="测速（多线程下载测速，Ctrl+T）"
          onClick={testAllVisibleSpeed}
        >
          <Icon name="Download" />
        </button>
      </div>

      <div
        className="grid-wrap"
        ref={gridRef}
        tabIndex={0}
        onKeyDown={onKeyDown}
        onScroll={(e) => {
          const top = e.currentTarget.scrollTop;
          setScrollTop((prev) => (prev === top ? prev : top));
        }}
        onContextMenu={(e) => {
          if ((e.target as HTMLElement).closest("tbody tr")) return;
          openRowMenu(e, null);
        }}
      >
        <table className="grid" style={{ width: `calc(${totalWidth} * var(--u))` }}>
          <colgroup>
            <col style={{ width: `calc(${ROWNUM_WIDTH} * var(--u))` }} />
            {visibleColumns.map((c) => (
              <col key={c.key} style={{ width: `calc(${columnWidth(c)} * var(--u))` }} />
            ))}
          </colgroup>
          <thead>
            <tr>
              <th className="corner" />
              {visibleColumns.map((c) => {
                const active = sort?.key === c.key;
                const filtered = (colFilters[c.key]?.size ?? 0) > 0;
                return (
                  <th
                    key={c.key}
                    onClick={() => c.sortable && toggleSort(c.key)}
                    style={{ cursor: c.sortable ? "pointer" : "default", textAlign: c.align ?? "left" }}
                  >
                    <div className="th-inner">
                      <span className={`th-label ${active || filtered ? "active" : ""}`}>
                        {t(c.label)}
                        {active && <span className="sort-mark">{sort?.dir === "asc" ? "▲" : "▼"}</span>}
                      </span>
                      {c.filterable && (
                        <button
                          type="button"
                          className={`filter-btn ${filtered ? "active" : ""}`}
                          title={t("筛选")}
                          onClick={(e) => {
                            e.stopPropagation();
                            const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
                            setColFilterPopup((prev) =>
                              prev?.key === c.key ? null : { key: c.key, x: r.left - 210, y: r.bottom + 4 },
                            );
                          }}
                        >
                          <Icon name="Filter" size={12} />
                        </button>
                      )}
                    </div>
                    <span
                      className="col-resizer"
                      title={t("拖动调整列宽")}
                      onClick={(e) => e.stopPropagation()}
                      onMouseDown={(e) => startColResize(e, c)}
                    />
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {topSpacer > 0 && (
              <tr style={{ height: topSpacer }}>
                <td colSpan={visibleColumns.length + 1} style={{ height: topSpacer, padding: 0, border: 0 }} />
              </tr>
            )}
            {renderedRows.map((row, i) => {
              const idx = firstVisible + i;
              return (
                <tr
                  key={row.node.id}
                  style={{ height: ROW_HEIGHT }}
                  className={selectedIds.has(row.node.id) ? "selected" : ""}
                  onMouseDown={(e) => onRowMouseDown(e, row)}
                  onDoubleClick={() => {
                    if (snap.settings.double_click_activate) void setActive(row.node.id);
                    else onEditServer(row.node);
                  }}
                  onContextMenu={(e) => openRowMenu(e, row)}
                >
                  <td className="rownum">{idx + 1}</td>
                  {visibleColumns.map((c) => renderCell(c.key, row))}
                </tr>
              );
            })}
            {bottomSpacer > 0 && (
              <tr style={{ height: bottomSpacer }}>
                <td colSpan={visibleColumns.length + 1} style={{ height: bottomSpacer, padding: 0, border: 0 }} />
              </tr>
            )}
          </tbody>
        </table>
        {visibleRows.length === 0 && (
          <div className="empty-grid">
            <Icon name="Server" size={26} />
            <div className="empty-title">
              {snap.nodes.length === 0
                ? t("暂无配置项，可通过「配置项」菜单从剪贴板导入分享链接或添加节点")
                : t("没有匹配的配置项")}
            </div>
          </div>
        )}
      </div>

      {ctxMenu && (
        <PopupMenu x={ctxMenu.x} y={ctxMenu.y} items={ctxMenu.items} onClose={() => setCtxMenu(null)} />
      )}
      {groupMenu && (
        <PopupMenu x={groupMenu.x} y={groupMenu.y} items={groupMenu.items} onClose={() => setGroupMenu(null)} />
      )}
      {colManagerAnchor && (
        <ColumnManager
          anchor={colManagerAnchor}
          order={colPrefs.order}
          hidden={colPrefs.hidden}
          onToggle={toggleColumn}
          onReorder={reorderColumn}
          onMoveBy={moveColumnBy}
          onReset={resetColumns}
          onClose={() => setColManagerAnchor(null)}
        />
      )}
      {colFilterPopup && (
        <ColumnFilterFlyout
          x={colFilterPopup.x}
          y={colFilterPopup.y}
          label={t(COLUMNS.find((c) => c.key === colFilterPopup.key)?.label ?? "")}
          values={filterValues}
          selected={colFilters[colFilterPopup.key] ?? new Set()}
          onToggle={(v) => toggleColFilter(colFilterPopup.key, v)}
          onClear={() =>
            setColFilters((prev) => {
              const next = { ...prev };
              delete next[colFilterPopup.key];
              return next;
            })
          }
          onClose={() => setColFilterPopup(null)}
        />
      )}
    </div>
  );
}

function ColumnManager({
  anchor,
  order,
  hidden,
  onToggle,
  onReorder,
  onMoveBy,
  onReset,
  onClose,
}: {
  anchor: { left: number; top: number };
  order: string[];
  hidden: string[];
  onToggle: (key: string) => void;
  onReorder: (fromKey: string, toKey: string) => void;
  onMoveBy: (key: string, delta: number) => void;
  onReset: () => void;
  onClose: () => void;
}) {
  const { t } = useT();
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  const [dragKey, setDragKey] = useState<string | null>(null);
  const [overKey, setOverKey] = useState<string | null>(null);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    let left = anchor.left;
    let top = anchor.top;
    if (left + w > window.innerWidth - 8) left = Math.max(8, window.innerWidth - 8 - w);
    if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h);
    setPos({ left, top });
  }, [anchor]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (ref.current && ref.current.contains(e.target as Node)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey);
    };
  }, [onClose]);

  return (
    <div
      ref={ref}
      className="col-manager"
      style={{
        left: pos?.left ?? anchor.left,
        top: pos?.top ?? anchor.top,
        visibility: pos ? "visible" : "hidden",
      }}
      onMouseDown={(e) => e.stopPropagation()}
    >
      <div className="cm-header">
        <span className="cm-title">{t("列管理")}</span>
        <span className="spacer" />
        <button type="button" className="btn-link small" onClick={onReset}>
          {t("恢复默认列")}
        </button>
      </div>
      <div className="cm-hint">{t("拖拽调整顺序")}</div>
      <div className="cm-list">
        {order.map((key, idx) => {
          const col = COLUMNS.find((c) => c.key === key);
          if (!col) return null;
          const shown = !hidden.includes(key);
          return (
            <div
              key={key}
              className={`cm-row ${shown ? "" : "off"} ${dragKey === key ? "dragging" : ""} ${
                overKey === key && dragKey !== key ? "drag-over" : ""
              }`}
              draggable
              onDragStart={(e) => {
                setDragKey(key);
                e.dataTransfer.effectAllowed = "move";
                e.dataTransfer.setData("text/plain", key);
              }}
              onDragOver={(e) => {
                e.preventDefault();
                if (dragKey && dragKey !== key) setOverKey(key);
              }}
              onDragLeave={() => setOverKey((k) => (k === key ? null : k))}
              onDrop={(e) => {
                e.preventDefault();
                const from = dragKey ?? e.dataTransfer.getData("text/plain");
                if (from) onReorder(from, key);
                setDragKey(null);
                setOverKey(null);
              }}
              onDragEnd={() => {
                setDragKey(null);
                setOverKey(null);
              }}
            >
              <span className="cm-handle" aria-hidden="true">
                ⋮⋮
              </span>
              <input
                type="checkbox"
                checked={shown}
                onChange={() => onToggle(key)}
                aria-label={t(col.label)}
              />
              <span className="cm-label">{t(col.label)}</span>
              <button
                type="button"
                className="cm-move"
                disabled={idx === 0}
                title={t("上移")}
                onClick={() => onMoveBy(key, -1)}
              >
                <Icon name="ArrowUp" size={11} />
              </button>
              <button
                type="button"
                className="cm-move"
                disabled={idx === order.length - 1}
                title={t("下移")}
                onClick={() => onMoveBy(key, 1)}
              >
                <Icon name="ArrowDown" size={11} />
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function ColumnFilterFlyout({
  x,
  y,
  label,
  values,
  selected,
  onToggle,
  onClear,
  onClose,
}: {
  x: number;
  y: number;
  label: string;
  values: [string, number][];
  selected: Set<string>;
  onToggle: (v: string) => void;
  onClear: () => void;
  onClose: () => void;
}) {
  const { t } = useT();
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const w = el.offsetWidth;
    const h = el.offsetHeight;
    let left = x;
    let top = y;
    if (left < 8) left = 8;
    if (left + w > window.innerWidth - 8) left = window.innerWidth - 8 - w;
    if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h);
    setPos({ left, top });
  }, [x, y]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (ref.current && ref.current.contains(e.target as Node)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey);
    };
  }, [onClose]);

  return (
    <div
      ref={ref}
      className="col-filter"
      style={{ left: pos?.left ?? x, top: pos?.top ?? y, visibility: pos ? "visible" : "hidden" }}
      onMouseDown={(e) => e.stopPropagation()}
    >
      <div className="row" style={{ marginBottom: 6 }}>
        <span className="cf-title" style={{ marginBottom: 0 }}>
          {label}
        </span>
        <span className="spacer" />
        <button type="button" className="btn-link small" onClick={onClear}>
          {t("清除")}
        </button>
      </div>
      <div className="cf-list">
        {values.map(([val, count]) => (
          <label key={val || "(empty)"} className="cf-row">
            <input type="checkbox" checked={selected.has(val)} onChange={() => onToggle(val)} />
            <span className="cf-text" title={val}>
              {val || t("(空)")}
            </span>
            <span className="cf-count">({count})</span>
          </label>
        ))}
      </div>
    </div>
  );
}

export function Combo_unused() {
  return <Combo value="" options={[]} onChange={() => {}} />;
}
