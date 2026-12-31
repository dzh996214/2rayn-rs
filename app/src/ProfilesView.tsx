import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  copyText,
  configTypeLabel,
  errorText,
  humanBytes,
  Snapshot,
  NodeInfo,
} from "./api";
import { Combo, fontScale, Icon, MenuItemDef, PopupMenu } from "./ui";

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
  { key: "subRemarks", label: "订阅分组", width: 86, filterable: true, sortable: true },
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
    speedVal: "",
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
  const [colWidths, setColWidths] = useState<Record<string, number>>({});
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(0);
  const gridRef = useRef<HTMLDivElement>(null);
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
      toast(ok ? "ok" : "err", ok ? "已复制分享链接至剪贴板" : "复制到剪贴板失败");
    },
    [allRows, toast],
  );

  const exportFullConfig = useCallback(
    async (id: string, toFile: boolean) => {
      try {
        if (toFile) {
          const path = await api.exportNodeConfigToFile(id);
          toast("ok", `已导出完整配置到 ${path}`);
        } else {
          const text = await api.exportNodeConfig(id);
          const ok = await copyText(text);
          toast(ok ? "ok" : "err", ok ? "已导出完整配置至剪贴板" : "复制到剪贴板失败");
        }
      } catch (e) {
        toast("err", errorText(e));
      }
    },
    [toast],
  );

  const removeSelected = useCallback(
    async (ids: string[]) => {
      if (ids.length === 0) return;
      await run(() => api.removeNodes(ids), `已移除 ${ids.length} 个节点`);
      setSelectedIds(new Set());
    },
    [run],
  );

  const moveNode = useCallback(
    async (id: string, to: "top" | "up" | "down" | "bottom") => {
      await run(() => api.moveNode(id, to));
    },
    [run],
  );

  const sortByDelay = useCallback(async () => {
    await run(() => api.sortNodesByDelay(), "已按测试结果排序");
  }, [run]);

  const removeInvalid = useCallback(async () => {
    await run(() => api.removeInvalidNodes(), "已按测试结果移除无效节点");
  }, [run]);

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
        { key: "sub-none", label: "无分组", disabled: !single, onClick: () => firstId && void run(() => api.moveNodeToSub(firstId, null)) },
      ];
      const items: MenuItemDef[] = [
        {
          key: "setDefault",
          label: "设为活动",
          shortcut: "Enter",
          disabled: !single,
          onClick: () => firstId && void setActive(firstId),
        },
        {
          key: "edit",
          label: "编辑",
          shortcut: "Ctrl+D",
          disabled: !single,
          onClick: () => {
            const r = allRows.find((x) => x.node.id === firstId);
            if (r) onEditServer(r.node);
          },
        },
        { key: "clone", label: "克隆所选", disabled: !anySelected, onClick: () => firstId && void run(() => api.cloneNode(firstId)) },
        {
          key: "remove",
          label: "移除所选 (多选)",
          shortcut: "Back",
          disabled: !anySelected,
          onClick: () => void removeSelected(ids),
        },
        { key: "dedup", label: "移除重复", onClick: () => void run(() => api.removeDuplicateNodes()) },
        { key: "insecure", label: "移除不安全的配置", onClick: () => void run(() => api.removeInsecureNodes()) },
        { key: "invalid", label: "按测试结果移除无效", disabled: !hasLatency, onClick: () => void removeInvalid() },
        { key: "s1", separator: true },
        {
          key: "tcping",
          label: "测试延迟 Tcping (多选)",
          shortcut: "Ctrl+O",
          disabled: !anySelected,
          onClick: () => void testTcping(ids),
        },
        {
          key: "realping",
          label: "测试真连接延迟 (多选)",
          shortcut: "Ctrl+R",
          disabled: !anySelected,
          onClick: () => void testRealPing(ids),
        },
        { key: "speed", label: "测试速度 (多选)", shortcut: "Ctrl+T", disabled: true, title: "当前版本暂不支持测速" },
        { key: "udp", label: "测试 UDP 延迟 (多选)", disabled: true, title: "当前版本暂不支持 UDP 测试" },
        { key: "sortResult", label: "按测试结果排序", disabled: !hasLatency, onClick: () => void sortByDelay() },
        { key: "s2", separator: true },
        { key: "moveGroup", label: "移至订阅分组", submenu: subMenu },
        {
          key: "moveTo",
          label: "移至上下",
          disabled: !single,
          submenu: [
            { key: "top", label: "上移至顶", shortcut: "T", onClick: () => firstId && void moveNode(firstId, "top") },
            { key: "up", label: "上移", shortcut: "U", onClick: () => firstId && void moveNode(firstId, "up") },
            { key: "down", label: "下移", shortcut: "D", onClick: () => firstId && void moveNode(firstId, "down") },
            { key: "bottom", label: "下移至底", shortcut: "B", onClick: () => firstId && void moveNode(firstId, "bottom") },
          ],
        },
        {
          key: "selectAll",
          label: "全选",
          shortcut: "Ctrl+A",
          onClick: () => setSelectedIds(new Set(visibleRows.map((r) => r.node.id))),
        },
        { key: "s3", separator: true },
        {
          key: "share",
          label: "分享",
          shortcut: "Ctrl+F",
          disabled: !single,
          onClick: () => {
            const r = allRows.find((x) => x.node.id === firstId);
            if (r) onShare(r.node);
          },
        },
        {
          key: "export",
          label: "导出",
          disabled: !anySelected,
          submenu: [
            {
              key: "exportFile",
              label: "导出所选完整配置",
              disabled: !single,
              onClick: () => firstId && void exportFullConfig(firstId, true),
            },
            {
              key: "exportClip",
              label: "导出所选完整配置至剪贴板",
              disabled: !single,
              onClick: () => firstId && void exportFullConfig(firstId, false),
            },
            { key: "s", separator: true },
            {
              key: "shareLinks",
              label: "导出分享链接至剪贴板 (多选)",
              shortcut: "Ctrl+C",
              onClick: () => void copyShareLinks(ids, false),
            },
            {
              key: "shareLinksB64",
              label: "导出分享链接至剪贴板 (多选) Base64 编码",
              onClick: () => void copyShareLinks(ids, true),
            },
            { key: "inner", label: "导出 v2rayN 内部分享链接至剪贴板 (多选)", disabled: true, title: "当前版本暂不支持" },
          ],
        },
        { key: "s4", separator: true },
        {
          key: "genGroup",
          label: "一键生成策略组",
          disabled: true,
          title: "当前版本暂不支持策略组",
          submenu: [
            { key: "genAll", label: "全部配置项", disabled: true },
            { key: "genRegion", label: "按地区分组", disabled: true },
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
      moveNode,
      onShare,
      exportFullConfig,
      copyShareLinks,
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
      toast("info", `开始 Tcping 测试 ${count} 个节点`);
    });
  };

  const gridCols = COLUMNS.map((c) => colWidths[c.key] ?? c.width);
  const totalWidth = ROWNUM_WIDTH + gridCols.reduce((s, w) => s + w, 0);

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
                  label: "编辑",
                  disabled: selectedSub === "all",
                  onClick: () => onEditSub(selectedSub),
                },
                { key: "addSub", label: "添加", onClick: onAddSub },
                {
                  key: "delSub",
                  label: "删除",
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
            所有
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
          title="编辑"
          disabled={selectedSub === "all"}
          onClick={() => selectedSub !== "all" && onEditSub(selectedSub)}
        >
          <Icon name="Edit" />
        </button>
        <button type="button" className="icon-btn" title="添加" onClick={onAddSub}>
          <Icon name="Plus" />
        </button>
        <input
          className="tbx"
          style={{ width: "calc(170 * var(--u))" }}
          placeholder="过滤器，按回车执行"
          title="过滤器，按回车执行"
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
        <button
          type="button"
          className="icon-btn"
          title="自动调整列宽"
          onClick={() => setColWidths({})}
        >
          <Icon name="Expand" />
        </button>
        <button type="button" className="icon-btn" title="一键测试真连接延迟" onClick={testAllVisible}>
          <Icon name="Bolt" />
        </button>
        <button
          type="button"
          className="icon-btn"
          title="一键多线程 Tcping 测试延迟 (Ctrl+E)"
          onClick={testAllVisibleTcping}
        >
          <Icon name="building_ping" />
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
            {COLUMNS.map((c, i) => (
              <col key={c.key} style={{ width: `calc(${gridCols[i]} * var(--u))` }} />
            ))}
          </colgroup>
          <thead>
            <tr>
              <th className="corner" />
              {COLUMNS.map((c) => {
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
                        {c.label}
                        {active && <span className="sort-mark">{sort?.dir === "asc" ? "▲" : "▼"}</span>}
                      </span>
                      {c.filterable && (
                        <button
                          type="button"
                          className={`filter-btn ${filtered ? "active" : ""}`}
                          title="筛选"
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
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {topSpacer > 0 && (
              <tr style={{ height: topSpacer }}>
                <td colSpan={COLUMNS.length + 1} style={{ height: topSpacer, padding: 0, border: 0 }} />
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
                  <td title={row.configType}>{row.configType}</td>
                  <td title={row.remarks}>
                    <div className="remarks-cell">
                      {row.active && <span className="tag">活动</span>}
                      {!row.node.supported && (
                        <span className="unsupported-dot" title={row.node.error ?? "当前核心不支持"}>
                          ⚠
                        </span>
                      )}
                      <span className="remarks-text">{row.remarks}</span>
                    </div>
                  </td>
                  <td title={row.address}>{row.address}</td>
                  <td>{row.port}</td>
                  <td title={row.network}>{row.network}</td>
                  <td>{row.streamSecurity}</td>
                  <td title={row.subRemarks}>{row.subRemarks}</td>
                  <td className="delay" style={{ color: delayColor(row) }}>
                    {row.testing ? "…" : row.delayVal}
                  </td>
                  <td>{row.speedVal}</td>
                  <td title={row.ipInfo}>{row.ipInfo}</td>
                  <td className="num">{row.todayUp}</td>
                  <td className="num">{row.todayDown}</td>
                  <td className="num">{row.totalUp}</td>
                  <td className="num">{row.totalDown}</td>
                </tr>
              );
            })}
            {bottomSpacer > 0 && (
              <tr style={{ height: bottomSpacer }}>
                <td colSpan={COLUMNS.length + 1} style={{ height: bottomSpacer, padding: 0, border: 0 }} />
              </tr>
            )}
          </tbody>
        </table>
        {visibleRows.length === 0 && (
          <div className="empty-grid">
            {snap.nodes.length === 0
              ? "暂无配置项，可通过「配置项」菜单从剪贴板导入分享链接或添加节点"
              : "没有匹配的配置项"}
          </div>
        )}
      </div>

      {ctxMenu && (
        <PopupMenu x={ctxMenu.x} y={ctxMenu.y} items={ctxMenu.items} onClose={() => setCtxMenu(null)} />
      )}
      {groupMenu && (
        <PopupMenu x={groupMenu.x} y={groupMenu.y} items={groupMenu.items} onClose={() => setGroupMenu(null)} />
      )}
      {colFilterPopup && (
        <ColumnFilterFlyout
          x={colFilterPopup.x}
          y={colFilterPopup.y}
          label={COLUMNS.find((c) => c.key === colFilterPopup.key)?.label ?? ""}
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
          清除
        </button>
      </div>
      <div className="cf-list">
        {values.map(([val, count]) => (
          <label key={val || "(空)"} className="cf-row">
            <input
              type="checkbox"
              checked={selected.has(val)}
              onChange={() => onToggle(val)}
            />
            <span className="cf-text" title={val}>
              {val || "(空)"}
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
