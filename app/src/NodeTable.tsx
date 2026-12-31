import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, errorText, formatTime, LatencyResult, NodeInfo, Notice, protocolLabel, Snapshot } from "./api";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  refresh: () => Promise<void>;
  setNotice: (n: Notice | null) => void;
  onOpenSettings: () => void;
  busy: string | null;
  setBusy: (b: string | null) => void;
}

type SortKey = "name" | "protocol" | "server" | "port" | "transport" | "tls" | "latency";

const COLUMNS: { key: SortKey; label: string; align?: string }[] = [
  { key: "name", label: "备注" },
  { key: "protocol", label: "类型" },
  { key: "server", label: "地址" },
  { key: "port", label: "端口" },
  { key: "transport", label: "传输" },
  { key: "tls", label: "TLS" },
  { key: "latency", label: "延迟" },
];

interface Group {
  key: string;
  label: string;
  url: string | null;
  nodes: NodeInfo[];
}

function groupLabel(source: string | null): { key: string; label: string; url: string | null } {
  if (source && (source.startsWith("http://") || source.startsWith("https://"))) {
    return { key: source, label: source, url: source };
  }
  if (source === "clipboard") return { key: "clipboard", label: "剪贴板导入", url: null };
  if (source === "manual" || !source) return { key: "manual", label: "手动导入", url: null };
  return { key: source, label: source, url: null };
}

function LatencyCell({
  node,
  testing,
  latency,
}: {
  node: NodeInfo;
  testing: boolean;
  latency: LatencyResult | undefined;
}) {
  if (!node.supported) {
    return (
      <span className="cell-err" title={node.error ?? "核心暂不支持"}>
        不可用
      </span>
    );
  }
  if (testing) return <span className="cell-muted">测速中…</span>;
  if (!latency) return <span className="cell-muted">—</span>;
  if (latency.ok && latency.ms != null) {
    const cls = latency.ms < 300 ? "fast" : latency.ms < 800 ? "mid" : "slow";
    return (
      <span className={`latency ${cls}`} title={`实测 ${formatTime(latency.ts)}`}>
        {latency.ms} ms
      </span>
    );
  }
  return (
    <span className="cell-err" title={latency.error ?? "测速失败"}>
      失败
    </span>
  );
}

export default function NodeTable({
  snap,
  setSnap,
  refresh,
  setNotice,
  onOpenSettings,
  busy,
  setBusy,
}: Props) {
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState<SortKey | null>(null);
  const [sortDir, setSortDir] = useState<1 | -1>(1);
  const [menu, setMenu] = useState<{ x: number; y: number; node: NodeInfo } | null>(null);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const menuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!menu) return;
    const close = (e: MouseEvent) => {
      if (menuRef.current && menuRef.current.contains(e.target as Node)) return;
      setMenu(null);
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("blur", () => setMenu(null));
    return () => window.removeEventListener("mousedown", close);
  }, [menu]);

  const latency = snap?.latency ?? {};
  const testingSet = useMemo(() => new Set(snap?.testing ?? []), [snap]);
  const supportedNodes = useMemo(() => snap?.nodes.filter((n) => n.supported) ?? [], [snap]);
  const allTesting = supportedNodes.length > 0 && supportedNodes.every((n) => testingSet.has(n.id));

  const sortValue = useCallback(
    (node: NodeInfo, key: SortKey): string | number => {
      switch (key) {
        case "name":
          return node.name.toLowerCase();
        case "protocol":
          return node.protocol;
        case "server":
          return node.server.toLowerCase();
        case "port":
          return node.port;
        case "transport":
          return node.transport;
        case "tls":
          return node.tls ? 1 : 0;
        case "latency": {
          const l = latency[node.id];
          if (!l) return Number.MAX_SAFE_INTEGER - 1;
          return l.ok && l.ms != null ? l.ms : Number.MAX_SAFE_INTEGER;
        }
      }
    },
    [latency],
  );

  const groups = useMemo<Group[]>(() => {
    const q = query.trim().toLowerCase();
    const map = new Map<string, Group>();
    for (const node of snap?.nodes ?? []) {
      if (
        q &&
        !node.name.toLowerCase().includes(q) &&
        !node.server.toLowerCase().includes(q) &&
        !protocolLabel(node.protocol).toLowerCase().includes(q)
      ) {
        continue;
      }
      const g = groupLabel(node.source);
      if (!map.has(g.key)) map.set(g.key, { ...g, nodes: [] });
      map.get(g.key)!.nodes.push(node);
    }
    const list = [...map.values()];
    if (sortKey) {
      for (const g of list) {
        g.nodes.sort((a, b) => {
          const va = sortValue(a, sortKey);
          const vb = sortValue(b, sortKey);
          if (va < vb) return -sortDir;
          if (va > vb) return sortDir;
          return 0;
        });
      }
    }
    list.sort((a, b) => {
      const rank = (g: Group) => (g.url ? 0 : 1);
      return rank(a) - rank(b);
    });
    return list;
  }, [snap, query, sortKey, sortDir, sortValue]);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      if (sortDir === 1) setSortDir(-1);
      else {
        setSortKey(null);
        setSortDir(1);
      }
    } else {
      setSortKey(key);
      setSortDir(1);
    }
  };

  const doTest = useCallback(
    async (ids?: string[]) => {
      try {
        const started = await api.testNodes(ids);
        if (started === 0) setNotice({ kind: "info", text: "节点正在测速中，请稍候" });
      } catch (err) {
        setNotice({ kind: "err", text: errorText(err) });
      }
    },
    [setNotice],
  );

  const doActivate = useCallback(
    async (node: NodeInfo, reconnectIfConnected = false) => {
      try {
        if (!node.supported) {
          setNotice({ kind: "err", text: node.error ?? "该节点当前无法连接" });
          return;
        }
        if (reconnectIfConnected && snap?.connected) {
          setBusy("connect");
          try {
            await api.disconnect();
            setSnap(await api.connect(node.id));
            setNotice({ kind: "ok", text: `已切换到 ${node.name} 并重新连接` });
          } finally {
            setBusy(null);
          }
          return;
        }
        setSnap(await api.selectNode(node.id));
        setNotice({ kind: "info", text: `活动节点：${node.name}` });
      } catch (err) {
        setNotice({ kind: "err", text: errorText(err) });
      }
    },
    [snap, setSnap, setNotice, setBusy],
  );

  const doRemove = useCallback(
    async (node: NodeInfo) => {
      try {
        setSnap(await api.removeNode(node.id));
        setNotice({ kind: "info", text: `已删除节点：${node.name}` });
      } catch (err) {
        setNotice({ kind: "err", text: errorText(err) });
      }
    },
    [setSnap, setNotice],
  );

  const doCopyLink = async (node: NodeInfo) => {
    const ok = await copyText(node.link);
    setNotice({ kind: ok ? "ok" : "err", text: ok ? "已复制节点链接" : "复制失败" });
  };

  const doUpdateGroup = async (group: Group) => {
    if (!group.url) return;
    setBusy("sub");
    setNotice({ kind: "info", text: `正在更新订阅：${group.label}` });
    try {
      const res = await api.updateSubscription(group.url);
      setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doRemoveGroup = async (group: Group) => {
    if (!group.url) return;
    try {
      setSnap(await api.removeSubscription(group.url));
      setNotice({ kind: "info", text: `已删除订阅分组：${group.label}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doClearLatency = async () => {
    try {
      await api.clearLatency();
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const activeNode = snap?.nodes.find((n) => n.id === snap?.selected_id) ?? null;

  return (
    <div className="node-table-wrap">
      <div className="table-toolbar">
        <input
          className="search-input"
          placeholder="搜索备注 / 地址 / 类型"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          spellCheck={false}
        />
        <span className="muted">
          共 {snap?.nodes.length ?? 0} 个节点，可用 {supportedNodes.length}
          {activeNode ? `，活动节点：${activeNode.name}` : ""}
        </span>
        <span className="toolbar-spacer" />
        <button
          className="ghost-btn small"
          onClick={() => void doTest()}
          disabled={supportedNodes.length === 0 || allTesting}
        >
          {allTesting ? "测速中…" : "全部测速"}
        </button>
        <button className="ghost-btn small" onClick={() => void doClearLatency()}>
          清除结果
        </button>
        <button className="ghost-btn small" onClick={onOpenSettings}>
          设置
        </button>
      </div>

      <div className="node-table">
        <div className="node-thead">
          <span className="col-dot" />
          {COLUMNS.map((col) => (
            <button
              key={col.key}
              className={`col-head${sortKey === col.key ? " sorted" : ""}`}
              onClick={() => toggleSort(col.key)}
              title="点击排序"
            >
              {col.label}
              {sortKey === col.key ? (sortDir === 1 ? " ▲" : " ▼") : ""}
            </button>
          ))}
        </div>

        <div className="node-tbody">
          {snap && snap.nodes.length === 0 && (
            <div className="empty-table">
              <p>还没有节点</p>
              <span>通过菜单「配置项 → 从剪贴板导入 / 手动添加」或「订阅分组 → 添加订阅」导入节点</span>
            </div>
          )}
          {snap && snap.nodes.length > 0 && groups.length === 0 && (
            <div className="empty-table">
              <p>没有匹配「{query}」的节点</p>
            </div>
          )}
          {groups.map((group) => {
            const isCollapsed = !!collapsed[group.key];
            return (
              <div key={group.key} className="node-group">
                <div className="group-row">
                  <button
                    className="group-toggle"
                    onClick={() => setCollapsed({ ...collapsed, [group.key]: !isCollapsed })}
                    title={isCollapsed ? "展开" : "折叠"}
                  >
                    {isCollapsed ? "▸" : "▾"}
                  </button>
                  <span className="group-label" title={group.label}>
                    {group.label}
                  </span>
                  <span className="group-count">{group.nodes.length}</span>
                  <span className="toolbar-spacer" />
                  {group.url && (
                    <>
                      <button
                        className="ghost-btn tiny"
                        disabled={busy !== null}
                        onClick={() => void doUpdateGroup(group)}
                      >
                        更新订阅
                      </button>
                      <button className="ghost-btn tiny" onClick={() => void doRemoveGroup(group)}>
                        删除分组
                      </button>
                    </>
                  )}
                </div>
                {!isCollapsed &&
                  group.nodes.map((node) => {
                    const isActive = node.id === snap?.selected_id;
                    const isConnected = !!snap?.connected && snap.connected_id === node.id;
                    return (
                      <div
                        key={node.id}
                        className={`node-tr${isActive ? " selected" : ""}${node.supported ? "" : " unsupported"}${isConnected ? " connected" : ""}`}
                        onClick={() => void doActivate(node)}
                        onDoubleClick={() => void doActivate(node, true)}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          setMenu({ x: e.clientX, y: e.clientY, node });
                        }}
                        title={node.supported ? `${node.name}（双击设为活动节点${snap?.connected ? "并重连" : ""}，右键更多操作）` : node.error ?? "核心暂不支持"}
                      >
                        <span className={`row-dot${isConnected ? " live" : isActive ? " active" : ""}`} />
                        <span className="cell-name">
                          <span className="name-text">{node.name}</span>
                          {node.ech && (
                            <span className="badge ech" title={node.ech}>
                              ECH
                            </span>
                          )}
                          {node.preferred_ip && (
                            <span className="badge chain" title={`优选 IP ${node.preferred_ip}`}>
                              优选
                            </span>
                          )}
                          {!node.supported && (
                            <span className="badge bad" title={node.error ?? ""}>
                              不可用
                            </span>
                          )}
                        </span>
                        <span className="cell-type">
                          {protocolLabel(node.protocol)}
                          {node.cipher ? ` · ${node.cipher}` : ""}
                        </span>
                        <span className="cell-server mono">{node.server}</span>
                        <span className="cell-port mono">{node.port}</span>
                        <span className="cell-transport">
                          {node.transport === "grpc" ? "gRPC" : node.transport.toUpperCase()}
                        </span>
                        <span className="cell-tls">{node.tls ? "TLS" : "—"}</span>
                        <span className="cell-latency">
                          <LatencyCell node={node} testing={testingSet.has(node.id)} latency={latency[node.id]} />
                        </span>
                      </div>
                    );
                  })}
              </div>
            );
          })}
        </div>
      </div>

      {menu && (
        <div ref={menuRef} className="context-menu" style={{ left: menu.x, top: menu.y }}>
          <button
            onClick={() => {
              setMenu(null);
              void doActivate(menu.node);
            }}
          >
            设为活动节点
          </button>
          <button
            onClick={() => {
              setMenu(null);
              void doActivate(menu.node, true);
            }}
          >
            设为活动节点并重连
          </button>
          <button
            disabled={!menu.node.supported}
            onClick={() => {
              setMenu(null);
              void doTest([menu.node.id]);
            }}
          >
            测速
          </button>
          <button
            onClick={() => {
              setMenu(null);
              void doCopyLink(menu.node);
            }}
          >
            复制链接
          </button>
          <hr />
          <button
            className="danger"
            onClick={() => {
              setMenu(null);
              void doRemove(menu.node);
            }}
          >
            删除
          </button>
        </div>
      )}
    </div>
  );
}
