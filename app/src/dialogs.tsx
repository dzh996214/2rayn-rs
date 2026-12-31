import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  api,
  copyText,
  errorText,
  humanBytes,
  InstallOutcome,
  NodeInfo,
  Settings,
  Snapshot,
  Subscription,
  UpdateInfo,
  UpdateProgress,
} from "./api";
import { Combo, Dialog, Icon } from "./ui";

export type ToastFn = (kind: "ok" | "err" | "info", text: string) => void;

function FormRow({
  label,
  children,
  hint,
}: {
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <>
      <div className="form-row">
        <div className="form-label">{label}</div>
        <div className="form-control">{children}</div>
      </div>
      {hint && <div className="form-hint">{hint}</div>}
    </>
  );
}

function b64Encode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin).replace(/=+$/, "");
}

function b64Decode(text: string): string {
  try {
    const norm = text.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return "";
  }
}

interface NodeForm {
  type: "vless" | "trojan" | "ss";
  remarks: string;
  address: string;
  port: string;
  uuid: string;
  password: string;
  method: string;
  flow: string;
  network: "ws" | "xhttp" | "grpc";
  tls: boolean;
  sni: string;
  host: string;
  path: string;
  alpn: string;
  allowInsecure: boolean;
}

function emptyForm(protocol: string): NodeForm {
  const type: NodeForm["type"] =
    protocol === "trojan" ? "trojan" : protocol === "ss" || protocol === "shadowsocks" ? "ss" : "vless";
  return {
    type,
    remarks: "",
    address: "",
    port: "443",
    uuid: "",
    password: "",
    method: "aes-128-gcm",
    flow: "",
    network: "ws",
    tls: true,
    sni: "",
    host: "",
    path: "",
    alpn: "",
    allowInsecure: false,
  };
}

function parseNodeLink(link: string, fallbackName: string): NodeForm {
  const form = emptyForm("vless");
  form.remarks = fallbackName;
  try {
    const u = new URL(link);
    const scheme = u.protocol.replace(":", "");
    form.type = scheme === "trojan" ? "trojan" : scheme === "ss" ? "ss" : "vless";
    form.address = u.hostname;
    form.port = u.port || "443";
    form.remarks = decodeURIComponent(u.hash.replace(/^#/, "")) || fallbackName;
    const p = u.searchParams;
    if (form.type === "ss") {
      const decoded = b64Decode(decodeURIComponent(u.username || ""));
      const idx = decoded.indexOf(":");
      if (idx >= 0) {
        form.method = decoded.slice(0, idx) || "aes-128-gcm";
        form.password = decoded.slice(idx + 1);
      } else {
        form.password = decodeURIComponent(u.password || "");
      }
    } else if (form.type === "trojan") {
      form.password = decodeURIComponent(u.username || "");
    } else {
      form.uuid = decodeURIComponent(u.username || "");
    }
    const sec = (p.get("security") || "").toLowerCase();
    form.tls = sec === "tls" || sec === "reality";
    form.sni = p.get("sni") || p.get("peer") || "";
    const t = (p.get("type") || "ws").toLowerCase();
    form.network = t === "grpc" ? "grpc" : t === "xhttp" || t === "splithttp" ? "xhttp" : "ws";
    form.host = p.get("host") || p.get("authority") || "";
    form.path = p.get("path") || p.get("serviceName") || "";
    form.alpn = p.get("alpn") || "";
    form.flow = p.get("flow") || "";
    const ai = (p.get("allowInsecure") || p.get("insecure") || "").toLowerCase();
    form.allowInsecure = ai === "1" || ai === "true";
  } catch {
    /* keep defaults */
  }
  return form;
}

function buildNodeLink(f: NodeForm): string {
  const addr = f.address.trim();
  const port = Number(f.port) || 443;
  const q = new URLSearchParams();
  if (f.type === "vless") {
    q.set("encryption", "none");
    if (f.flow.trim()) q.set("flow", f.flow.trim());
  }
  q.set("security", f.tls ? "tls" : "none");
  if (f.tls) {
    if (f.sni.trim()) q.set("sni", f.sni.trim());
    if (f.alpn.trim()) q.set("alpn", f.alpn.trim());
    if (f.allowInsecure) q.set("allowInsecure", "1");
  }
  q.set("type", f.network);
  if (f.network === "ws") {
    if (f.host.trim()) q.set("host", f.host.trim());
    q.set("path", f.path.trim() || "/");
  } else if (f.network === "xhttp") {
    if (f.host.trim()) q.set("host", f.host.trim());
    q.set("path", f.path.trim() || "/");
  } else {
    q.set("serviceName", f.path.trim().replace(/^\//, ""));
    if (f.host.trim()) q.set("authority", f.host.trim());
  }
  const hash = `#${encodeURIComponent(f.remarks.trim() || addr)}`;
  if (f.type === "vless") {
    return `vless://${encodeURIComponent(f.uuid.trim())}@${addr}:${port}?${q.toString()}${hash}`;
  }
  if (f.type === "trojan") {
    return `trojan://${encodeURIComponent(f.password)}@${addr}:${port}?${q.toString()}${hash}`;
  }
  const userinfo = b64Encode(`${f.method}:${f.password}`);
  return `ss://${userinfo}@${addr}:${port}?${q.toString()}${hash}`;
}

export function AddServerDialog({
  snap,
  protocol,
  editing,
  onClose,
  refresh,
  toast,
}: {
  snap: Snapshot;
  protocol: string;
  editing?: NodeInfo;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
}) {
  const [form, setForm] = useState<NodeForm>(() =>
    editing ? parseNodeLink(editing.link, editing.name) : emptyForm(protocol),
  );
  const [group, setGroup] = useState<string>(editing?.source ?? "");
  const [tab, setTab] = useState<"basic" | "tls" | "network">("basic");
  const [saving, setSaving] = useState(false);
  const set = <K extends keyof NodeForm>(k: K, v: NodeForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const typeOptions = [
    { value: "vless", label: "VLESS" },
    { value: "trojan", label: "Trojan" },
    { value: "ss", label: "Shadowsocks" },
  ];
  const networkOptions = [
    { value: "ws", label: "ws" },
    { value: "xhttp", label: "xhttp" },
    { value: "grpc", label: "grpc" },
  ];
  const tlsOptions = [
    { value: "none", label: "none" },
    { value: "tls", label: "tls" },
  ];
  const methodOptions = [
    { value: "aes-128-gcm", label: "aes-128-gcm" },
    { value: "aes-256-gcm", label: "aes-256-gcm" },
  ];
  const groupOptions = [
    { value: "", label: "无" },
    ...snap.subscriptions.map((s) => ({ value: s.id, label: s.remarks })),
  ];

  const save = async () => {
    if (!form.address.trim()) {
      toast("err", "请填写地址");
      setTab("basic");
      return;
    }
    if (form.type === "vless" && !form.uuid.trim()) {
      toast("err", "请填写用户 ID (id)");
      setTab("basic");
      return;
    }
    if (form.type !== "vless" && !form.password.trim()) {
      toast("err", form.type === "trojan" ? "请填写密码 (password)" : "请填写密码");
      setTab("basic");
      return;
    }
    const portNum = Number(form.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      toast("err", "端口需为 1-65535 之间的整数");
      setTab("basic");
      return;
    }
    const link = buildNodeLink(form);
    setSaving(true);
    try {
      if (editing) {
        await api.updateNode(editing.id, link, group || null);
        toast("ok", "节点已更新");
      } else {
        const res = await api.importLinks(link, group || null);
        toast(res.added > 0 ? "ok" : "info", res.message);
      }
      await refresh();
      onClose();
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      title={editing ? "编辑服务器" : "添加服务器"}
      width={860}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} disabled={saving} onClick={() => void save()}>
            确定
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            取消
          </button>
        </>
      }
    >
      <div className="tabs">
        <button type="button" className={`tab ${tab === "basic" ? "active" : ""}`} onClick={() => setTab("basic")}>
          配置项
        </button>
        <button type="button" className={`tab ${tab === "tls" ? "active" : ""}`} onClick={() => setTab("tls")}>
          传输层安全 (TLS)
        </button>
        <button type="button" className={`tab ${tab === "network" ? "active" : ""}`} onClick={() => setTab("network")}>
          传输协议 (network)
        </button>
      </div>

      {tab === "basic" && (
        <>
          <FormRow label="配置项">
            <Combo
              value={form.type}
              options={typeOptions}
              onChange={(v) => set("type", v as NodeForm["type"])}
              width={220}
              title="当前核心支持 VLESS / Trojan / Shadowsocks"
            />
          </FormRow>
          <FormRow label="别名 (remarks)">
            <input className="tbx" value={form.remarks} onChange={(e) => set("remarks", e.target.value)} placeholder="节点备注名称" />
          </FormRow>
          <FormRow label="地址 (address)">
            <input className="tbx" value={form.address} onChange={(e) => set("address", e.target.value)} placeholder="服务器地址或 IP" />
          </FormRow>
          <FormRow label="端口 (port)">
            <input className="tbx" value={form.port} onChange={(e) => set("port", e.target.value)} placeholder="443" />
          </FormRow>
          {form.type === "vless" && (
            <>
              <FormRow label="用户 ID (id)">
                <input className="tbx" value={form.uuid} onChange={(e) => set("uuid", e.target.value)} placeholder="UUID" />
              </FormRow>
              <FormRow label="流控 (flow)">
                <input className="tbx" value={form.flow} onChange={(e) => set("flow", e.target.value)} disabled placeholder="留空（当前核心不支持 Vision 流控）" />
              </FormRow>
              <FormRow label="加密方式 (security)">
                <input className="tbx" value="none" disabled />
              </FormRow>
            </>
          )}
          {form.type === "trojan" && (
            <FormRow label="密码 (password)">
              <input className="tbx" value={form.password} onChange={(e) => set("password", e.target.value)} placeholder="密码" />
            </FormRow>
          )}
          {form.type === "ss" && (
            <>
              <FormRow label="加密方式 (encryption)">
                <Combo value={form.method} options={methodOptions} onChange={(v) => set("method", v)} width={220} />
              </FormRow>
              <FormRow label="密码 (password)">
                <input className="tbx" value={form.password} onChange={(e) => set("password", e.target.value)} placeholder="密码（核心要求为 UUID 格式）" />
              </FormRow>
            </>
          )}
          <FormRow label="订阅分组">
            <Combo value={group} options={groupOptions} onChange={setGroup} width={260} />
          </FormRow>
        </>
      )}

      {tab === "tls" && (
        <>
          <FormRow label="传输层安全 (TLS)">
            <Combo
              value={form.tls ? "tls" : "none"}
              options={tlsOptions}
              onChange={(v) => set("tls", v === "tls")}
              width={220}
            />
          </FormRow>
          <FormRow label="SNI">
            <input className="tbx" value={form.sni} onChange={(e) => set("sni", e.target.value)} disabled={!form.tls} placeholder="留空则使用地址" />
          </FormRow>
          <FormRow label="Fingerprint">
            <input className="tbx" value="" disabled placeholder="当前核心使用 rustls，忽略 uTLS 指纹" />
          </FormRow>
          <FormRow label="Alpn">
            <input className="tbx" value={form.alpn} onChange={(e) => set("alpn", e.target.value)} disabled={!form.tls} placeholder="如 h2,http/1.1" />
          </FormRow>
          <FormRow label="跳过证书验证 (allowInsecure)">
            <label className="checkbox">
              <input type="checkbox" checked={form.allowInsecure} onChange={(e) => set("allowInsecure", e.target.checked)} disabled={!form.tls} />
              <span>允许不安全的证书</span>
            </label>
          </FormRow>
          <FormRow label="EchConfigList">
            <input className="tbx" value="" disabled placeholder="请通过分享链接导入 ECH 配置" />
          </FormRow>
        </>
      )}

      {tab === "network" && (
        <>
          <FormRow label="传输协议 (network)">
            <Combo value={form.network} options={networkOptions} onChange={(v) => set("network", v as NodeForm["network"])} width={220} />
          </FormRow>
          {form.network === "ws" && (
            <>
              <FormRow label="Host">
                <input className="tbx" value={form.host} onChange={(e) => set("host", e.target.value)} placeholder="伪装域名" />
              </FormRow>
              <FormRow label="路径 (path)">
                <input className="tbx" value={form.path} onChange={(e) => set("path", e.target.value)} placeholder="/" />
              </FormRow>
            </>
          )}
          {form.network === "xhttp" && (
            <>
              <FormRow label="Host">
                <input className="tbx" value={form.host} onChange={(e) => set("host", e.target.value)} placeholder="伪装域名" />
              </FormRow>
              <FormRow label="路径 (path)">
                <input className="tbx" value={form.path} onChange={(e) => set("path", e.target.value)} placeholder="/" />
              </FormRow>
              <FormRow label="XHTTP 模式">
                <input className="tbx" value="stream-one" disabled />
              </FormRow>
            </>
          )}
          {form.network === "grpc" && (
            <>
              <FormRow label="gRPC serviceName">
                <input className="tbx" value={form.path} onChange={(e) => set("path", e.target.value)} placeholder="serviceName" />
              </FormRow>
              <FormRow label="gRPC Authority">
                <input className="tbx" value={form.host} onChange={(e) => set("host", e.target.value)} placeholder="authority" />
              </FormRow>
            </>
          )}
        </>
      )}
    </Dialog>
  );
}

export function SubEditDialog({
  sub,
  onClose,
  refresh,
  toast,
}: {
  sub?: Subscription;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
}) {
  const [remarks, setRemarks] = useState(sub?.remarks ?? "");
  const [subType, setSubType] = useState(sub?.sub_type || "V2rayN");
  const [url, setUrl] = useState(sub?.url ?? "");
  const [enabled, setEnabled] = useState(sub?.enabled ?? true);
  const [interval, setIntervalMin] = useState(String(sub?.auto_update_interval ?? 0));
  const [aliasFilter, setAliasFilter] = useState(sub?.alias_filter ?? "");
  const [userAgent, setUserAgent] = useState(sub?.user_agent ?? "");
  const [preResolve, setPreResolve] = useState(sub?.pre_resolve ?? false);
  const [memo, setMemo] = useState(sub?.memo ?? "");
  const [saving, setSaving] = useState(false);

  const typeOptions = [
    { value: "V2rayN", label: "V2rayN" },
    { value: "Clash", label: "Clash" },
    { value: "Sing-box", label: "Sing-box" },
    { value: "通用", label: "通用（自动识别）" },
  ];
  const convertOptions = [
    { value: "none", label: "不转换" },
    { value: "v2rayn", label: "V2rayN" },
    { value: "clash", label: "Clash" },
    { value: "sing-box", label: "Sing-box" },
  ];

  const save = async () => {
    const trimmed = url.trim();
    if (!trimmed) {
      toast("err", "请填写订阅地址");
      return;
    }
    setSaving(true);
    try {
      const payload: Subscription = {
        id: sub?.id ?? "",
        remarks: remarks.trim(),
        url: trimmed,
        enabled,
        auto_update_interval: Math.max(0, Number(interval) || 0),
        alias_filter: aliasFilter.trim(),
        user_agent: userAgent.trim(),
        pre_resolve: preResolve,
        headers: sub?.headers ?? "",
        memo: memo.trim(),
        sub_type: subType,
        last_update: sub?.last_update ?? 0,
      };
      if (sub) {
        await api.editSubscription(payload);
        toast("ok", "订阅分组已修改");
      } else {
        await api.addSubscription(payload.remarks, payload.url);
        toast("ok", "订阅分组已添加");
      }
      await refresh();
      onClose();
    } catch (e) {
      toast("err", errorText(e));
      await refresh();
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      title="订阅分组设置"
      width={700}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} disabled={saving} onClick={() => void save()}>
            确定
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            取消
          </button>
        </>
      }
    >
      <FormRow label="别名">
        <input className="tbx" value={remarks} onChange={(e) => setRemarks(e.target.value)} placeholder="订阅分组名称" />
      </FormRow>
      <FormRow label="类型">
        <Combo value={subType} options={typeOptions} onChange={setSubType} width={220} />
      </FormRow>
      <FormRow label="可选地址 (Url)">
        <input className="tbx" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="订阅地址，如 https://example.com/sub" />
      </FormRow>
      <FormRow label="启用更新">
        <label className="checkbox">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          <span>启用</span>
        </label>
      </FormRow>
      <FormRow label="自动更新间隔 (分钟)">
        <input className="tbx" value={interval} onChange={(e) => setIntervalMin(e.target.value)} style={{ maxWidth: 140 }} />
        <span className="muted small">分钟；到点自动更新（每 20 秒检查一次），0 表示不自动更新</span>
      </FormRow>
      <FormRow label="别名正则过滤" hint="仅保留别名匹配该正则的节点，留空不过滤">
        <input className="tbx" value={aliasFilter} onChange={(e) => setAliasFilter(e.target.value)} placeholder="如 香港|HK" />
      </FormRow>
      <FormRow label="订阅转换目标类型">
        <Combo value="none" options={convertOptions} onChange={() => {}} width={220} disabled />
      </FormRow>
      <FormRow label="User Agent (可选)">
        <input className="tbx" value={userAgent} onChange={(e) => setUserAgent(e.target.value)} placeholder="v2rayN-Rust" />
      </FormRow>
      <FormRow label="预解析节点域名">
        <label className="checkbox">
          <input type="checkbox" checked={preResolve} onChange={(e) => setPreResolve(e.target.checked)} disabled />
          <span>当前版本不支持预解析</span>
        </label>
      </FormRow>
      <FormRow label="HTTP 请求头 (JSON)" hint="可选，示例：{&quot;X-hwid&quot;: &quot;my_device&quot;}">
        <textarea className="tbx" rows={2} value="" disabled placeholder="当前版本不支持自定义请求头" />
      </FormRow>
      <FormRow label="备注备忘">
        <input className="tbx" value={memo} onChange={(e) => setMemo(e.target.value)} placeholder="备注备忘" />
      </FormRow>
    </Dialog>
  );
}

export function SubSettingDialog({
  snap,
  onClose,
  refresh,
  toast,
  onQr,
}: {
  snap: Snapshot;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
  onQr: (text: string) => void;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(snap.subscriptions[0]?.id ?? null);
  const [editing, setEditing] = useState<Subscription | "new" | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<Subscription | null>(null);

  const selected = snap.subscriptions.find((s) => s.id === selectedId) ?? null;

  const remove = async (sub: Subscription) => {
    try {
      await api.removeSubscription(sub.id);
      await refresh();
      toast("ok", `已删除订阅分组「${sub.remarks}」`);
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  return (
    <>
      <Dialog
        title="订阅分组设置"
        width={900}
        onClose={onClose}
        footer={
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            关闭
          </button>
        }
      >
        <div className="menu-bar" style={{ margin: "0 0 8px 0" }}>
          <button type="button" className="menu-trigger" onClick={() => setEditing("new")}>
            添加
          </button>
          <button
            type="button"
            className="menu-trigger"
            disabled={!selected}
            onClick={() => selected && setConfirmDelete(selected)}
          >
            删除
          </button>
          <button type="button" className="menu-trigger" disabled={!selected} onClick={() => selected && setEditing(selected)}>
            编辑
          </button>
          <button
            type="button"
            className="menu-trigger"
            disabled={!selected}
            onClick={() => selected && onQr(selected.url)}
          >
            分享
          </button>
          <button type="button" className="menu-trigger" onClick={onClose}>
            关闭
          </button>
        </div>
        <div style={{ border: "1px solid var(--border)", borderRadius: 4, overflow: "auto", maxHeight: "62vh" }}>
          <table className="table-simple" style={{ tableLayout: "fixed" }}>
            <colgroup>
              <col style={{ width: "24%" }} />
              <col style={{ width: "40%" }} />
              <col style={{ width: 70 }} />
              <col style={{ width: 140 }} />
              <col style={{ width: 150 }} />
            </colgroup>
            <thead>
              <tr>
                <th>别名</th>
                <th>地址</th>
                <th>启用</th>
                <th>自动更新间隔</th>
                <th>User Agent</th>
              </tr>
            </thead>
            <tbody>
              {snap.subscriptions.map((s) => (
                <tr
                  key={s.id}
                  className={selectedId === s.id ? "selected" : ""}
                  onClick={() => setSelectedId(s.id)}
                  onDoubleClick={() => setEditing(s)}
                >
                  <td style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={s.remarks}>
                    {s.remarks}
                  </td>
                  <td style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={s.url}>
                    {s.url}
                  </td>
                  <td>
                    <input type="checkbox" checked={s.enabled} readOnly />
                  </td>
                  <td>{s.auto_update_interval}</td>
                  <td style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.user_agent}</td>
                </tr>
              ))}
              {snap.subscriptions.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", color: "var(--text-2)", padding: 24 }}>
                    暂无订阅分组，点击「添加」新增
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Dialog>
      {editing && (
        <SubEditDialog
          sub={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          refresh={refresh}
          toast={toast}
        />
      )}
      {confirmDelete && (
        <ConfirmDialog
          title="删除订阅分组"
          text={`确定删除订阅分组「${confirmDelete.remarks}」及其下所有节点？`}
          onClose={() => setConfirmDelete(null)}
          onYes={() => {
            const sub = confirmDelete;
            setConfirmDelete(null);
            void remove(sub);
          }}
        />
      )}
    </>
  );
}

export function QrDialog({
  text,
  title,
  onClose,
  toast,
}: {
  text: string;
  title: string;
  onClose: () => void;
  toast: ToastFn;
}) {
  const [svg, setSvg] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    api
      .qrSvg(text)
      .then((s) => {
        if (alive) setSvg(s);
      })
      .catch((e) => {
        if (alive) setError(errorText(e));
      });
    return () => {
      alive = false;
    };
  }, [text]);

  return (
    <Dialog
      title={title}
      width={440}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            className="btn btn-primary"
            onClick={async () => {
              const ok = await copyText(text);
              toast(ok ? "ok" : "err", ok ? "已复制到剪贴板" : "复制失败");
            }}
          >
            复制
          </button>
          <button type="button" className="btn btn-default" onClick={onClose}>
            关闭
          </button>
        </>
      }
    >
      <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 12 }}>
        {error ? (
          <div className="notice err">{error}</div>
        ) : svg ? (
          <div className="qr-box" dangerouslySetInnerHTML={{ __html: svg }} />
        ) : (
          <div className="muted">正在生成二维码…</div>
        )}
        <div className="mono small" style={{ wordBreak: "break-all", userSelect: "text", maxHeight: 120, overflow: "auto" }}>
          {text}
        </div>
      </div>
    </Dialog>
  );
}

export function CheckUpdateDialog({ onClose, toast }: { onClose: () => void; toast: ToastFn }) {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<UpdateProgress | null>(null);
  const [outcome, setOutcome] = useState<InstallOutcome | null>(null);

  const check = async () => {
    setLoading(true);
    setError("");
    try {
      setInfo(await api.checkUpdate());
    } catch (e) {
      setError(errorText(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void check();
  }, []);

  useEffect(() => {
    let unlisten: UnlistenFn | undefined;
    let disposed = false;
    listen<UpdateProgress>("update-progress", (event) => {
      setProgress(event.payload);
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const openReleasePage = async () => {
    if (!info) return;
    try {
      await api.openUrl(info.url);
      toast("info", "已在浏览器打开下载页面");
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  const downloadAndInstall = async () => {
    if (!info) return;
    setBusy(true);
    setError("");
    setOutcome(null);
    setProgress({ phase: "downloading", downloaded: 0, total: info.download_size || 0, message: `正在下载 ${info.download_name ?? "安装包"}…`, path: null });
    try {
      const downloaded = await api.downloadUpdate();
      setProgress(downloaded);
      if (!downloaded.path) {
        throw new Error("下载完成但未返回安装包路径");
      }
      const result = await api.installUpdate(downloaded.path);
      setOutcome(result);
      setProgress({
        phase: result.restart_required ? "restart" : "done",
        downloaded: downloaded.downloaded,
        total: downloaded.total,
        message: result.message,
        path: downloaded.path,
      });
      toast(result.exit_app ? "info" : "ok", result.message);
    } catch (e) {
      const text = errorText(e);
      setError(text);
      setProgress({ phase: "error", downloaded: 0, total: 0, message: `更新失败：${text}`, path: null });
      toast("err", text);
    } finally {
      setBusy(false);
    }
  };

  const percent =
    progress && progress.phase === "downloading" && progress.total > 0
      ? Math.min(100, (progress.downloaded / progress.total) * 100)
      : null;

  return (
    <Dialog
      title="检查更新"
      width={560}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-default" disabled={loading || busy} onClick={() => void check()}>
            仅检查
          </button>
          <button type="button" className="btn btn-default" disabled={!info || busy} onClick={() => void openReleasePage()}>
            打开发布页
          </button>
          {info?.has_update && info.download_url ? (
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void downloadAndInstall()}>
              {busy ? "正在更新…" : "下载并安装"}
            </button>
          ) : (
            <button type="button" className="btn btn-primary" disabled={!info || busy} onClick={() => void openReleasePage()}>
              检查并更新
            </button>
          )}
        </>
      }
    >
      <div className="row" style={{ marginBottom: 10 }}>
        <label className="checkbox" title="当前版本直接连接 GitHub">
          <input type="checkbox" checked={false} readOnly disabled />
          <span>通过代理更新</span>
        </label>
        <label className="checkbox" title="当前版本仅检查正式版本">
          <input type="checkbox" checked={false} readOnly disabled />
          <span>检查 Pre-Release</span>
        </label>
      </div>
      {error && <div className="notice err">{error}</div>}
      {!info && !error && <div className="muted">{loading ? "正在检查更新…" : ""}</div>}
      {info && (
        <>
          <div className="row" style={{ marginBottom: 8 }}>
            <span>当前版本：</span>
            <span className="mono">v{info.current}</span>
            <span className="spacer" />
            {info.has_update ? (
              <span className="badge err">发现新版本 v{info.latest}</span>
            ) : (
              <span className="badge ok">已是最新版本</span>
            )}
          </div>
          {info.published_at && <div className="muted small" style={{ marginBottom: 8 }}>发布时间：{info.published_at}</div>}
          {info.has_update && (
            <div className="muted small" style={{ marginBottom: 8 }}>
              {info.download_name
                ? `安装包：${info.download_name}${info.download_size ? `（${humanBytes(info.download_size)}）` : ""}`
                : "当前平台未找到自动安装包，将打开发布页手动下载"}
            </div>
          )}
          {progress && (
            <div className="update-progress">
              <div className="update-progress-text">{progress.message}</div>
              {progress.phase === "downloading" && (
                <div className="progress">
                  <div
                    className="progress-bar"
                    style={{ width: percent !== null ? `${percent}%` : "30%" }}
                  />
                </div>
              )}
              {progress.phase === "downloading" && progress.total > 0 && (
                <div className="muted small">
                  {humanBytes(progress.downloaded)} / {humanBytes(progress.total)}
                  {percent !== null ? ` · ${percent.toFixed(1)}%` : ""}
                </div>
              )}
              {outcome?.restart_required && (
                <div className="notice ok">请手动重启应用以使用新版本。</div>
              )}
            </div>
          )}
          {info.notes && (
            <textarea
              className="tbx mono small"
              readOnly
              rows={10}
              style={{ width: "100%", resize: "none" }}
              value={info.notes}
            />
          )}
          <div className="muted small" style={{ marginTop: 8, wordBreak: "break-all" }}>
            {info.url}
          </div>
        </>
      )}
    </Dialog>
  );
}

export function ConfirmDialog({
  title,
  text,
  onYes,
  onClose,
}: {
  title: string;
  text: string;
  onYes: () => void;
  onClose: () => void;
}) {
  return (
    <Dialog
      title={title}
      width={420}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-primary" style={{ minWidth: 80 }} onClick={onYes}>
            是
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 80 }} onClick={onClose}>
            否
          </button>
        </>
      }
    >
      <div style={{ whiteSpace: "pre-wrap", lineHeight: 1.6 }}>{text}</div>
    </Dialog>
  );
}

export function InfoDialog({
  title,
  text,
  onClose,
}: {
  title: string;
  text: string;
  onClose: () => void;
}) {
  return (
    <Dialog
      title={title}
      width={480}
      onClose={onClose}
      footer={
        <button type="button" className="btn btn-primary" style={{ minWidth: 90 }} onClick={onClose}>
          确定
        </button>
      }
    >
      <div style={{ whiteSpace: "pre-wrap", lineHeight: 1.6 }}>{text}</div>
    </Dialog>
  );
}

export function DnsSettingDialog({
  snap,
  onClose,
  refresh,
  toast,
}: {
  snap: Snapshot;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
}) {
  const [useDoh, setUseDoh] = useState(snap.settings.use_doh);
  const [servers, setServers] = useState(snap.settings.doh_servers);
  const [testResult, setTestResult] = useState<string[] | null>(null);
  const [saving, setSaving] = useState(false);

  const save = async () => {
    setSaving(true);
    try {
      await api.updateSettings({ ...snap.settings, use_doh: useDoh, doh_servers: servers.trim() });
      await refresh();
      toast("ok", "DNS 设置已保存");
      onClose();
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      title="DNS 设置"
      width={700}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} disabled={saving} onClick={() => void save()}>
            确定
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            取消
          </button>
        </>
      }
    >
      <FormRow label="启用 DoH 解析" hint="节点服务器地址由 DoH 解析，避免本地 DNS 污染">
        <label className="checkbox">
          <input type="checkbox" checked={useDoh} onChange={(e) => setUseDoh(e.target.checked)} />
          <span>使用 DoH 解析节点域名</span>
        </label>
      </FormRow>
      <FormRow label="DoH 服务器" hint="每行一个 URL，留空使用核心默认（https://223.5.5.5/dns-query 等）">
        <textarea
          className="tbx mono"
          rows={6}
          value={servers}
          onChange={(e) => setServers(e.target.value)}
          placeholder={"https://223.5.5.5/dns-query\nhttps://1.1.1.1/dns-query"}
        />
      </FormRow>
      <div className="row" style={{ marginLeft: "calc(152 * var(--u))" }}>
        <button
          type="button"
          className="btn btn-default"
          onClick={async () => {
            try {
              const ips = await api.testDoh();
              setTestResult(ips);
              toast("ok", `DoH 测试完成：${ips.join(", ") || "无结果"}`);
            } catch (e) {
              toast("err", errorText(e));
            }
          }}
        >
          测试 DoH
        </button>
        {testResult && <span className="muted small mono">{testResult.join(", ")}</span>}
      </div>
    </Dialog>
  );
}

export function RulesetBadge({
  snap,
  onUpdate,
  updating,
}: {
  snap: Snapshot;
  onUpdate: () => void;
  updating: boolean;
}) {
  const r = snap.ruleset;
  const size = (n: number) => `${(n / 1024 / 1024).toFixed(1)} MB`;
  const mark = (ok: boolean) => (ok ? "✓" : "✗");
  return (
    <div className="row wrap" style={{ gap: 6 }}>
      <span className="muted small">
        GeoIP {r.geoip_cached ? size(r.geoip_size) : "未下载"}，cn {mark(r.geoip_cn)}，GeoSite{" "}
        {r.geosite_cached ? size(r.geosite_size) : "未下载"}，cn {mark(r.geosite_cn)}，gfw {mark(r.geosite_gfw)}，ads{" "}
        {mark(r.geosite_ads)}
      </span>
      <button type="button" className="btn btn-default" disabled={updating} onClick={onUpdate}>
        {updating ? "更新中…" : "更新规则集"}
      </button>
      {r.warning && <span className="badge warn" title={r.warning}>规则集警告</span>}
    </div>
  );
}

export function settingsEqual(a: Settings, b: Settings): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}
