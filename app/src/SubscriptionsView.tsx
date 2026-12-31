import { useMemo, useState } from "react";
import { api, errorText, Notice, Snapshot } from "./api";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  refresh: () => Promise<void>;
  setNotice: (n: Notice | null) => void;
  busy: string | null;
  setBusy: (b: string | null) => void;
}

interface SubGroup {
  url: string | null;
  key: string;
  label: string;
  total: number;
  supported: number;
}

export default function SubscriptionsView({ snap, setSnap, refresh, setNotice, busy, setBusy }: Props) {
  const [url, setUrl] = useState("");
  const [linkText, setLinkText] = useState("");

  const groups = useMemo<SubGroup[]>(() => {
    const map = new Map<string, SubGroup>();
    for (const node of snap?.nodes ?? []) {
      const src = node.source;
      let key: string;
      let label: string;
      let u: string | null = null;
      if (src && (src.startsWith("http://") || src.startsWith("https://"))) {
        key = src;
        label = src;
        u = src;
      } else if (src === "clipboard") {
        key = "clipboard";
        label = "剪贴板导入";
      } else if (src === "manual" || !src) {
        key = "manual";
        label = "手动导入";
      } else {
        key = src;
        label = src;
      }
      if (!map.has(key)) map.set(key, { key, label, url: u, total: 0, supported: 0 });
      const g = map.get(key)!;
      g.total += 1;
      if (node.supported) g.supported += 1;
    }
    return [...map.values()].sort((a, b) => (a.url ? 0 : 1) - (b.url ? 0 : 1));
  }, [snap]);

  const doAddSub = async () => {
    const u = url.trim();
    if (!u) {
      setNotice({ kind: "info", text: "请输入订阅 URL" });
      return;
    }
    setBusy("sub");
    setNotice({ kind: "info", text: "正在获取订阅…" });
    try {
      const res = await api.importSubscription(u);
      setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
      if (res.added > 0) setUrl("");
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  const doUpdate = async (group: SubGroup) => {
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

  const doRemove = async (group: SubGroup) => {
    if (!group.url) return;
    try {
      setSnap(await api.removeSubscription(group.url));
      setNotice({ kind: "info", text: `已删除订阅分组：${group.label}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doUpdateAll = async () => {
    const urls = groups.filter((g) => g.url).map((g) => g.url as string);
    if (urls.length === 0) {
      setNotice({ kind: "info", text: "没有订阅分组可更新" });
      return;
    }
    setBusy("sub");
    let okCount = 0;
    let failCount = 0;
    for (const u of urls) {
      setNotice({ kind: "info", text: `正在更新订阅（${okCount + failCount + 1}/${urls.length}）…` });
      try {
        await api.updateSubscription(u);
        okCount += 1;
      } catch {
        failCount += 1;
      }
    }
    await refresh();
    setBusy(null);
    setNotice({
      kind: failCount > 0 ? "err" : "ok",
      text: `订阅更新完成：成功 ${okCount} 个${failCount > 0 ? `，失败 ${failCount} 个` : ""}`,
    });
  };

  const doImportLinks = async () => {
    const text = linkText.trim();
    if (!text) {
      setNotice({ kind: "info", text: "请粘贴分享链接（每行一个）" });
      return;
    }
    setBusy("import");
    try {
      const res = await api.importLinks(text, "manual");
      setNotice({ kind: res.added > 0 ? "ok" : "info", text: res.message });
      if (res.added > 0) setLinkText("");
      await refresh();
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="settings-page">
      <div className="settings-grid">
        <div className="card settings-card">
          <div className="card-head">
            <h2>添加订阅</h2>
            <span className="muted">Base64 / 明文链接 / Clash / Surge / sing-box / Shadowrocket</span>
          </div>
          <div className="row">
            <input
              className="text-input"
              placeholder="https://example.com/subscription"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              spellCheck={false}
              onKeyDown={(e) => {
                if (e.key === "Enter") void doAddSub();
              }}
            />
            <button className="primary-btn" onClick={() => void doAddSub()} disabled={busy !== null}>
              {busy === "sub" ? "获取中…" : "导入订阅"}
            </button>
          </div>
          <p className="hint">
            订阅导入后作为一个分组显示在节点列表顶部；「更新订阅」会重新拉取并移除已下线的旧节点，保留仍存在节点的选中状态与测速结果。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>手动添加节点</h2>
            <span className="muted">vless:// · trojan:// · ss://</span>
          </div>
          <textarea
            className="link-input"
            placeholder={"粘贴分享链接，每行一个：\nvless://uuid@host:443?encryption=none&security=tls&type=ws&path=%2Fws#节点名称\ntrojan://password@host:443?security=tls&type=xhttp&path=%2F#节点名称"}
            value={linkText}
            onChange={(e) => setLinkText(e.target.value)}
            spellCheck={false}
          />
          <div className="row tight">
            <button className="primary-btn" onClick={() => void doImportLinks()} disabled={busy !== null}>
              {busy === "import" ? "导入中…" : "导入链接"}
            </button>
          </div>
        </div>

        <div className="card settings-card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-head">
            <h2>订阅分组</h2>
            <div className="row tight">
              <span className="muted">{groups.length} 个分组</span>
              <button className="ghost-btn small" onClick={() => void doUpdateAll()} disabled={busy !== null}>
                更新全部订阅
              </button>
            </div>
          </div>
          {groups.length === 0 ? (
            <div className="empty small">
              <p>暂无分组</p>
              <span>在上方输入订阅 URL 导入，或在「配置项」中从剪贴板/手动添加节点</span>
            </div>
          ) : (
            <div className="pref-list">
              {groups.map((g) => (
                <div key={g.key} className="pref-row sub-row">
                  <span className={`badge ${g.url ? "tls" : "ws"}`}>{g.url ? "订阅" : "本地"}</span>
                  <span className="pref-name mono" title={g.label}>
                    {g.label}
                  </span>
                  <span className="muted">
                    {g.total} 个节点（可用 {g.supported}）
                  </span>
                  {g.url && (
                    <>
                      <button className="ghost-btn small" disabled={busy !== null} onClick={() => void doUpdate(g)}>
                        更新订阅
                      </button>
                      <button className="ghost-btn small" onClick={() => void doRemove(g)}>
                        删除分组
                      </button>
                    </>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
