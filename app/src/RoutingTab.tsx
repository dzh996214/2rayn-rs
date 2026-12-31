import { useEffect, useMemo, useState } from "react";
import { api, errorText, Notice, RouteRuleView, Snapshot } from "./api";
import {
  normalizeRoutingMode,
  ROUTING_MODE_DESC,
  ROUTING_MODE_LABEL,
  ROUTING_PRESET_ADS,
  ROUTING_PRESET_BLACKLIST,
  ROUTING_PRESET_BYPASS,
  ROUTING_PRESET_CN,
} from "./presets";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  setNotice: (n: Notice | null) => void;
}

const PLACEHOLDER = `# 每行一条：匹配模式,动作（direct 直连 / proxy 代理 / block 阻止）
# 自上而下第一条命中生效；未命中走代理
domain:example.com,direct
full:www.google.com,proxy
keyword:ads,block
ip:10.0.0.0/8,direct
192.168.1.5,block`;

const ACTION_LABEL: Record<string, string> = {
  direct: "直连",
  proxy: "代理",
  block: "阻止",
};

export default function RoutingTab({ snap, setSnap, setNotice }: Props) {
  const saved = snap?.settings;
  const savedKey = useMemo(
    () => (saved ? JSON.stringify([saved.routing_enabled, saved.routing_rules, saved.routing_mode]) : ""),
    [saved],
  );
  const [enabled, setEnabled] = useState(saved?.routing_enabled ?? false);
  const [mode, setMode] = useState(normalizeRoutingMode(saved?.routing_mode));
  const [rules, setRules] = useState(saved?.routing_rules ?? "");
  const [preview, setPreview] = useState<RouteRuleView[] | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [rulesetBusy, setRulesetBusy] = useState(false);

  useEffect(() => {
    if (saved) {
      setEnabled(saved.routing_enabled);
      setMode(normalizeRoutingMode(saved.routing_mode));
      setRules(saved.routing_rules);
    }
  }, [savedKey]);

  const dirty = JSON.stringify([enabled, rules, mode]) !== savedKey;
  const parsed = preview ?? snap?.routing_rules_parsed ?? [];
  const parseError = previewError ?? (preview ? null : snap?.routing_error ?? null);

  const doPreview = async () => {
    try {
      const list = await api.previewRoutingRules(rules);
      setPreview(list);
      setPreviewError(null);
      setNotice({ kind: "ok", text: `规则校验通过，共 ${list.length} 条` });
    } catch (err) {
      setPreview(null);
      setPreviewError(errorText(err));
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doSave = async () => {
    if (!snap) return;
    setSaving(true);
    try {
      const next = await api.updateSettings({
        ...snap.settings,
        routing_enabled: enabled,
        routing_rules: rules,
        routing_mode: mode,
      });
      setSnap(next);
      setPreview(null);
      setPreviewError(null);
      setNotice({
        kind: "ok",
        text: snap.connected ? "路由规则已保存（重新连接后生效）" : "路由规则已保存",
      });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setSaving(false);
    }
  };

  const doUpdateRulesets = async () => {
    setRulesetBusy(true);
    setNotice({ kind: "info", text: "正在更新 GeoIP / GeoSite 规则集…" });
    try {
      const next = await api.updateRulesets();
      setSnap(next);
      const rs = next.ruleset;
      setNotice({
        kind: rs.warning ? "err" : "ok",
        text: rs.warning
          ? `规则集更新完成，但有警告：${rs.warning}`
          : `规则集已更新：GeoIP ${rs.geoip_codes} 个代码，GeoSite ${rs.geosite_codes} 个代码`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setRulesetBusy(false);
    }
  };

  const appendPreset = (preset: string) => {
    const current = rules.trim();
    setRules(current ? `${current}\n${preset}` : preset);
    setPreview(null);
  };

  return (
    <div className="settings-page">
      <div className="settings-grid">
        <div className="card settings-card routing-card">
          <div className="card-head">
            <h2>路由规则</h2>
            <span className={`badge ${enabled ? "tls" : "ws"}`}>
              {mode === "global" ? "全局" : enabled ? `已启用 · ${ROUTING_MODE_LABEL[mode]}` : "未启用"}
            </span>
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">按目标分流（域名 / IP / CIDR → 直连 / 代理 / 阻止）</div>
              <div className="form-desc">
                启用后每个连接（SOCKS5 / HTTP 入站、TUN 与延迟测试）先按规则匹配目标地址：直连走本机网络，阻止直接拒绝，代理走节点出站链；未命中任何规则时走代理。
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={enabled}
              className={`switch${enabled ? " on" : ""}`}
              onClick={() => setEnabled(!enabled)}
            >
              <span className="knob" />
            </button>
          </div>
          <div className="form-row">
            <label htmlFor="routing-mode">路由模式</label>
            <select
              id="routing-mode"
              className="text-input"
              value={mode}
              onChange={(e) => {
                const next = normalizeRoutingMode(e.target.value);
                setMode(next);
                if (next !== "global") setEnabled(true);
                setPreview(null);
              }}
            >
              <option value="bypass">绕过大陆（白名单：未命中走代理）</option>
              <option value="blacklist">黑名单（未命中走直连）</option>
              <option value="global">全局（全部走代理，不应用规则）</option>
            </select>
            <p className="hint">{ROUTING_MODE_DESC[mode]}</p>
          </div>
          <div className="form-row">
            <label htmlFor="routing-rules">规则</label>
            <textarea
              id="routing-rules"
              className="link-input"
              placeholder={PLACEHOLDER}
              value={rules}
              onChange={(e) => {
                setRules(e.target.value);
                setPreview(null);
                setPreviewError(null);
              }}
              spellCheck={false}
            />
          </div>
          <div className="row tight">
            <button className="ghost-btn" onClick={() => void doPreview()}>
              校验 / 预览
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(ROUTING_PRESET_BYPASS)}>
              追加：绕过大陆规则
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(ROUTING_PRESET_BLACKLIST)}>
              追加：黑名单规则
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(ROUTING_PRESET_ADS)}>
              追加：广告拦截
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(ROUTING_PRESET_CN)}>
              追加：国内域名直连
            </button>
          </div>
          <p className="hint">
            GeoIP / GeoSite：<code className="mono">geoip:cn,direct</code>、<code className="mono">geosite:cn,direct</code>、
            <code className="mono">geosite:gfw,proxy</code>、<code className="mono">geosite:category-ads-all,block</code>
            （需规则集：GeoIP{" "}
            {snap?.ruleset.geoip_cached
              ? `${(snap.ruleset.geoip_size / 1048576).toFixed(1)} MB${snap.ruleset.geoip_cn ? "，cn ✓" : ""}`
              : "未下载"}
            ，GeoSite{" "}
            {snap?.ruleset.geosite_cached
              ? `${(snap.ruleset.geosite_size / 1048576).toFixed(1)} MB${snap.ruleset.geosite_cn ? "，cn ✓" : ""}${snap.ruleset.geosite_gfw ? "，gfw ✓" : ""}${snap.ruleset.geosite_ads ? "，ads ✓" : ""}`
              : "未下载"}
            ）{" "}
            <button className="ghost-btn tiny" onClick={() => void doUpdateRulesets()} disabled={rulesetBusy}>
              {rulesetBusy ? "更新中…" : "更新规则集"}
            </button>
          </p>
          {snap?.ruleset.warning && <p className="hint warn">{snap.ruleset.warning}</p>}
          <p className="hint">
            语法：<code className="mono">domain:example.com,direct</code>（后缀，含子域）、
            <code className="mono">full:www.google.com,proxy</code>（完全匹配）、
            <code className="mono">keyword:ads,block</code>（包含）、
            <code className="mono">ip:10.0.0.0/8,direct</code> / <code className="mono">1.2.3.4,block</code>（IP /
            CIDR，支持 IPv6）；动作可用 <code className="mono">direct</code> / <code className="mono">proxy</code> /{" "}
            <code className="mono">block</code>，<code className="mono">#</code> 之后为注释。修改后需保存并在下次连接时生效。
          </p>
          {parseError && <p className="hint warn">规则错误：{parseError}</p>}
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>已解析规则</h2>
            <span className="muted">{preview ? "编辑预览" : "已保存"} · {parsed.length} 条</span>
          </div>
          {parsed.length === 0 ? (
            <div className="empty small">
              <p>暂无规则</p>
              <span>左侧填写规则后点「校验 / 预览」，未命中时一律走代理</span>
            </div>
          ) : (
            <div className="pref-list rule-list">
              {parsed.map((rule, idx) => (
                <div key={`${rule.line}-${idx}`} className="pref-row">
                  <span className="rule-line">L{rule.line}</span>
                  <span className="badge ws">{rule.kind}</span>
                  <span className="mono pref-addr rule-pattern">{rule.pattern}</span>
                  <span className={`badge rule-${rule.action}`}>
                    {ACTION_LABEL[rule.action] ?? rule.action}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className={`save-bar${dirty ? " dirty" : ""}`}>
        <span className="save-state">
          {dirty ? "有未保存的更改" : "路由规则已保存"}
          {snap?.connected && dirty ? "（重新连接后生效）" : ""}
        </span>
        <div className="row tight">
          <button
            className="ghost-btn"
            onClick={() => {
              setEnabled(saved?.routing_enabled ?? false);
              setRules(saved?.routing_rules ?? "");
              setPreview(null);
              setPreviewError(null);
            }}
            disabled={!dirty || saving}
          >
            还原
          </button>
          <button className="primary-btn" onClick={() => void doSave()} disabled={!dirty || saving}>
            {saving ? "保存中…" : "保存规则"}
          </button>
        </div>
      </div>
    </div>
  );
}
