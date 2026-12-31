import { useEffect, useMemo, useState } from "react";
import { api, errorText, Notice, RouteRuleView, Snapshot } from "./api";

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

const PRESET_LAN = `# 局域网与回环直连
ip:127.0.0.0/8,direct
ip:10.0.0.0/8,direct
ip:172.16.0.0/12,direct
ip:192.168.0.0/16,direct
ip:169.254.0.0/16,direct`;

const PRESET_CN = `# 国内常见域名直连（绕过大陆）
domain:cn,direct
domain:baidu.com,direct
domain:qq.com,direct
domain:weixin.qq.com,direct
domain:tencent.com,direct
domain:taobao.com,direct
domain:tmall.com,direct
domain:alipay.com,direct
domain:alicdn.com,direct
domain:aliyun.com,direct
domain:aliyuncs.com,direct
domain:jd.com,direct
domain:163.com,direct
domain:126.com,direct
domain:bilibili.com,direct
domain:hdslb.com,direct
domain:zhihu.com,direct
domain:weibo.com,direct
domain:sina.com.cn,direct
domain:sohu.com,direct
domain:douyin.com,direct
domain:bytedance.com,direct
domain:toutiao.com,direct
domain:iqiyi.com,direct
domain:youku.com,direct
domain:meituan.com,direct
domain:xiaomi.com,direct
domain:huawei.com,direct
domain:12306.cn,direct
domain:gov.cn,direct
domain:edu.cn,direct`;

const PRESET_ADS = `# 常见广告域名拦截
keyword:doubleclick,block
keyword:googlesyndication,block
keyword:googleadservices,block
keyword:ads,block
domain:adservice.google.com,block`;

const ACTION_LABEL: Record<string, string> = {
  direct: "直连",
  proxy: "代理",
  block: "阻止",
};

export default function RoutingTab({ snap, setSnap, setNotice }: Props) {
  const saved = snap?.settings;
  const savedKey = useMemo(
    () => (saved ? JSON.stringify([saved.routing_enabled, saved.routing_rules]) : ""),
    [saved],
  );
  const [enabled, setEnabled] = useState(saved?.routing_enabled ?? false);
  const [rules, setRules] = useState(saved?.routing_rules ?? "");
  const [preview, setPreview] = useState<RouteRuleView[] | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (saved) {
      setEnabled(saved.routing_enabled);
      setRules(saved.routing_rules);
    }
  }, [savedKey]);

  const dirty = JSON.stringify([enabled, rules]) !== savedKey;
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
            <span className={`badge ${enabled ? "tls" : "ws"}`}>{enabled ? "已启用" : "未启用"}</span>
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
            <button className="ghost-btn" onClick={() => appendPreset(PRESET_LAN)}>
              追加：局域网直连
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(PRESET_CN)}>
              追加：国内域名直连
            </button>
            <button className="ghost-btn" onClick={() => appendPreset(PRESET_ADS)}>
              追加：广告拦截
            </button>
          </div>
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
