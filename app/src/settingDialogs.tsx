import { ReactNode, useEffect, useRef, useState } from "react";
import { api, copyText, errorText, RouteRuleView, RuleSpec, Settings, Snapshot } from "./api";
import { Combo, Dialog, Switch } from "./ui";
import { LANGUAGES, t, type Lang } from "./i18n";
import { FONT_SIZE_OPTIONS } from "./fontSize";
import { DnsSettingsFields, RulesetBadge, ToastFn } from "./dialogs";
import {
  ROUTING_PRESET_ADS,
  ROUTING_PRESET_BLACKLIST,
  ROUTING_PRESET_BYPASS,
  ROUTING_PRESET_CN,
} from "./presets";

function Row({
  label,
  children,
  hint,
  top,
}: {
  label: string;
  children: ReactNode;
  hint?: string;
  top?: boolean;
}) {
  return (
    <>
      <div className={`form-row ${top ? "top" : ""}`}>
        <div className="form-label">{label}</div>
        <div className="form-control">{children}</div>
      </div>
      {hint && <div className="form-hint">{hint}</div>}
    </>
  );
}

export function RoutingSettingDialog({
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
  const [enabled, setEnabled] = useState(snap.settings.routing_enabled);
  const [mode, setMode] = useState(snap.settings.routing_mode);
  const [rules, setRules] = useState(snap.settings.routing_rules);
  const [geoipUrls, setGeoipUrls] = useState(snap.settings.geoip_urls);
  const [geositeUrls, setGeositeUrls] = useState(snap.settings.geosite_urls);
  const [autoHours, setAutoHours] = useState(String(snap.settings.ruleset_auto_update_hours ?? 24));
  const [parsed, setParsed] = useState<RouteRuleView[]>(snap.routing_rules_parsed);
  const [parseError, setParseError] = useState(snap.routing_error ?? "");
  const [tab, setTab] = useState<"table" | "rules" | "list">("table");
  const [updating, setUpdating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [specs, setSpecs] = useState<RuleSpec[] | null>(null);
  const [specError, setSpecError] = useState("");
  const [tableDirty, setTableDirty] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const syncSeq = useRef(0);

  const modeOptions = [
    { value: "bypass", label: t("绕过大陆(Whitelist)") },
    { value: "blacklist", label: t("黑名单(Blacklist)") },
    { value: "global", label: t("全局(Global)") },
  ];
  const strategyOptions = [
    { value: "AsIs", label: "AsIs" },
    { value: "IPIfNonMatch", label: "IPIfNonMatch" },
    { value: "IPOnDemand", label: "IPOnDemand" },
  ];
  const kindOptions = [
    { value: "domain", label: "domain 后缀" },
    { value: "full", label: "full 完整" },
    { value: "keyword", label: "keyword 关键字" },
    { value: "regexp", label: "regexp 正则" },
    { value: "geosite", label: "geosite" },
    { value: "geoip", label: "geoip" },
    { value: "ip", label: "ip 地址" },
    { value: "cidr", label: "CIDR 网段" },
  ];
  const actionOptions = [
    { value: "direct", label: "直连" },
    { value: "proxy", label: "代理" },
    { value: "block", label: "阻止" },
    { value: "group", label: "分组 group:" },
    { value: "node", label: "指定出站 node:" },
    { value: "chain", label: "链式出站 chain:" },
  ];
  const networkOptions = [
    { value: "tcp/udp", label: "tcp/udp" },
    { value: "tcp", label: "tcp" },
    { value: "udp", label: "udp" },
  ];

  useEffect(() => {
    let alive = true;
    api
      .previewRoutingRules(rules)
      .then((list) => {
        if (!alive) return;
        setParsed(list);
        setParseError("");
      })
      .catch((e) => {
        if (!alive) return;
        setParsed([]);
        setParseError(errorText(e));
      });
    return () => {
      alive = false;
    };
  }, [rules]);

  useEffect(() => {
    let alive = true;
    api
      .routingRulesToSpecs(snap.settings.routing_rules)
      .then((list) => {
        if (!alive) return;
        setSpecs(list);
        setSpecError("");
      })
      .catch((e) => {
        if (!alive) return;
        setSpecs([]);
        setSpecError(errorText(e));
      });
    return () => {
      alive = false;
    };
  }, [snap.settings.routing_rules]);

  const applySpecs = (next: RuleSpec[]) => {
    setSpecs(next);
    setTableDirty(true);
    const seq = ++syncSeq.current;
    api
      .specsToRoutingRules(next)
      .then((text) => {
        if (seq !== syncSeq.current) return;
        setRules(text);
        setSpecError("");
      })
      .catch((e) => {
        if (seq !== syncSeq.current) return;
        setSpecError(errorText(e));
      });
  };

  const updateSpec = (i: number, patch: Partial<RuleSpec>) => {
    if (!specs) return;
    applySpecs(specs.map((s, idx) => (idx === i ? { ...s, ...patch } : s)));
  };

  const addSpec = () => {
    applySpecs([
      ...(specs ?? []),
      {
        kind: "domain",
        pattern: "",
        port: "",
        network: "tcp/udp",
        action: "direct",
        enabled: true,
        comment: "",
      },
    ]);
  };

  const removeSpec = (i: number) => {
    if (!specs) return;
    applySpecs(specs.filter((_, idx) => idx !== i));
  };

  const moveSpec = (i: number, delta: number) => {
    if (!specs) return;
    const j = i + delta;
    if (j < 0 || j >= specs.length) return;
    const next = [...specs];
    [next[i], next[j]] = [next[j], next[i]];
    applySpecs(next);
  };

  const actionBase = (a: string) => {
    if (a.startsWith("group:")) return "group";
    if (a.startsWith("node:")) return "node";
    if (a.startsWith("chain:")) return "chain";
    if (a === "direct" || a === "proxy" || a === "block") return a;
    return "proxy";
  };
  const actionName = (a: string) => {
    const idx = a.indexOf(":");
    return idx >= 0 ? a.slice(idx + 1) : "";
  };
  const setActionBase = (i: number, base: string) => {
    if (!specs) return;
    const cur = specs[i]?.action ?? "direct";
    const name = actionName(cur);
    const action = base === "group" || base === "node" || base === "chain" ? `${base}:${name}` : base;
    updateSpec(i, { action });
  };
  const setActionName = (i: number, name: string) => {
    if (!specs) return;
    const base = actionBase(specs[i]?.action ?? "direct");
    updateSpec(i, { action: `${base}:${name}` });
  };

  const syncRulesFromSpecs = async (): Promise<string | null> => {
    if (!specs) return rules;
    try {
      const text = await api.specsToRoutingRules(specs);
      setRules(text);
      setSpecError("");
      setTableDirty(false);
      return text;
    } catch (e) {
      setSpecError(errorText(e));
      return null;
    }
  };

  const switchTab = async (next: "table" | "rules" | "list") => {
    if (next === tab) return;
    if (tab === "table" && next !== "table" && tableDirty && specs) {
      const text = await syncRulesFromSpecs();
      if (text === null) {
        toast("err", specError || "规则表格中存在错误，请先修正");
        return;
      }
    }
    if (next === "table") {
      try {
        const list = await api.routingRulesToSpecs(rules);
        setSpecs(list);
        setSpecError("");
        setTableDirty(false);
      } catch (e) {
        setSpecError(errorText(e));
        toast("err", errorText(e));
        return;
      }
    }
    setTab(next);
  };

  const changeMode = (v: string) => {
    setMode(v);
    const cur = rules.trim();
    if (v === "blacklist" && (!cur || cur === ROUTING_PRESET_BYPASS.trim())) {
      setRules(ROUTING_PRESET_BLACKLIST);
    } else if (v === "bypass" && (!cur || cur === ROUTING_PRESET_BLACKLIST.trim())) {
      setRules(ROUTING_PRESET_BYPASS);
    }
  };

  const appendPreset = (preset: string) => {
    setRules((prev) => {
      const cur = prev.trimEnd();
      if (!cur) return preset;
      if (cur.trim() === preset.trim()) return prev;
      return `${cur}\n${preset}`;
    });
    setTableDirty(false);
  };

  const save = async () => {
    setSaving(true);
    try {
      let finalRules = rules.trim();
      if (tableDirty && specs) {
        finalRules = (await api.specsToRoutingRules(specs)).trim();
        setRules(finalRules);
        setTableDirty(false);
      }
      await api.updateSettings({
        ...snap.settings,
        routing_enabled: enabled,
        routing_mode: mode,
        routing_rules: finalRules,
        geoip_urls: geoipUrls.trim(),
        geosite_urls: geositeUrls.trim(),
        ruleset_auto_update_hours: Number(autoHours) || 0,
      });
      if (snap.connected) {
        await api.connect(snap.selected_id ?? undefined);
      }
      await refresh();
      toast("ok", t("路由设置已保存"));
      onClose();
    } catch (e) {
      toast("err", errorText(e));
      await refresh();
    } finally {
      setSaving(false);
    }
  };

  const updateRulesets = async () => {
    setUpdating(true);
    try {
      await api.updateRulesets();
      await refresh();
      toast("ok", t("规则集已更新"));
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setUpdating(false);
    }
  };

  const doImport = async (mode: "replace" | "append") => {
    try {
      const imported = await api.importRoutingRulesText(importText);
      const next = mode === "replace" ? imported : [...(specs ?? []), ...imported];
      applySpecs(next);
      setImportOpen(false);
      setImportText("");
      toast("ok", `已导入 ${imported.length} 条规则`);
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  const doExport = async (format: "text" | "v2rayn") => {
    try {
      const current = specs ?? (await api.routingRulesToSpecs(rules));
      const text = await api.exportRoutingRulesText(current, format);
      const ok = await copyText(text);
      toast(
        ok ? "ok" : "err",
        ok ? (format === "v2rayn" ? "已复制 v2rayN JSON 规则" : "已复制规则文本") : "复制失败",
      );
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  const actionLabel = (a: string) =>
    a === "direct"
      ? t("直连")
      : a === "proxy"
        ? t("代理")
        : a === "block"
          ? t("阻止")
          : a.startsWith("group:")
            ? t("分组:{name}", { name: a.slice(6) })
            : a.startsWith("node:")
              ? t("出站:{name}", { name: a.slice(5) })
              : a.startsWith("chain:")
                ? t("链式:{name}", { name: a.slice(6) })
                : a;

  return (
    <Dialog
      title={t("路由设置")}
      width={980}
      onClose={onClose}
      footer={
        <>
          <span className="hint">
            {parseError ? t("规则解析错误：{err}", { err: parseError }) : t("已解析 {count} 条规则", { count: parsed.length })}
          </span>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} disabled={saving} onClick={() => void save()}>
            {t("确定")}
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            {t("取消")}
          </button>
        </>
      }
    >
      <div className="tabs">
        <button type="button" className={`tab ${tab === "table" ? "active" : ""}`} onClick={() => void switchTab("table")}>
          {t("规则表格")}
        </button>
        <button type="button" className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => void switchTab("rules")}>
          {t("规则文本")}
        </button>
        <button type="button" className={`tab ${tab === "list" ? "active" : ""}`} onClick={() => void switchTab("list")}>
          {t("规则列表 ({count})", { count: parsed.length })}
        </button>
      </div>

      {tab === "table" && (
        <>
          <Row label="启用路由" hint="启用后每个连接（本地混合入站、TUN 与延迟测试）先按规则匹配目标地址；未命中时按模式决定走代理或直连">
            <Switch checked={enabled} onChange={setEnabled} />
          </Row>
          <Row label="域名解析策略">
            <Combo value="AsIs" options={strategyOptions} onChange={() => {}} width={220} disabled title="请在 DNS 设置中配置域名解析策略" />
          </Row>
          <Row label="路由模式">
            <Combo value={mode} options={modeOptions} onChange={changeMode} width={260} />
          </Row>
          {specError && <div className="notice err">规则表格错误：{specError}</div>}
          {parseError && <div className="notice err">规则解析错误：{parseError}</div>}
          <div className="rules-editor-toolbar">
            <button type="button" className="btn btn-primary" onClick={addSpec}>
              添加规则
            </button>
            <button type="button" className="btn btn-default" onClick={() => setImportOpen((v) => !v)}>
              导入规则
            </button>
            <button type="button" className="btn btn-default" onClick={() => void doExport("text")}>
              导出文本
            </button>
            <button type="button" className="btn btn-default" onClick={() => void doExport("v2rayn")}>
              导出 v2rayN JSON
            </button>
            <span className="muted small" style={{ alignSelf: "center" }}>
              按顺序首个命中生效；共 {specs?.length ?? 0} 条
            </span>
          </div>
          {importOpen && (
            <div className="card">
              <div className="card-title">导入规则（支持规则文本或 v2rayN JSON）</div>
              <textarea
                className="tbx mono"
                style={{ width: "100%" }}
                rows={5}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={'domain:example.com,direct\n或 [{"type":"field","domain":["domain:google.com"],"outboundTag":"proxy"}]'}
                spellCheck={false}
              />
              <div className="row wrap" style={{ marginTop: 6 }}>
                <button type="button" className="btn btn-primary" disabled={!importText.trim()} onClick={() => void doImport("replace")}>
                  替换当前规则
                </button>
                <button type="button" className="btn btn-default" disabled={!importText.trim()} onClick={() => void doImport("append")}>
                  追加到末尾
                </button>
                <button type="button" className="btn btn-default" onClick={() => setImportOpen(false)}>
                  关闭
                </button>
              </div>
            </div>
          )}
          <div className="rule-table-wrap">
            <table className="rule-table">
              <thead>
                <tr>
                  <th style={{ width: 36 }}>启用</th>
                  <th style={{ width: 108 }}>匹配类型</th>
                  <th>匹配内容</th>
                  <th style={{ width: 118 }}>端口</th>
                  <th style={{ width: 92 }}>网络</th>
                  <th style={{ width: 190 }}>出站</th>
                  <th style={{ width: 118 }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {(!specs || specs.length === 0) && (
                  <tr>
                    <td colSpan={7}>
                      <div className="empty-grid">{specError ? specError : "暂无规则，点击「添加规则」或「导入规则」"}</div>
                    </td>
                  </tr>
                )}
                {specs?.map((s, i) => {
                  const base = actionBase(s.action);
                  const net = s.network === "tcp" || s.network === "udp" ? s.network : "tcp/udp";
                  return (
                    <tr key={i} className={s.enabled ? "" : "disabled"} title={s.comment || undefined}>
                      <td>
                        <input
                          type="checkbox"
                          checked={s.enabled}
                          onChange={(e) => updateSpec(i, { enabled: e.target.checked })}
                          title="启用 / 停用此规则"
                        />
                      </td>
                      <td>
                        <select
                          className="tbx"
                          style={{ width: "100%" }}
                          value={s.kind}
                          onChange={(e) => updateSpec(i, { kind: e.target.value })}
                        >
                          {kindOptions.map((o) => (
                            <option key={o.value} value={o.value}>
                              {o.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          <input
                            className="tbx mono"
                            style={{ flex: 1, minWidth: 120 }}
                            value={s.pattern}
                            onChange={(e) => updateSpec(i, { pattern: e.target.value })}
                            placeholder={
                              s.kind === "regexp"
                                ? "^ads\\d+\\.example\\.com$"
                                : s.kind === "geoip"
                                  ? "cn"
                                  : s.kind === "geosite"
                                    ? "gfw"
                                    : s.kind === "cidr"
                                      ? "10.0.0.0/8"
                                      : s.kind === "ip"
                                        ? "1.2.3.4"
                                        : "example.com"
                            }
                            spellCheck={false}
                          />
                          {s.comment && (
                            <span className="muted small" title={s.comment} style={{ alignSelf: "center" }}>
                              #
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <input
                          className="tbx mono"
                          style={{ width: "100%" }}
                          value={s.port}
                          onChange={(e) => updateSpec(i, { port: e.target.value })}
                          placeholder="80/443/1000-2000"
                          spellCheck={false}
                        />
                      </td>
                      <td>
                        <select
                          className="tbx"
                          style={{ width: "100%" }}
                          value={net}
                          onChange={(e) => updateSpec(i, { network: e.target.value })}
                        >
                          {networkOptions.map((o) => (
                            <option key={o.value} value={o.value}>
                              {o.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          <select
                            className="tbx"
                            style={{ width: base === "direct" || base === "proxy" || base === "block" ? "100%" : 78 }}
                            value={base}
                            onChange={(e) => setActionBase(i, e.target.value)}
                          >
                            {actionOptions.map((o) => (
                              <option key={o.value} value={o.value}>
                                {o.label}
                              </option>
                            ))}
                          </select>
                          {(base === "group" || base === "node" || base === "chain") && (
                            <input
                              className="tbx"
                              style={{ flex: 1, minWidth: 70 }}
                              value={actionName(s.action)}
                              onChange={(e) => setActionName(i, e.target.value)}
                              placeholder={base === "group" ? "分组名" : "节点名"}
                              spellCheck={false}
                            />
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="rule-actions">
                          <button type="button" className="btn btn-default btn-mini" disabled={i === 0} onClick={() => moveSpec(i, -1)} title="上移">
                            ↑
                          </button>
                          <button
                            type="button"
                            className="btn btn-default btn-mini"
                            disabled={!specs || i === specs.length - 1}
                            onClick={() => moveSpec(i, 1)}
                            title="下移"
                          >
                            ↓
                          </button>
                          <button type="button" className="btn btn-default btn-mini" onClick={() => removeSpec(i)} title="删除">
                            ✕
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="muted small" style={{ marginTop: 6 }}>
            匹配类型：domain（后缀，含子域）、full（完全匹配）、keyword（包含）、regexp（正则）、geosite / geoip（规则集代码）、ip / CIDR；端口支持单端口、范围、列表（用 / 分隔，如 80/443/1000-2000）；出站：direct / proxy / block / group:&lt;订阅分组&gt; / node:&lt;节点名或ID&gt; / chain:&lt;节点名或链式代理&gt;。
          </div>
        </>
      )}

      {tab === "rules" && (
        <>
          <Row label={t("启用路由")} hint={t("启用后每个连接（本地混合入站、TUN 与延迟测试）先按规则匹配目标地址；未命中时按模式决定走代理或直连")}>
            <Switch checked={enabled} onChange={setEnabled} />
          </Row>
          <Row label={t("域名解析策略")}>
            <Combo value="AsIs" options={strategyOptions} onChange={() => {}} width={220} disabled title={t("当前版本固定按目标地址匹配")} />
          </Row>
          <Row label={t("路由模式")}>
            <Combo value={mode} options={modeOptions} onChange={changeMode} width={260} />
          </Row>
          <Row label={t("规则")} top>
            <textarea
              className="tbx mono"
              rows={13}
              value={rules}
              onChange={(e) => {
                setRules(e.target.value);
                setTableDirty(false);
              }}
              spellCheck={false}
            />
          </Row>
          <div className="row wrap" style={{ marginLeft: "calc(152 * var(--u))", marginBottom: "calc(8 * var(--u))" }}>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_BYPASS)}>
              {t("追加：绕过大陆规则")}
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_BLACKLIST)}>
              {t("追加：黑名单规则")}
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_ADS)}>
              {t("追加：广告拦截")}
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_CN)}>
              {t("追加：国内域名直连")}
            </button>
          </div>
          {parseError && <div className="notice err">{t("规则解析错误：{err}", { err: parseError })}</div>}
          <div className="card">
            <div className="card-title"> {t("GeoIP / GeoSite 规则集")} </div>
            <RulesetBadge snap={snap} onUpdate={() => void updateRulesets()} updating={updating} />
            {snap.ruleset.warning && <div className="notice" style={{ marginTop: 8, marginBottom: 0 }}>{snap.ruleset.warning}</div>}
            <div className="muted small" style={{ marginTop: 8 }}>
              {t("语法：domain:example.com,direct（后缀，含子域）、full:www.example.com,proxy（完全匹配）、keyword:ads,block（包含）、regexp:^ads\\d+\\.example\\.com$,block（正则）、ip:1.2.3.4 或 CIDR、geoip:cn / geosite:gfw（规则集代码）；可选修饰 port=80/443、network=tcp/udp、enabled=false；动作：direct（直连）/ proxy（活动节点）/ block（阻止）/ group:<订阅分组名> / node:<节点名或ID> / chain:<链式出站>；# 开头为注释。")}
            </div>
            <div className="muted small" style={{ marginTop: 4 }}>
              {t("按分组路由示例：domain:example.com,group:香港节点（分组名或 id，轮询该订阅下的节点；分组不存在时回退到活动节点）。")}
            </div>
          </div>
          <div className="card">
            <div className="card-title"> {t("自定义规则集地址（可选）")} </div>
            <div className="row" style={{ alignItems: "flex-start", gap: 12 }}>
              <div style={{ flex: 1 }}>
                <div className="muted small" style={{ marginBottom: 4 }}>
                  {t("GeoIP 下载地址（每行一个，优先于内置源；留空用默认）")}
                </div>
                <textarea
                  className="tbx mono"
                  style={{ width: "100%" }}
                  rows={3}
                  value={geoipUrls}
                  onChange={(e) => setGeoipUrls(e.target.value)}
                  placeholder="https://example.com/geoip.dat"
                  spellCheck={false}
                />
              </div>
              <div style={{ flex: 1 }}>
                <div className="muted small" style={{ marginBottom: 4 }}>
                  {t("GeoSite 下载地址（每行一个，优先于内置源；留空用默认）")}
                </div>
                <textarea
                  className="tbx mono"
                  style={{ width: "100%" }}
                  rows={3}
                  value={geositeUrls}
                  onChange={(e) => setGeositeUrls(e.target.value)}
                  placeholder="https://example.com/geosite.dat"
                  spellCheck={false}
                />
              </div>
            </div>
            <div className="row" style={{ marginTop: 8, alignItems: "center" }}>
              <span className="muted small">自动更新间隔（小时）</span>
              <input
                className="tbx"
                style={{ maxWidth: 100 }}
                value={autoHours}
                onChange={(e) => setAutoHours(e.target.value)}
              />
              <span className="muted small">默认 24，0 表示关闭后台自动更新</span>
            </div>
            <div className="muted small" style={{ marginTop: 6 }}>
              {t("规则集文件为 v2ray 格式的 geoip.dat / geosite.dat；修改地址后点击「更新规则集」按新地址重新下载并校验（下载成功后写入本地缓存）；后台按间隔自动更新，失败保留旧缓存并记录日志。")}
            </div>
          </div>
        </>
      )}

      {tab === "list" && (
        <div className="rules-list" style={{ maxHeight: "52vh" }}>
          {parsed.length === 0 && <div className="empty-grid">{parseError ? parseError : t("暂无规则")}</div>}
          {parsed.map((r, i) => (
            <div key={`${r.line}-${i}`} className={`rule-row ${r.enabled ? "" : "disabled"}`}>
              <span className="rule-kind">L{r.line}</span>
              <span className="rule-kind">{r.kind}</span>
              <span className="rule-pattern" title={r.pattern}>
                {r.pattern}
              </span>
              {r.port && <span className="rule-kind">端口 {r.port}</span>}
              {r.network && r.network !== "tcp/udp" && <span className="rule-kind">{r.network}</span>}
              {!r.enabled && <span className="rule-kind">已停用</span>}
              <span className={`rule-action ${r.action}`}>{actionLabel(r.action)}</span>
            </div>
          ))}
        </div>
      )}
    </Dialog>
  );
}

export function OptionSettingDialog({
  snap,
  fontSize,
  onFontSizeChange,
  language,
  onLanguageChange,
  initialTab,
  onClose,
  refresh,
  toast,
}: {
  snap: Snapshot;
  fontSize: number;
  onFontSizeChange: (n: number) => void;
  language: Lang;
  onLanguageChange: (l: Lang) => void;
  initialTab?: string;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
}) {
  const [draft, setDraft] = useState<Settings>({ ...snap.settings });
  const [autostart, setAutostart] = useState(false);
  const [autostartLoaded, setAutostartLoaded] = useState(false);
  const [tab, setTab] = useState(initialTab || "basic");
  const [saving, setSaving] = useState(false);
  const [secondPort, setSecondPort] = useState(String(snap.settings.http_port || 10809));

  useEffect(() => {
    api
      .getAutostart()
      .then((v) => {
        setAutostart(v);
        setAutostartLoaded(true);
      })
      .catch(() => setAutostartLoaded(true));
  }, []);

  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setDraft((d) => ({ ...d, [k]: v }));

  const layoutOptions = [
    { value: "horizontal", label: t("水平") },
    { value: "vertical", label: t("垂直") },
    { value: "tab", label: t("标签") },
  ];
  const logLevelOptions = [
    { value: "info", label: "info" },
    { value: "warning", label: "warning" },
  ];
  const dnsModeOptions = [
    { value: "dns", label: "DNS" },
    { value: "fakeip", label: "FakeIP" },
  ];
  const coreOptions = [
    { value: "rust", label: t("内置 Rust 核心 (v2rayN-Rust)") },
    { value: "xray", label: "Xray" },
    { value: "sing-box", label: "sing-box" },
  ];

  const tabs = [
    { id: "basic", label: t("基础设置") },
    { id: "v2rayn", label: t("v2rayN 设置") },
    { id: "dns", label: t("DNS 设置") },
    { id: "speed", label: t("测速设置") },
    { id: "sysproxy", label: t("系统代理设置") },
    { id: "hotkey", label: t("热键设置") },
    { id: "tun", label: t("Tun 模式设置") },
    { id: "core", label: t("Core 类型设置") },
    { id: "advanced", label: t("高级设置") },
  ];

  const restartAdmin = async () => {
    try {
      await api.restartAsAdmin();
    } catch (e) {
      toast("err", errorText(e));
    }
  };

  const save = async () => {
    const listen = Number(draft.listen_port);
    if (!Number.isInteger(listen) || listen < 1 || listen > 65535) {
      toast("err", t("本地混合监听端口需为 1-65535 之间的整数"));
      setTab("basic");
      return;
    }
    const httpPort = draft.http_port === 0 ? 0 : Number(secondPort);
    if (httpPort !== 0 && (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > 65535)) {
      toast("err", t("第二个本地监听端口需为 1-65535 之间的整数"));
      setTab("basic");
      return;
    }
    if (httpPort !== 0 && httpPort === listen) {
      toast("err", t("第二个本地监听端口不能与本地混合监听端口相同"));
      setTab("basic");
      return;
    }
    const payload: Settings = {
      ...draft,
      listen_port: listen,
      http_port: httpPort,
      system_proxy: draft.sys_proxy_mode === "set",
    };
    setSaving(true);
    try {
      await api.updateSettings(payload);
      if (autostartLoaded) {
        try {
          await api.setAutostart(autostart);
        } catch (e) {
          toast("err", t("开机启动设置失败: {err}", { err: errorText(e) }));
        }
      }
      if (snap.connected) {
        await api.connect(snap.selected_id ?? undefined);
      }
      await refresh();
      toast("ok", t("设置已保存"));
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
      title={t("参数设置")}
      width={880}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-primary" style={{ minWidth: 100 }} disabled={saving} onClick={() => void save()}>
            {t("确定")}
          </button>
          <button type="button" className="btn btn-default" style={{ minWidth: 100 }} onClick={onClose}>
            {t("取消")}
          </button>
        </>
      }
    >
      <div className="tabs">
        {tabs.map((t) => (
          <button key={t.id} type="button" className={`tab ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "basic" && (
        <>
          <Row label={t("本地混合监听端口")} hint={t("Pac 端口 = +3；Xray API 端口 = +4；mihomo API 端口 = +5；（SOCKS5 与 HTTP 共用混合端口）")}>
            <input
              className="tbx"
              style={{ maxWidth: 140 }}
              value={String(draft.listen_port)}
              onChange={(e) => set("listen_port", Number(e.target.value) || 0)}
            />
          </Row>
          <Row label={t("开启第二个本地监听端口")}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.http_port !== 0}
                onChange={(e) => set("http_port", e.target.checked ? Number(secondPort) || 10809 : 0)}
              />
              <span> {t("开启（默认 10809）")} </span>
            </label>
            <input
              className="tbx"
              style={{ maxWidth: 120, marginLeft: 10 }}
              value={String(draft.http_port === 0 ? secondPort : draft.http_port)}
              disabled={draft.http_port === 0}
              onChange={(e) => {
                setSecondPort(e.target.value);
                set("http_port", Number(e.target.value) || 0);
              }}
            />
          </Row>
          <Row label={t("开启 UDP")}>
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span> {t("开启（混合入站支持 SOCKS5 UDP）")} </span>
            </label>
          </Row>
          <Row label={t("开启流量探测")}>
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span> {t("当前版本不支持流量探测")} </span>
            </label>
          </Row>
          <Row label={t("允许来自局域网的连接")}>
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span> {t("当前版本仅监听 127.0.0.1")} </span>
            </label>
          </Row>
          <Row label={t("认证用户名")}>
            <input
              className="tbx"
              value={draft.socks_username}
              onChange={(e) => set("socks_username", e.target.value)}
              placeholder={t("留空表示无认证")}
            />
          </Row>
          <Row label={t("认证密码")}>
            <input
              className="tbx"
              type="password"
              value={draft.socks_password}
              onChange={(e) => set("socks_password", e.target.value)}
              placeholder={t("留空表示无认证")}
            />
          </Row>
          <Row label={t("启用日志存到文件")} hint={t("按天写入应用数据目录 logs/YYYY-MM-DD.log；界面仍保留最近 400 条")}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.log_to_file}
                onChange={(e) => set("log_to_file", e.target.checked)}
              />
              <span> {t("日志写入 logs 目录")} </span>
            </label>
          </Row>
          <Row label={t("日志等级")}>
            <Combo value="info" options={logLevelOptions} onChange={() => {}} width={180} disabled />
          </Row>
          <Row label={t("默认 TLS 指纹 (fingerprint)")}>
            <input className="tbx" value="" disabled placeholder={t("当前核心使用 rustls，忽略 uTLS 指纹")} />
          </Row>
        </>
      )}

      {tab === "v2rayn" && (
        <>
          <Row label={t("开机启动 (可能会不成功)")}>
            <label className="checkbox">
              <input type="checkbox" checked={autostart} onChange={(e) => setAutostart(e.target.checked)} />
              <span> {t("开机自动启动")} </span>
            </label>
          </Row>
          <Row label={t("启用流量统计")}>
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span> {t("已启用：节点表显示今日/总上传下载，状态栏显示 proxy/direct 实时速率")} </span>
            </label>
          </Row>
          <Row label={t("显示实时速度")}>
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span> {t("已启用")} </span>
            </label>
          </Row>
          <Row
            label={t("启动后隐藏窗口")}
            hint={t("以 --silent 参数启动或开启此项时，启动后仅显示托盘图标")}
          >
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.silent_start}
                onChange={(e) => set("silent_start", e.target.checked)}
              />
              <span> {t("启动后隐藏到托盘（静默启动）")} </span>
            </label>
          </Row>
          <Row label={t("系统通知")} hint={t("连接成功/断开、订阅更新、发现新版本时发送系统通知")}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.notifications_enabled}
                onChange={(e) => set("notifications_enabled", e.target.checked)}
              />
              <span> {t("启用系统通知")} </span>
            </label>
          </Row>
          <Row label={t("关闭窗口时隐藏至托盘")} hint={t("如果系统没有托盘功能，请不要开启")}>
            <label className="checkbox">
              <input type="checkbox" checked={draft.minimize_to_tray} onChange={(e) => set("minimize_to_tray", e.target.checked)} />
              <span> {t("关闭窗口时最小化到托盘")} </span>
            </label>
          </Row>
          <Row label={t("主界面双击设为活动")} hint={t("关闭后双击节点将打开编辑窗口")}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.double_click_activate}
                onChange={(e) => set("double_click_activate", e.target.checked)}
              />
              <span> {t("双击设为活动")} </span>
            </label>
          </Row>
          <Row label={t("主界面布局方向 (需重启)")}>
            <Combo value={draft.main_layout} options={layoutOptions} onChange={(v) => set("main_layout", v)} width={180} />
          </Row>
          <Row label={t("字体大小")} hint={t("即时生效并自动保存；界面各区域尺寸随字号等比缩放")}>
            <Combo
              value={String(fontSize)}
              options={FONT_SIZE_OPTIONS}
              onChange={(v) => onFontSizeChange(Number(v))}
              width={180}
            />
          </Row>
          <Row label={t("语言")} hint={t("立即生效并自动保存")}>
            <Combo
              value={language}
              options={LANGUAGES}
              onChange={(v) => onLanguageChange(v as Lang)}
              width={180}
            />
          </Row>
          <Row
            label={t("自动更新 Geo 文件的间隔 (小时)")}
            hint={t("自定义规则集 URL 与已缓存规则集按该间隔后台自动更新（默认 24）；0 表示不自动更新")}
          >
            <input
              className="tbx"
              style={{ maxWidth: 100 }}
              value={String(draft.ruleset_auto_update_hours ?? 24)}
              onChange={(e) => set("ruleset_auto_update_hours", Number(e.target.value) || 0)}
            />
            <span className="muted small"> {t("0 表示不自动更新（可在路由设置中手动更新规则集）")} </span>
          </Row>
          <Row label={t("订阅转换网址 (可选)")}>
            <input className="tbx" value="" disabled placeholder={t("当前版本不支持订阅转换")} />
          </Row>
        </>
      )}

      {tab === "dns" && (
        <DnsSettingsFields
          settings={draft}
          onChange={(patch) => setDraft((d) => ({ ...d, ...patch }))}
        />
      )}

      {tab === "speed" && (
        <>
          <Row
            label={t("节点选择策略")}
            hint={t("自动选择：连接时选延迟最低的节点（无延迟数据时先 Tcping 探测）；负载均衡：每个连接在分组内轮询，失败自动换下一个")}
          >
            <Combo
              value={draft.policy_mode || "off"}
              options={[
                { value: "off", label: t("不启用（使用活动节点）") },
                { value: "auto", label: t("自动选择最快节点") },
                { value: "balance", label: t("负载均衡（轮询）") },
              ]}
              onChange={(v) => set("policy_mode", v)}
              width={240}
            />
          </Row>
          <Row label={t("策略分组")} hint={t("参与自动选择 / 负载均衡的节点范围")}>
            <Combo
              value={draft.policy_group || ""}
              options={[
                { value: "", label: t("所有节点") },
                ...snap.subscriptions.map((sub) => ({ value: sub.id, label: sub.remarks })),
              ]}
              onChange={(v) => set("policy_group", v)}
              width={240}
            />
          </Row>
          <Row label={t("策略组测试")} hint={t("对自动选择 / 负载均衡策略组内的节点批量测试（需先在下方保存策略设置）")}>
            <button
              type="button"
              className="btn btn-default"
              disabled={snap.settings.policy_mode === "off"}
              title={snap.settings.policy_mode === "off" ? t("请先启用节点选择策略并保存") : t("对策略组内节点批量测延迟")}
              onClick={async () => {
                try {
                  const count = await api.testPolicyGroup("latency");
                  toast("info", t("开始策略组延迟测试 {count} 个节点", { count }));
                  await refresh();
                } catch (e) {
                  toast("err", errorText(e));
                }
              }}
            >
              {t("测试策略组延迟")}
            </button>
            <button
              type="button"
              className="btn btn-default"
              style={{ marginLeft: 8 }}
              disabled={snap.settings.policy_mode === "off"}
              title={snap.settings.policy_mode === "off" ? t("请先启用节点选择策略并保存") : t("对策略组内节点批量测速")}
              onClick={async () => {
                try {
                  const count = await api.testPolicyGroup("speed");
                  toast("info", t("开始策略组速度测试 {count} 个节点", { count }));
                  await refresh();
                } catch (e) {
                  toast("err", errorText(e));
                }
              }}
            >
              {t("测试策略组速度")}
            </button>
          </Row>
          <Row
            label={t("多线程测试时的并发数量")}
            hint={t("测速时每个节点同时建立的下载连接数（1-16，默认 4）")}
          >
            <input
              className="tbx"
              style={{ maxWidth: 100 }}
              value={String(draft.speed_test_concurrency)}
              onChange={(e) => set("speed_test_concurrency", Number(e.target.value) || 0)}
            />
          </Row>
          <Row label={t("测速单个超时值")} hint={t("1-60 秒")}>
            <input
              className="tbx"
              style={{ maxWidth: 120 }}
              value={String(draft.test_timeout_secs)}
              onChange={(e) => set("test_timeout_secs", Number(e.target.value) || 0)}
            />
          </Row>
          <Row
            label={t("测速文件地址")}
            hint={t("支持 http:// 与 https://，通过节点多线程下载测速（单次最长 10 秒）")}
          >
            <input
              className="tbx"
              value={draft.speed_test_url}
              onChange={(e) => set("speed_test_url", e.target.value)}
              placeholder="https://speed.cloudflare.com/__down?bytes=10000000"
            />
          </Row>
          <Row label={t("真连接测试地址")} hint={t("仅支持 http:// 地址（通过代理请求 HTTP 响应测速）")}>
            <input className="tbx" value={draft.test_url} onChange={(e) => set("test_url", e.target.value)} />
          </Row>
          <Row
            label={t("UDP 测试地址")}
            hint={t("经节点发送 DNS 查询测 RTT，如 dns:8.8.8.8 或 dns:1.1.1.1:53")}
          >
            <input
              className="tbx"
              value={draft.udp_test_target}
              onChange={(e) => set("udp_test_target", e.target.value)}
              placeholder="dns:8.8.8.8"
            />
          </Row>
        </>
      )}

      {tab === "sysproxy" && (
        <>
          <Row label={t("系统代理模式")} hint={t("Windows 写入注册表（ProxyEnable/ProxyServer 或 AutoConfigURL）；Linux 自动配置 GNOME (gsettings) 或 KDE (kwriteconfig5/6)，断开或退出时恢复")}>
            <span className="muted"> {t("在底部状态栏的「系统代理」下拉框中切换（自动配置系统代理 / Pac 模式 / 清除 / 不改变）")} </span>
          </Row>
          <Row label={t("PAC 模式")} hint={t("PAC 文件由本地 HTTP 服务提供（http://127.0.0.1:本地监听端口+3/pac），与手动系统代理互斥切换")}>
            <span className="muted"> {t("选择「Pac 模式」后生效；未检测到 GNOME/KDE 桌面环境时自动跳过并提示")} </span>
          </Row>
          <Row label={t("例外地址")}>
            <input className="tbx" value="<local> + 局域网网段" disabled />
          </Row>
          <Row label={t("以管理员身份重启")} hint={t("Windows 通过 ShellExecute runas 提权重启；Linux 通过 pkexec 重启（TUN 模式需要管理员权限）")}>
            <button type="button" className="btn btn-default" onClick={() => void restartAdmin()}>
              {t("以管理员身份重启")}
            </button>
          </Row>
        </>
      )}

      {tab === "hotkey" && (
        <>
          <div className="notice">
            {t("全局热键在应用最小化或隐藏到托盘时同样生效。格式示例：CommandOrControl+Shift+V、CommandOrControl+Alt+N；留空表示禁用该热键。")}
          </div>
          <Row label={t("显示/隐藏主窗口")}>
            <input
              className="tbx"
              value={draft.hotkey_show_window}
              onChange={(e) => set("hotkey_show_window", e.target.value)}
              placeholder="CommandOrControl+Shift+V"
            />
          </Row>
          <Row label={t("切换活动节点")}>
            <input
              className="tbx"
              value={draft.hotkey_toggle_node}
              onChange={(e) => set("hotkey_toggle_node", e.target.value)}
              placeholder={t("留空禁用，例如 CommandOrControl+Alt+N")}
            />
          </Row>
          <Row label={t("切换路由模式")} hint={t("按 绕过大陆 → 黑名单 → 全局 循环切换")}>
            <input
              className="tbx"
              value={draft.hotkey_toggle_routing}
              onChange={(e) => set("hotkey_toggle_routing", e.target.value)}
              placeholder={t("留空禁用，例如 CommandOrControl+Alt+R")}
            />
          </Row>
          <Row label={t("开关系统代理")} hint={t("在 自动配置系统代理 ↔ 清除系统代理 之间切换")}>
            <input
              className="tbx"
              value={draft.hotkey_toggle_sysproxy}
              onChange={(e) => set("hotkey_toggle_sysproxy", e.target.value)}
              placeholder={t("留空禁用，例如 CommandOrControl+Alt+P")}
            />
          </Row>
        </>
      )}

      {tab === "tun" && (
        <>
          <Row label={t("自动路由")}>
            <label className="checkbox">
              <input type="checkbox" checked readOnly disabled />
              <span> {t("已固定为接管默认路由")} </span>
            </label>
          </Row>
          <Row label="MTU">
            <input className="tbx" value="1500" disabled style={{ maxWidth: 100 }} />
          </Row>
          <Row label={t("启用 IPv6")}>
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span> {t("TUN 仅接管 IPv4 TCP 与 UDP 53")} </span>
            </label>
          </Row>
          <Row label={t("Ipv4 地址")}>
            <input className="tbx" value="198.18.0.1" disabled style={{ maxWidth: 160 }} />
          </Row>
          <Row label={t("DNS 模式")}>
            <Combo value="dns" options={dnsModeOptions} onChange={() => {}} width={180} disabled />
          </Row>
          <Row label={t("路由排除地址")} hint={t("节点服务器、链式代理与回落地址会自动加入排除路由")}>
            <input className="tbx" value="" disabled placeholder={t("当前版本自动处理")} />
          </Row>
          <div className="notice">
            {t("启用 Tun：Windows 需管理员权限并携带 wintun.dll；Linux 需 root（/dev/net/tun + ip 命令）；Android 通过 VpnService；iOS 需 NetworkExtension 签名扩展（当前不可用）。可在底部状态栏开关。")}
          </div>
        </>
      )}

      {tab === "core" && (
        <>
          <Row label={t("核心类型")}>
            <Combo value="rust" options={coreOptions} onChange={() => {}} width={260} disabled />
          </Row>
          <div className="notice ok">
            {t("当前使用内置 Rust 核心（v2rayN-Rust {ver}），无需外部 xray.exe / sing-box 进程，节省独立核心进程内存。支持协议：VLESS / Trojan / Shadowsocks（aes-128-gcm、aes-256-gcm，over WS）；传输：ws / xhttp (stream-one) / grpc；TLS（rustls）/ ECH / allowInsecure；SOCKS5 + HTTP 混合入站、TUN（Windows/Linux/Android）、路由规则与 GeoIP/GeoSite 规则集。", { ver: snap.version })}
          </div>
        </>
      )}

      {tab === "advanced" && (
        <>
          <div className="section-title"> {t("出站链式与回落（Rust 核心）")} </div>
          <Row label={t("前置链式代理")} hint={t("支持 socks5://、http://、https://（HTTP CONNECT）")}>
            <input
              className="tbx"
              value={draft.chain_proxy}
              onChange={(e) => set("chain_proxy", e.target.value)}
              placeholder={t("socks5://user:pass@127.0.0.1:1080（留空不用）")}
            />
          </Row>
          <Row label={t("Trojan 回落")}>
            <input
              className="tbx"
              value={draft.trojan_fallback}
              onChange={(e) => set("trojan_fallback", e.target.value)}
              placeholder={t("socks5://127.0.0.1:1080 或 host:port")}
            />
          </Row>
          <Row label={t("ProxyIP 列表")} hint={t("每行一个 host:port，节点失败时回退")}>
            <textarea className="tbx mono" rows={3} value={draft.proxy_ips} onChange={(e) => set("proxy_ips", e.target.value)} />
          </Row>
          <Row label={t("优选 IP")} hint={t("每行一个 节点关键字=地址:端口 或 地址:端口")}>
            <textarea className="tbx mono" rows={3} value={draft.preferred_ips} onChange={(e) => set("preferred_ips", e.target.value)} />
          </Row>
          <div className="section-title"> {t("DoH 解析")} </div>
          <Row label={t("使用 DoH 解析节点域名")}>
            <label className="checkbox">
              <input type="checkbox" checked={draft.use_doh} onChange={(e) => set("use_doh", e.target.checked)} />
              <span> {t("启用 DoH")} </span>
            </label>
          </Row>
          <Row label={t("DoH 服务器")} hint={t("每行一个 URL，留空使用核心默认")}>
            <textarea className="tbx mono" rows={3} value={draft.doh_servers} onChange={(e) => set("doh_servers", e.target.value)} />
          </Row>
        </>
      )}
    </Dialog>
  );
}
