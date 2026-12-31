import { ReactNode, useEffect, useState } from "react";
import { api, errorText, RouteRuleView, Settings, Snapshot } from "./api";
import { Combo, Dialog, Switch } from "./ui";
import { LANGUAGES, t, type Lang } from "./i18n";
import { FONT_SIZE_OPTIONS } from "./fontSize";
import { RulesetBadge, ToastFn } from "./dialogs";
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
  const [parsed, setParsed] = useState<RouteRuleView[]>(snap.routing_rules_parsed);
  const [parseError, setParseError] = useState(snap.routing_error ?? "");
  const [tab, setTab] = useState<"rules" | "list">("rules");
  const [updating, setUpdating] = useState(false);
  const [saving, setSaving] = useState(false);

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
  };

  const save = async () => {
    setSaving(true);
    try {
      await api.updateSettings({
        ...snap.settings,
        routing_enabled: enabled,
        routing_mode: mode,
        routing_rules: rules.trim(),
        geoip_urls: geoipUrls.trim(),
        geosite_urls: geositeUrls.trim(),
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

  const actionLabel = (a: string) =>
    a === "direct" ? t("直连") : a === "proxy" ? t("代理") : a === "block" ? t("阻止") : a.startsWith("group:") ? t("分组:{name}", { name: a.slice(6) }) : a;

  return (
    <Dialog
      title={t("路由设置")}
      width={880}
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
        <button type="button" className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
          {t("路由规则")}
        </button>
        <button type="button" className={`tab ${tab === "list" ? "active" : ""}`} onClick={() => setTab("list")}>
          {t("规则列表 ({count})", { count: parsed.length })}
        </button>
      </div>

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
              onChange={(e) => setRules(e.target.value)}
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
              {t("语法：domain:example.com,direct（后缀，含子域）、full:www.example.com,proxy（完全匹配）、keyword:ads,block（包含）、ip:1.2.3.4 或 CIDR、geoip:cn / geosite:gfw（规则集代码）；动作：direct（直连）/ proxy（活动节点）/ block（阻止）/ group:<订阅分组名>（按分组节点轮询路由）；# 开头为注释。")}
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
            <div className="muted small" style={{ marginTop: 6 }}>
              {t("规则集文件为 v2ray 格式的 geoip.dat / geosite.dat；修改地址后点击「更新规则集」按新地址重新下载并校验（下载成功后写入本地缓存）。")}
            </div>
          </div>
        </>
      )}

      {tab === "list" && (
        <div className="rules-list" style={{ maxHeight: "52vh" }}>
          {parsed.length === 0 && <div className="empty-grid">{parseError ? parseError : t("暂无规则")}</div>}
          {parsed.map((r, i) => (
            <div key={`${r.line}-${i}`} className="rule-row">
              <span className="rule-kind">L{r.line}</span>
              <span className="rule-kind">{r.kind}</span>
              <span className="rule-pattern" title={r.pattern}>
                {r.pattern}
              </span>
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
  onClose,
  refresh,
  toast,
}: {
  snap: Snapshot;
  fontSize: number;
  onFontSizeChange: (n: number) => void;
  language: Lang;
  onLanguageChange: (l: Lang) => void;
  onClose: () => void;
  refresh: () => Promise<void>;
  toast: ToastFn;
}) {
  const [draft, setDraft] = useState<Settings>({ ...snap.settings });
  const [autostart, setAutostart] = useState(false);
  const [autostartLoaded, setAutostartLoaded] = useState(false);
  const [tab, setTab] = useState("basic");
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
    { id: "speed", label: t("测速设置") },
    { id: "sysproxy", label: t("系统代理设置") },
    { id: "tun", label: t("Tun 模式设置") },
    { id: "core", label: t("Core 类型设置") },
    { id: "advanced", label: t("高级设置") },
  ];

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
          <Row label={t("启动后隐藏窗口")}>
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span> {t("当前版本不支持")} </span>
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
          <Row label={t("自动更新 Geo 文件的间隔 (小时)")}>
            <input className="tbx" value="0" disabled style={{ maxWidth: 100 }} />
            <span className="muted small"> {t("0 表示不自动更新（可在路由设置中手动更新规则集）")} </span>
          </Row>
          <Row label={t("订阅转换网址 (可选)")}>
            <input className="tbx" value="" disabled placeholder={t("当前版本不支持订阅转换")} />
          </Row>
        </>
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
          <Row label={t("系统代理模式")}>
            <span className="muted"> {t("在底部状态栏的「系统代理」下拉框中切换（仅 Windows 自动写入系统代理）")} </span>
          </Row>
          <Row label={t("自定义系统代理脚本文件路径")}>
            <input className="tbx" value="" disabled placeholder={t("当前版本不支持")} />
          </Row>
          <Row label={t("例外地址")}>
            <input className="tbx" value="<local>" disabled />
          </Row>
          <Row label={t("高级代理设置，协议选择 (可选)")}>
            <input className="tbx" value="" disabled placeholder={t("当前版本不支持")} />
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
