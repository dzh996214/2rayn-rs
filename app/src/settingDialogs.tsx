import { ReactNode, useEffect, useState } from "react";
import { api, errorText, RouteRuleView, Settings, Snapshot } from "./api";
import { Combo, Dialog, Switch } from "./ui";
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
    { value: "bypass", label: "绕过大陆(Whitelist)" },
    { value: "blacklist", label: "黑名单(Blacklist)" },
    { value: "global", label: "全局(Global)" },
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
      toast("ok", "路由设置已保存");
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
      toast("ok", "规则集已更新");
    } catch (e) {
      toast("err", errorText(e));
    } finally {
      setUpdating(false);
    }
  };

  const actionLabel = (a: string) =>
    a === "direct" ? "直连" : a === "proxy" ? "代理" : a === "block" ? "阻止" : a.startsWith("group:") ? `分组:${a.slice(6)}` : a;

  return (
    <Dialog
      title="路由设置"
      width={880}
      onClose={onClose}
      footer={
        <>
          <span className="hint">
            {parseError ? `规则解析错误：${parseError}` : `已解析 ${parsed.length} 条规则`}
          </span>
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
        <button type="button" className={`tab ${tab === "rules" ? "active" : ""}`} onClick={() => setTab("rules")}>
          路由规则
        </button>
        <button type="button" className={`tab ${tab === "list" ? "active" : ""}`} onClick={() => setTab("list")}>
          规则列表 ({parsed.length})
        </button>
      </div>

      {tab === "rules" && (
        <>
          <Row label="启用路由" hint="启用后每个连接（本地混合入站、TUN 与延迟测试）先按规则匹配目标地址；未命中时按模式决定走代理或直连">
            <Switch checked={enabled} onChange={setEnabled} />
          </Row>
          <Row label="域名解析策略">
            <Combo value="AsIs" options={strategyOptions} onChange={() => {}} width={220} disabled title="当前版本固定按目标地址匹配" />
          </Row>
          <Row label="路由模式">
            <Combo value={mode} options={modeOptions} onChange={changeMode} width={260} />
          </Row>
          <Row label="规则" top>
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
              追加：绕过大陆规则
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_BLACKLIST)}>
              追加：黑名单规则
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_ADS)}>
              追加：广告拦截
            </button>
            <button type="button" className="btn btn-default" onClick={() => appendPreset(ROUTING_PRESET_CN)}>
              追加：国内域名直连
            </button>
          </div>
          {parseError && <div className="notice err">规则解析错误：{parseError}</div>}
          <div className="card">
            <div className="card-title">GeoIP / GeoSite 规则集</div>
            <RulesetBadge snap={snap} onUpdate={() => void updateRulesets()} updating={updating} />
            {snap.ruleset.warning && <div className="notice" style={{ marginTop: 8, marginBottom: 0 }}>{snap.ruleset.warning}</div>}
            <div className="muted small" style={{ marginTop: 8 }}>
              语法：domain:example.com,direct（后缀，含子域）、full:www.example.com,proxy（完全匹配）、keyword:ads,block（包含）、ip:1.2.3.4 或 CIDR、geoip:cn / geosite:gfw（规则集代码）；动作：direct（直连）/ proxy（活动节点）/ block（阻止）/ group:&lt;订阅分组名&gt;（按分组节点轮询路由）；# 开头为注释。
            </div>
            <div className="muted small" style={{ marginTop: 4 }}>
              按分组路由示例：domain:example.com,group:香港节点（分组名或 id，轮询该订阅下的节点；分组不存在时回退到活动节点）。
            </div>
          </div>
          <div className="card">
            <div className="card-title">自定义规则集地址（可选）</div>
            <div className="row" style={{ alignItems: "flex-start", gap: 12 }}>
              <div style={{ flex: 1 }}>
                <div className="muted small" style={{ marginBottom: 4 }}>
                  GeoIP 下载地址（每行一个，优先于内置源；留空用默认）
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
                  GeoSite 下载地址（每行一个，优先于内置源；留空用默认）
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
              规则集文件为 v2ray 格式的 geoip.dat / geosite.dat；修改地址后点击「更新规则集」按新地址重新下载并校验（下载成功后写入本地缓存）。
            </div>
          </div>
        </>
      )}

      {tab === "list" && (
        <div className="rules-list" style={{ maxHeight: "52vh" }}>
          {parsed.length === 0 && <div className="empty-grid">{parseError ? parseError : "暂无规则"}</div>}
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
  onClose,
  refresh,
  toast,
}: {
  snap: Snapshot;
  fontSize: number;
  onFontSizeChange: (n: number) => void;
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
    { value: "horizontal", label: "水平" },
    { value: "vertical", label: "垂直" },
    { value: "tab", label: "标签" },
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
    { value: "rust", label: "内置 Rust 核心 (v2rayN-Rust)" },
    { value: "xray", label: "Xray" },
    { value: "sing-box", label: "sing-box" },
  ];

  const tabs = [
    { id: "basic", label: "基础设置" },
    { id: "v2rayn", label: "v2rayN 设置" },
    { id: "speed", label: "测速设置" },
    { id: "sysproxy", label: "系统代理设置" },
    { id: "hotkey", label: "热键设置" },
    { id: "tun", label: "Tun 模式设置" },
    { id: "core", label: "Core 类型设置" },
    { id: "advanced", label: "高级设置" },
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
      toast("err", "本地混合监听端口需为 1-65535 之间的整数");
      setTab("basic");
      return;
    }
    const httpPort = draft.http_port === 0 ? 0 : Number(secondPort);
    if (httpPort !== 0 && (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > 65535)) {
      toast("err", "第二个本地监听端口需为 1-65535 之间的整数");
      setTab("basic");
      return;
    }
    if (httpPort !== 0 && httpPort === listen) {
      toast("err", "第二个本地监听端口不能与本地混合监听端口相同");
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
          toast("err", `开机启动设置失败: ${errorText(e)}`);
        }
      }
      if (snap.connected) {
        await api.connect(snap.selected_id ?? undefined);
      }
      await refresh();
      toast("ok", "设置已保存");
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
      title="参数设置"
      width={880}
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
        {tabs.map((t) => (
          <button key={t.id} type="button" className={`tab ${tab === t.id ? "active" : ""}`} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      {tab === "basic" && (
        <>
          <Row label="本地混合监听端口" hint="Pac 端口 = +3；Xray API 端口 = +4；mihomo API 端口 = +5；（SOCKS5 与 HTTP 共用混合端口）">
            <input
              className="tbx"
              style={{ maxWidth: 140 }}
              value={String(draft.listen_port)}
              onChange={(e) => set("listen_port", Number(e.target.value) || 0)}
            />
          </Row>
          <Row label="开启第二个本地监听端口">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.http_port !== 0}
                onChange={(e) => set("http_port", e.target.checked ? Number(secondPort) || 10809 : 0)}
              />
              <span>开启（默认 10809）</span>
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
          <Row label="开启 UDP">
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span>开启（混合入站支持 SOCKS5 UDP）</span>
            </label>
          </Row>
          <Row label="开启流量探测">
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span>当前版本不支持流量探测</span>
            </label>
          </Row>
          <Row label="允许来自局域网的连接">
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span>当前版本仅监听 127.0.0.1</span>
            </label>
          </Row>
          <Row label="认证用户名">
            <input
              className="tbx"
              value={draft.socks_username}
              onChange={(e) => set("socks_username", e.target.value)}
              placeholder="留空表示无认证"
            />
          </Row>
          <Row label="认证密码">
            <input
              className="tbx"
              type="password"
              value={draft.socks_password}
              onChange={(e) => set("socks_password", e.target.value)}
              placeholder="留空表示无认证"
            />
          </Row>
          <Row label="启用日志存到文件" hint="按天写入应用数据目录 logs/YYYY-MM-DD.log；界面仍保留最近 400 条">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.log_to_file}
                onChange={(e) => set("log_to_file", e.target.checked)}
              />
              <span>日志写入 logs 目录</span>
            </label>
          </Row>
          <Row label="日志等级">
            <Combo value="info" options={logLevelOptions} onChange={() => {}} width={180} disabled />
          </Row>
          <Row label="默认 TLS 指纹 (fingerprint)">
            <input className="tbx" value="" disabled placeholder="当前核心使用 rustls，忽略 uTLS 指纹" />
          </Row>
        </>
      )}

      {tab === "v2rayn" && (
        <>
          <Row label="开机启动 (可能会不成功)">
            <label className="checkbox">
              <input type="checkbox" checked={autostart} onChange={(e) => setAutostart(e.target.checked)} />
              <span>开机自动启动</span>
            </label>
          </Row>
          <Row label="启用流量统计">
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span>已启用：节点表显示今日/总上传下载，状态栏显示 proxy/direct 实时速率</span>
            </label>
          </Row>
          <Row label="显示实时速度">
            <label className="checkbox">
              <input type="checkbox" checked readOnly />
              <span>已启用</span>
            </label>
          </Row>
          <Row label="启动后隐藏窗口" hint="以 --silent 参数启动或开启此项时，启动后仅显示托盘图标">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.silent_start}
                onChange={(e) => set("silent_start", e.target.checked)}
              />
              <span>启动后隐藏到托盘（静默启动）</span>
            </label>
          </Row>
          <Row label="系统通知" hint="连接成功/断开、订阅更新、发现新版本时发送系统通知">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.notifications_enabled}
                onChange={(e) => set("notifications_enabled", e.target.checked)}
              />
              <span>启用系统通知</span>
            </label>
          </Row>
          <Row label="关闭窗口时隐藏至托盘" hint="如果系统没有托盘功能，请不要开启">
            <label className="checkbox">
              <input type="checkbox" checked={draft.minimize_to_tray} onChange={(e) => set("minimize_to_tray", e.target.checked)} />
              <span>关闭窗口时最小化到托盘</span>
            </label>
          </Row>
          <Row label="主界面双击设为活动" hint="关闭后双击节点将打开编辑窗口">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={draft.double_click_activate}
                onChange={(e) => set("double_click_activate", e.target.checked)}
              />
              <span>双击设为活动</span>
            </label>
          </Row>
          <Row label="主界面布局方向 (需重启)">
            <Combo value={draft.main_layout} options={layoutOptions} onChange={(v) => set("main_layout", v)} width={180} />
          </Row>
          <Row label="字体大小" hint="即时生效并自动保存；界面各区域尺寸随字号等比缩放">
            <Combo
              value={String(fontSize)}
              options={FONT_SIZE_OPTIONS}
              onChange={(v) => onFontSizeChange(Number(v))}
              width={180}
            />
          </Row>
          <Row label="自动更新 Geo 文件的间隔 (小时)">
            <input className="tbx" value="0" disabled style={{ maxWidth: 100 }} />
            <span className="muted small">0 表示不自动更新（可在路由设置中手动更新规则集）</span>
          </Row>
          <Row label="订阅转换网址 (可选)">
            <input className="tbx" value="" disabled placeholder="当前版本不支持订阅转换" />
          </Row>
        </>
      )}

      {tab === "speed" && (
        <>
          <Row
            label="节点选择策略"
            hint="自动选择：连接时选延迟最低的节点（无延迟数据时先 Tcping 探测）；负载均衡：每个连接在分组内轮询，失败自动换下一个"
          >
            <Combo
              value={draft.policy_mode || "off"}
              options={[
                { value: "off", label: "不启用（使用活动节点）" },
                { value: "auto", label: "自动选择最快节点" },
                { value: "balance", label: "负载均衡（轮询）" },
              ]}
              onChange={(v) => set("policy_mode", v)}
              width={240}
            />
          </Row>
          <Row label="策略分组" hint="参与自动选择 / 负载均衡的节点范围">
            <Combo
              value={draft.policy_group || ""}
              options={[
                { value: "", label: "所有节点" },
                ...snap.subscriptions.map((sub) => ({ value: sub.id, label: sub.remarks })),
              ]}
              onChange={(v) => set("policy_group", v)}
              width={240}
            />
          </Row>
          <Row label="多线程测试时的并发数量">
            <input className="tbx" value="6" disabled style={{ maxWidth: 100 }} />
          </Row>
          <Row label="测速单个超时值" hint="1-60 秒">
            <input
              className="tbx"
              style={{ maxWidth: 120 }}
              value={String(draft.test_timeout_secs)}
              onChange={(e) => set("test_timeout_secs", Number(e.target.value) || 0)}
            />
          </Row>
          <Row label="测速文件地址">
            <input className="tbx" value="" disabled placeholder="当前版本不支持速度测试" />
          </Row>
          <Row label="真连接测试地址" hint="仅支持 http:// 地址（通过代理请求 HTTP 响应测速）">
            <input className="tbx" value={draft.test_url} onChange={(e) => set("test_url", e.target.value)} />
          </Row>
          <Row label="UDP 测试地址">
            <input className="tbx" value="" disabled placeholder="当前版本不支持 UDP 测试" />
          </Row>
        </>
      )}

      {tab === "sysproxy" && (
        <>
          <Row label="系统代理模式" hint="Windows 写入注册表（ProxyEnable/ProxyServer 或 AutoConfigURL）；Linux 自动配置 GNOME (gsettings) 或 KDE (kwriteconfig5/6)，断开或退出时恢复">
            <span className="muted">在底部状态栏的「系统代理」下拉框中切换（自动配置系统代理 / Pac 模式 / 清除 / 不改变）</span>
          </Row>
          <Row label="PAC 模式" hint="PAC 文件由本地 HTTP 服务提供（http://127.0.0.1:本地监听端口+3/pac），与手动系统代理互斥切换">
            <span className="muted">选择「Pac 模式」后生效；未检测到 GNOME/KDE 桌面环境时自动跳过并提示</span>
          </Row>
          <Row label="例外地址">
            <input className="tbx" value="<local> + 局域网网段" disabled />
          </Row>
          <Row label="以管理员身份重启" hint="Windows 通过 ShellExecute runas 提权重启；Linux 通过 pkexec 重启（TUN 模式需要管理员权限）">
            <button type="button" className="btn btn-default" onClick={() => void restartAdmin()}>
              以管理员身份重启
            </button>
          </Row>
        </>
      )}

      {tab === "hotkey" && (
        <>
          <div className="notice">
            全局热键在应用最小化或隐藏到托盘时同样生效。格式示例：CommandOrControl+Shift+V、CommandOrControl+Alt+N；留空表示禁用该热键。
          </div>
          <Row label="显示/隐藏主窗口">
            <input
              className="tbx"
              value={draft.hotkey_show_window}
              onChange={(e) => set("hotkey_show_window", e.target.value)}
              placeholder="CommandOrControl+Shift+V"
            />
          </Row>
          <Row label="切换活动节点">
            <input
              className="tbx"
              value={draft.hotkey_toggle_node}
              onChange={(e) => set("hotkey_toggle_node", e.target.value)}
              placeholder="留空禁用，例如 CommandOrControl+Alt+N"
            />
          </Row>
          <Row label="切换路由模式" hint="按 绕过大陆 → 黑名单 → 全局 循环切换">
            <input
              className="tbx"
              value={draft.hotkey_toggle_routing}
              onChange={(e) => set("hotkey_toggle_routing", e.target.value)}
              placeholder="留空禁用，例如 CommandOrControl+Alt+R"
            />
          </Row>
          <Row label="开关系统代理" hint="在 自动配置系统代理 ↔ 清除系统代理 之间切换">
            <input
              className="tbx"
              value={draft.hotkey_toggle_sysproxy}
              onChange={(e) => set("hotkey_toggle_sysproxy", e.target.value)}
              placeholder="留空禁用，例如 CommandOrControl+Alt+P"
            />
          </Row>
        </>
      )}

      {tab === "tun" && (
        <>
          <Row label="自动路由">
            <label className="checkbox">
              <input type="checkbox" checked readOnly disabled />
              <span>已固定为接管默认路由</span>
            </label>
          </Row>
          <Row label="MTU">
            <input className="tbx" value="1500" disabled style={{ maxWidth: 100 }} />
          </Row>
          <Row label="启用 IPv6">
            <label className="checkbox">
              <input type="checkbox" checked={false} readOnly disabled />
              <span>TUN 仅接管 IPv4 TCP 与 UDP 53</span>
            </label>
          </Row>
          <Row label="Ipv4 地址">
            <input className="tbx" value="198.18.0.1" disabled style={{ maxWidth: 160 }} />
          </Row>
          <Row label="DNS 模式">
            <Combo value="dns" options={dnsModeOptions} onChange={() => {}} width={180} disabled />
          </Row>
          <Row label="路由排除地址" hint="节点服务器、链式代理与回落地址会自动加入排除路由">
            <input className="tbx" value="" disabled placeholder="当前版本自动处理" />
          </Row>
          <div className="notice">
            启用 Tun：Windows 需管理员权限并携带 wintun.dll；Linux 需 root（/dev/net/tun + ip 命令）；Android 通过 VpnService；iOS 需 NetworkExtension 签名扩展（当前不可用）。可在底部状态栏开关。
          </div>
        </>
      )}

      {tab === "core" && (
        <>
          <Row label="核心类型">
            <Combo value="rust" options={coreOptions} onChange={() => {}} width={260} disabled />
          </Row>
          <div className="notice ok">
            当前使用内置 Rust 核心（v2rayN-Rust {snap.version}），无需外部 xray.exe / sing-box 进程，节省独立核心进程内存。支持协议：VLESS / Trojan / Shadowsocks（aes-128-gcm、aes-256-gcm，over WS）；传输：ws / xhttp (stream-one) / grpc；TLS（rustls）/ ECH / allowInsecure；SOCKS5 + HTTP 混合入站、TUN（Windows/Linux/Android）、路由规则与 GeoIP/GeoSite 规则集。
          </div>
        </>
      )}

      {tab === "advanced" && (
        <>
          <div className="section-title">出站链式与回落（Rust 核心）</div>
          <Row label="前置链式代理" hint="支持 socks5://、http://、https://（HTTP CONNECT）">
            <input
              className="tbx"
              value={draft.chain_proxy}
              onChange={(e) => set("chain_proxy", e.target.value)}
              placeholder="socks5://user:pass@127.0.0.1:1080（留空不用）"
            />
          </Row>
          <Row label="Trojan 回落">
            <input
              className="tbx"
              value={draft.trojan_fallback}
              onChange={(e) => set("trojan_fallback", e.target.value)}
              placeholder="socks5://127.0.0.1:1080 或 host:port"
            />
          </Row>
          <Row label="ProxyIP 列表" hint="每行一个 host:port，节点失败时回退">
            <textarea className="tbx mono" rows={3} value={draft.proxy_ips} onChange={(e) => set("proxy_ips", e.target.value)} />
          </Row>
          <Row label="优选 IP" hint="每行一个 节点关键字=地址:端口 或 地址:端口">
            <textarea className="tbx mono" rows={3} value={draft.preferred_ips} onChange={(e) => set("preferred_ips", e.target.value)} />
          </Row>
          <div className="section-title">DoH 解析</div>
          <Row label="使用 DoH 解析节点域名">
            <label className="checkbox">
              <input type="checkbox" checked={draft.use_doh} onChange={(e) => set("use_doh", e.target.checked)} />
              <span>启用 DoH</span>
            </label>
          </Row>
          <Row label="DoH 服务器" hint="每行一个 URL，留空使用核心默认">
            <textarea className="tbx mono" rows={3} value={draft.doh_servers} onChange={(e) => set("doh_servers", e.target.value)} />
          </Row>
        </>
      )}
    </Dialog>
  );
}
