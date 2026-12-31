import { useEffect, useMemo, useState } from "react";
import { api, errorText, Notice, platformLabel, PreferredIpView, Settings, Snapshot } from "./api";

interface Props {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
  setNotice: (n: Notice | null) => void;
  autostart: boolean | null;
  setAutostart: (v: boolean) => void;
  onRefreshAutostart: () => Promise<void>;
}

function Toggle({
  checked,
  onChange,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      className={`switch${checked ? " on" : ""}`}
      onClick={() => onChange(!checked)}
      disabled={disabled}
    >
      <span className="knob" />
    </button>
  );
}

export default function SettingsTab({
  snap,
  setSnap,
  setNotice,
  autostart,
  setAutostart,
  onRefreshAutostart,
}: Props) {
  const saved = snap?.settings;
  const savedKey = useMemo(() => (saved ? JSON.stringify(saved) : ""), [saved]);
  const [form, setForm] = useState<Settings | null>(saved ?? null);
  const [saving, setSaving] = useState(false);
  const [autoBusy, setAutoBusy] = useState(false);
  const [dohDomain, setDohDomain] = useState("cloudflare.com");
  const [dohBusy, setDohBusy] = useState(false);
  const [dohResult, setDohResult] = useState<string[] | null>(null);
  const [preview, setPreview] = useState<PreferredIpView[] | null>(null);
  const [rulesetBusy, setRulesetBusy] = useState(false);

  useEffect(() => {
    if (saved) setForm(saved);
  }, [savedKey]);

  useEffect(() => {
    void onRefreshAutostart();
  }, []);

  if (!snap || !form) {
    return (
      <div className="empty">
        <p>正在加载设置…</p>
      </div>
    );
  }

  const dirty = JSON.stringify(form) !== savedKey;
  const isWindows = snap.platform === "windows";
  const isAndroid = snap.platform === "android";
  const isLinux = snap.platform === "linux";
  const canTun = isWindows || isAndroid || isLinux;
  const isDesktop = snap.desktop;

  const update = <K extends keyof Settings>(key: K, value: Settings[K]) => {
    setForm({ ...form, [key]: value });
  };

  const doSave = async () => {
    const port = Number(form.listen_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setNotice({ kind: "err", text: "SOCKS5 端口需为 1-65535 之间的整数" });
      return;
    }
    const httpPort = Number(form.http_port);
    if (!Number.isInteger(httpPort) || httpPort < 0 || httpPort > 65535) {
      setNotice({ kind: "err", text: "HTTP 代理端口需为 0-65535 之间的整数（0 表示关闭）" });
      return;
    }
    if (httpPort !== 0 && httpPort === port) {
      setNotice({ kind: "err", text: "HTTP 代理端口不能与 SOCKS5 端口相同" });
      return;
    }
    const timeout = Number(form.test_timeout_secs);
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 60) {
      setNotice({ kind: "err", text: "测速超时需为 1-60 秒之间的整数" });
      return;
    }
    setSaving(true);
    try {
      const next = await api.updateSettings({
        ...form,
        listen_port: port,
        http_port: httpPort,
        test_timeout_secs: timeout,
      });
      setSnap(next);
      setNotice({
        kind: "ok",
        text: snap.connected ? "设置已保存（端口 / 认证 / 系统代理在重新连接后生效）" : "设置已保存",
      });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setSaving(false);
    }
  };

  const doTestDoh = async () => {
    setDohBusy(true);
    setDohResult(null);
    try {
      const ips = await api.testDoh(dohDomain.trim() || undefined);
      setDohResult(ips);
      setNotice({ kind: "ok", text: `DoH 解析 ${dohDomain.trim() || "cloudflare.com"} → ${ips.join(", ")}` });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setDohBusy(false);
    }
  };

  const doPreviewPreferred = async () => {
    try {
      const entries = await api.parsePreferredIps(form.preferred_ips);
      setPreview(entries);
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    }
  };

  const doToggleAutostart = async (next: boolean) => {
    setAutoBusy(true);
    try {
      const value = await api.setAutostart(next);
      setAutostart(value);
      setNotice({ kind: "ok", text: value ? "已开启开机自启" : "已关闭开机自启" });
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setAutoBusy(false);
    }
  };

  const doUpdateRulesets = async () => {
    setRulesetBusy(true);
    setNotice({ kind: "info", text: "正在更新 GeoIP / GeoSite 规则集…" });
    try {
      const next = await api.updateRulesets();
      setSnap(next);
      const rs = next.ruleset;
      if (rs.warning) {
        setNotice({ kind: "err", text: `规则集更新完成，但有警告：${rs.warning}` });
      } else {
        setNotice({
          kind: "ok",
          text: `规则集已更新：GeoIP ${rs.geoip_codes} 个代码，GeoSite ${rs.geosite_codes} 个代码`,
        });
      }
    } catch (err) {
      setNotice({ kind: "err", text: errorText(err) });
    } finally {
      setRulesetBusy(false);
    }
  };

  const rs = snap?.ruleset;

  return (
    <div className="settings-page">
      <div className="settings-grid">
        <div className="card settings-card">
          <div className="card-head">
            <h2>本地代理入站</h2>
            <span className="muted">本机应用通过它走代理</span>
          </div>
          <div className="form-row">
            <label htmlFor="set-port">SOCKS5 端口</label>
            <input
              id="set-port"
              className="text-input short"
              type="number"
              min={1}
              max={65535}
              value={form.listen_port}
              onChange={(e) => update("listen_port", Number(e.target.value))}
            />
          </div>
          <div className="form-row">
            <label htmlFor="set-http-port">HTTP 代理端口</label>
            <input
              id="set-http-port"
              className="text-input short"
              type="number"
              min={0}
              max={65535}
              value={form.http_port}
              onChange={(e) => update("http_port", Number(e.target.value))}
            />
          </div>
          <p className="hint">
            均只监听 <code className="mono">127.0.0.1</code>：SOCKS5 默认 10808（RFC 1928），HTTP 代理默认 10809（与 v2rayN 默认一致，支持
            CONNECT 与普通 HTTP 转发，填 0 关闭）；修改后在下次连接时生效。
          </p>
          <div className="form-row">
            <label htmlFor="set-user">认证用户名</label>
            <input
              id="set-user"
              className="text-input"
              placeholder="留空表示无认证"
              value={form.socks_username}
              onChange={(e) => update("socks_username", e.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="form-row">
            <label htmlFor="set-pass">认证密码</label>
            <input
              id="set-pass"
              className="text-input"
              type="password"
              placeholder="留空表示无认证"
              value={form.socks_password}
              onChange={(e) => update("socks_password", e.target.value)}
              spellCheck={false}
            />
          </div>
          <p className="hint">
            RFC 1929 用户名/密码认证；用户名与密码需同时填写或同时留空，修改后在下次连接时生效。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>延迟测试</h2>
            <span className="muted">通过节点请求 HTTP 地址测速</span>
          </div>
          <div className="form-row">
            <label htmlFor="set-test-url">测速地址</label>
            <input
              id="set-test-url"
              className="text-input"
              placeholder="http://www.gstatic.com/generate_204"
              value={form.test_url}
              onChange={(e) => update("test_url", e.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="form-row">
            <label htmlFor="set-timeout">超时（秒）</label>
            <input
              id="set-timeout"
              className="text-input short"
              type="number"
              min={1}
              max={60}
              value={form.test_timeout_secs}
              onChange={(e) => update("test_timeout_secs", Number(e.target.value))}
            />
          </div>
          <p className="hint">
            测速会经节点建立隧道并请求该地址，记录从发起连接到收到 HTTP 响应的耗时（毫秒）；仅支持{" "}
            <code className="mono">http://</code> 地址，并发 6 个节点。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>出站链式（前置代理 / 回退）</h2>
            <span className="muted">节点 → 回落链</span>
          </div>
          <div className="form-row">
            <label htmlFor="set-chain">前置链式代理</label>
            <input
              id="set-chain"
              className="text-input"
              placeholder="socks5://user:pass@127.0.0.1:1080（留空不用）"
              value={form.chain_proxy}
              onChange={(e) => update("chain_proxy", e.target.value)}
              spellCheck={false}
            />
          </div>
          <p className="hint">
            支持 <code className="mono">socks5://</code>、<code className="mono">http://</code>（HTTP CONNECT）、
            <code className="mono">https://</code>（HTTPS CONNECT）三种前置代理；节点服务器的连接会经它转发（本地中继
            127.0.0.1 临时端口），TLS SNI 与 Host 保持不变。节点的优选 IP 自带链式（<code className="mono">$socks5://…</code>
            ）时优先使用该链式。
          </p>
          <div className="form-row">
            <label htmlFor="set-trojan-fallback">Trojan 回落</label>
            <input
              id="set-trojan-fallback"
              className="text-input"
              placeholder="trojan://密码@host:443（留空不用）"
              value={form.trojan_fallback}
              onChange={(e) => update("trojan_fallback", e.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="form-row">
            <label htmlFor="set-proxy-ips">ProxyIP 回退</label>
            <textarea
              id="set-proxy-ips"
              className="link-input small"
              placeholder={"每行一个 host[:port]，例如：\nProxyIP.US.CMLiussss.net\n1.2.3.4:443"}
              value={form.proxy_ips}
              onChange={(e) => update("proxy_ips", e.target.value)}
              spellCheck={false}
            />
          </div>
          <p className="hint">
            每个连接按顺序尝试：节点出站 → Trojan 回落（节点失败时直连原始 Trojan 服务器）→ ProxyIP 回退（直连目标失败时改连
            ProxyIP 候选，可用下方 DoH 解析候选域名）。全部留空则只用节点出站。修改后在下次连接 / 测速时生效。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>DoH 解析</h2>
            <span className="muted">DNS over HTTPS</span>
          </div>
          <div className="form-row">
            <label htmlFor="set-doh">DoH 服务器</label>
            <textarea
              id="set-doh"
              className="link-input small"
              placeholder={"每行一个 URL，留空使用核心默认：\nhttps://223.5.5.5/dns-query\nhttps://1.1.1.1/dns-query\nhttps://dns.alidns.com/resolve"}
              value={form.doh_servers}
              onChange={(e) => update("doh_servers", e.target.value)}
              spellCheck={false}
            />
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">用 DoH 解析节点域名</div>
              <div className="form-desc">
                连接 / 测速前用 DoH 解析节点服务器域名并直连解析出的 IP（TLS SNI 与 Host 保持不变）；未配置前置代理时生效，解析失败自动改用系统
                DNS。
              </div>
            </div>
            <Toggle checked={form.use_doh} onChange={(v) => update("use_doh", v)} />
          </div>
          <div className="row">
            <input
              className="text-input"
              placeholder="测试域名，例如 cloudflare.com"
              value={dohDomain}
              onChange={(e) => setDohDomain(e.target.value)}
              spellCheck={false}
            />
            <button className="ghost-btn" onClick={() => void doTestDoh()} disabled={dohBusy}>
              {dohBusy ? "解析中…" : "测试 DoH"}
            </button>
          </div>
          {dohResult && (
            <p className="hint ok-text">
              解析结果：<code className="mono">{dohResult.join(", ")}</code>
            </p>
          )}
          <p className="hint">
            DoH 同时用于 ProxyIP 候选域名解析与 ECH 配置拉取；修改 DoH 服务器后需保存设置。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>优选 IP 列表</h2>
            <span className="muted">IP:port#备注$socks5://…</span>
          </div>
          <div className="form-row">
            <label htmlFor="set-preferred">列表内容</label>
            <textarea
              id="set-preferred"
              className="link-input"
              placeholder={"每行一个条目：\n1.2.3.4:443#香港-01\n5.6.7.8:2053#日本-链式$socks5://user:pass@proxy.example.com:1080\n[2001:db8::1]:443#IPv6"}
              value={form.preferred_ips}
              onChange={(e) => {
                update("preferred_ips", e.target.value);
                setPreview(null);
              }}
              spellCheck={false}
            />
          </div>
          <div className="row">
            <button className="ghost-btn" onClick={() => void doPreviewPreferred()}>
              解析预览
            </button>
            <span className="muted">
              已保存 {snap.preferred_entries.length} 个条目；在节点详情里为节点选择要使用的优选 IP
            </span>
          </div>
          {(preview ?? snap.preferred_entries).length > 0 && (
            <div className="pref-list">
              {(preview ?? snap.preferred_entries).map((entry) => (
                <div key={entry.key} className="pref-row">
                  <span className="pref-name">{entry.name}</span>
                  <span className="mono pref-addr">
                    {entry.address}:{entry.port}
                  </span>
                  {entry.chain ? (
                    <span className="badge chain" title={entry.chain}>
                      链式 {entry.chain}
                    </span>
                  ) : (
                    <span className="badge ws">直连</span>
                  )}
                </div>
              ))}
            </div>
          )}
          <p className="hint">
            解析规则与 Worker 脚本一致：<code className="mono">IP:port#备注</code>，备注里可带{" "}
            <code className="mono">$socks5://user:pass@host:port</code>（也支持 <code className="mono">http://</code> /{" "}
            <code className="mono">https://</code>）链式代理，用于经该代理连接此优选 IP；TURN / SSTP 链式不在支持范围。修改后需保存设置。
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>Windows 系统代理</h2>
            <span className={`badge ${snap.system_proxy_active ? "tls" : "ws"}`}>
              {snap.system_proxy_active ? "已启用" : "未启用"}
            </span>
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">连接时自动设置系统代理</div>
              <div className="form-desc">
                写入 <code className="mono">HKCU\...\Internet Settings</code> 的{" "}
                <code className="mono">ProxyServer = http=127.0.0.1:HTTP端口;https=...;socks=127.0.0.1:SOCKS端口</code>
                （HTTP 入站关闭时仅写 socks=），断开连接或退出程序时自动关闭。
              </div>
            </div>
            <Toggle
              checked={form.system_proxy}
              onChange={(v) => update("system_proxy", v)}
              disabled={!isWindows}
            />
          </div>
          {!isWindows && (
            <p className="hint warn">
              当前平台（{platformLabel(snap.platform)}）不支持自动设置系统代理（仅 Windows 写入 WinINET 设置）；
              可使用下方的 TUN 模式全局接管，或手动把应用的 SOCKS5 / HTTP 代理指向本机入站端口。
            </p>
          )}
          {isWindows && (
            <p className="hint">
              仅影响使用 WinINET / 系统代理设置的应用（浏览器等）；部分应用需手动配置 SOCKS5 代理为{" "}
              <code className="mono">127.0.0.1:{snap.settings.listen_port}</code>。修改后需保存并在下次连接时生效。
            </p>
          )}
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>TUN 模式</h2>
            <span className={`badge ${snap.tun_active ? "tls" : "ws"}`}>
              {snap.tun_active ? "已接管" : "未启用"}
            </span>
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">连接时启用 TUN（全局接管系统流量）</div>
              <div className="form-desc">
                {isAndroid ? (
                  <>
                    Android：通过 VpnService 建立虚拟网卡（198.18.0.1/30、DNS 198.18.0.2、路由 0.0.0.0/0）并启动前台服务，经同一用户态
                    TCP/IP 协议栈（smoltcp）接管全部 IPv4 TCP 连接与 DNS 查询并经节点出站链转发；首次连接会弹出系统 VPN
                    授权对话框，应用自身流量已排除在 VPN 外（不会回环），断开连接时停止 VPN 服务。
                  </>
                ) : isLinux ? (
                  <>
                    Linux：创建 TUN 设备 <code className="mono">v2tun0</code>（198.18.0.1/30、DNS 198.18.0.2、MTU 1500），
                    用 <code className="mono">ip</code> 命令把默认路由指向 TUN（节点服务器 / 链式代理地址走 /32 排除路由），
                    /etc/resolv.conf 为普通文件时自动改为 198.18.0.2，经同一用户态 TCP/IP 协议栈（smoltcp）转发全部 IPv4 TCP
                    连接与 DNS 查询；断开或退出时恢复默认路由、DNS 并删除 TUN 设备。需要以 root 运行（或具备 CAP_NET_ADMIN）。
                  </>
                ) : (
                  <>
                    Windows：创建 Wintun 虚拟网卡 + 用户态 TCP/IP 协议栈（smoltcp），接管全部 IPv4 TCP
                    连接与 DNS 查询并经节点出站链转发；自动添加默认路由（metric 1），把节点服务器 / 链式代理地址排除在隧道外，断开或退出时清理路由并禁用虚拟网卡。需要以管理员身份运行，且程序目录有{" "}
                    <code className="mono">wintun.dll</code>。
                  </>
                )}
              </div>
            </div>
            <Toggle
              checked={form.tun_enabled}
              onChange={(v) => update("tun_enabled", v)}
              disabled={!canTun}
            />
          </div>
          {!canTun && (
            <p className="hint warn">
              当前平台（{platformLabel(snap.platform)}）TUN 尚未接入：iOS 需要 NetworkExtension
              扩展与 Apple 开发者签名 entitlements（未签名 IPA 无法启用）。仍可使用本地 SOCKS5 / HTTP 入站代理。
            </p>
          )}
          {canTun && (
            <p className="hint">
              UDP 仅转发 DNS（端口 53，经节点 UDP 转发）；其它 UDP 与 IPv6 流量不经过 TUN。TUN
              启动失败时连接仍会建立（仅本地入站可用），失败原因会显示在日志与顶部横幅。修改后需保存并在下次连接时生效。
            </p>
          )}
          {snap.tun_error && <p className="hint warn">上次 TUN 启动失败：{snap.tun_error}</p>}
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>托盘与开机自启</h2>
            <span className="muted">{isDesktop ? "桌面端" : "移动端不可用"}</span>
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">开机自启</div>
              <div className="form-desc">登录系统后自动启动 v2rayN Rust。</div>
            </div>
            <Toggle
              checked={autostart === true}
              onChange={(v) => void doToggleAutostart(v)}
              disabled={!isDesktop || autoBusy || autostart === null}
            />
          </div>
          <div className="form-row inline">
            <div>
              <div className="form-title">关闭窗口时最小化到托盘</div>
              <div className="form-desc">
                点击关闭按钮时隐藏窗口而不退出；从托盘菜单可显示主窗口、连接/断开或退出程序。
              </div>
            </div>
            <Toggle
              checked={form.minimize_to_tray}
              onChange={(v) => update("minimize_to_tray", v)}
              disabled={!isDesktop}
            />
          </div>
          <p className="hint">
            {isDesktop
              ? "系统托盘：左键点击图标显示主窗口；右键菜单可显示窗口、连接/断开、退出。修改后需保存设置。"
              : "移动端无系统托盘与开机自启设置。"}
          </p>
        </div>

        <div className="card settings-card">
          <div className="card-head">
            <h2>GeoIP / GeoSite 规则集</h2>
            <span className={`badge ${rs?.geoip_cn && rs?.geosite_cn ? "tls" : "ws"}`}>
              {rs?.geoip_cn && rs?.geosite_cn ? "cn 规则可用" : rs?.loaded ? "部分可用" : "未加载"}
            </span>
          </div>
          <div className="about-rows">
            <div>
              <span>GeoIP (geoip.dat)</span>
              <strong>
                {rs?.geoip_cached
                  ? `${(rs.geoip_size / 1048576).toFixed(1)} MB · ${rs.geoip_codes || "—"} 个代码${rs.geoip_cn ? " · cn ✓" : " · cn ✗"}`
                  : "未下载"}
              </strong>
            </div>
            <div>
              <span>GeoSite (geosite.dat)</span>
              <strong>
                {rs?.geosite_cached
                  ? `${(rs.geosite_size / 1048576).toFixed(1)} MB · ${rs.geosite_codes || "—"} 个代码${rs.geosite_cn ? " · cn ✓" : ""}${rs.geosite_gfw ? " · gfw ✓" : ""}${rs.geosite_ads ? " · ads ✓" : ""}`
                  : "未下载"}
              </strong>
            </div>
          </div>
          <p className="hint">
            路由规则里的 <code className="mono">geoip:cn</code> / <code className="mono">geosite:cn</code> /{" "}
            <code className="mono">geosite:gfw</code> / <code className="mono">geosite:category-ads-all</code>{" "}
            依赖这两个数据库（Loyalsoldier/v2ray-rules-dat），缓存到应用数据目录的{" "}
            <code className="mono">rulesets/</code>，首次连接时自动下载；离线时使用已有缓存。若下载失败，对应的
            geo 规则不会命中（绕过大陆预设中的静态域名列表仍生效）。
          </p>
          {rs?.warning && <p className="hint warn">{rs.warning}</p>}
          <div className="row tight">
            <button className="primary-btn" onClick={() => void doUpdateRulesets()} disabled={rulesetBusy}>
              {rulesetBusy ? "更新中…" : "更新规则集"}
            </button>
          </div>
        </div>

        <div className="card settings-card about-card">
          <div className="card-head">
            <h2>关于</h2>
            <span className="muted">Tauri 2</span>
          </div>
          <div className="about-rows">
            <div>
              <span>版本</span>
              <strong>v{snap.version}</strong>
            </div>
            <div>
              <span>平台</span>
              <strong>{platformLabel(snap.platform)}</strong>
            </div>
            <div>
              <span>节点</span>
              <strong>
                {snap.nodes.filter((n) => n.supported).length} 可用 / {snap.nodes.length} 总数
              </strong>
            </div>
            <div>
              <span>核心</span>
              <strong>v2rayn-core</strong>
            </div>
          </div>
          <p className="hint">
            v2rayN Rust 客户端：VLESS / Trojan / Shadowsocks 经 v2rayn-core 出站（WebSocket / XHTTP / gRPC、
            ECH、订阅支持 Base64 / Clash / Surge / sing-box / Shadowrocket），本地提供 SOCKS5 与 HTTP 代理入站。
            TUN 模式：Windows（Wintun）、Linux（/dev/net/tun，需 root）、Android（VpnService）已支持；iOS 需 NetworkExtension 签名扩展。
          </p>
        </div>
      </div>

      <div className={`save-bar${dirty ? " dirty" : ""}`}>
        <span className="save-state">
          {dirty ? "有未保存的更改" : "设置已保存"}
          {snap.connected && dirty ? "（端口 / 认证 / 系统代理在重新连接后生效）" : ""}
        </span>
        <div className="row tight">
          <button
            className="ghost-btn"
            onClick={() => setForm(saved ?? form)}
            disabled={!dirty || saving}
          >
            还原
          </button>
          <button className="primary-btn" onClick={doSave} disabled={!dirty || saving}>
            {saving ? "保存中…" : "保存设置"}
          </button>
        </div>
      </div>
    </div>
  );
}
