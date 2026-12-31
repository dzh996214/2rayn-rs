import { useEffect, useMemo, useState } from "react";
import { api, errorText, Notice, platformLabel, Settings, Snapshot } from "./api";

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
            均只监听 <code className="mono">127.0.0.1</code>：SOCKS5 默认 1080（RFC 1928），HTTP 代理默认 1081（支持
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
              当前平台（{platformLabel(snap.platform)}）不支持自动设置系统代理；Android / iOS 的系统级代理 / TUN
              需 VpnService / NetworkExtension，将在后续版本提供。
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
            TUN 模式（Windows Wintun / Android VpnService / iOS NetworkExtension）将在后续版本加入。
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
