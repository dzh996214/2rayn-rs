//! Desktop platform integration: system proxy (Windows registry / Linux GNOME & KDE),
//! PAC server, autostart, global hotkeys, tray menu, elevated restart, in-app update
//! download/install and system notifications.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const UPDATE_PROGRESS_EVENT: &str = "update-progress";

// ---------------------------------------------------------------------------
// Platform state attached to AppState
// ---------------------------------------------------------------------------

pub struct PlatformState {
    #[cfg(desktop)]
    app: Mutex<Option<tauri::AppHandle>>,
    pac: Mutex<Option<pac::PacServer>>,
    notified_version: Mutex<Option<String>>,
    sys_proxy_warning: Mutex<Option<String>>,
    #[cfg(desktop)]
    tray_sig: Mutex<String>,
}

impl Default for PlatformState {
    fn default() -> Self {
        Self {
            #[cfg(desktop)]
            app: Mutex::new(None),
            pac: Mutex::new(None),
            notified_version: Mutex::new(None),
            sys_proxy_warning: Mutex::new(None),
            #[cfg(desktop)]
            tray_sig: Mutex::new(String::new()),
        }
    }
}

impl PlatformState {
    #[cfg(desktop)]
    pub fn set_app(&self, app: tauri::AppHandle) {
        *self.app.lock().unwrap_or_else(|e| e.into_inner()) = Some(app);
    }

    #[cfg(desktop)]
    pub fn app(&self) -> Option<tauri::AppHandle> {
        self.app.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn stop_pac(&self) {
        if let Some(mut server) = self.pac.lock().unwrap_or_else(|e| e.into_inner()).take() {
            server.shutdown();
        }
    }

    fn set_pac(&self, server: pac::PacServer) {
        if let Some(mut old) = self.pac.lock().unwrap_or_else(|e| e.into_inner()).replace(server) {
            old.shutdown();
        }
    }

    pub fn should_notify_version(&self, version: &str) -> bool {
        let mut last = self
            .notified_version
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last.as_deref() == Some(version) {
            false
        } else {
            *last = Some(version.to_string());
            true
        }
    }

    pub fn sys_proxy_error(&self) -> Option<String> {
        self.sys_proxy_warning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_sys_proxy_warning(&self, value: Option<String>) {
        *self
            .sys_proxy_warning
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = value;
    }
}

// ---------------------------------------------------------------------------
// Small process / path helpers
// ---------------------------------------------------------------------------

fn which(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).is_file();
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn run_command(program: &str, args: &[String]) -> Result<String, String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("调用 {program} 失败: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(format!("{program} 执行失败: {detail}"))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn run_commands(commands: &[Vec<String>]) -> Result<(), String> {
    for cmd in commands {
        if cmd.is_empty() {
            continue;
        }
        run_command(&cmd[0], &cmd[1..])?;
    }
    Ok(())
}

fn split_host_port(input: &str) -> (String, String) {
    let trimmed = input.trim();
    let trimmed = trimmed
        .strip_prefix("mixed://")
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    match trimmed.rsplit_once(':') {
        Some((host, port)) => (host.trim_matches(['[', ']']).to_string(), port.to_string()),
        None => (trimmed.to_string(), "0".to_string()),
    }
}

fn parse_port(input: &str) -> Option<u16> {
    split_host_port(input).1.parse::<u16>().ok()
}

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                return rest.split_whitespace().next() == Some("0");
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// System proxy
// ---------------------------------------------------------------------------

pub mod sysproxy {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LinuxDesktop {
        Gnome,
        Kde,
    }

    impl LinuxDesktop {
        pub fn label(&self) -> &'static str {
            match self {
                LinuxDesktop::Gnome => "GNOME (gsettings)",
                LinuxDesktop::Kde => "KDE (kwriteconfig)",
            }
        }
    }

    pub fn detect_linux_desktop() -> Option<LinuxDesktop> {
        detect_linux_desktop_with(|key| std::env::var(key).ok(), which)
    }

    pub fn detect_linux_desktop_with(
        env: impl Fn(&str) -> Option<String>,
        has_bin: impl Fn(&str) -> bool,
    ) -> Option<LinuxDesktop> {
        let desktop = [
            "XDG_CURRENT_DESKTOP",
            "DESKTOP_SESSION",
            "XDG_SESSION_DESKTOP",
            "KDE_FULL_SESSION",
            "GNOME_DESKTOP_SESSION_ID",
        ]
        .iter()
        .filter_map(|key| env(key))
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_lowercase();
        let is_kde = desktop.contains("kde") || desktop.contains("plasma");
        let is_gnome = [
            "gnome", "unity", "cinnamon", "mate", "pantheon", "budgie", "ubuntu",
        ]
        .iter()
        .any(|token| desktop.contains(token));
        let kde_bin = has_bin("kwriteconfig6") || has_bin("kwriteconfig5");
        let gnome_bin = has_bin("gsettings");
        if is_kde {
            if kde_bin {
                return Some(LinuxDesktop::Kde);
            }
            if gnome_bin {
                return Some(LinuxDesktop::Gnome);
            }
        } else if is_gnome {
            if gnome_bin {
                return Some(LinuxDesktop::Gnome);
            }
            if kde_bin {
                return Some(LinuxDesktop::Kde);
            }
        }
        None
    }

    fn gsettings_cmd(args: &[&str]) -> Vec<String> {
        let mut cmd = vec!["gsettings".to_string(), "set".to_string()];
        cmd.extend(args.iter().map(|s| s.to_string()));
        cmd
    }

    pub fn gnome_manual_cmds(socks: &str, http: Option<&str>) -> Vec<Vec<String>> {
        let (socks_host, socks_port) = split_host_port(socks);
        let (http_host, http_port) = match http {
            Some(h) => split_host_port(h),
            None => (socks_host.clone(), socks_port.clone()),
        };
        vec![
            gsettings_cmd(&["org.gnome.system.proxy", "mode", "manual"]),
            gsettings_cmd(&["org.gnome.system.proxy.http", "host", &http_host]),
            gsettings_cmd(&["org.gnome.system.proxy.http", "port", &http_port]),
            gsettings_cmd(&["org.gnome.system.proxy.https", "host", &http_host]),
            gsettings_cmd(&["org.gnome.system.proxy.https", "port", &http_port]),
            gsettings_cmd(&["org.gnome.system.proxy.socks", "host", &socks_host]),
            gsettings_cmd(&["org.gnome.system.proxy.socks", "port", &socks_port]),
            gsettings_cmd(&[
                "org.gnome.system.proxy",
                "ignore-hosts",
                "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']",
            ]),
        ]
    }

    pub fn gnome_pac_cmds(pac_url: &str) -> Vec<Vec<String>> {
        vec![
            gsettings_cmd(&["org.gnome.system.proxy", "mode", "auto"]),
            gsettings_cmd(&["org.gnome.system.proxy", "autoconfig-url", pac_url]),
        ]
    }

    pub fn gnome_disable_cmds() -> Vec<Vec<String>> {
        vec![
            gsettings_cmd(&["org.gnome.system.proxy", "mode", "none"]),
            gsettings_cmd(&["org.gnome.system.proxy", "autoconfig-url", ""]),
        ]
    }

    const KDE_GROUP: &str = "Proxy Settings";

    fn kwrite_cmd(bin: &str, key: &str, value: &str) -> Vec<String> {
        vec![
            bin.to_string(),
            "--file".to_string(),
            "kioslaverc".to_string(),
            "--group".to_string(),
            KDE_GROUP.to_string(),
            "--key".to_string(),
            key.to_string(),
            value.to_string(),
        ]
    }

    pub fn kde_manual_cmds(bin: &str, socks: &str, http: Option<&str>) -> Vec<Vec<String>> {
        let (socks_host, socks_port) = split_host_port(socks);
        let (http_host, http_port) = match http {
            Some(h) => split_host_port(h),
            None => (socks_host.clone(), socks_port.clone()),
        };
        let http_url = format!("http://{http_host}:{http_port}");
        let socks_url = format!("socks://{socks_host}:{socks_port}");
        vec![
            kwrite_cmd(bin, "ProxyType", "1"),
            kwrite_cmd(bin, "httpProxy", &http_url),
            kwrite_cmd(bin, "httpsProxy", &http_url),
            kwrite_cmd(bin, "socksProxy", &socks_url),
            kwrite_cmd(
                bin,
                "NoProxyFor",
                "localhost,127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
            ),
        ]
    }

    pub fn kde_pac_cmds(bin: &str, pac_url: &str) -> Vec<Vec<String>> {
        vec![
            kwrite_cmd(bin, "ProxyType", "2"),
            kwrite_cmd(bin, "Proxy Config Script", pac_url),
        ]
    }

    pub fn kde_disable_cmds(bin: &str) -> Vec<Vec<String>> {
        vec![
            kwrite_cmd(bin, "ProxyType", "0"),
            kwrite_cmd(bin, "Proxy Config Script", ""),
        ]
    }

    #[cfg(target_os = "linux")]
    fn kde_bin() -> Option<&'static str> {
        if which("kwriteconfig6") {
            Some("kwriteconfig6")
        } else if which("kwriteconfig5") {
            Some("kwriteconfig5")
        } else {
            None
        }
    }

    /// Builds the Windows `ProxyServer` registry value.
    pub fn windows_proxy_server(socks: &str, http: Option<&str>) -> String {
        match http {
            Some(http) => format!("http={http};https={http};socks={socks}"),
            None => format!("socks={socks}"),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn enable_manual(socks: &str, http: Option<&str>) -> Result<(), String> {
        let desktop = detect_linux_desktop()
            .ok_or_else(|| "未检测到 GNOME/KDE 桌面环境，已跳过系统代理设置".to_string())?;
        tracing::info!("检测到 Linux 桌面环境: {}", desktop.label());
        match desktop {
            LinuxDesktop::Gnome => run_commands(&gnome_manual_cmds(socks, http)),
            LinuxDesktop::Kde => {
                let bin = kde_bin()
                    .ok_or_else(|| "未找到 kwriteconfig5/6，已跳过 KDE 系统代理设置".to_string())?;
                run_commands(&kde_manual_cmds(bin, socks, http))
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn enable_pac(pac_url: &str) -> Result<(), String> {
        let desktop = detect_linux_desktop()
            .ok_or_else(|| "未检测到 GNOME/KDE 桌面环境，已跳过 PAC 系统代理设置".to_string())?;
        match desktop {
            LinuxDesktop::Gnome => run_commands(&gnome_pac_cmds(pac_url)),
            LinuxDesktop::Kde => {
                let bin = kde_bin()
                    .ok_or_else(|| "未找到 kwriteconfig5/6，已跳过 KDE PAC 设置".to_string())?;
                run_commands(&kde_pac_cmds(bin, pac_url))
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn disable() -> Result<(), String> {
        let Some(desktop) = detect_linux_desktop() else {
            return Ok(());
        };
        match desktop {
            LinuxDesktop::Gnome => {
                let _ = run_commands(&gnome_disable_cmds());
                Ok(())
            }
            LinuxDesktop::Kde => {
                if let Some(bin) = kde_bin() {
                    let _ = run_commands(&kde_disable_cmds(bin));
                }
                Ok(())
            }
        }
    }

    #[cfg(target_os = "windows")]
    mod win {
        use std::os::windows::process::CommandExt;

        const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        fn reg(args: &[&str]) -> Result<String, String> {
            let output = std::process::Command::new("reg")
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("调用 reg 失败: {e}"))?;
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).to_string())
            } else {
                Err(format!(
                    "reg 写入失败: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ))
            }
        }

        fn reg_add(value: &str, kind: &str, data: &str) -> Result<(), String> {
            reg(&["add", KEY, "/v", value, "/t", kind, "/d", data, "/f"]).map(|_| ())
        }

        fn reg_delete(value: &str) {
            let _ = reg(&["delete", KEY, "/v", value, "/f"]);
        }

        pub fn enable_manual(socks: &str, http: Option<&str>) -> Result<(), String> {
            let server = super::windows_proxy_server(socks, http);
            reg_delete("AutoConfigURL");
            reg_add("ProxyEnable", "REG_DWORD", "1")?;
            reg_add("ProxyServer", "REG_SZ", &server)?;
            reg_add("ProxyOverride", "REG_SZ", "<local>")?;
            notify_wininet();
            Ok(())
        }

        pub fn enable_pac(url: &str) -> Result<(), String> {
            reg_add("ProxyEnable", "REG_DWORD", "0")?;
            reg_delete("ProxyServer");
            reg_delete("ProxyOverride");
            reg_add("AutoConfigURL", "REG_SZ", url)?;
            notify_wininet();
            Ok(())
        }

        pub fn disable() -> Result<(), String> {
            reg_add("ProxyEnable", "REG_DWORD", "0")?;
            reg_delete("AutoConfigURL");
            notify_wininet();
            Ok(())
        }

        fn notify_wininet() {
            #[link(name = "wininet")]
            unsafe extern "system" {
                fn InternetSetOptionW(
                    h_internet: *mut core::ffi::c_void,
                    dw_option: u32,
                    lp_buffer: *mut core::ffi::c_void,
                    dw_buffer_length: u32,
                ) -> i32;
            }
            const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
            const INTERNET_OPTION_REFRESH: u32 = 37;
            unsafe {
                InternetSetOptionW(
                    std::ptr::null_mut(),
                    INTERNET_OPTION_SETTINGS_CHANGED,
                    std::ptr::null_mut(),
                    0,
                );
                InternetSetOptionW(
                    std::ptr::null_mut(),
                    INTERNET_OPTION_REFRESH,
                    std::ptr::null_mut(),
                    0,
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    pub fn enable_manual(socks: &str, http: Option<&str>) -> Result<(), String> {
        win::enable_manual(socks, http)
    }

    #[cfg(target_os = "windows")]
    pub fn enable_pac(url: &str) -> Result<(), String> {
        win::enable_pac(url)
    }

    #[cfg(target_os = "windows")]
    pub fn disable() -> Result<(), String> {
        win::disable()
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    pub fn enable_manual(_socks: &str, _http: Option<&str>) -> Result<(), String> {
        Err("当前平台暂不支持自动设置系统代理（仅 Windows / Linux）".to_string())
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    pub fn enable_pac(_url: &str) -> Result<(), String> {
        Err("当前平台暂不支持自动设置系统代理（仅 Windows / Linux）".to_string())
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    pub fn disable() -> Result<(), String> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PAC
// ---------------------------------------------------------------------------

pub mod pac {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub struct PacServer {
        pub port: u16,
        shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl PacServer {
        pub async fn start(preferred_port: u16, pac: String) -> Result<Self, String> {
            let listener = match TcpListener::bind(("127.0.0.1", preferred_port)).await {
                Ok(listener) => listener,
                Err(first) => {
                    if preferred_port == 0 {
                        return Err(format!("启动 PAC 本地服务失败（127.0.0.1:{preferred_port}）: {first}"));
                    }
                    TcpListener::bind(("127.0.0.1", 0))
                        .await
                        .map_err(|e| format!("启动 PAC 本地服务失败: {e}"))?
                }
            };
            let port = listener
                .local_addr()
                .map_err(|e| format!("读取 PAC 监听地址失败: {e}"))?
                .port();
            let body = std::sync::Arc::new(pac.into_bytes());
            let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accepted = listener.accept() => {
                            let Ok((mut stream, _)) = accepted else { break; };
                            let body = body.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 4096];
                                let mut read = 0usize;
                                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                    loop {
                                        if read >= buf.len() {
                                            break;
                                        }
                                        match stream.read(&mut buf[read..]).await {
                                            Ok(0) => break,
                                            Ok(n) => {
                                                read += n;
                                                if buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                                                    break;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                })
                                .await;
                                let request = String::from_utf8_lossy(&buf[..read]);
                                let path = request.split_whitespace().nth(1).unwrap_or("/");
                                let (status, content_type, payload): (&str, &str, Vec<u8>) =
                                    if path.starts_with("/pac") {
                                        ("200 OK", "application/x-ns-proxy-autoconfig", body.as_ref().clone())
                                    } else {
                                        ("404 Not Found", "text/plain; charset=utf-8", b"not found".to_vec())
                                    };
                                let header = format!(
                                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&payload).await;
                                let _ = stream.flush().await;
                            });
                        }
                    }
                }
            });
            Ok(Self {
                port,
                shutdown: Some(tx),
                task,
            })
        }

        pub fn url(&self) -> String {
            format!("http://127.0.0.1:{}/pac", self.port)
        }

        pub fn shutdown(&mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(());
            }
            self.task.abort();
        }
    }

    impl Drop for PacServer {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

pub fn build_pac(socks_port: u16, http_port: Option<u16>, socks_auth: bool) -> String {
    let mut chain: Vec<String> = Vec::new();
    if !socks_auth {
        if let Some(port) = http_port {
            chain.push(format!("PROXY 127.0.0.1:{port}"));
        }
    }
    chain.push(format!("SOCKS5 127.0.0.1:{socks_port}"));
    chain.push(format!("SOCKS 127.0.0.1:{socks_port}"));
    chain.push("DIRECT".to_string());
    let proxy = chain.join("; ");
    format!(
        "function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\" || host === \"::1\") return \"DIRECT\";\n  if (shExpMatch(host, \"127.*\") || shExpMatch(host, \"10.*\") || shExpMatch(host, \"192.168.*\") || shExpMatch(host, \"169.254.*\") || shExpMatch(host, \"172.1[6-9].*\") || shExpMatch(host, \"172.2[0-9].*\") || shExpMatch(host, \"172.3[01].*\") || shExpMatch(host, \"*.local\")) return \"DIRECT\";\n  return \"{proxy}\";\n}}\n"
    )
}

async fn active_conn_addrs(state: &crate::AppState) -> Option<(String, Option<String>)> {
    let guard = state.conn.lock().await;
    let active = guard.as_ref()?;
    if active.task.is_finished() {
        return None;
    }
    let socks = active
        .addr
        .trim_start_matches("mixed://")
        .trim_start_matches("socks5://")
        .to_string();
    let http = active
        .http_addr
        .as_deref()
        .map(|s| s.trim_start_matches("http://").to_string());
    Some((socks, http))
}

async fn apply_sys_proxy_inner(state: &crate::AppState, mode: &str) -> Result<(), String> {
    match mode {
        "set" => {
            let Some((socks, http)) = active_conn_addrs(state).await else {
                state.platform.stop_pac();
                return Ok(());
            };
            state.platform.stop_pac();
            sysproxy::enable_manual(&socks, http.as_deref())?;
            state.system_proxy_active.store(true, Ordering::SeqCst);
            tracing::info!(
                "已设置系统代理（socks={socks}{}）",
                http.as_deref()
                    .map(|h| format!(", http/https={h}"))
                    .unwrap_or_default()
            );
            Ok(())
        }
        "pac" => {
            let Some((socks, http)) = active_conn_addrs(state).await else {
                return Ok(());
            };
            let socks_port = parse_port(&socks).ok_or_else(|| "无法解析本地入站端口".to_string())?;
            let http_port = http.as_deref().and_then(parse_port);
            let (socks_auth, listen_port) = {
                let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                (
                    !store.settings.socks_username.trim().is_empty(),
                    store.settings.listen_port,
                )
            };
            let pac = build_pac(socks_port, http_port, socks_auth);
            let preferred = if listen_port > 0 && listen_port + 3 < 65535 {
                listen_port + 3
            } else {
                0
            };
            state.platform.stop_pac();
            let server = pac::PacServer::start(preferred, pac).await?;
            let url = server.url();
            sysproxy::enable_pac(&url)?;
            state.platform.set_pac(server);
            state.system_proxy_active.store(true, Ordering::SeqCst);
            tracing::info!("已启用 PAC 模式: {url}");
            Ok(())
        }
        "clear" => {
            state.platform.stop_pac();
            if state.system_proxy_active.swap(false, Ordering::SeqCst) {
                sysproxy::disable()?;
                tracing::info!("已恢复系统代理设置");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub async fn apply_sys_proxy_mode(state: &crate::AppState, mode: &str) -> Result<(), String> {
    let result = apply_sys_proxy_inner(state, mode).await;
    match &result {
        Ok(()) => state.platform.set_sys_proxy_warning(None),
        Err(e) => state.platform.set_sys_proxy_warning(Some(e.clone())),
    }
    result
}

pub fn clear_system_proxy(state: &crate::AppState) {
    state.platform.stop_pac();
    if state.system_proxy_active.swap(false, Ordering::SeqCst) {
        match sysproxy::disable() {
            Ok(()) => tracing::info!("已恢复系统代理设置"),
            Err(e) => tracing::warn!("恢复系统代理失败: {e}"),
        }
    }
    state.platform.set_sys_proxy_warning(None);
}

// ---------------------------------------------------------------------------
// Autostart (silent)
// ---------------------------------------------------------------------------

pub mod autostart {
    #[cfg(target_os = "linux")]
    use super::*;

    #[cfg(target_os = "linux")]
    pub fn desktop_file_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("autostart").join("v2rayn-rs.desktop"))
    }

    pub fn desktop_exec(exe: &str) -> String {
        let escaped = exe.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }

    pub fn desktop_entry(exe: &str) -> String {
        format!(
            "[Desktop Entry]\nType=Application\nName=v2rayN-Rust\nComment=v2rayN Rust client\nExec={} --silent\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            desktop_exec(exe)
        )
    }

    #[cfg(target_os = "linux")]
    pub fn enable_at(path: &Path, exe: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建自启目录失败: {e}"))?;
        }
        std::fs::write(path, desktop_entry(exe)).map_err(|e| format!("写入自启文件失败: {e}"))
    }

    #[cfg(target_os = "linux")]
    pub fn disable_at(path: &Path) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("删除自启文件失败: {e}")),
        }
    }
}

#[cfg(target_os = "windows")]
mod autostart_win {
    use std::os::windows::process::CommandExt;

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "v2rayN-Rust";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn command_line(exe: &str) -> String {
        format!("\"{exe}\" --silent")
    }

    fn reg(args: &[&str]) -> Result<std::process::Output, String> {
        std::process::Command::new("reg")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("调用 reg 失败: {e}"))
    }

    pub fn enabled() -> Result<bool, String> {
        let out = reg(&["query", RUN_KEY, "/v", VALUE])?;
        Ok(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(VALUE))
    }

    pub fn set(on: bool, exe: &str) -> Result<(), String> {
        if on {
            let data = command_line(exe);
            let out = reg(&["add", RUN_KEY, "/v", VALUE, "/t", "REG_SZ", "/d", &data, "/f"])?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "写入开机自启注册表失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        } else {
            let out = reg(&["delete", RUN_KEY, "/v", VALUE, "/f"])?;
            if out.status.success() || !enabled()? {
                Ok(())
            } else {
                Err(format!(
                    "删除开机自启注册表失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
    }
}

pub fn autostart_is_enabled() -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        return autostart_win::enabled();
    }
    #[cfg(target_os = "linux")]
    {
        let path = autostart::desktop_file_path().ok_or_else(|| "无法确定用户配置目录".to_string())?;
        return Ok(path.exists());
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err("当前平台不支持开机自启设置".to_string())
    }
}

pub fn autostart_set(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取可执行文件路径失败: {e}"))?;
    let exe = exe.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        return autostart_win::set(enabled, &exe);
    }
    #[cfg(target_os = "linux")]
    {
        let path = autostart::desktop_file_path().ok_or_else(|| "无法确定用户配置目录".to_string())?;
        return if enabled {
            autostart::enable_at(&path, &exe)
        } else {
            autostart::disable_at(&path)
        };
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (enabled, exe);
        Err("当前平台不支持开机自启设置".to_string())
    }
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

#[cfg(desktop)]
pub fn notify(app: &tauri::AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    match app.notification().builder().title(title).body(body).show() {
        Ok(()) => tracing::info!("已发送系统通知: {title} - {body}"),
        Err(e) => tracing::warn!("发送系统通知失败: {e}"),
    }
}

#[cfg(not(desktop))]
pub fn notify(_app: &tauri::AppHandle, title: &str, body: &str) {
    tracing::info!("系统通知: {title} - {body}");
}

pub fn notify_state(state: &crate::AppState, title: &str, body: &str) {
    let enabled = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.notifications_enabled
    };
    if !enabled {
        return;
    }
    #[cfg(desktop)]
    if let Some(app) = state.platform.app() {
        notify(&app, title, body);
    }
    #[cfg(not(desktop))]
    {
        let _ = (state, title, body);
    }
}

// ---------------------------------------------------------------------------
// Elevated restart
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn spawn_elevated_restart(app: &tauri::AppHandle) -> Result<(), String> {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> *mut core::ffi::c_void;
    }
    let exe = std::env::current_exe().map_err(|e| format!("获取可执行文件路径失败: {e}"))?;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let operation = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let directory = exe
        .parent()
        .map(|p| wide(&p.to_string_lossy()))
        .unwrap_or_else(|| wide(""));
    tauri_plugin_single_instance::destroy(app);
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            directory.as_ptr(),
            1,
        )
    };
    let code = result as isize;
    if code <= 32 {
        return Err(format!("请求管理员权限失败（ShellExecuteW 返回 {code}）"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn spawn_elevated_restart(app: &tauri::AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取可执行文件路径失败: {e}"))?;
    tauri_plugin_single_instance::destroy(app);
    if is_root() {
        std::process::Command::new(&exe)
            .spawn()
            .map_err(|e| format!("重启失败: {e}"))?;
        return Ok(());
    }
    if !which("pkexec") {
        return Err("未找到 pkexec（需要 polkit），无法以管理员身份重启".to_string());
    }
    let mut cmd = std::process::Command::new("pkexec");
    cmd.arg("env");
    for key in [
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CURRENT_DESKTOP",
        "LANG",
    ] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                cmd.arg(format!("{key}={value}"));
            }
        }
    }
    cmd.arg(&exe);
    cmd.spawn().map_err(|e| format!("调用 pkexec 失败: {e}"))?;
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn spawn_elevated_restart(_app: &tauri::AppHandle) -> Result<(), String> {
    Err("当前平台不支持以管理员身份重启".to_string())
}

// ---------------------------------------------------------------------------
// In-app update download / install
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub phase: String,
    pub downloaded: u64,
    pub total: u64,
    pub message: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallOutcome {
    pub message: String,
    pub exit_app: bool,
    pub restart_required: bool,
}

pub fn pick_asset_for(os: &str, assets: &[UpdateAsset]) -> Option<UpdateAsset> {
    let find = |suffix: &str| -> Option<UpdateAsset> {
        assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
            .cloned()
    };
    match os {
        "windows" => find("-setup.exe").or_else(|| find(".msi")),
        "linux" => find(".appimage").or_else(|| find(".deb")).or_else(|| find(".rpm")),
        "macos" => find(".dmg"),
        _ => None,
    }
}

pub fn emit_update_progress(app: &tauri::AppHandle, progress: &UpdateProgress) {
    #[cfg(desktop)]
    {
        use tauri::Emitter;
        if let Err(e) = app.emit(UPDATE_PROGRESS_EVENT, progress.clone()) {
            tracing::warn!("发送更新进度事件失败: {e}");
        }
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, progress);
    }
}

pub fn download_file_with_progress(
    url: &str,
    dest: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<u64, String> {
    use std::io::{Read, Write};
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建下载目录失败: {e}"))?;
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .user_agent(concat!("v2rayN-Rust/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("下载安装包失败: {e}"))?;
    let total = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let tmp = dest.with_extension("part");
    let mut file = std::fs::File::create(&tmp).map_err(|e| format!("创建下载文件失败: {e}"))?;
    let mut reader = resp.into_reader();
    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded = 0u64;
    let mut last_emit = std::time::Instant::now();
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("下载失败: {e}")
        })?;
        if n == 0 {
            break;
        }
        if let Err(e) = file.write_all(&buf[..n]) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入下载文件失败: {e}"));
        }
        downloaded += n as u64;
        if last_emit.elapsed() >= Duration::from_millis(120) {
            on_progress(downloaded, total);
            last_emit = std::time::Instant::now();
        }
    }
    let _ = file.flush();
    drop(file);
    if total > 0 && downloaded != total {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("下载不完整: 已下载 {downloaded} / {total} 字节"));
    }
    if downloaded == 0 {
        let _ = std::fs::remove_file(&tmp);
        return Err("下载失败: 安装包内容为空".to_string());
    }
    std::fs::rename(&tmp, dest).map_err(|e| format!("保存安装包失败: {e}"))?;
    on_progress(downloaded, total);
    Ok(downloaded)
}

fn open_dir(path: &Path) -> Result<(), String> {
    let target = path.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&target)
            .spawn()
            .map_err(|e| format!("打开下载目录失败: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&target)
            .spawn()
            .map_err(|e| format!("打开下载目录失败: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = target;
        Err("当前平台不支持打开下载目录".to_string())
    }
}

pub fn install_update(path: &Path) -> Result<InstallOutcome, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if lower.ends_with(".exe") {
            std::process::Command::new(path)
                .arg("/S")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("启动静默安装程序失败: {e}"))?;
            return Ok(InstallOutcome {
                message: "已启动静默安装程序，应用即将退出并完成安装".to_string(),
                exit_app: true,
                restart_required: false,
            });
        }
        if lower.ends_with(".msi") {
            let package = path.to_string_lossy().to_string();
            std::process::Command::new("msiexec")
                .args(["/i", package.as_str(), "/qb", "/norestart"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("启动 MSI 安装程序失败: {e}"))?;
            return Ok(InstallOutcome {
                message: "已启动 MSI 静默安装程序，应用即将退出并完成安装".to_string(),
                exit_app: true,
                restart_required: false,
            });
        }
        open_dir(&dir)?;
        return Ok(InstallOutcome {
            message: format!("安装包已下载到 {}，已打开下载目录，请手动运行安装", path.display()),
            exit_app: false,
            restart_required: false,
        });
    }

    #[cfg(target_os = "linux")]
    {
        if lower.ends_with(".appimage") {
            if let Ok(current) = std::env::var("APPIMAGE") {
                let current_path = PathBuf::from(&current);
                if current_path.is_file() {
                    let tmp = current_path.with_extension("new");
                    std::fs::copy(path, &tmp).map_err(|e| format!("替换 AppImage 失败: {e}"))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
                    }
                    std::fs::rename(&tmp, &current_path)
                        .map_err(|e| format!("替换 AppImage 失败: {e}"))?;
                    return Ok(InstallOutcome {
                        message: format!(
                            "已替换当前 AppImage（{}），请重启应用以使用新版本",
                            current_path.display()
                        ),
                        exit_app: false,
                        restart_required: true,
                    });
                }
            }
            let _ = open_dir(&dir);
            return Ok(InstallOutcome {
                message: format!(
                    "安装包已下载到 {}，已打开下载目录，请手动替换或运行 AppImage",
                    path.display()
                ),
                exit_app: false,
                restart_required: true,
            });
        }
        if lower.ends_with(".deb") || lower.ends_with(".rpm") {
            let _ = open_dir(&dir);
            return Ok(InstallOutcome {
                message: format!(
                    "安装包已下载到 {}，已打开下载目录，可使用系统包管理器安装",
                    path.display()
                ),
                exit_app: false,
                restart_required: true,
            });
        }
        let _ = open_dir(&dir);
        return Ok(InstallOutcome {
            message: format!("安装包已下载到 {}，已打开下载目录", path.display()),
            exit_app: false,
            restart_required: true,
        });
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (name, lower, dir, path);
        Err("当前平台不支持应用内安装更新".to_string())
    }
}

// ---------------------------------------------------------------------------
// Desktop integration: tray menu, global hotkeys, window helpers
// ---------------------------------------------------------------------------

#[cfg(desktop)]
const ROUTING_PRESET_BLACKLIST: &str = "# 黑名单模式：列出的目标走代理 / 阻止，其余直连（需要 GeoIP / GeoSite 规则集）
geosite:gfw,proxy
geosite:category-ads-all,block
geoip:private,direct";

#[cfg(desktop)]
#[derive(Clone, Copy, Debug)]
enum HotkeyAction {
    ToggleWindow,
    ToggleNode,
    ToggleRouting,
    ToggleSysProxy,
}

#[cfg(desktop)]
impl HotkeyAction {
    fn label(&self) -> &'static str {
        match self {
            HotkeyAction::ToggleWindow => "显示/隐藏主窗口",
            HotkeyAction::ToggleNode => "切换活动节点",
            HotkeyAction::ToggleRouting => "切换路由模式",
            HotkeyAction::ToggleSysProxy => "开关系统代理",
        }
    }
}

#[cfg(desktop)]
fn toggle_main_window(app: &tauri::AppHandle) {
    use tauri::Manager;
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or(false);
        let focused = window.is_focused().unwrap_or(false);
        if visible && focused {
            let _ = window.hide();
        } else {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    }
}

#[cfg(desktop)]
async fn cycle_active_node(app: &tauri::AppHandle) {
    use tauri::Manager;
    let state = app.state::<crate::AppState>();
    let next_id = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let candidates: Vec<String> = store
            .nodes
            .iter()
            .filter(|n| n.supported)
            .map(|n| n.id.clone())
            .collect();
        if candidates.is_empty() {
            return;
        }
        let current = store
            .selected_id
            .as_ref()
            .and_then(|id| candidates.iter().position(|c| c == id));
        let next = match current {
            Some(index) => candidates[(index + 1) % candidates.len()].clone(),
            None => candidates[0].clone(),
        };
        store.selected_id = Some(next.clone());
        next
    };
    state.save();
    let connected = {
        let guard = state.conn.lock().await;
        guard
            .as_ref()
            .map(|active| !active.task.is_finished())
            .unwrap_or(false)
    };
    if connected {
        if let Err(e) = crate::do_connect(&state, Some(next_id), None).await {
            tracing::warn!("热键切换节点失败: {e}");
            notify_state(&state, "切换节点失败", &e);
        }
    }
}

#[cfg(desktop)]
pub async fn set_routing_mode(state: &crate::AppState, mode: &str) {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let rules = store.settings.routing_rules.trim().to_string();
        let bypass = crate::DEFAULT_ROUTING_RULES.trim();
        store.settings.routing_mode = mode.to_string();
        if mode == "blacklist" && (rules.is_empty() || rules == bypass) {
            store.settings.routing_rules = ROUTING_PRESET_BLACKLIST.to_string();
        } else if mode == "bypass" && (rules.is_empty() || rules == ROUTING_PRESET_BLACKLIST.trim()) {
            store.settings.routing_rules = crate::DEFAULT_ROUTING_RULES.to_string();
        }
    }
    state.save();
    let connected = {
        let guard = state.conn.lock().await;
        guard
            .as_ref()
            .map(|active| !active.task.is_finished())
            .unwrap_or(false)
    };
    if connected {
        if let Err(e) = crate::do_connect(state, None, None).await {
            tracing::warn!("切换路由模式后重连失败: {e}");
        }
    }
    tracing::info!("路由模式已切换为 {mode}");
}

#[cfg(desktop)]
async fn cycle_routing_mode(app: &tauri::AppHandle) {
    use tauri::Manager;
    let state = app.state::<crate::AppState>();
    let next = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        match store.settings.routing_mode.as_str() {
            "bypass" => "blacklist",
            "blacklist" => "global",
            _ => "bypass",
        }
    };
    set_routing_mode(&state, next).await;
}

#[cfg(desktop)]
pub async fn set_sys_proxy_mode_setting(state: &crate::AppState, mode: &str) -> Result<(), String> {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.sys_proxy_mode = mode.to_string();
        store.settings.system_proxy = mode == "set";
    }
    state.save();
    let result = apply_sys_proxy_mode(state, mode).await;
    if let Err(e) = &result {
        tracing::warn!("应用系统代理模式失败: {e}");
    }
    result
}

#[cfg(desktop)]
async fn toggle_system_proxy(app: &tauri::AppHandle) {
    use tauri::Manager;
    let state = app.state::<crate::AppState>();
    let current = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.sys_proxy_mode.clone()
    };
    let next = if current == "set" || current == "pac" {
        "clear"
    } else {
        "set"
    };
    tracing::info!("托盘/热键切换系统代理: {current} -> {next}");
    let _ = set_sys_proxy_mode_setting(&state, next).await;
}

#[cfg(desktop)]
fn run_hotkey_action(app: &tauri::AppHandle, action: HotkeyAction) {
    match action {
        HotkeyAction::ToggleWindow => toggle_main_window(app),
        HotkeyAction::ToggleNode => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { cycle_active_node(&app).await });
        }
        HotkeyAction::ToggleRouting => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { cycle_routing_mode(&app).await });
        }
        HotkeyAction::ToggleSysProxy => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { toggle_system_proxy(&app).await });
        }
    }
}

#[cfg(desktop)]
pub fn apply_global_shortcuts(app: &tauri::AppHandle) {
    use tauri::Manager;
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
    let Some(state) = app.try_state::<crate::AppState>() else {
        return;
    };
    let entries = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        [
            (
                HotkeyAction::ToggleWindow,
                store.settings.hotkey_show_window.trim().to_string(),
            ),
            (
                HotkeyAction::ToggleNode,
                store.settings.hotkey_toggle_node.trim().to_string(),
            ),
            (
                HotkeyAction::ToggleRouting,
                store.settings.hotkey_toggle_routing.trim().to_string(),
            ),
            (
                HotkeyAction::ToggleSysProxy,
                store.settings.hotkey_toggle_sysproxy.trim().to_string(),
            ),
        ]
    };
    let gs = app.global_shortcut();
    if let Err(e) = gs.unregister_all() {
        tracing::warn!("清除旧全局热键失败: {e}");
    }
    for (action, accelerator) in entries {
        if accelerator.is_empty() {
            continue;
        }
        match gs.on_shortcut(accelerator.as_str(), move |app, _shortcut, event| {
            if event.state() == ShortcutState::Pressed {
                run_hotkey_action(app, action);
            }
        }) {
            Ok(()) => tracing::info!("已注册全局热键「{}」-> {}", accelerator, action.label()),
            Err(e) => {
                tracing::warn!("注册全局热键「{}」失败: {e}", accelerator);
                notify(app, "热键注册失败", &format!("热键「{accelerator}」注册失败：{e}"));
            }
        }
    }
}

#[cfg(desktop)]
fn tray_data(app: &tauri::AppHandle) -> (String, Vec<(String, String)>, Option<String>, String, String, Option<String>) {
    use tauri::Manager;
    let state = app.state::<crate::AppState>();
    let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    let nodes: Vec<(String, String)> = store
        .nodes
        .iter()
        .filter(|n| n.supported)
        .take(60)
        .map(|n| (n.id.clone(), n.name.clone()))
        .collect();
    let selected_id = store.selected_id.clone();
    let routing_mode = store.settings.routing_mode.clone();
    let sys_mode = store.settings.sys_proxy_mode.clone();
    drop(store);
    let connected_node = state
        .conn
        .try_lock()
        .ok()
        .and_then(|guard| {
            guard
                .as_ref()
                .filter(|active| !active.task.is_finished())
                .map(|active| active.node_name.clone())
        });
    let sig = format!(
        "{}|{}|{}|{}|{}|{}",
        selected_id.clone().unwrap_or_default(),
        routing_mode,
        sys_mode,
        connected_node.clone().unwrap_or_default(),
        nodes.len(),
        nodes
            .iter()
            .map(|(id, name)| format!("{id}:{name}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    (sig, nodes, selected_id, routing_mode, sys_mode, connected_node)
}

#[cfg(desktop)]
fn build_tray_menu(
    app: &tauri::AppHandle,
    nodes: &[(String, String)],
    selected_id: Option<&str>,
    routing_mode: &str,
    sys_mode: &str,
    connected_node: Option<&str>,
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};

    let show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let toggle_label = if connected_node.is_some() {
        "断开连接"
    } else {
        "连接"
    };
    let toggle = MenuItem::with_id(app, "toggle", toggle_label, true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;

    let mut node_items: Vec<CheckMenuItem<tauri::Wry>> = Vec::new();
    for (id, name) in nodes {
        let label = if name.chars().count() > 40 {
            format!("{}…", name.chars().take(40).collect::<String>())
        } else {
            name.clone()
        };
        node_items.push(CheckMenuItem::with_id(
            app,
            format!("node:{id}"),
            label,
            true,
            selected_id == Some(id.as_str()),
            None::<&str>,
        )?);
    }
    let node_menu = if node_items.is_empty() {
        let empty = MenuItem::with_id(app, "node:none", "（无可用节点）", false, None::<&str>)?;
        Submenu::with_items(app, "切换节点", false, &[&empty])?
    } else {
        let refs: Vec<&dyn IsMenuItem<tauri::Wry>> = node_items
            .iter()
            .map(|item| item as &dyn IsMenuItem<tauri::Wry>)
            .collect();
        Submenu::with_items(app, "切换节点", true, &refs)?
    };

    let route_modes = [
        ("bypass", "绕过大陆 (Whitelist)"),
        ("blacklist", "黑名单 (Blacklist)"),
        ("global", "全局 (Global)"),
    ];
    let route_items: Vec<CheckMenuItem<tauri::Wry>> = route_modes
        .iter()
        .map(|(mode, label)| {
            CheckMenuItem::with_id(
                app,
                format!("route:{mode}"),
                *label,
                true,
                routing_mode == *mode,
                None::<&str>,
            )
        })
        .collect::<tauri::Result<Vec<_>>>()?;
    let route_refs: Vec<&dyn IsMenuItem<tauri::Wry>> = route_items
        .iter()
        .map(|item| item as &dyn IsMenuItem<tauri::Wry>)
        .collect();
    let route_menu = Submenu::with_items(app, "路由模式", true, &route_refs)?;

    let sys_active = sys_mode == "set" || sys_mode == "pac";
    let sys_label = if sys_active {
        "系统代理：开（点击关闭）"
    } else {
        "系统代理：关（点击开启）"
    };
    let sys_item = CheckMenuItem::with_id(app, "sysproxy:toggle", sys_label, true, sys_active, None::<&str>)?;
    let admin = MenuItem::with_id(app, "restart_admin", "以管理员身份重启", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show,
            &toggle,
            &sep1,
            &node_menu,
            &route_menu,
            &sys_item,
            &admin,
            &sep2,
            &quit,
        ],
    )?;
    Ok(menu)
}

#[cfg(desktop)]
fn handle_tray_menu_event(app: &tauri::AppHandle, id: &str) {
    match id {
        "show" => crate::show_main_window(app),
        "toggle" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                use tauri::Manager;
                let state = app.state::<crate::AppState>();
                let connected = {
                    let guard = state.conn.lock().await;
                    guard
                        .as_ref()
                        .map(|active| !active.task.is_finished())
                        .unwrap_or(false)
                };
                let result = if connected {
                    crate::do_disconnect(&state).await
                } else {
                    crate::do_connect(&state, None, None).await
                };
                if let Err(e) = result {
                    tracing::error!("托盘操作失败: {e}");
                    notify_state(&state, "操作失败", &e);
                }
            });
        }
        "sysproxy:toggle" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { toggle_system_proxy(&app).await });
        }
        "restart_admin" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                use tauri::Manager;
                let state = app.state::<crate::AppState>();
                crate::stop_conn(&state).await;
                crate::clear_system_proxy(&state);
                if let Err(e) = spawn_elevated_restart(&app) {
                    tracing::error!("{e}");
                    notify(&app, "重启失败", &e);
                    return;
                }
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    handle.exit(0);
                });
            });
        }
        "quit" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                use tauri::Manager;
                if let Some(state) = app.try_state::<crate::AppState>() {
                    crate::stop_conn(&state).await;
                    crate::clear_system_proxy(&state);
                }
                app.exit(0);
            });
        }
        other => {
            if let Some(node_id) = other.strip_prefix("node:") {
                if node_id == "none" {
                    return;
                }
                let node_id = node_id.to_string();
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    use tauri::Manager;
                    let state = app.state::<crate::AppState>();
                    {
                        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                        if !store.nodes.iter().any(|n| &n.id == &node_id) {
                            return;
                        }
                        store.selected_id = Some(node_id.clone());
                    }
                    state.save();
                    let connected = {
                        let guard = state.conn.lock().await;
                        guard
                            .as_ref()
                            .map(|active| !active.task.is_finished())
                            .unwrap_or(false)
                    };
                    if connected {
                        if let Err(e) = crate::do_connect(&state, Some(node_id), None).await {
                            tracing::warn!("托盘切换节点失败: {e}");
                            notify_state(&state, "切换节点失败", &e);
                        }
                    }
                });
            } else if let Some(mode) = other.strip_prefix("route:") {
                let mode = mode.to_string();
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    use tauri::Manager;
                    let state = app.state::<crate::AppState>();
                    set_routing_mode(&state, &mode).await;
                });
            }
        }
    }
}

#[cfg(desktop)]
pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use tauri::Manager;

    let handle = app.handle();
    let (sig, nodes, selected_id, routing_mode, sys_mode, connected_node) = tray_data(handle);
    let menu = build_tray_menu(
        handle,
        &nodes,
        selected_id.as_deref(),
        &routing_mode,
        &sys_mode,
        connected_node.as_deref(),
    )?;
    if let Some(state) = handle.try_state::<crate::AppState>() {
        *state.platform.tray_sig.lock().unwrap_or_else(|e| e.into_inner()) = sig;
    }
    let mut builder = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("v2rayN Rust")
        .on_menu_event(|app, event| handle_tray_menu_event(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                crate::show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

#[cfg(desktop)]
pub fn refresh_tray_menu(app: &tauri::AppHandle) {
    use tauri::Manager;
    let Some(state) = app.try_state::<crate::AppState>() else {
        return;
    };
    let (sig, nodes, selected_id, routing_mode, sys_mode, connected_node) = tray_data(app);
    let changed = {
        let mut guard = state.platform.tray_sig.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == sig {
            false
        } else {
            *guard = sig;
            true
        }
    };
    if !changed {
        return;
    }
    let Ok(menu) = build_tray_menu(
        app,
        &nodes,
        selected_id.as_deref(),
        &routing_mode,
        &sys_mode,
        connected_node.as_deref(),
    ) else {
        return;
    };
    if let Some(tray) = app.tray_by_id("main-tray") {
        if let Err(e) = tray.set_menu(Some(menu)) {
            tracing::warn!("更新托盘菜单失败: {e}");
        }
        let tooltip = match connected_node.as_deref() {
            Some(name) => format!("v2rayN Rust - 已连接: {name}"),
            None => "v2rayN Rust".to_string(),
        };
        let _ = tray.set_tooltip(Some(tooltip));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_pac_with_local_bypass_and_ports() {
        let pac = build_pac(10808, Some(10809), false);
        assert!(pac.contains("function FindProxyForURL(url, host)"));
        assert!(pac.contains("PROXY 127.0.0.1:10809; SOCKS5 127.0.0.1:10808; SOCKS 127.0.0.1:10808; DIRECT"));
        assert!(pac.contains("host === \"localhost\""));
        assert!(pac.contains("return \"DIRECT\""));

        let auth_pac = build_pac(10808, Some(10809), true);
        assert!(!auth_pac.contains("PROXY 127.0.0.1:10809"));
        assert!(auth_pac.contains("SOCKS5 127.0.0.1:10808; SOCKS 127.0.0.1:10808; DIRECT"));

        let socks_only = build_pac(10808, None, false);
        assert!(socks_only.contains("SOCKS5 127.0.0.1:10808; SOCKS 127.0.0.1:10808; DIRECT"));
    }

    #[test]
    fn picks_platform_installer_asset() {
        let assets = vec![
            UpdateAsset { name: "v2rayN-Rust-0.16.0-linux-x64.AppImage".into(), url: "https://e/appimage".into(), size: 82_000_000 },
            UpdateAsset { name: "v2rayN-Rust-0.16.0-linux-x64.deb".into(), url: "https://e/deb".into(), size: 4_300_000 },
            UpdateAsset { name: "v2rayN-Rust-0.16.0-windows-x64-setup.exe".into(), url: "https://e/setup".into(), size: 3_100_000 },
            UpdateAsset { name: "v2rayN-Rust-0.16.0-windows-x64.msi".into(), url: "https://e/msi".into(), size: 4_200_000 },
            UpdateAsset { name: "v2rayN-Rust-0.16.0-macos.dmg".into(), url: "https://e/dmg".into(), size: 9_000_000 },
        ];
        assert_eq!(pick_asset_for("windows", &assets).unwrap().name, "v2rayN-Rust-0.16.0-windows-x64-setup.exe");
        assert_eq!(pick_asset_for("linux", &assets).unwrap().name, "v2rayN-Rust-0.16.0-linux-x64.AppImage");
        assert_eq!(pick_asset_for("macos", &assets).unwrap().name, "v2rayN-Rust-0.16.0-macos.dmg");
        assert!(pick_asset_for("android", &assets).is_none());

        let deb_only: Vec<UpdateAsset> = assets.iter().filter(|a| !a.name.ends_with(".AppImage")).cloned().collect();
        assert_eq!(pick_asset_for("linux", &deb_only).unwrap().name, "v2rayN-Rust-0.16.0-linux-x64.deb");
        let msi_only: Vec<UpdateAsset> = assets.iter().filter(|a| !a.name.ends_with("-setup.exe")).cloned().collect();
        assert_eq!(pick_asset_for("windows", &msi_only).unwrap().name, "v2rayN-Rust-0.16.0-windows-x64.msi");
    }

    #[test]
    fn windows_proxy_server_value_formats() {
        assert_eq!(
            sysproxy::windows_proxy_server("127.0.0.1:10808", Some("127.0.0.1:10809")),
            "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808"
        );
        assert_eq!(sysproxy::windows_proxy_server("127.0.0.1:10808", None), "socks=127.0.0.1:10808");
    }

    #[test]
    fn detects_linux_desktop_from_env_and_binaries() {
        let env_gnome = |k: &str| match k {
            "XDG_CURRENT_DESKTOP" => Some("ubuntu:GNOME".to_string()),
            _ => None,
        };
        assert_eq!(
            sysproxy::detect_linux_desktop_with(env_gnome, |b| b == "gsettings"),
            Some(sysproxy::LinuxDesktop::Gnome)
        );
        assert_eq!(sysproxy::detect_linux_desktop_with(env_gnome, |_| false), None);

        let env_kde = |k: &str| match k {
            "XDG_CURRENT_DESKTOP" => Some("KDE".to_string()),
            _ => None,
        };
        assert_eq!(
            sysproxy::detect_linux_desktop_with(env_kde, |b| b == "kwriteconfig6"),
            Some(sysproxy::LinuxDesktop::Kde)
        );
        // KDE session without kwriteconfig falls back to gsettings when available.
        assert_eq!(
            sysproxy::detect_linux_desktop_with(env_kde, |b| b == "gsettings"),
            Some(sysproxy::LinuxDesktop::Gnome)
        );

        let no_env = |_: &str| None;
        assert_eq!(sysproxy::detect_linux_desktop_with(no_env, |_| true), None);
        let other_de = |k: &str| match k {
            "XDG_CURRENT_DESKTOP" => Some("sway".to_string()),
            _ => None,
        };
        assert_eq!(sysproxy::detect_linux_desktop_with(other_de, |_| true), None);
    }

    #[test]
    fn builds_gnome_proxy_commands() {
        let cmds = sysproxy::gnome_manual_cmds("127.0.0.1:10808", Some("127.0.0.1:10809"));
        assert_eq!(cmds.len(), 8);
        assert_eq!(cmds[0], vec!["gsettings", "set", "org.gnome.system.proxy", "mode", "manual"]);
        assert_eq!(cmds[1], vec!["gsettings", "set", "org.gnome.system.proxy.http", "host", "127.0.0.1"]);
        assert_eq!(cmds[2], vec!["gsettings", "set", "org.gnome.system.proxy.http", "port", "10809"]);
        assert_eq!(cmds[5], vec!["gsettings", "set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"]);
        assert_eq!(cmds[6], vec!["gsettings", "set", "org.gnome.system.proxy.socks", "port", "10808"]);

        let socks_only = sysproxy::gnome_manual_cmds("127.0.0.1:10808", None);
        assert_eq!(socks_only[2], vec!["gsettings", "set", "org.gnome.system.proxy.http", "port", "10808"]);

        let pac = sysproxy::gnome_pac_cmds("http://127.0.0.1:10811/pac");
        assert_eq!(pac[0], vec!["gsettings", "set", "org.gnome.system.proxy", "mode", "auto"]);
        assert_eq!(pac[1], vec!["gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", "http://127.0.0.1:10811/pac"]);

        let off = sysproxy::gnome_disable_cmds();
        assert_eq!(off[0], vec!["gsettings", "set", "org.gnome.system.proxy", "mode", "none"]);
        assert_eq!(off[1], vec!["gsettings", "set", "org.gnome.system.proxy", "autoconfig-url", ""]);
    }

    #[test]
    fn builds_kde_proxy_commands() {
        let cmds = sysproxy::kde_manual_cmds("kwriteconfig6", "127.0.0.1:10808", Some("127.0.0.1:10809"));
        assert_eq!(cmds[0], vec!["kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"]);
        assert_eq!(cmds[1][cmds[1].len() - 1], "http://127.0.0.1:10809");
        assert_eq!(cmds[3][cmds[3].len() - 1], "socks://127.0.0.1:10808");
        let pac = sysproxy::kde_pac_cmds("kwriteconfig5", "http://127.0.0.1:10811/pac");
        assert_eq!(pac[0][pac[0].len() - 1], "2");
        assert_eq!(pac[1][pac[1].len() - 2], "Proxy Config Script");
        assert_eq!(pac[1][pac[1].len() - 1], "http://127.0.0.1:10811/pac");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runs_commands_against_recording_stub() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("v2rayn-g-stub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("args.log");
        let script = dir.join("fake-gsettings");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho \"$@\" >> \"{}\"\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cmds = sysproxy::gnome_manual_cmds("127.0.0.1:10808", Some("127.0.0.1:10809"));
        for cmd in &mut cmds {
            cmd[0] = script.to_string_lossy().to_string();
        }
        run_commands(&cmds).unwrap();
        let recorded = std::fs::read_to_string(&log).unwrap();
        assert!(recorded.contains("set org.gnome.system.proxy mode manual"));
        assert!(recorded.contains("set org.gnome.system.proxy.socks port 10808"));
        assert!(recorded.lines().count() == 8);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn autostart_desktop_file_written_and_removed() {
        let dir = std::env::temp_dir().join(format!("v2rayn-g-autostart-{}", std::process::id()));
        let path = dir.join("autostart").join("v2rayn-rs.desktop");
        let _ = std::fs::remove_dir_all(&dir);
        autostart::enable_at(&path, "/opt/v2rayN-Rust/v2rayN").unwrap();
        assert!(path.exists());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("[Desktop Entry]"));
        assert!(content.contains("Exec=\"/opt/v2rayN-Rust/v2rayN\" --silent"));
        assert!(content.contains("X-GNOME-Autostart-enabled=true"));
        autostart::disable_at(&path).unwrap();
        assert!(!path.exists());
        autostart::disable_at(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autostart_entry_quotes_paths_with_spaces() {
        let entry = autostart::desktop_entry("/home/user/My Apps/v2rayN");
        assert!(entry.contains("Exec=\"/home/user/My Apps/v2rayN\" --silent"));
        let quoted = autostart::desktop_entry("/opt/we\"ird/app");
        assert!(quoted.contains("Exec=\"/opt/we\\\"ird/app\" --silent"));
    }

    #[tokio::test]
    async fn pac_server_serves_pac_and_404() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let pac = build_pac(10808, Some(10809), false);
        let server = pac::PacServer::start(0, pac.clone()).await.unwrap();
        let url = server.url();
        assert!(url.starts_with("http://127.0.0.1:"));
        let port = server.port;

        let fetch = |path: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() > 200 {
                            // keep reading briefly until close
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&buf).to_string()
        };
        let ok = fetch("/pac").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("Content-Type: application/x-ns-proxy-autoconfig"));
        assert!(ok.contains("SOCKS5 127.0.0.1:10808"));
        assert!(ok.ends_with(&pac));

        let missing = fetch("/other").await;
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");

        drop(server);
    }

    #[test]
    fn downloads_file_with_progress_and_checks_length() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let body = payload.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        });
        let dir = std::env::temp_dir().join(format!("v2rayn-g-dl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = dir.join("update.bin");
        let mut calls = 0usize;
        let mut last = (0u64, 0u64);
        let bytes = download_file_with_progress(
            &format!("http://{addr}/file"),
            &dest,
            |downloaded, total| {
                calls += 1;
                last = (downloaded, total);
            },
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(bytes as usize, payload.len());
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        assert!(calls >= 1);
        assert_eq!(last, (payload.len() as u64, payload.len() as u64));
        assert!(!dest.with_extension("part").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
