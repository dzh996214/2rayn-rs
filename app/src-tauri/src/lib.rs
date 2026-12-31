use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tauri::{Manager, State};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use url::Url;
use v2rayn_core::{parse_share_link, ProxyOutbound, Socks5Server};

const MAX_LOGS: usize = 400;
const DEFAULT_LISTEN_PORT: u16 = 1080;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub link: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub sni: Option<String>,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub early_data: Option<usize>,
    pub supported: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub listen_port: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_LISTEN_PORT,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub selected_id: Option<String>,
    #[serde(default)]
    pub settings: Settings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub nodes: Vec<Node>,
    pub selected_id: Option<String>,
    pub settings: Settings,
    pub connected: bool,
    pub listen_addr: Option<String>,
    pub connected_node: Option<String>,
    pub logs: Vec<LogEntry>,
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportResult {
    pub added: usize,
    pub duplicates: usize,
    pub unsupported: usize,
    pub message: String,
}

#[derive(Default)]
struct LogBuffer {
    entries: Mutex<VecDeque<LogEntry>>,
}

impl LogBuffer {
    fn push(&self, level: &str, message: impl Into<String>) {
        let message = message.into();
        if message.trim().is_empty() {
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while guard.len() >= MAX_LOGS {
            guard.pop_front();
        }
        guard.push_back(LogEntry {
            ts: now_ms(),
            level: level.to_string(),
            message,
        });
    }

    fn snapshot(&self) -> Vec<LogEntry> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    }

    fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

struct LogMakeWriter(Arc<LogBuffer>);

struct LogLineWriter {
    buf: Arc<LogBuffer>,
    pending: String,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogMakeWriter {
    type Writer = LogLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogLineWriter {
            buf: self.0.clone(),
            pending: String::new(),
        }
    }
}

impl Write for LogLineWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.pending.push_str(&String::from_utf8_lossy(data));
        while let Some(idx) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=idx).collect();
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (level, msg) = match line.split_once(' ') {
                Some((head, rest)) if head.chars().all(|c| c.is_ascii_alphabetic()) => {
                    let level = match head {
                        "ERROR" => "error",
                        "WARN" => "warn",
                        "DEBUG" | "TRACE" => "debug",
                        _ => "info",
                    };
                    (level, rest.trim_start())
                }
                _ => ("info", line),
            };
            self.buf.push(level, msg);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ActiveConn {
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    addr: String,
    node_id: String,
    node_name: String,
}

pub struct AppState {
    data_dir: PathBuf,
    store: Mutex<Store>,
    logs: Arc<LogBuffer>,
    conn: AsyncMutex<Option<ActiveConn>>,
}

impl AppState {
    fn new(data_dir: PathBuf, logs: Arc<LogBuffer>) -> Self {
        let store = load_store(&data_dir);
        Self {
            data_dir,
            store: Mutex::new(store),
            logs,
            conn: AsyncMutex::new(None),
        }
    }

    fn save(&self) {
        let store = {
            let guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        if let Err(e) = fs::create_dir_all(&self.data_dir) {
            tracing::warn!("无法创建数据目录 {}: {e}", self.data_dir.display());
            return;
        }
        match serde_json::to_string_pretty(&store) {
            Ok(json) => {
                if let Err(e) = fs::write(self.data_dir.join("store.json"), json) {
                    tracing::warn!("保存配置失败: {e}");
                }
            }
            Err(e) => tracing::warn!("序列化配置失败: {e}"),
        }
    }
}

fn load_store(data_dir: &PathBuf) -> Store {
    let path = data_dir.join("store.json");
    match fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Store>(&text) {
            Ok(mut store) => {
                if store.settings.listen_port == 0 {
                    store.settings.listen_port = DEFAULT_LISTEN_PORT;
                }
                store
            }
            Err(e) => {
                eprintln!("v2rayN Rust: failed to parse {}: {e}", path.display());
                Store::default()
            }
        },
        Err(_) => Store::default(),
    }
}

fn hash_id(link: &str) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    link.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn percent_decode(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().into_owned()
}

fn try_b64(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() < 4 {
        return None;
    }
    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(cleaned.as_bytes()) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn collect_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | '"' | '\'' | '<' | '>' | ';')
    }) {
        let tok = raw
            .trim()
            .trim_end_matches(|c| matches!(c, ')' | ']' | '}' | '.'));
        if let Some(idx) = tok.find("://") {
            let scheme = &tok[..idx];
            let valid_scheme = !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.');
            if valid_scheme
                && !scheme.eq_ignore_ascii_case("http")
                && !scheme.eq_ignore_ascii_case("https")
            {
                out.push(tok.to_string());
            }
        }
    }
    out
}

fn extract_links(text: &str) -> Vec<String> {
    let mut links = collect_links(text);
    if links.is_empty() {
        if let Some(decoded) = try_b64(text) {
            links = collect_links(&decoded);
        }
    }
    let mut seen = HashSet::new();
    links.retain(|l| seen.insert(l.clone()));
    links
}

fn guess_endpoint(link: &str) -> (String, u16) {
    match Url::parse(link) {
        Ok(url) => {
            let host = url
                .host_str()
                .unwrap_or("")
                .trim_matches(|c| c == '[' || c == ']')
                .to_string();
            let port = url.port().unwrap_or(443);
            (host, port)
        }
        Err(_) => (String::new(), 443),
    }
}

fn parse_vmess(link: &str) -> Option<(String, String, u16, bool)> {
    let (_, rest) = link.split_once("://")?;
    let body = rest.split('#').next().unwrap_or(rest);
    let decoded = try_b64(body)?;
    let value: serde_json::Value = serde_json::from_str(&decoded).ok()?;
    let name = value
        .get("ps")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let add = value
        .get("add")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let port = value
        .get("port")
        .map(|p| {
            p.as_u64()
                .map(|n| n as u16)
                .or_else(|| p.as_str().and_then(|s| s.parse::<u16>().ok()))
                .unwrap_or(443)
        })
        .unwrap_or(443);
    let tls = value
        .get("tls")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("tls"))
        .unwrap_or(false);
    Some((name, add, port, tls))
}

fn link_has_tls(link: &str) -> bool {
    link.contains("security=tls") || link.contains("tls=1") || link.contains("tls=true")
}

fn unsupported_node(
    id: String,
    name: &str,
    link: &str,
    protocol: &str,
    server: String,
    port: u16,
    tls: bool,
    error: String,
    source: Option<String>,
) -> Node {
    let display = if !name.trim().is_empty() {
        name.trim().to_string()
    } else if !server.is_empty() {
        format!("{server}:{port}")
    } else {
        format!("未命名 {} 节点", protocol.to_uppercase())
    };
    Node {
        id,
        name: display,
        link: link.to_string(),
        protocol: protocol.to_string(),
        server,
        port,
        tls,
        sni: None,
        ws_path: "/".to_string(),
        ws_host: None,
        early_data: None,
        supported: false,
        error: Some(error),
        source,
    }
}

fn node_from_link(link: &str, source: Option<String>) -> Node {
    let link = link.trim();
    let (scheme_raw, _) = link.split_once("://").unwrap_or(("", link));
    let scheme = scheme_raw.to_ascii_lowercase();
    let fragment = link
        .split_once('#')
        .map(|(_, f)| percent_decode(f))
        .unwrap_or_default();
    let id = hash_id(link);
    match scheme.as_str() {
        "vless" | "trojan" => match parse_share_link(link) {
            Ok(cfg) => {
                let (ws_path, _) = cfg.ws_request_path();
                let name = if fragment.trim().is_empty() {
                    format!("{}:{}", cfg.server, cfg.port)
                } else {
                    fragment.trim().to_string()
                };
                Node {
                    id,
                    name,
                    link: link.to_string(),
                    protocol: scheme,
                    server: cfg.server,
                    port: cfg.port,
                    tls: cfg.tls,
                    sni: cfg.sni,
                    ws_path,
                    ws_host: cfg.ws_host,
                    early_data: cfg.early_data,
                    supported: true,
                    error: None,
                    source,
                }
            }
            Err(e) => {
                let (server, port) = guess_endpoint(link);
                let tls = link_has_tls(link);
                unsupported_node(
                    id,
                    &fragment,
                    link,
                    &scheme,
                    server,
                    port,
                    tls,
                    format!("链接解析失败: {e}"),
                    source,
                )
            }
        },
        "ss" => {
            let (server, port) = guess_endpoint(link);
            unsupported_node(
                id,
                &fragment,
                link,
                "ss",
                server,
                port,
                false,
                "当前核心暂不支持 Shadowsocks (ss://)".to_string(),
                source,
            )
        }
        "vmess" => {
            let parsed = parse_vmess(link);
            let (vmess_name, server, port, tls) = match parsed {
                Some((n, add, p, t)) => (n, add, p, t),
                None => {
                    let (s, p) = guess_endpoint(link);
                    (String::new(), s, p, false)
                }
            };
            let name = if !fragment.trim().is_empty() {
                fragment
            } else {
                vmess_name
            };
            unsupported_node(
                id,
                &name,
                link,
                "vmess",
                server,
                port,
                tls,
                "当前核心暂不支持 VMess (vmess://)".to_string(),
                source,
            )
        }
        other => {
            let (server, port) = guess_endpoint(link);
            let tls = link_has_tls(link);
            unsupported_node(
                id,
                &fragment,
                link,
                other,
                server,
                port,
                tls,
                format!("暂不支持的协议: {other}://"),
                source,
            )
        }
    }
}

fn apply_import(state: &AppState, links: Vec<String>, source: Option<String>) -> ImportResult {
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    let mut existing: HashSet<String> = store.nodes.iter().map(|n| n.link.clone()).collect();
    let mut added = 0usize;
    let mut duplicates = 0usize;
    let mut unsupported = 0usize;
    let mut kinds: HashMap<String, usize> = HashMap::new();
    for link in links {
        if !existing.insert(link.clone()) {
            duplicates += 1;
            continue;
        }
        let node = node_from_link(&link, source.clone());
        if !node.supported {
            unsupported += 1;
            *kinds.entry(node.protocol.clone()).or_insert(0) += 1;
        }
        store.nodes.push(node);
        added += 1;
    }
    let selected_valid = store
        .selected_id
        .as_ref()
        .map(|id| store.nodes.iter().any(|n| &n.id == id && n.supported))
        .unwrap_or(false);
    if !selected_valid {
        store.selected_id = store
            .nodes
            .iter()
            .find(|n| n.supported)
            .map(|n| n.id.clone());
    }
    drop(store);
    state.save();
    let mut message = if added == 0 && duplicates == 0 {
        "未找到可导入的节点链接".to_string()
    } else {
        format!("新增 {added} 个节点")
    };
    if duplicates > 0 {
        message.push_str(&format!("，跳过 {duplicates} 个重复"));
    }
    if unsupported > 0 {
        let mut detail: Vec<String> = kinds
            .iter()
            .map(|(k, v)| format!("{}×{}", k.to_uppercase(), v))
            .collect();
        detail.sort();
        message.push_str(&format!(
            "；其中 {unsupported} 个协议暂不支持（{}），无法连接",
            detail.join("、")
        ));
    }
    ImportResult {
        added,
        duplicates,
        unsupported,
        message,
    }
}

fn fetch_subscription(url: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(25))
        .user_agent("v2rayN-Rust/0.1")
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("订阅请求失败: {e}"))?;
    let mut body = String::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut body)
        .map_err(|e| format!("读取订阅响应失败: {e}"))?;
    Ok(body)
}

async fn build_snapshot(state: &AppState) -> Snapshot {
    let (nodes, selected_id, settings) = {
        let guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (guard.nodes.clone(), guard.selected_id.clone(), guard.settings.clone())
    };
    let conn_guard = state.conn.lock().await;
    let (connected, listen_addr, connected_node) = match conn_guard.as_ref() {
        Some(active) if !active.task.is_finished() => (
            true,
            Some(active.addr.clone()),
            Some(active.node_name.clone()),
        ),
        _ => (false, None, None),
    };
    drop(conn_guard);
    Snapshot {
        nodes,
        selected_id,
        settings,
        connected,
        listen_addr,
        connected_node,
        logs: state.logs.snapshot(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

async fn stop_conn(state: &AppState) {
    let mut guard = state.conn.lock().await;
    if let Some(mut active) = guard.take() {
        if let Some(tx) = active.shutdown.take() {
            let _ = tx.send(());
        }
        if tokio::time::timeout(Duration::from_secs(2), &mut active.task)
            .await
            .is_err()
        {
            active.task.abort();
        }
    }
}

#[tauri::command]
async fn get_snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
fn import_links(
    state: State<'_, AppState>,
    text: String,
    source: Option<String>,
) -> Result<ImportResult, String> {
    let links = extract_links(&text);
    let result = apply_import(&state, links, source);
    if result.added > 0 {
        tracing::info!("{}", result.message);
    } else {
        tracing::warn!("{}", result.message);
    }
    Ok(result)
}

#[tauri::command]
async fn import_subscription(
    state: State<'_, AppState>,
    url: String,
) -> Result<ImportResult, String> {
    let url = url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("订阅地址需以 http:// 或 https:// 开头".to_string());
    }
    tracing::info!("正在获取订阅: {url}");
    let fetch_url = url.clone();
    let body = tokio::task::spawn_blocking(move || fetch_subscription(&fetch_url))
        .await
        .map_err(|e| format!("订阅任务失败: {e}"))??;
    let links = extract_links(&body);
    if links.is_empty() {
        let message = "订阅内容中没有找到节点链接".to_string();
        tracing::warn!("{message}");
        return Err(message);
    }
    let result = apply_import(&state, links, Some(url));
    tracing::info!("{}", result.message);
    Ok(result)
}

#[tauri::command]
async fn remove_node(state: State<'_, AppState>, id: String) -> Result<Snapshot, String> {
    let is_active = {
        let guard = state.conn.lock().await;
        guard
            .as_ref()
            .map(|active| active.node_id == id && !active.task.is_finished())
            .unwrap_or(false)
    };
    if is_active {
        stop_conn(&state).await;
        tracing::info!("已断开连接（节点被删除）");
    }
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.nodes.retain(|n| n.id != id);
        if store.selected_id.as_deref() == Some(id.as_str()) {
            store.selected_id = store
                .nodes
                .iter()
                .find(|n| n.supported)
                .map(|n| n.id.clone());
        }
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn select_node(state: State<'_, AppState>, id: Option<String>) -> Result<Snapshot, String> {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        match id {
            Some(id) => {
                if !store.nodes.iter().any(|n| n.id == id) {
                    return Err("节点不存在".to_string());
                }
                store.selected_id = Some(id);
            }
            None => store.selected_id = None,
        }
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn connect(
    state: State<'_, AppState>,
    id: Option<String>,
    port: Option<u16>,
) -> Result<Snapshot, String> {
    stop_conn(&state).await;
    let (node, listen_port) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let target_id = id.or_else(|| store.selected_id.clone());
        let node = target_id
            .as_ref()
            .and_then(|target| store.nodes.iter().find(|n| &n.id == target).cloned())
            .ok_or_else(|| "请先导入并选择一个节点".to_string())?;
        let listen_port = port.unwrap_or(store.settings.listen_port);
        (node, listen_port)
    };
    if !node.supported {
        let message = node
            .error
            .clone()
            .unwrap_or_else(|| "该节点协议暂不支持".to_string());
        tracing::error!("连接失败: {message}");
        return Err(message);
    }
    let config = parse_share_link(&node.link).map_err(|e| {
        let message = format!("节点配置无效: {e}");
        tracing::error!("{message}");
        message
    })?;
    let outbound = Arc::new(ProxyOutbound::new(config).map_err(|e| {
        let message = format!("构建出站失败: {e}");
        tracing::error!("{message}");
        message
    })?);
    let server = Socks5Server::bind(("127.0.0.1", listen_port), None, outbound)
        .await
        .map_err(|e| {
            let message = format!("启动 SOCKS5 入站失败（127.0.0.1:{listen_port}）: {e}");
            tracing::error!("{message}");
            message
        })?;
    let addr = server.local_addr().map_err(|e| e.to_string())?;
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let result = server
            .run_with_shutdown(async move {
                let _ = rx.await;
            })
            .await;
        match result {
            Ok(()) => tracing::info!("SOCKS5 入站已停止"),
            Err(e) => tracing::error!("SOCKS5 入站异常退出: {e}"),
        }
    });
    let addr_text = format!("socks5://{addr}");
    tracing::info!(
        "已连接节点「{}」({} {}:{}, TLS={}), 本地 SOCKS5 入站监听 {}",
        node.name,
        node.protocol.to_uppercase(),
        node.server,
        node.port,
        node.tls,
        addr_text
    );
    *state.conn.lock().await = Some(ActiveConn {
        shutdown: Some(tx),
        task,
        addr: addr_text,
        node_id: node.id.clone(),
        node_name: node.name.clone(),
    });
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn disconnect(state: State<'_, AppState>) -> Result<Snapshot, String> {
    stop_conn(&state).await;
    tracing::info!("已断开连接");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn update_settings(
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<Snapshot, String> {
    if settings.listen_port == 0 {
        return Err("端口需为 1-65535 之间的整数".to_string());
    }
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.listen_port = settings.listen_port;
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.logs.clear();
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let logs = Arc::new(LogBuffer::default());
            let _ = tracing_subscriber::fmt()
                .with_writer(LogMakeWriter(logs.clone()))
                .with_ansi(false)
                .with_target(false)
                .without_time()
                .with_max_level(tracing::Level::INFO)
                .try_init();
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let state = AppState::new(data_dir, logs);
            tracing::info!("v2rayN Rust {} 已启动", env!("CARGO_PKG_VERSION"));
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            import_links,
            import_subscription,
            remove_node,
            select_node,
            connect,
            disconnect,
            update_settings,
            clear_logs
        ])
        .run(tauri::generate_context!())
        .expect("error while running v2rayN Rust application");
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws%3Fed%3D2048#Tokyo-01";
    const TROJAN: &str = "trojan://secret-pass@trojan.example.com:443?security=tls&type=ws&path=%2Ftr#Trojan-01";
    const SS: &str = "ss://YWVzLTEyOC1nY206cGFzcw==@ss.example.com:443#SS-01";

    #[test]
    fn extracts_plain_and_base64_links() {
        let plain = format!("{VLESS}\n{TROJAN}\n");
        let links = extract_links(&plain);
        assert_eq!(links.len(), 2);
        assert!(links[0].starts_with("vless://"));
        assert!(links[1].starts_with("trojan://"));

        let encoded = STANDARD.encode(plain.as_bytes());
        let decoded = extract_links(&encoded);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], VLESS);
    }

    #[test]
    fn parses_vless_and_trojan_nodes() {
        let vless = node_from_link(VLESS, None);
        assert!(vless.supported, "vless error: {:?}", vless.error);
        assert_eq!(vless.protocol, "vless");
        assert_eq!(vless.name, "Tokyo-01");
        assert_eq!(vless.server, "example.com");
        assert_eq!(vless.port, 443);
        assert!(vless.tls);
        assert_eq!(vless.ws_host.as_deref(), Some("example.com"));
        assert!(vless.ws_path.starts_with("/ws"), "ws_path={}", vless.ws_path);
        assert!(vless.ws_path.contains("ed=2048"), "ws_path={}", vless.ws_path);

        let trojan = node_from_link(TROJAN, None);
        assert!(trojan.supported, "trojan error: {:?}", trojan.error);
        assert_eq!(trojan.protocol, "trojan");
        assert_eq!(trojan.name, "Trojan-01");
        assert_eq!(trojan.server, "trojan.example.com");
    }

    #[test]
    fn marks_unsupported_protocols() {
        let ss = node_from_link(SS, None);
        assert!(!ss.supported);
        assert_eq!(ss.protocol, "ss");
        assert_eq!(ss.name, "SS-01");
        assert!(ss.error.is_some());

        let vmess_json = r#"{"v":"2","ps":"VMess-01","add":"vm.example.com","port":"8443","id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls"}"#;
        let vmess_link = format!("vmess://{}", STANDARD.encode(vmess_json.as_bytes()));
        let vmess = node_from_link(&vmess_link, None);
        assert!(!vmess.supported);
        assert_eq!(vmess.protocol, "vmess");
        assert_eq!(vmess.name, "VMess-01");
        assert_eq!(vmess.server, "vm.example.com");
        assert_eq!(vmess.port, 8443);
        assert!(vmess.tls);
    }

    #[test]
    fn imports_dedups_and_selects_first_supported() {
        let dir = std::env::temp_dir().join(format!("v2rayn-app-test-{}", now_ms()));
        let state = AppState::new(dir.clone(), Arc::new(LogBuffer::default()));
        let links = extract_links(&format!("{SS}\n{VLESS}\n{TROJAN}\n{VLESS}"));
        assert_eq!(links.len(), 3);
        let result = apply_import(&state, links.clone(), Some("unit".into()));
        assert_eq!(result.added, 3);
        assert_eq!(result.unsupported, 1);
        let result2 = apply_import(&state, links, Some("unit".into()));
        assert_eq!(result2.added, 0);
        assert_eq!(result2.duplicates, 3);
        let store = state.store.lock().unwrap();
        assert_eq!(store.nodes.len(), 3);
        let selected = store.selected_id.clone().expect("selection");
        let node = store.nodes.iter().find(|n| n.id == selected).unwrap();
        assert!(node.supported);
        assert_eq!(node.name, "Tokyo-01");
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}

