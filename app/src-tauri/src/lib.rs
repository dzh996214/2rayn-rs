use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tauri::{Manager, State};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore, Mutex as AsyncMutex};
use url::Url;
use v2rayn_core::dns::{
    parse_dns_hosts, parse_dns_rules, parse_dns_servers, DnsConfig, DnsResolver, DnsServer,
    DnsServerKind, DohResolver,
};
use v2rayn_core::geodata::{GeoIpDatabase, GeoSiteDatabase};
use v2rayn_core::ruleset::RulesetCache;
use v2rayn_core::outbound::proxy_ip::ChainProxy;
use v2rayn_core::outbound::{
    parse_preferred_ip_list, HttpConnectOutbound, Outbound, PreferredIpEntry, ProxyIpOutbound,
    RawTrojanOutbound, Socks5Outbound, TrojanFallbackOutbound,
};
use v2rayn_core::proxy::{ProtocolConfig, ProxyConfig, TransportKind};
use v2rayn_core::transport::{
    build_client_tls_config, tls_over_transport, transport_into_stream, AsyncStream,
};
use v2rayn_core::{
    format_share_link, parse_share_link, parse_subscription_lenient, Error as CoreError,
    ProxyOutbound, Socks5Auth, SubscriptionFormat, TargetAddr,
};

pub mod backup;
pub mod connections;
pub mod geo;
pub mod http_inbound;
pub mod inner_share;
pub mod platform;
pub mod probe;
pub mod routing;
pub mod traffic;
pub mod tun;
use connections::{ConnectionRegistry, ConnectionView};
use geo::DbMeta;
use traffic::{CountingOutbound, DayTrafficView, NodeTrafficView, TrafficStats, TrafficView};
use routing::{
    export_routing_rules, geo_codes, import_routing_rules, parse_rules, rule_views,
    rules_to_specs, specs_to_rules, uses_geo_rules, DomainStrategy, GeoRules, RouteAction,
    RouteRuleView, RoutingOutbound, RuleSpec,
};

#[cfg(target_os = "windows")]
#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MAX_LOGS: usize = 400;
pub(crate) const DEFAULT_LISTEN_PORT: u16 = 10808;
const MAX_LATENCY_CONCURRENCY: usize = 6;
const MAX_SPEED_NODE_CONCURRENCY: usize = 2;
const SPEED_TEST_MAX_DURATION_SECS: u64 = 10;
const SPEED_TEST_MAX_BYTES_PER_CONN: u64 = 64 * 1024 * 1024;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else {
        "unknown"
    }
}

fn is_desktop() -> bool {
    cfg!(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux"
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub link: String,
    pub protocol: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub ech: Option<String>,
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
    #[serde(default)]
    pub preferred_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    #[serde(default)]
    pub remarks: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_update_interval: u32,
    #[serde(default)]
    pub alias_filter: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub pre_resolve: bool,
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub sub_type: String,
    #[serde(default)]
    pub last_update: u64,
}

fn default_true() -> bool {
    true
}

pub(crate) fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

fn default_transport() -> String {
    "ws".to_string()
}

pub(crate) fn default_test_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

pub(crate) fn default_test_timeout() -> u64 {
    5
}

pub(crate) fn default_speed_test_url() -> String {
    "https://speed.cloudflare.com/__down?bytes=10000000".to_string()
}

pub(crate) fn default_speed_test_concurrency() -> u32 {
    4
}

pub(crate) fn default_udp_test_target() -> String {
    "dns:8.8.8.8".to_string()
}

fn default_http_port() -> u16 {
    10809
}

fn default_system_proxy() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default)]
    pub socks_username: String,
    #[serde(default)]
    pub socks_password: String,
    #[serde(default = "default_test_url")]
    pub test_url: String,
    #[serde(default = "default_test_timeout")]
    pub test_timeout_secs: u64,
    #[serde(default = "default_system_proxy")]
    pub system_proxy: bool,
    #[serde(default)]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub chain_proxy: String,
    #[serde(default)]
    pub trojan_fallback: String,
    #[serde(default)]
    pub proxy_ips: String,
    #[serde(default)]
    pub doh_servers: String,
    #[serde(default)]
    pub use_doh: bool,
    #[serde(default = "default_true")]
    pub dns_enabled: bool,
    #[serde(default)]
    pub dns_servers: String,
    #[serde(default)]
    pub dns_rules: String,
    #[serde(default)]
    pub dns_hosts: String,
    #[serde(default = "default_true")]
    pub dns_cache_enabled: bool,
    #[serde(default = "default_dns_cache_min_ttl")]
    pub dns_cache_min_ttl: u64,
    #[serde(default = "default_dns_cache_max_ttl")]
    pub dns_cache_max_ttl: u64,
    #[serde(default = "default_dns_cache_size")]
    pub dns_cache_size: usize,
    #[serde(default = "default_dns_domain_strategy")]
    pub dns_domain_strategy: String,
    #[serde(default)]
    pub preferred_ips: String,
    #[serde(default = "default_routing_enabled")]
    pub routing_enabled: bool,
    #[serde(default = "default_routing_rules")]
    pub routing_rules: String,
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String,
    #[serde(default = "default_ruleset_auto_update_hours")]
    pub ruleset_auto_update_hours: u64,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default)]
    pub sys_proxy_mode: String,
    #[serde(default = "default_true")]
    pub double_click_activate: bool,
    #[serde(default = "default_main_layout")]
    pub main_layout: String,
    #[serde(default)]
    pub log_to_file: bool,
    #[serde(default)]
    pub geoip_urls: String,
    #[serde(default)]
    pub geosite_urls: String,
    #[serde(default = "default_policy_mode")]
    pub policy_mode: String,
    #[serde(default)]
    pub policy_group: String,
    #[serde(default = "default_speed_test_url")]
    pub speed_test_url: String,
    #[serde(default = "default_speed_test_concurrency")]
    pub speed_test_concurrency: u32,
    #[serde(default = "default_udp_test_target")]
    pub udp_test_target: String,
    #[serde(default = "default_hotkey_show_window")]
    pub hotkey_show_window: String,
    #[serde(default)]
    pub hotkey_toggle_node: String,
    #[serde(default)]
    pub hotkey_toggle_routing: String,
    #[serde(default)]
    pub hotkey_toggle_sysproxy: String,
    #[serde(default)]
    pub silent_start: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
}

fn default_hotkey_show_window() -> String {
    "CommandOrControl+Shift+V".to_string()
}

fn default_main_layout() -> String {
    "vertical".to_string()
}

fn default_policy_mode() -> String {
    "off".to_string()
}

const DEFAULT_ROUTING_RULES: &str = "# 局域网与回环直连\nip:127.0.0.0/8,direct\nip:10.0.0.0/8,direct\nip:172.16.0.0/12,direct\nip:192.168.0.0/16,direct\nip:169.254.0.0/16,direct\n# GeoIP / GeoSite 规则集（绕过大陆：私有地址与国内 IP / 域名直连；需「更新规则集」，未下载时退回下方静态列表）\ngeoip:private,direct\ngeoip:cn,direct\ngeosite:private,direct\ngeosite:cn,direct\n# 国内常见域名直连（静态回退）\ndomain:cn,direct\ndomain:baidu.com,direct\ndomain:qq.com,direct\ndomain:weixin.qq.com,direct\ndomain:tencent.com,direct\ndomain:taobao.com,direct\ndomain:tmall.com,direct\ndomain:alipay.com,direct\ndomain:alicdn.com,direct\ndomain:aliyun.com,direct\ndomain:aliyuncs.com,direct\ndomain:jd.com,direct\ndomain:163.com,direct\ndomain:126.com,direct\ndomain:bilibili.com,direct\ndomain:hdslb.com,direct\ndomain:zhihu.com,direct\ndomain:weibo.com,direct\ndomain:sina.com.cn,direct\ndomain:sohu.com,direct\ndomain:douyin.com,direct\ndomain:bytedance.com,direct\ndomain:toutiao.com,direct\ndomain:iqiyi.com,direct\ndomain:youku.com,direct\ndomain:meituan.com,direct\ndomain:xiaomi.com,direct\ndomain:huawei.com,direct\ndomain:12306.cn,direct\ndomain:gov.cn,direct\ndomain:edu.cn,direct";

fn default_routing_enabled() -> bool {
    true
}

fn default_dns_cache_min_ttl() -> u64 {
    60
}

fn default_dns_cache_max_ttl() -> u64 {
    86_400
}

fn default_dns_cache_size() -> usize {
    512
}

fn default_dns_domain_strategy() -> String {
    "asis".to_string()
}

fn default_ruleset_auto_update_hours() -> u64 {
    24
}

fn default_routing_rules() -> String {
    DEFAULT_ROUTING_RULES.to_string()
}

const ROUTING_MODE_BYPASS: &str = "bypass";
const ROUTING_MODE_BLACKLIST: &str = "blacklist";
const ROUTING_MODE_GLOBAL: &str = "global";

fn default_routing_mode() -> String {
    ROUTING_MODE_BYPASS.to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_LISTEN_PORT,
            http_port: default_http_port(),
            socks_username: String::new(),
            socks_password: String::new(),
            test_url: default_test_url(),
            test_timeout_secs: default_test_timeout(),
            system_proxy: default_system_proxy(),
            minimize_to_tray: false,
            chain_proxy: String::new(),
            trojan_fallback: String::new(),
            proxy_ips: String::new(),
            doh_servers: String::new(),
            use_doh: false,
            dns_enabled: true,
            dns_servers: String::new(),
            dns_rules: String::new(),
            dns_hosts: String::new(),
            dns_cache_enabled: true,
            dns_cache_min_ttl: default_dns_cache_min_ttl(),
            dns_cache_max_ttl: default_dns_cache_max_ttl(),
            dns_cache_size: default_dns_cache_size(),
            dns_domain_strategy: default_dns_domain_strategy(),
            preferred_ips: String::new(),
            routing_enabled: default_routing_enabled(),
            routing_rules: default_routing_rules(),
            routing_mode: default_routing_mode(),
            ruleset_auto_update_hours: default_ruleset_auto_update_hours(),
            tun_enabled: false,
            sys_proxy_mode: "set".to_string(),
            double_click_activate: true,
            main_layout: default_main_layout(),
            log_to_file: false,
            geoip_urls: String::new(),
            geosite_urls: String::new(),
            policy_mode: default_policy_mode(),
            policy_group: String::new(),
            speed_test_url: default_speed_test_url(),
            speed_test_concurrency: default_speed_test_concurrency(),
            udp_test_target: default_udp_test_target(),
            hotkey_show_window: default_hotkey_show_window(),
            hotkey_toggle_node: String::new(),
            hotkey_toggle_routing: String::new(),
            hotkey_toggle_sysproxy: String::new(),
            silent_start: false,
            notifications_enabled: true,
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
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub ruleset_last_update: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyResult {
    pub id: String,
    pub ok: bool,
    pub ms: Option<u64>,
    pub error: Option<String>,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedResult {
    pub id: String,
    pub ok: bool,
    pub mbps: Option<f64>,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub nodes: Vec<Node>,
    pub selected_id: Option<String>,
    pub settings: Settings,
    pub connected: bool,
    pub listen_addr: Option<String>,
    pub http_listen_addr: Option<String>,
    pub connected_node: Option<String>,
    pub connected_id: Option<String>,
    pub logs: Vec<LogEntry>,
    pub version: String,
    pub platform: String,
    pub desktop: bool,
    pub latency: HashMap<String, LatencyResult>,
    pub testing: Vec<String>,
    pub system_proxy_active: bool,
    pub sys_proxy_error: Option<String>,
    pub preferred_entries: Vec<PreferredIpView>,
    pub routing_rules_parsed: Vec<RouteRuleView>,
    pub routing_error: Option<String>,
    pub tun_active: bool,
    pub tun_error: Option<String>,
    pub ruleset: RulesetStatus,
    pub subscriptions: Vec<Subscription>,
    pub routing_items: Vec<RoutingItemView>,
    pub traffic: TrafficView,
    pub node_traffic: HashMap<String, NodeTrafficView>,
    pub traffic_history: Vec<DayTrafficView>,
    pub speed: HashMap<String, SpeedResult>,
    pub connections: Vec<ConnectionView>,
    pub store_rev: u64,
    pub logs_rev: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutingItemView {
    pub id: String,
    pub remarks: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub has_update: bool,
    pub url: String,
    pub published_at: String,
    pub notes: String,
    pub download_name: Option<String>,
    pub download_url: Option<String>,
    pub download_size: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RulesetStatus {
    pub geoip_cached: bool,
    pub geosite_cached: bool,
    pub geoip_size: u64,
    pub geosite_size: u64,
    pub geoip_codes: usize,
    pub geosite_codes: usize,
    pub geoip_cn: bool,
    pub geosite_cn: bool,
    pub geosite_gfw: bool,
    pub geosite_ads: bool,
    pub loaded: bool,
    pub warning: Option<String>,
    pub last_update: u64,
    pub auto_update_hours: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreferredIpView {
    pub key: String,
    pub address: String,
    pub port: u16,
    pub name: String,
    pub chain: Option<String>,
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
    dir: Mutex<Option<PathBuf>>,
    rev: AtomicU64,
}

impl LogBuffer {
    fn set_dir(&self, dir: Option<PathBuf>) {
        *self.dir.lock().unwrap_or_else(|e| e.into_inner()) = dir;
    }

    fn push(&self, level: &str, message: impl Into<String>) {
        let message = message.into();
        if message.trim().is_empty() {
            return;
        }
        let entry = LogEntry {
            ts: now_ms(),
            level: level.to_string(),
            message,
        };
        let dir = self
            .dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(dir) = dir {
            let _ = fs::create_dir_all(&dir);
            let path = dir.join(format!("{}.log", traffic::date_string(entry.ts)));
            if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(
                    file,
                    "{} - {} {}",
                    traffic::datetime_string(entry.ts),
                    entry.level.to_uppercase(),
                    entry.message
                );
            }
        }
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while guard.len() >= MAX_LOGS {
            guard.pop_front();
        }
        guard.push_back(entry);
        self.rev.fetch_add(1, Ordering::SeqCst);
    }

    fn snapshot_since(&self, since: Option<u64>) -> (Vec<LogEntry>, u64) {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let rev = self.rev.load(Ordering::SeqCst);
        if since == Some(rev) {
            return (Vec::new(), rev);
        }
        (guard.iter().cloned().collect(), rev)
    }

    fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
        self.rev.fetch_add(1, Ordering::SeqCst);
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
    http_shutdown: Option<oneshot::Sender<()>>,
    http_task: Option<tokio::task::JoinHandle<()>>,
    addr: String,
    http_addr: Option<String>,
    node_id: String,
    node_name: String,
    relay: Option<ChainRelay>,
    tun: Option<tun::TunStack>,
}

pub struct AppState {
    data_dir: PathBuf,
    resource_dir: PathBuf,
    store: Mutex<Store>,
    logs: Arc<LogBuffer>,
    conn: AsyncMutex<Option<ActiveConn>>,
    latency: Arc<Mutex<HashMap<String, LatencyResult>>>,
    testing: Arc<Mutex<HashSet<String>>>,
    system_proxy_active: AtomicBool,
    tun_error: Mutex<Option<String>>,
    rulesets: RulesetCache,
    geo: AsyncMutex<Option<(Arc<GeoRules>, (HashSet<String>, HashSet<String>))>>,
    ruleset_warning: Mutex<Option<String>>,
    traffic: Arc<TrafficStats>,
    speed: Arc<Mutex<HashMap<String, SpeedResult>>>,
    connections: Arc<ConnectionRegistry>,
    store_rev: AtomicU64,
    dns: Mutex<Option<(String, Arc<DnsResolver>)>>,
    platform: platform::PlatformState,
}

impl AppState {
    fn new(data_dir: PathBuf, logs: Arc<LogBuffer>, resource_dir: PathBuf) -> Self {
        let store = load_store(&data_dir);
        let rulesets = RulesetCache::new(data_dir.join("rulesets"));
        let traffic = Arc::new(TrafficStats::load(data_dir.join("traffic.json")));
        if store.settings.log_to_file {
            logs.set_dir(Some(data_dir.join("logs")));
        }
        Self {
            data_dir,
            resource_dir,
            store: Mutex::new(store),
            logs,
            conn: AsyncMutex::new(None),
            latency: Arc::new(Mutex::new(HashMap::new())),
            testing: Arc::new(Mutex::new(HashSet::new())),
            system_proxy_active: AtomicBool::new(false),
            tun_error: Mutex::new(None),
            rulesets,
            geo: AsyncMutex::new(None),
            ruleset_warning: Mutex::new(None),
            traffic,
            speed: Arc::new(Mutex::new(HashMap::new())),
            connections: Arc::new(ConnectionRegistry::new()),
            store_rev: AtomicU64::new(0),
            dns: Mutex::new(None),
            platform: platform::PlatformState::default(),
        }
    }

    async fn proxy_endpoint(&self) -> Option<String> {
        let guard = self.conn.lock().await;
        let active = guard.as_ref()?;
        if active.task.is_finished() {
            return None;
        }
        let addr = active.addr.strip_prefix("mixed://").unwrap_or(&active.addr);
        Some(format!("http://{addr}"))
    }

    fn dns_resolver_for(&self, settings: &Settings) -> Option<Arc<DnsResolver>> {
        let key = dns_config_key(settings);
        {
            let guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_key, resolver)) = guard.as_ref() {
                if *cached_key == key {
                    return Some(resolver.clone());
                }
            }
        }
        match build_dns_resolver(settings) {
            Ok(Some(resolver)) => {
                *self.dns.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((key, resolver.clone()));
                Some(resolver)
            }
            Ok(None) => {
                *self.dns.lock().unwrap_or_else(|e| e.into_inner()) = None;
                None
            }
            Err(e) => {
                tracing::warn!("DNS 配置无效，已忽略自定义 DNS: {e}");
                *self.dns.lock().unwrap_or_else(|e| e.into_inner()) = None;
                None
            }
        }
    }

    fn invalidate_dns(&self) {
        *self.dns.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn custom_ruleset_urls(&self, geoip: bool) -> Vec<String> {
        let settings = {
            let guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings.clone()
        };
        let text = if geoip {
            &settings.geoip_urls
        } else {
            &settings.geosite_urls
        };
        parse_url_list(text)
    }

    async fn geoip_db(
        &self,
        needed: &HashSet<String>,
    ) -> Result<(GeoIpDatabase, DbMeta, &'static str), String> {
        let path = self.rulesets.geoip_cache_path();
        let mut cache_error: Option<String> = None;
        if path.is_file() {
            let cached = fs::read(&path)
                .map_err(|e| format!("read cache {}: {e}", path.display()))
                .and_then(|bytes| geo::load_geoip_selective(&bytes, needed));
            match cached {
                Ok((db, meta)) => return Ok((db, meta, "本地缓存")),
                Err(e) => cache_error = Some(e),
            }
        }
        let mut urls = self.custom_ruleset_urls(true);
        urls.extend(self.rulesets.geoip_urls.iter().cloned());
        let bytes = download_ruleset(&urls, self.rulesets.timeout, self.rulesets.max_bytes)
        .await
        .map_err(|download_error| {
            let cache_state = match cache_error {
                Some(e) => format!("local cache invalid: {e}"),
                None => format!("no local cache at {}", path.display()),
            };
            format!("{download_error}; {cache_state}")
        })?;
        let (db, meta) = geo::load_geoip_selective(&bytes, needed)
            .map_err(|e| format!("downloaded geoip ruleset is invalid: {e}"))?;
        if let Err(e) = write_ruleset_cache(&path, &bytes) {
            tracing::warn!("写入 GeoIP 规则集缓存失败: {e}");
        }
        Ok((db, meta, "在线下载"))
    }

    async fn geosite_db(
        &self,
        needed: &HashSet<String>,
    ) -> Result<(GeoSiteDatabase, DbMeta, &'static str), String> {
        let path = self.rulesets.geosite_cache_path();
        let mut cache_error: Option<String> = None;
        if path.is_file() {
            let cached = fs::read(&path)
                .map_err(|e| format!("read cache {}: {e}", path.display()))
                .and_then(|bytes| geo::load_geosite_selective(&bytes, needed));
            match cached {
                Ok((db, meta)) => return Ok((db, meta, "本地缓存")),
                Err(e) => cache_error = Some(e),
            }
        }
        let mut urls = self.custom_ruleset_urls(false);
        urls.extend(self.rulesets.geosite_urls.iter().cloned());
        let bytes = download_ruleset(&urls, self.rulesets.timeout, self.rulesets.max_bytes)
        .await
        .map_err(|download_error| {
            let cache_state = match cache_error {
                Some(e) => format!("local cache invalid: {e}"),
                None => format!("no local cache at {}", path.display()),
            };
            format!("{download_error}; {cache_state}")
        })?;
        let (db, meta) = geo::load_geosite_selective(&bytes, needed)
            .map_err(|e| format!("downloaded geosite ruleset is invalid: {e}"))?;
        if let Err(e) = write_ruleset_cache(&path, &bytes) {
            tracing::warn!("写入 GeoSite 规则集缓存失败: {e}");
        }
        Ok((db, meta, "在线下载"))
    }

    /// Loads the GeoIP / GeoSite codes referenced by the active rules from the cache directory
    /// (downloading the files on first use). Only the needed codes are parsed into memory.
    /// Partial failures are tolerated: whichever database loaded is used, the rest is skipped
    /// with a warning stored for the UI. Returns `None` when neither database is usable.
    async fn geo_rules(&self, needed: &(HashSet<String>, HashSet<String>)) -> Option<Arc<GeoRules>> {
        {
            let guard = self.geo.lock().await;
            if let Some((geo, key)) = guard.as_ref() {
                if key == needed {
                    return Some(geo.clone());
                }
            }
        }
        let mut warnings: Vec<String> = Vec::new();
        let mut geoip_db: Option<GeoIpDatabase> = None;
        let mut geoip_meta = DbMeta::default();
        match self.geoip_db(&needed.0).await {
            Ok((db, meta, source)) => {
                tracing::info!(
                    "GeoIP 规则集已加载（共 {} 个代码，按规则载入 {} 个，来源：{source}）",
                    meta.total_codes,
                    db.len()
                );
                geoip_meta = meta;
                geoip_db = Some(db);
            }
            Err(e) => {
                warnings.push(format!("GeoIP 规则集不可用（geoip: 规则不生效）: {e}"));
            }
        }
        let mut geosite_db: Option<GeoSiteDatabase> = None;
        let mut geosite_meta = DbMeta::default();
        match self.geosite_db(&needed.1).await {
            Ok((db, meta, source)) => {
                tracing::info!(
                    "GeoSite 规则集已加载（共 {} 个代码，按规则载入 {} 个，来源：{source}）",
                    meta.total_codes,
                    db.len()
                );
                geosite_meta = meta;
                geosite_db = Some(db);
            }
            Err(e) => {
                warnings.push(format!("GeoSite 规则集不可用（geosite: 规则不生效）: {e}"));
            }
        }
        if geoip_db.is_none() && geosite_db.is_none() {
            let msg = warnings.join("；");
            tracing::warn!("{msg}");
            *self.ruleset_warning.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
            return None;
        }
        *self.ruleset_warning.lock().unwrap_or_else(|e| e.into_inner()) =
            if warnings.is_empty() { None } else { Some(warnings.join("；")) };
        let rules = Arc::new(GeoRules::with_meta(
            geoip_db,
            geosite_db,
            geoip_meta,
            geosite_meta,
        ));
        *self.geo.lock().await = Some((rules.clone(), needed.clone()));
        Some(rules)
    }

    fn ruleset_status(&self) -> RulesetStatus {
        let geoip_path = self.rulesets.geoip_cache_path();
        let geosite_path = self.rulesets.geosite_cache_path();
        let geoip_size = fs::metadata(&geoip_path).map(|m| m.len()).unwrap_or(0);
        let geosite_size = fs::metadata(&geosite_path).map(|m| m.len()).unwrap_or(0);
        let (last_update, auto_update_hours) = {
            let guard = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.ruleset_last_update,
                guard.settings.ruleset_auto_update_hours,
            )
        };
        let mut status = RulesetStatus {
            geoip_cached: geoip_size > 0,
            geosite_cached: geosite_size > 0,
            geoip_size,
            geosite_size,
            warning: self
                .ruleset_warning
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_update,
            auto_update_hours,
            ..RulesetStatus::default()
        };
        if let Ok(guard) = self.geo.try_lock() {
            if let Some((geo, _)) = guard.as_ref() {
                status.loaded = true;
                status.geoip_codes = geo.geoip_total_codes();
                status.geosite_codes = geo.geosite_total_codes();
                status.geoip_cn = geo.has_geoip_code("cn");
                status.geosite_cn = geo.has_geosite_code("cn");
                status.geosite_gfw = geo.has_geosite_code("gfw");
                status.geosite_ads = geo.has_geosite_code("category-ads-all");
            }
        }
        status
    }

    fn save(&self) {
        self.store_rev.fetch_add(1, Ordering::SeqCst);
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

fn parse_url_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim().to_string())
        .filter(|line| line.starts_with("http://") || line.starts_with("https://"))
        .collect()
}

fn subscription_default_name(url: &str, index: usize) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .filter(|h| !h.is_empty())
        .map(|h| format!("订阅 {h}"))
        .unwrap_or_else(|| format!("订阅 {index}"))
}

pub(crate) fn migrate_store(store: &mut Store) {
    if store.subscriptions.is_empty() {
        let mut sources: Vec<String> = Vec::new();
        for node in &store.nodes {
            if let Some(src) = &node.source {
                if src != "clipboard" && !src.is_empty() && !sources.contains(src) {
                    sources.push(src.clone());
                }
            }
        }
        for (idx, src) in sources.iter().enumerate() {
            let id = format!("sub-{}", &hash_id(src)[..12]);
            store.subscriptions.push(Subscription {
                id: id.clone(),
                remarks: subscription_default_name(src, idx + 1),
                url: src.clone(),
                enabled: true,
                auto_update_interval: 0,
                alias_filter: String::new(),
                user_agent: String::new(),
                pre_resolve: false,
                headers: String::new(),
                memo: String::new(),
                sub_type: String::new(),
                last_update: 0,
            });
            for node in store.nodes.iter_mut() {
                if node.source.as_deref() == Some(src.as_str()) {
                    node.source = Some(id.clone());
                }
            }
        }
    }
    let sub_ids: HashSet<String> = store.subscriptions.iter().map(|s| s.id.clone()).collect();
    for node in store.nodes.iter_mut() {
        let drop_source = match node.source.as_deref() {
            None => false,
            Some("clipboard") => true,
            Some(src) => !sub_ids.contains(src),
        };
        if drop_source {
            node.source = None;
        }
    }
    if store.settings.sys_proxy_mode.is_empty() {
        store.settings.sys_proxy_mode = if store.settings.system_proxy {
            "set".to_string()
        } else {
            "clear".to_string()
        };
    }
    if store.schema_version < 2 {
        if store.settings.main_layout.is_empty() || store.settings.main_layout == "horizontal" {
            store.settings.main_layout = "vertical".to_string();
        }
        store.schema_version = 2;
    }
    if store.settings.main_layout.is_empty() {
        store.settings.main_layout = default_main_layout();
    }
    if store.settings.policy_mode.is_empty() {
        store.settings.policy_mode = default_policy_mode();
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
                if store.settings.test_url.trim().is_empty() {
                    store.settings.test_url = default_test_url();
                }
                if store.settings.test_timeout_secs == 0 {
                    store.settings.test_timeout_secs = default_test_timeout();
                }
                migrate_store(&mut store);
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

fn clear_system_proxy(state: &AppState) {
    platform::clear_system_proxy(state);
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
        transport: default_transport(),
        cipher: None,
        ech: None,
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
        preferred_ip: None,
    }
}

fn protocol_name(protocol: &ProtocolConfig) -> &'static str {
    match protocol {
        ProtocolConfig::Vless { .. } => "vless",
        ProtocolConfig::Trojan { .. } => "trojan",
        ProtocolConfig::Shadowsocks { .. } => "ss",
    }
}

fn transport_name(transport: TransportKind) -> &'static str {
    match transport {
        TransportKind::Ws => "ws",
        TransportKind::Xhttp => "xhttp",
        TransportKind::Grpc => "grpc",
    }
}

fn cipher_name(protocol: &ProtocolConfig) -> Option<String> {
    match protocol {
        ProtocolConfig::Shadowsocks { method, .. } => Some(method.name().to_string()),
        _ => None,
    }
}

fn ech_label(cfg: &ProxyConfig) -> Option<String> {
    if let Some(ech) = &cfg.ech {
        return Some(match &ech.sni {
            Some(sni) => format!("{sni}+{}", ech.doh),
            None => ech.doh.clone(),
        });
    }
    cfg.ech_config_list
        .as_ref()
        .map(|list| format!("ECHConfigList ({} 字节)", list.len()))
}

fn node_from_config(cfg: &ProxyConfig, link: String, name: String, source: Option<String>) -> Node {
    let display_path = match cfg.transport {
        TransportKind::Ws => cfg.ws_request_path().0,
        _ => cfg.ws_path.clone(),
    };
    Node {
        id: hash_id(&link),
        name: if name.trim().is_empty() {
            format!("{}:{}", cfg.server, cfg.port)
        } else {
            name.trim().to_string()
        },
        link,
        protocol: protocol_name(&cfg.protocol).to_string(),
        transport: transport_name(cfg.transport).to_string(),
        cipher: cipher_name(&cfg.protocol),
        ech: ech_label(cfg),
        server: cfg.server.clone(),
        port: cfg.port,
        tls: cfg.tls,
        sni: cfg.sni.clone(),
        ws_path: display_path,
        ws_host: cfg.ws_host.clone(),
        early_data: cfg.early_data,
        supported: true,
        error: None,
        source,
        preferred_ip: None,
    }
}

/// Rebuilds a share link from a parsed ProxyConfig so subscription entries
/// (Clash / Surge / sing-box / Shadowrocket) can be stored and re-parsed at connect time.
fn link_from_config(cfg: &ProxyConfig, name: &str) -> String {
    format_share_link(cfg, Some(name))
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
    if scheme.is_empty() {
        return unsupported_node(
            id,
            &fragment,
            link,
            "unknown",
            String::new(),
            443,
            false,
            "无法识别的链接格式".to_string(),
            source,
        );
    }
    match parse_share_link(link) {
        Ok(cfg) => {
            let name = if fragment.trim().is_empty() {
                format!("{}:{}", cfg.server, cfg.port)
            } else {
                fragment.trim().to_string()
            };
            node_from_config(&cfg, link.to_string(), name, source)
        }
        Err(e) => {
            let mut name = fragment;
            let mut server = String::new();
            let mut port = 443u16;
            let mut tls = link_has_tls(link);
            if scheme == "vmess" {
                if let Some((vm_name, add, p, t)) = parse_vmess(link) {
                    if name.trim().is_empty() {
                        name = vm_name;
                    }
                    server = add;
                    port = p;
                    tls = t;
                }
            }
            if server.is_empty() {
                let (s, p) = guess_endpoint(link);
                server = s;
                port = p;
            }
            unsupported_node(
                id,
                &name,
                link,
                &scheme,
                server,
                port,
                tls,
                format!("核心暂不支持: {e}"),
                source,
            )
        }
    }
}

fn parse_import_text(text: &str, source: Option<String>) -> (Vec<Node>, Vec<String>) {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    let structured = trimmed.starts_with('{')
        || trimmed.lines().any(|line| {
            let t = line.trim();
            t.starts_with("proxies:") || t == "[Proxy]"
        });
    let mut nodes: Vec<Node> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    if !structured {
        let links = extract_links(text);
        for link in links {
            nodes.push(node_from_link(&link, source.clone()));
        }
    }
    if nodes.is_empty() {
        let parsed = parse_subscription_lenient(text, SubscriptionFormat::Auto);
        errors = parsed.errors;
        for (index, cfg) in parsed.configs.iter().enumerate() {
            let name = format!("节点 {} · {}", index + 1, cfg.server);
            let link = link_from_config(cfg, &name);
            nodes.push(node_from_config(cfg, link, name, source.clone()));
        }
    }
    (nodes, errors)
}

fn subscription_format_of(sub_type: &str) -> SubscriptionFormat {
    match sub_type.trim().to_ascii_lowercase().as_str() {
        "clash" | "mihomo" => SubscriptionFormat::Clash,
        "sing-box" | "singbox" | "sing_box" => SubscriptionFormat::SingBox,
        "原样" | "plain" | "raw" => SubscriptionFormat::Plain,
        _ => SubscriptionFormat::Auto,
    }
}

fn parse_import_text_with_format(
    text: &str,
    source: Option<String>,
    format: SubscriptionFormat,
) -> (Vec<Node>, Vec<String>) {
    if format == SubscriptionFormat::Auto {
        return parse_import_text(text, source);
    }
    if format == SubscriptionFormat::Plain {
        let links = extract_links(text);
        if !links.is_empty() {
            let nodes = links
                .into_iter()
                .map(|link| node_from_link(&link, source.clone()))
                .collect();
            return (nodes, Vec::new());
        }
    }
    let parsed = parse_subscription_lenient(text, format);
    let mut nodes = Vec::new();
    for (index, cfg) in parsed.configs.iter().enumerate() {
        let name = format!("节点 {} · {}", index + 1, cfg.server);
        let link = link_from_config(cfg, &name);
        nodes.push(node_from_config(cfg, link, name, source.clone()));
    }
    (nodes, parsed.errors)
}

fn apply_import(state: &AppState, new_nodes: Vec<Node>, parse_errors: Vec<String>) -> ImportResult {
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    let mut existing: HashSet<String> = store.nodes.iter().map(|n| n.link.clone()).collect();
    let mut added = 0usize;
    let mut duplicates = 0usize;
    let mut unsupported = 0usize;
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut new_ids: Vec<String> = Vec::new();
    for node in new_nodes {
        if !existing.insert(node.link.clone()) {
            duplicates += 1;
            continue;
        }
        if !node.supported {
            unsupported += 1;
            *kinds.entry(node.protocol.clone()).or_insert(0) += 1;
        }
        new_ids.push(node.id.clone());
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
    {
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for id in &new_ids {
            latency.remove(id);
        }
    }
    state.save();
    let mut message = if added == 0 && duplicates == 0 && parse_errors.is_empty() {
        "未找到可导入的节点".to_string()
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
            "；其中 {unsupported} 个当前核心无法解析（{}），不可连接",
            detail.join("、")
        ));
    }
    if !parse_errors.is_empty() {
        let first = parse_errors.first().cloned().unwrap_or_default();
        message.push_str(&format!(
            "；{} 条订阅条目解析失败（{}）",
            parse_errors.len(),
            first
        ));
    }
    ImportResult {
        added,
        duplicates,
        unsupported,
        message,
    }
}

pub(crate) fn parse_sub_headers(text: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("请求头需为 JSON 对象: {e}"))?;
    let map = value
        .as_object()
        .ok_or_else(|| "请求头需为 JSON 对象，如 {\"X-hwid\":\"my_device\"}".to_string())?;
    let mut out = Vec::new();
    for (key, val) in map {
        let name = key.trim().to_string();
        if name.is_empty() {
            return Err("请求头名称不能为空".into());
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(format!("请求头名称无效: {name}"));
        }
        let value = match val {
            serde_json::Value::String(v) => v.clone(),
            serde_json::Value::Number(v) => v.to_string(),
            serde_json::Value::Bool(v) => v.to_string(),
            _ => return Err(format!("请求头 {name} 的值需为字符串")),
        };
        if value.contains('\r') || value.contains('\n') {
            return Err(format!("请求头 {name} 的值不能包含换行"));
        }
        out.push((name, value));
    }
    Ok(out)
}

fn fetch_subscription(
    url: &str,
    user_agent: Option<&str>,
    headers: &str,
    proxy: Option<&str>,
) -> Result<String, String> {
    let ua = user_agent
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("v2rayN-Rust/{}", env!("CARGO_PKG_VERSION")));
    let header_list = parse_sub_headers(headers)?;
    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(25))
        .user_agent(&ua);
    if let Some(proxy_url) = proxy {
        let parsed = ureq::Proxy::new(proxy_url).map_err(|e| format!("代理地址无效: {e}"))?;
        builder = builder.proxy(parsed);
    }
    let agent = builder.build();
    let mut request = agent.get(url);
    for (key, value) in &header_list {
        if key.eq_ignore_ascii_case("user-agent") {
            continue;
        }
        request = request.set(key, value);
    }
    let resp = request
        .call()
        .map_err(|e| format!("订阅请求失败: {e}"))?;
    let mut body = String::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut body)
        .map_err(|e| format!("读取订阅响应失败: {e}"))?;
    Ok(body)
}

async fn preresolve_node(node: Node) -> Node {
    if !node.supported || is_ip_host(&node.server) {
        return node;
    }
    let host = node.server.clone();
    let port = node.port;
    let lookup = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await;
    let ip = match lookup {
        Ok(Ok(addrs)) => {
            let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            ips.iter().find(|ip| ip.is_ipv4()).copied().or_else(|| ips.first().copied())
        }
        _ => None,
    };
    let Some(ip) = ip else {
        tracing::debug!("预解析节点「{}」域名 {} 失败，保留原域名", node.name, host);
        return node;
    };
    let Ok(mut cfg) = parse_share_link(&node.link) else {
        return node;
    };
    if cfg.server != host {
        return node;
    }
    let authority = cfg.host_header();
    cfg.server = ip.to_string();
    if cfg.ws_host.is_none() {
        cfg.ws_host = Some(authority);
    }
    if cfg.tls && cfg.sni.is_none() {
        cfg.sni = Some(host.clone());
    }
    let link = link_from_config(&cfg, &node.name);
    let mut updated = node_from_link(&link, node.source.clone());
    updated.name = node.name.clone();
    updated.preferred_ip = node.preferred_ip.clone();
    tracing::info!("预解析节点「{}」域名 {} → {}", node.name, host, ip);
    updated
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSpec {
    pub kind: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub host: String,
    pub port: u16,
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("缺少主机名".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "IPv6 地址缺少 ]".to_string())?;
        let port = match after.strip_prefix(':') {
            Some(p) if !p.is_empty() => p.parse::<u16>().map_err(|_| "端口无效".to_string())?,
            _ => default_port,
        };
        if host.is_empty() || port == 0 {
            return Err("主机或端口无效".to_string());
        }
        return Ok((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((host, p))
            if !host.is_empty()
                && !host.contains(':')
                && !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit()) =>
        {
            let port: u16 = p.parse().map_err(|_| "端口无效".to_string())?;
            if port == 0 {
                return Err("端口需为 1-65535".to_string());
            }
            Ok((host.to_string(), port))
        }
        Some(_) => Err(format!("无法解析主机端口: {s}")),
        None => Ok((s.to_string(), default_port)),
    }
}

/// Parses a front chain proxy URL: `socks5://[user:pass@]host:port`, `http://...`, `https://...`.
fn parse_chain_spec(input: &str) -> Result<ChainSpec, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("链式代理地址为空".to_string());
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "链式代理需形如 socks5://[user:pass@]host:port".to_string())?;
    let kind = scheme.to_ascii_lowercase();
    let default_port = match kind.as_str() {
        "socks5" => 1080,
        "http" => 80,
        "https" => 443,
        other => {
            return Err(format!(
                "链式代理仅支持 socks5:// / http:// / https://（收到 {other}://）"
            ))
        }
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((auth, hostport)) => (Some(auth), hostport),
        None => (None, rest),
    };
    let (host, port) = split_host_port(hostport, default_port)?;
    let (username, password) = match auth {
        Some(auth) => match auth.split_once(':') {
            Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
            None => (Some(percent_decode(auth)), None),
        },
        None => (None, None),
    };
    Ok(ChainSpec {
        kind,
        username,
        password,
        host,
        port,
    })
}

fn parse_trojan_fallback(input: &str) -> Result<(String, u16, String), String> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("trojan://")
        .ok_or_else(|| "Trojan 回落需形如 trojan://密码@host:port".to_string())?;
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (password, hostport) = rest
        .rsplit_once('@')
        .ok_or_else(|| "Trojan 回落需形如 trojan://密码@host:port".to_string())?;
    if password.is_empty() {
        return Err("Trojan 回落密码为空".to_string());
    }
    let (host, port) = split_host_port(hostport, 443)?;
    Ok((host, port, percent_decode(password)))
}

fn parse_proxy_ip_list(input: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        for raw in line.split(|c: char| c.is_whitespace() || c == ',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let (host, port) = split_host_port(token, 443)?;
            let formatted = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
    }
    Ok(out)
}

fn parse_doh_servers(input: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for raw in input.split(|c: char| c.is_whitespace() || c == ',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let url = Url::parse(token).map_err(|e| format!("DoH 地址无效 {token}: {e}"))?;
        if url.scheme() != "https" && url.scheme() != "http" {
            return Err(format!("DoH 地址需以 https:// 或 http:// 开头: {token}"));
        }
        if url.host_str().is_none() {
            return Err(format!("DoH 地址缺少主机名: {token}"));
        }
        if !out.contains(&token.to_string()) {
            out.push(token.to_string());
        }
    }
    Ok(out)
}

fn legacy_doh_servers(settings: &Settings) -> Vec<DnsServer> {
    let doh = parse_doh_servers(&settings.doh_servers).unwrap_or_default();
    let urls: Vec<String> = if doh.is_empty() {
        v2rayn_core::dns::DEFAULT_DOH_SERVERS
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        doh
    };
    urls.into_iter()
        .map(|url| DnsServer {
            name: url.clone(),
            kind: DnsServerKind::Doh,
            address: url,
        })
        .collect()
}

fn apply_dns_cache_settings(config: &mut DnsConfig, settings: &Settings) {
    config.cache_enabled = settings.dns_cache_enabled;
    config.cache_min_ttl = settings.dns_cache_min_ttl.max(1);
    config.cache_max_ttl = settings
        .dns_cache_max_ttl
        .max(config.cache_min_ttl);
    config.cache_size = settings.dns_cache_size;
}

/// Builds the split DNS configuration from settings. Returns `None` when no DNS server, rule,
/// hosts entry, or legacy DoH option is configured.
fn build_dns_config(settings: &Settings) -> Result<Option<DnsConfig>, String> {
    if !settings.dns_enabled {
        if settings.use_doh {
            let mut config = DnsConfig {
                servers: legacy_doh_servers(settings),
                ..DnsConfig::default()
            };
            apply_dns_cache_settings(&mut config, settings);
            return Ok(Some(config));
        }
        return Ok(None);
    }
    let servers_text = settings.dns_servers.trim();
    let rules_text = settings.dns_rules.trim();
    let hosts_text = settings.dns_hosts.trim();
    let mut servers = parse_dns_servers(servers_text)
        .map_err(|e| format!("DNS 服务器列表无效: {e}"))?;
    let mut legacy_fallback = false;
    if servers.is_empty() {
        if settings.use_doh {
            servers = legacy_doh_servers(settings);
            legacy_fallback = true;
        } else if !rules_text.is_empty() || !hosts_text.is_empty() {
            servers = vec![DnsServer::system()];
        } else {
            return Ok(None);
        }
    }
    let rules = match parse_dns_rules(rules_text, &servers) {
        Ok(rules) => rules,
        Err(e) if legacy_fallback => {
            tracing::warn!("旧版 DoH 模式下 DNS 分流规则无效，已忽略: {e}");
            Vec::new()
        }
        Err(e) => return Err(format!("DNS 分流规则无效: {e}")),
    };
    let hosts = parse_dns_hosts(hosts_text).map_err(|e| format!("hosts 映射无效: {e}"))?;
    let mut config = DnsConfig {
        servers,
        rules,
        hosts,
        ..DnsConfig::default()
    };
    apply_dns_cache_settings(&mut config, settings);
    Ok(Some(config))
}

fn build_dns_resolver(settings: &Settings) -> Result<Option<Arc<DnsResolver>>, String> {
    Ok(build_dns_config(settings)?.map(|config| Arc::new(DnsResolver::new(config))))
}

fn dns_config_key(settings: &Settings) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        settings.dns_enabled,
        settings.use_doh,
        settings.doh_servers.trim(),
        settings.dns_servers.trim(),
        settings.dns_rules.trim(),
        settings.dns_hosts.trim(),
        settings.dns_cache_enabled,
        settings.dns_cache_min_ttl,
        settings.dns_cache_max_ttl,
        settings.dns_cache_size,
        settings.dns_domain_strategy.trim()
    )
}

fn entry_key(entry: &PreferredIpEntry) -> String {
    format!("{}:{}", entry.address, entry.port)
}

fn chain_view(chain: &ChainProxy) -> String {
    let auth = match (&chain.username, &chain.password) {
        (Some(u), Some(_)) => format!("{u}:***@"),
        (Some(u), None) => format!("{u}@"),
        _ => String::new(),
    };
    let host = if chain.hostname.contains(':') {
        format!("[{}]", chain.hostname)
    } else {
        chain.hostname.clone()
    };
    format!("{}://{auth}{host}:{}", chain.kind, chain.port)
}

fn preferred_views(text: &str) -> Vec<PreferredIpView> {
    parse_preferred_ip_list(text)
        .into_iter()
        .map(|entry| PreferredIpView {
            key: entry_key(&entry),
            address: entry.address.clone(),
            port: entry.port,
            name: entry.name.clone(),
            chain: entry.chain.as_ref().map(chain_view),
        })
        .collect()
}

fn chain_spec_from_proxy(chain: &ChainProxy) -> ChainSpec {
    ChainSpec {
        kind: chain.kind.clone(),
        username: chain.username.clone(),
        password: chain.password.clone(),
        host: chain.hostname.clone(),
        port: chain.port,
    }
}

fn build_chain_outbound(spec: &ChainSpec) -> Result<Arc<dyn Outbound>, String> {
    match spec.kind.as_str() {
        "socks5" => {
            let mut outbound = Socks5Outbound::new(spec.host.clone(), spec.port);
            if let Some(user) = &spec.username {
                outbound =
                    outbound.with_auth(user.clone(), spec.password.clone().unwrap_or_default());
            }
            Ok(Arc::new(outbound))
        }
        "http" | "https" => {
            let tls = spec.kind == "https";
            let mut outbound = HttpConnectOutbound::new(spec.host.clone(), spec.port, tls);
            if tls {
                outbound.sni = Some(spec.host.clone());
            }
            if let Some(user) = &spec.username {
                outbound =
                    outbound.with_auth(user.clone(), spec.password.clone().unwrap_or_default());
            }
            Ok(Arc::new(outbound))
        }
        other => Err(format!("不支持的链式代理协议: {other}")),
    }
}

struct ChainRelay {
    addr: std::net::SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// Starts a local TCP relay that forwards each accepted connection to `target_host:target_port`
/// through `chain` (SOCKS5 / HTTP(S) CONNECT). The node outbound is then pointed at the relay
/// while keeping its original TLS SNI and Host/authority.
async fn start_chain_relay(
    chain: Arc<dyn Outbound>,
    target_host: String,
    target_port: u16,
) -> Result<ChainRelay, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("启动链式中继失败: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (tx, mut rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut tcp, _)) = accepted else { continue };
                    let chain = chain.clone();
                    let host = target_host.clone();
                    tokio::spawn(async move {
                        let target = TargetAddr::from_host_port(&host, target_port);
                        let transport = match chain.connect_tcp(&target).await {
                            Ok(t) => t,
                            Err(e) => {
                                tracing::warn!("链式代理连接 {host}:{target_port} 失败: {e}");
                                return;
                            }
                        };
                        let (mut reader, mut writer) = transport.split();
                        let (mut tcp_r, mut tcp_w) = tcp.split();
                        let up = async {
                            let mut buf = vec![0u8; 16 * 1024];
                            loop {
                                match tcp_r.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if writer.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = writer.close().await;
                        };
                        let down = async {
                            loop {
                                match reader.recv().await {
                                    Ok(Some(chunk)) => {
                                        if tcp_w.write_all(&chunk).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(None) | Err(_) => break,
                                }
                            }
                            let _ = tcp_w.shutdown().await;
                        };
                        tokio::join!(up, down);
                    });
                }
            }
        }
    });
    Ok(ChainRelay {
        addr,
        shutdown: Some(tx),
        task,
    })
}

struct FallbackOutbound {
    primary: Arc<dyn Outbound>,
    fallbacks: Vec<Arc<dyn Outbound>>,
}

#[async_trait::async_trait]
impl Outbound for FallbackOutbound {
    async fn connect_tcp(
        &self,
        target: &TargetAddr,
    ) -> v2rayn_core::Result<v2rayn_core::transport::BoxedTransport> {
        let mut errors: Vec<String> = Vec::new();
        match self.primary.connect_tcp(target).await {
            Ok(transport) => return Ok(transport),
            Err(e) => errors.push(e.to_string()),
        }
        for fallback in &self.fallbacks {
            match fallback.connect_tcp(target).await {
                Ok(transport) => return Ok(transport),
                Err(e) => errors.push(e.to_string()),
            }
        }
        Err(CoreError::Protocol(format!(
            "所有出站均失败: {}",
            errors.join("; ")
        )))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> v2rayn_core::Result<Bytes> {
        let mut errors: Vec<String> = Vec::new();
        match self.primary.dns_query(server, query).await {
            Ok(bytes) => return Ok(bytes),
            Err(e) => errors.push(e.to_string()),
        }
        for fallback in &self.fallbacks {
            match fallback.dns_query(server, query).await {
                Ok(bytes) => return Ok(bytes),
                Err(e) => errors.push(e.to_string()),
            }
        }
        Err(CoreError::Protocol(format!(
            "所有出站均失败: {}",
            errors.join("; ")
        )))
    }
}

struct PolicyOutbound {
    members: Vec<(String, Arc<dyn Outbound>)>,
    next: AtomicUsize,
}

impl PolicyOutbound {
    fn new(members: Vec<(String, Arc<dyn Outbound>)>) -> Self {
        Self {
            members,
            next: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Outbound for PolicyOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> v2rayn_core::Result<v2rayn_core::transport::BoxedTransport> {
        let count = self.members.len();
        if count == 0 {
            return Err(CoreError::Protocol("策略分组没有可用节点".to_string()));
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % count;
        let mut last_error: Option<CoreError> = None;
        for offset in 0..count {
            let (name, outbound) = &self.members[(start + offset) % count];
            match outbound.connect_tcp(target).await {
                Ok(transport) => {
                    tracing::debug!("负载均衡: 经节点「{name}」连接 {target}");
                    return Ok(transport);
                }
                Err(e) => {
                    tracing::debug!("负载均衡: 节点「{name}」失败: {e}");
                    last_error = Some(e);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| CoreError::Protocol("策略分组所有节点均失败".to_string())))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> v2rayn_core::Result<Bytes> {
        let count = self.members.len();
        if count == 0 {
            return Err(CoreError::Protocol("策略分组没有可用节点".to_string()));
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % count;
        let mut last_error: Option<CoreError> = None;
        for offset in 0..count {
            let (_, outbound) = &self.members[(start + offset) % count];
            match outbound.dns_query(server, query).await {
                Ok(bytes) => return Ok(bytes),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| CoreError::Protocol("策略分组所有节点均失败".to_string())))
    }
}

fn policy_candidates(nodes: &[Node], settings: &Settings) -> Vec<Node> {
    let group = settings.policy_group.trim();
    nodes
        .iter()
        .filter(|n| {
            n.supported
                && (group.is_empty() || n.source.as_deref() == Some(group))
                && n.source.as_deref() != Some("clipboard")
        })
        .cloned()
        .collect()
}

fn resolve_group_nodes(name: &str, nodes: &[Node], subscriptions: &[Subscription]) -> Option<Vec<Node>> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "all" || name.trim() == "所有" {
        return Some(nodes.iter().filter(|n| n.supported).cloned().collect());
    }
    let sub = subscriptions
        .iter()
        .find(|s| s.id == name.trim() || s.remarks.trim().to_ascii_lowercase() == lower)?;
    Some(
        nodes
            .iter()
            .filter(|n| n.supported && n.source.as_deref() == Some(sub.id.as_str()))
            .cloned()
            .collect(),
    )
}

async fn auto_pick_node(
    state: &AppState,
    candidates: &[Node],
    timeout: Duration,
) -> Result<Node, String> {
    {
        let latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        let best = candidates
            .iter()
            .filter_map(|n| {
                latency
                    .get(&n.id)
                    .and_then(|r| if r.ok { r.ms.map(|ms| (ms, n)) } else { None })
            })
            .min_by_key(|(ms, _)| *ms);
        if let Some((ms, node)) = best {
            tracing::info!("自动选择最快节点「{}」（已测延迟 {ms} ms）", node.name);
            return Ok(node.clone());
        }
    }
    tracing::info!(
        "自动选择：{} 个候选节点尚无延迟数据，先做 Tcping 探测",
        candidates.len()
    );
    let settings = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.clone()
    };
    let resolver = state.dns_resolver_for(&settings);
    let mut handles = Vec::new();
    for node in candidates {
        let node = node.clone();
        let resolver = resolver.clone();
        handles.push(tokio::spawn(async move {
            let result = tcping_node_with_resolver(&node, timeout, resolver.as_ref()).await;
            (node, result)
        }));
    }
    let mut best: Option<(u64, Node)> = None;
    for handle in handles {
        if let Ok((node, Ok(ms))) = handle.await {
            if best.as_ref().map(|(b, _)| ms < *b).unwrap_or(true) {
                best = Some((ms, node));
            }
        }
    }
    match best {
        Some((ms, node)) => {
            tracing::info!("自动选择最快节点「{}」（Tcping {ms} ms）", node.name);
            Ok(node)
        }
        None => Err("自动选择失败：候选节点均不可达".to_string()),
    }
}

struct PreparedOutbound {
    outbound: Arc<dyn Outbound>,
    relay: Option<ChainRelay>,
    exclude_hosts: Vec<String>,
}

fn is_ip_host(host: &str) -> bool {
    host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok()
}

/// Applies a preferred-IP entry to the node config, keeping the original authority/SNI so the
/// Worker still sees the same Host header / TLS SNI while connecting to the preferred edge IP.
fn apply_preferred_ip(
    config: &mut ProxyConfig,
    node: &Node,
    settings: &Settings,
) -> Result<Option<ChainSpec>, String> {
    let Some(key) = node.preferred_ip.as_deref() else {
        return Ok(None);
    };
    let entries = parse_preferred_ip_list(&settings.preferred_ips);
    let Some(entry) = entries.iter().find(|e| entry_key(e) == key) else {
        return Err(format!(
            "优选 IP「{key}」不在当前优选列表中，请在设置里保存优选 IP 列表或重新选择"
        ));
    };
    let authority = config.host_header();
    let sni = config.sni.clone().unwrap_or_else(|| config.server.clone());
    config.server = entry.address.clone();
    config.port = entry.port;
    if config.ws_host.is_none() {
        config.ws_host = Some(authority);
    }
    if config.tls && config.sni.is_none() {
        config.sni = Some(sni);
    }
    match &entry.chain {
        Some(chain) => {
            let spec = chain_spec_from_proxy(chain);
            if !matches!(spec.kind.as_str(), "socks5" | "http" | "https") {
                return Err(format!(
                    "优选 IP「{}」的链式代理协议 {} 暂不支持（仅 socks5 / http / https）",
                    entry.name, spec.kind
                ));
            }
            Ok(Some(spec))
        }
        None => Ok(None),
    }
}

/// Points the node config at the local chain relay, preserving the original authority and SNI.
fn point_config_at_relay(config: &mut ProxyConfig, relay_port: u16) {
    let authority = config.host_header();
    let sni = config.sni.clone().unwrap_or_else(|| config.server.clone());
    config.server = "127.0.0.1".to_string();
    config.port = relay_port;
    config.ws_host = Some(authority);
    if config.tls {
        config.sni = Some(sni);
    }
}

/// Builds the full outbound for a node: preferred IP override → front chain relay (or DoH
/// resolution) → ProxyOutbound → Trojan fallback → ProxyIP fallback.
/// Downloads a ruleset from the first working URL (core default sources), enforcing the
/// configured timeout and size limit. Returns the raw bytes without parsing them.
async fn download_ruleset(
    urls: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if urls.is_empty() {
        return Err("no ruleset download URLs configured".to_string());
    }
    let urls = urls.to_vec();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .user_agent("v2rayN-Rust")
            .build();
        let mut errors = Vec::new();
        for url in &urls {
            match agent.get(url).call() {
                Ok(resp) => {
                    let mut bytes = Vec::new();
                    match resp
                        .into_reader()
                        .take(max_bytes as u64 + 1)
                        .read_to_end(&mut bytes)
                    {
                        Ok(_) if bytes.is_empty() => errors.push(format!("{url}: empty response")),
                        Ok(_) if bytes.len() > max_bytes => {
                            errors.push(format!("{url}: response exceeds {max_bytes} bytes"))
                        }
                        Ok(_) => return Ok(bytes),
                        Err(e) => errors.push(format!("{url}: {e}")),
                    }
                }
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(format!(
            "all ruleset download URLs failed: {}",
            errors.join("; ")
        ))
    })
    .await
    .map_err(|e| format!("ruleset download task failed: {e}"))?
}

fn write_ruleset_cache(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create cache dir {}: {e}", parent.display()))?;
        }
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("write cache {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("replace cache {}: {e}", path.display()))?;
    Ok(())
}

async fn geo_for_settings(state: &AppState, settings: &Settings) -> Option<Arc<GeoRules>> {
    if !settings.routing_enabled || settings.routing_mode == ROUTING_MODE_GLOBAL {
        *state.geo.lock().await = None;
        return None;
    }
    let rules = parse_rules(&settings.routing_rules).ok()?;
    if !uses_geo_rules(&rules) {
        *state.geo.lock().await = None;
        return None;
    }
    state.geo_rules(&geo_codes(&rules)).await
}

#[cfg(test)]
async fn prepare_node_outbound(
    node: &Node,
    settings: &Settings,
) -> Result<PreparedOutbound, String> {
    prepare_node_outbound_with_geo(node, settings, None, None).await
}

async fn prepare_node_outbound_raw(
    node: &Node,
    settings: &Settings,
    resolver: Option<&Arc<DnsResolver>>,
) -> Result<PreparedOutbound, String> {
    if !node.supported {
        return Err(node
            .error
            .clone()
            .unwrap_or_else(|| "该节点当前无法连接".to_string()));
    }
    let mut config = parse_share_link(&node.link).map_err(|e| format!("节点配置无效: {e}"))?;
    let mut chain = apply_preferred_ip(&mut config, node, settings)?;
    let mut exclude_hosts = vec![config.server.clone()];
    if node.preferred_ip.is_some() {
        tracing::info!(
            "节点「{}」使用优选 IP → {}:{}",
            node.name,
            config.server,
            config.port
        );
    }
    let mut relay: Option<ChainRelay> = None;
    if chain.is_none() && !settings.chain_proxy.trim().is_empty() {
        chain = Some(parse_chain_spec(&settings.chain_proxy)?);
    }
    if let Some(spec) = chain {
        let chain_outbound = build_chain_outbound(&spec)?;
        let target_host = config.server.clone();
        let target_port = config.port;
        if !exclude_hosts.contains(&spec.host) {
            exclude_hosts.push(spec.host.clone());
        }
        let chain_relay =
            start_chain_relay(chain_outbound, target_host.clone(), target_port).await?;
        point_config_at_relay(&mut config, chain_relay.addr.port());
        tracing::info!(
            "出站链式：经 {}://{}:{} 连接节点服务器 {}:{}（本地中继 127.0.0.1:{}）",
            spec.kind,
            spec.host,
            spec.port,
            target_host,
            target_port,
            chain_relay.addr.port()
        );
        relay = Some(chain_relay);
    } else if let Some(resolver) = resolver {
        if !is_ip_host(&config.server) {
            let host = config.server.clone();
            let resolved =
                tokio::time::timeout(Duration::from_secs(8), resolver.resolve(&host)).await;
            match resolved {
                Ok(Ok(addrs)) if !addrs.is_empty() => {
                    let first = addrs[0];
                    let authority = config.host_header();
                    let sni = config.sni.clone().unwrap_or_else(|| host.clone());
                    config.server = first.to_string();
                    exclude_hosts = vec![first.to_string()];
                    if config.ws_host.is_none() {
                        config.ws_host = Some(authority);
                    }
                    if config.tls && config.sni.is_none() {
                        config.sni = Some(sni);
                    }
                    tracing::info!(
                        "DNS 解析 {host} → {first}（共 {} 个地址，服务器：{}）",
                        addrs.len(),
                        resolver.server_for(&host).name
                    );
                }
                Ok(Ok(_)) => tracing::warn!("DNS 未解析到 {host} 的地址，改用系统 DNS"),
                Ok(Err(e)) => tracing::warn!("DNS 解析 {host} 失败: {e}，改用系统 DNS"),
                Err(_) => tracing::warn!("DNS 解析 {host} 超时，改用系统 DNS"),
            }
        }
    }
    let mut outbound = ProxyOutbound::new(config).map_err(|e| format!("构建出站失败: {e}"))?;
    if outbound.config().ech.is_some() {
        match outbound.prepare_ech().await {
            Ok(Some(list)) => tracing::info!("已解析 ECH 配置（{} 字节）", list.len()),
            Ok(None) => {}
            Err(e) => return Err(format!("解析 ECH 配置失败: {e}")),
        }
    }
    let mut primary: Arc<dyn Outbound> = Arc::new(outbound);
    if !settings.trojan_fallback.trim().is_empty() {
        let (host, port, password) = parse_trojan_fallback(&settings.trojan_fallback)?;
        let raw = RawTrojanOutbound::new(TargetAddr::from_host_port(&host, port), password);
        tracing::info!("已启用 Trojan 回落: {host}:{port}");
        primary = Arc::new(TrojanFallbackOutbound::new(primary, raw));
    }
    if !settings.proxy_ips.trim().is_empty() {
        let ips = parse_proxy_ip_list(&settings.proxy_ips)?;
        if !ips.is_empty() {
            let mut fallback = ProxyIpOutbound::new(ips.clone());
            let doh = parse_doh_servers(&settings.doh_servers).unwrap_or_default();
            if !doh.is_empty() {
                fallback = fallback.with_resolver(Arc::new(DohResolver::new(doh)));
            }
            tracing::info!("已启用 ProxyIP 回退: {}", ips.join(", "));
            primary = Arc::new(FallbackOutbound {
                primary,
                fallbacks: vec![Arc::new(fallback)],
            });
        }
    }
    Ok(PreparedOutbound {
        outbound: primary,
        relay,
        exclude_hosts,
    })
}

fn routing_mode_of(settings: &Settings) -> &'static str {
    if settings.routing_mode == ROUTING_MODE_BLACKLIST {
        ROUTING_MODE_BLACKLIST
    } else if settings.routing_mode == ROUTING_MODE_GLOBAL {
        ROUTING_MODE_GLOBAL
    } else {
        ROUTING_MODE_BYPASS
    }
}

fn wrap_routing(
    primary: Arc<dyn Outbound>,
    settings: &Settings,
    geo: Option<Arc<GeoRules>>,
    groups: HashMap<String, Arc<dyn Outbound>>,
    named_nodes: HashMap<String, Arc<dyn Outbound>>,
    named_chains: HashMap<String, Arc<dyn Outbound>>,
    traffic: Option<Arc<TrafficStats>>,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<Arc<dyn Outbound>, String> {
    let routing_mode = routing_mode_of(settings);
    if !settings.routing_enabled || routing_mode == ROUTING_MODE_GLOBAL {
        return Ok(primary);
    }
    let rules = parse_rules(&settings.routing_rules)?;
    let default_action = if routing_mode == ROUTING_MODE_BLACKLIST {
        RouteAction::Direct
    } else {
        RouteAction::Proxy
    };
    let group_count = rules
        .iter()
        .filter(|rule| matches!(rule.action, RouteAction::Group(_)))
        .count();
    tracing::info!(
        "已启用路由规则（{} 条，模式：{}，未命中走{}）{}",
        rules.len(),
        if routing_mode == ROUTING_MODE_BLACKLIST { "黑名单" } else { "绕过大陆" },
        if default_action == RouteAction::Direct { "直连" } else { "代理" },
        if group_count > 0 {
            format!("，含 {group_count} 条按分组路由规则")
        } else {
            String::new()
        }
    );
    let mut routing = RoutingOutbound::new_with_default(rules, primary, default_action)
        .with_groups(groups)
        .with_named_outbounds(named_nodes)
        .with_chain_outbounds(named_chains);
    if let Some(geo) = geo {
        routing = routing.with_geo(geo);
    }
    if let Some(resolver) = resolver {
        let strategy = DomainStrategy::parse(&settings.dns_domain_strategy);
        if strategy != DomainStrategy::AsIs {
            tracing::info!(
                "路由域名解析策略：{}",
                if strategy == DomainStrategy::IpOnDemand {
                    "IPOnDemand"
                } else {
                    "IPIfNonMatch"
                }
            );
        }
        routing = routing.with_domain_strategy(strategy).with_resolver(resolver);
    }
    if let Some(traffic) = traffic {
        routing = routing.with_direct_counter(traffic);
    }
    Ok(Arc::new(routing))
}

async fn prepare_node_outbound_with_geo(
    node: &Node,
    settings: &Settings,
    geo: Option<Arc<GeoRules>>,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<PreparedOutbound, String> {
    let prepared = prepare_node_outbound_raw(node, settings, resolver.as_ref()).await?;
    let outbound = wrap_routing(
        prepared.outbound,
        settings,
        geo,
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
        None,
        resolver,
    )?;
    Ok(PreparedOutbound {
        outbound,
        relay: prepared.relay,
        exclude_hosts: prepared.exclude_hosts,
    })
}

struct LatencyResponse {
    reusable: bool,
}

fn chunked_body_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let line = String::from_utf8_lossy(&body[pos..pos + rel]);
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        pos += rel + 2;
        if size == 0 {
            return body[pos..].starts_with(b"\r\n")
                || body[pos..].windows(4).any(|w| w == b"\r\n\r\n");
        }
        if body.len() < pos + size + 2 {
            return false;
        }
        pos += size + 2;
    }
}

/// Reads one HTTP/1.1 response, returning the time to first byte (relative to `started`) and
/// whether the tunnel can carry another keep-alive request.
async fn read_latency_response(
    reader: &mut Box<dyn v2rayn_core::transport::TransportRead>,
    started: Instant,
) -> Result<(u64, LatencyResponse), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut ttfb_ms: Option<u64> = None;
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err("响应头过大".to_string());
        }
        match reader.recv().await.map_err(|e| format!("读取响应失败: {e}"))? {
            Some(chunk) if !chunk.is_empty() => {
                if ttfb_ms.is_none() {
                    ttfb_ms = Some(started.elapsed().as_millis() as u64);
                }
                buf.extend_from_slice(&chunk);
            }
            Some(_) => {}
            None => return Err("连接在收到响应前关闭".to_string()),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/") {
        return Err("代理返回的不是 HTTP 响应".to_string());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut close = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_ascii_lowercase();
            match name.as_str() {
                "content-length" => content_length = value.parse().ok(),
                "transfer-encoding" if value.contains("chunked") => chunked = true,
                "connection" if value.contains("close") => close = true,
                _ => {}
            }
        }
    }
    let ttfb = |ttfb_ms: Option<u64>| ttfb_ms.unwrap_or_else(|| started.elapsed().as_millis() as u64);
    let no_body = (100..200).contains(&status) || status == 204 || status == 304;
    if close || no_body {
        return Ok((ttfb(ttfb_ms), LatencyResponse { reusable: !close }));
    }
    if chunked {
        let mut body = buf[head_end..].to_vec();
        while !chunked_body_complete(&body) {
            match reader.recv().await.map_err(|e| format!("读取响应失败: {e}"))? {
                Some(chunk) => body.extend_from_slice(&chunk),
                None => return Ok((ttfb(ttfb_ms), LatencyResponse { reusable: false })),
            }
        }
        return Ok((ttfb(ttfb_ms), LatencyResponse { reusable: true }));
    }
    if let Some(len) = content_length {
        let mut body_len = buf.len() - head_end;
        while body_len < len {
            match reader.recv().await.map_err(|e| format!("读取响应失败: {e}"))? {
                Some(chunk) => body_len += chunk.len(),
                None => return Ok((ttfb(ttfb_ms), LatencyResponse { reusable: false })),
            }
        }
        return Ok((ttfb(ttfb_ms), LatencyResponse { reusable: true }));
    }
    Ok((ttfb(ttfb_ms), LatencyResponse { reusable: false }))
}

#[allow(dead_code)]
async fn measure_node(
    node: &Node,
    settings: &Settings,
    timeout: Duration,
    geo: Option<Arc<GeoRules>>,
) -> Result<u64, String> {
    let resolver = build_dns_resolver(settings).ok().flatten();
    measure_node_with_resolver(node, settings, timeout, geo, resolver).await
}

async fn measure_node_with_resolver(
    node: &Node,
    settings: &Settings,
    timeout: Duration,
    geo: Option<Arc<GeoRules>>,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64, String> {
    let test_url = settings.test_url.as_str();
    let url = Url::parse(test_url).map_err(|e| format!("测速地址无效: {e}"))?;
    if url.scheme() != "http" {
        return Err("测速地址仅支持 http://".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "测速地址缺少主机名".to_string())?
        .to_string();
    let port = url.port().unwrap_or(80);
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let prepared = prepare_node_outbound_with_geo(node, settings, geo, resolver).await?;
    let outbound = &prepared.outbound;
    let target = TargetAddr::from_host_port(&host, port);
    let request = Bytes::from(format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: v2rayN-Rust/{}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    ));
    let started = Instant::now();
    let work = async {
        let transport = outbound
            .connect_tcp(&target)
            .await
            .map_err(|e| format!("建立隧道失败: {e}"))?;
        let cold_ms = started.elapsed().as_millis() as u64;
        let (mut reader, mut writer) = transport.split();
        // 与 v2rayN 真连接延迟一致：同一隧道上连续发两次请求，取较小值（已建连后的 TTFB），
        // 不把 TCP/TLS/WS 握手与首次出站连接算进延迟。
        writer
            .send(request.clone())
            .await
            .map_err(|e| format!("发送请求失败: {e}"))?;
        let (first_ms, first) = read_latency_response(&mut reader, Instant::now()).await?;
        let mut best_ms = first_ms;
        if first.reusable {
            let started = Instant::now();
            writer
                .send(request)
                .await
                .map_err(|e| format!("发送请求失败: {e}"))?;
            let (second_ms, _) = read_latency_response(&mut reader, started).await?;
            best_ms = best_ms.min(second_ms);
        }
        Ok::<(u64, u64, Box<dyn v2rayn_core::transport::TransportWrite>), String>((
            best_ms, cold_ms, writer,
        ))
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok((ms, cold_ms, mut writer))) => {
            let _ = tokio::time::timeout(Duration::from_secs(1), writer.close()).await;
            tracing::debug!(
                "节点「{}」冷连接 {} ms，预热后真连接延迟 {} ms",
                node.name,
                cold_ms,
                ms
            );
            Ok(ms)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err("超时".to_string()),
    }
}

async fn measure_udp_node(
    node: &Node,
    settings: &Settings,
    timeout: Duration,
    geo: Option<Arc<GeoRules>>,
) -> Result<u64, String> {
    let (host, port) = probe::parse_udp_target(&settings.udp_test_target)?;
    let id: u16 = (now_ms() & 0xffff) as u16;
    let query = probe::build_dns_query(id, "www.gstatic.com");
    let prepared = prepare_node_outbound_with_geo(node, settings, geo, None).await?;
    let target = TargetAddr::from_host_port(&host, port);
    let started = Instant::now();
    match tokio::time::timeout(timeout, prepared.outbound.dns_query(&target, &query)).await {
        Ok(Ok(resp)) => {
            if !probe::valid_dns_response(id, &resp) {
                return Err("UDP 响应不是有效的 DNS 应答".to_string());
            }
            Ok(started.elapsed().as_millis() as u64)
        }
        Ok(Err(e)) => Err(format!("UDP 测试失败: {e}")),
        Err(_) => Err("超时".to_string()),
    }
}

async fn speed_download_stream(
    outbound: Arc<dyn Outbound>,
    target: &probe::SpeedTarget,
    timeout: Duration,
    deadline: Instant,
    max_bytes: u64,
) -> Result<u64, String> {
    let addr = TargetAddr::from_host_port(&target.host, target.port);
    let transport = tokio::time::timeout(timeout, outbound.connect_tcp(&addr))
        .await
        .map_err(|_| "连接测速地址超时".to_string())?
        .map_err(|e| format!("连接测速地址失败: {e}"))?;
    let mut stream: Box<dyn AsyncStream> = if target.tls {
        let config = build_client_tls_config(&[], None)
            .map_err(|e| format!("构建 TLS 配置失败: {e}"))?;
        tokio::time::timeout(
            timeout,
            tls_over_transport(transport, &target.host, config),
        )
        .await
        .map_err(|_| "TLS 握手超时".to_string())?
        .map_err(|e| format!("TLS 握手失败: {e}"))?
    } else {
        transport_into_stream(transport)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: v2rayN-Rust/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        target.path,
        target.host_header,
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("发送测速请求失败: {e}"))?;
    let mut header_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut body_started = false;
    let mut body_bytes: u64 = 0;
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        if body_bytes >= max_bytes || Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let read = tokio::time::timeout(remaining.min(Duration::from_secs(10)), stream.read(&mut buf)).await;
        match read {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if body_started {
                    body_bytes += n as u64;
                } else {
                    header_buf.extend_from_slice(&buf[..n]);
                    if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&header_buf[..pos]);
                        let status: u16 = head
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        if !(200..300).contains(&status) {
                            return Err(format!("测速地址返回 HTTP {status}"));
                        }
                        body_started = true;
                        body_bytes += (header_buf.len() - pos - 4) as u64;
                        header_buf.clear();
                    } else if header_buf.len() > 64 * 1024 {
                        return Err("测速响应头过大".to_string());
                    }
                }
            }
            Ok(Err(e)) => {
                if body_bytes == 0 {
                    return Err(format!("读取测速响应失败: {e}"));
                }
                break;
            }
            Err(_) => {
                if body_bytes == 0 {
                    return Err("测速超时".to_string());
                }
                break;
            }
        }
    }
    if !body_started {
        return Err("测速响应不完整".to_string());
    }
    Ok(body_bytes.min(max_bytes))
}

async fn measure_speed_node(
    node: &Node,
    settings: &Settings,
    geo: Option<Arc<GeoRules>>,
    target: &probe::SpeedTarget,
    concurrency: usize,
    timeout: Duration,
) -> Result<(f64, u64, u64), String> {
    let prepared = prepare_node_outbound_with_geo(node, settings, geo, None).await?;
    let outbound = prepared.outbound.clone();
    let deadline = Instant::now() + Duration::from_secs(SPEED_TEST_MAX_DURATION_SECS);
    let started = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let outbound = outbound.clone();
        let target = target.clone();
        handles.push(tokio::spawn(async move {
            speed_download_stream(
                outbound,
                &target,
                timeout,
                deadline,
                SPEED_TEST_MAX_BYTES_PER_CONN,
            )
            .await
        }));
    }
    let mut total = 0u64;
    let mut ok_count = 0usize;
    let mut first_err: Option<String> = None;
    for handle in handles {
        match handle.await {
            Ok(Ok(bytes)) => {
                total += bytes;
                ok_count += 1;
            }
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(format!("测速任务失败: {e}"));
                }
            }
        }
    }
    drop(prepared);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if ok_count == 0 || total == 0 {
        return Err(first_err.unwrap_or_else(|| "测速没有下载到数据".to_string()));
    }
    Ok((probe::speed_mbps(total, elapsed_ms), total, elapsed_ms))
}

async fn build_snapshot(state: &AppState) -> Snapshot {
    build_snapshot_since(state, None, None).await
}

async fn build_snapshot_since(
    state: &AppState,
    since_store_rev: Option<u64>,
    since_logs_rev: Option<u64>,
) -> Snapshot {
    let store_rev = state.store_rev.load(Ordering::SeqCst);
    let store_unchanged = since_store_rev == Some(store_rev);
    let (nodes, selected_id, settings, subscriptions, preferred_entries, routing_rules_parsed, routing_error, routing_items) =
        if store_unchanged {
            (
                Vec::new(),
                None,
                Settings::default(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
                Vec::new(),
            )
        } else {
            let (nodes, selected_id, settings, subscriptions) = {
                let guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.nodes.clone(),
                    guard.selected_id.clone(),
                    guard.settings.clone(),
                    guard.subscriptions.clone(),
                )
            };
            let preferred_entries = preferred_views(&settings.preferred_ips);
            let (routing_rules_parsed, routing_error) = match parse_rules(&settings.routing_rules) {
                Ok(rules) => (rule_views(&rules), None),
                Err(e) => (Vec::new(), Some(e)),
            };
            let routing_items = vec![
                RoutingItemView {
                    id: ROUTING_MODE_BYPASS.to_string(),
                    remarks: "绕过大陆(Whitelist)".to_string(),
                    active: settings.routing_mode == ROUTING_MODE_BYPASS,
                },
                RoutingItemView {
                    id: ROUTING_MODE_BLACKLIST.to_string(),
                    remarks: "黑名单(Blacklist)".to_string(),
                    active: settings.routing_mode == ROUTING_MODE_BLACKLIST,
                },
                RoutingItemView {
                    id: ROUTING_MODE_GLOBAL.to_string(),
                    remarks: "全局(Global)".to_string(),
                    active: settings.routing_mode == ROUTING_MODE_GLOBAL,
                },
            ];
            (
                nodes,
                selected_id,
                settings,
                subscriptions,
                preferred_entries,
                routing_rules_parsed,
                routing_error,
                routing_items,
            )
        };
    let (connected, listen_addr, http_listen_addr, connected_node, connected_id, tun_active) = {
        let conn_guard = state.conn.lock().await;
        match conn_guard.as_ref() {
            Some(active) if !active.task.is_finished() => (
                true,
                Some(active.addr.clone()),
                active.http_addr.clone(),
                Some(active.node_name.clone()),
                Some(active.node_id.clone()),
                active.tun.is_some(),
            ),
            _ => (false, None, None, None, None, false),
        }
    };
    let latency = state
        .latency
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut testing: Vec<String> = state
        .testing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    testing.sort();
    let (logs, logs_rev) = state.logs.snapshot_since(since_logs_rev);
    Snapshot {
        nodes,
        selected_id,
        settings,
        connected,
        listen_addr,
        http_listen_addr,
        connected_node,
        connected_id,
        logs,
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: platform_name().to_string(),
        desktop: is_desktop(),
        latency,
        testing,
        system_proxy_active: state.system_proxy_active.load(Ordering::SeqCst),
        sys_proxy_error: state.platform.sys_proxy_error(),
        preferred_entries,
        routing_rules_parsed,
        routing_error,
        tun_active,
        tun_error: state
            .tun_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        ruleset: state.ruleset_status(),
        subscriptions,
        routing_items,
        traffic: state.traffic.view(),
        node_traffic: state.traffic.node_views(),
        traffic_history: state.traffic.history_views(),
        speed: state
            .speed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        connections: state.connections.views(),
        store_rev,
        logs_rev,
    }
}

async fn stop_conn(state: &AppState) {
    let mut guard = state.conn.lock().await;
    if let Some(mut active) = guard.take() {
        if let Some(tx) = active.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = active.http_shutdown.take() {
            let _ = tx.send(());
        }
        if tokio::time::timeout(Duration::from_secs(2), &mut active.task)
            .await
            .is_err()
        {
            active.task.abort();
        }
        state.connections.close_all();
        if let Some(mut http_task) = active.http_task.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut http_task)
                .await
                .is_err()
            {
                http_task.abort();
            }
        }
        if let Some(mut relay) = active.relay.take() {
            if let Some(tx) = relay.shutdown.take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), &mut relay.task).await;
        }
        if let Some(tun) = active.tun.take() {
            tun.stop();
            tracing::info!("TUN 模式已停止");
        }
    }
    drop(guard);
    *state.geo.lock().await = None;
    clear_system_proxy(state);
}

async fn do_connect(
    state: &AppState,
    id: Option<String>,
    port: Option<u16>,
) -> Result<Snapshot, String> {
    stop_conn(state).await;
    let (node, listen_port, http_port, socks_auth, settings) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let target_id = id.or_else(|| store.selected_id.clone());
        let node = target_id
            .as_ref()
            .and_then(|target| store.nodes.iter().find(|n| &n.id == target).cloned())
            .ok_or_else(|| "请先导入并选择一个节点".to_string())?;
        let listen_port = port.unwrap_or(store.settings.listen_port);
        let http_port = store.settings.http_port;
        let username = store.settings.socks_username.trim().to_string();
        let password = store.settings.socks_password.clone();
        if username.is_empty() != password.is_empty() {
            return Err("SOCKS5 用户名与密码需同时填写或同时留空".to_string());
        }
        let socks_auth = if username.is_empty() {
            None
        } else {
            Some(Socks5Auth { username, password })
        };
        let settings = store.settings.clone();
        (node, listen_port, http_port, socks_auth, settings)
    };
    let sys_proxy_mode = settings.sys_proxy_mode.clone();
    let (all_nodes, all_subs) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (store.nodes.clone(), store.subscriptions.clone())
    };
    let policy_mode = settings.policy_mode.trim().to_string();
    let mut node = node;
    if policy_mode == "auto" {
        let candidates = policy_candidates(&all_nodes, &settings);
        if candidates.is_empty() {
            return Err("自动选择失败：策略分组内没有可用节点".to_string());
        }
        let timeout = Duration::from_secs(settings.test_timeout_secs.clamp(1, 60).min(3));
        node = auto_pick_node(&state, &candidates, timeout).await.map_err(|e| {
            tracing::error!("{e}");
            e
        })?;
    }
    if !node.supported {
        let message = node
            .error
            .clone()
            .unwrap_or_else(|| "该节点当前无法连接".to_string());
        tracing::error!("连接失败: {message}");
        return Err(message);
    }
    let geo = geo_for_settings(&state, &settings).await;
    let resolver = state.dns_resolver_for(&settings);
    let mut exclude_hosts: Vec<String> = Vec::new();
    let mut relay: Option<ChainRelay> = None;
    let (primary, display_name, display_id): (Arc<dyn Outbound>, String, String) = if policy_mode == "balance" {
        let candidates = policy_candidates(&all_nodes, &settings);
        if candidates.is_empty() {
            return Err("负载均衡失败：策略分组内没有可用节点".to_string());
        }
        let mut members: Vec<(String, Arc<dyn Outbound>)> = Vec::new();
        for member in &candidates {
            match prepare_node_outbound_raw(member, &settings, resolver.as_ref()).await {
                Ok(prepared) => {
                    exclude_hosts.extend(prepared.exclude_hosts.clone());
                    if let Some(mut member_relay) = prepared.relay {
                        if let Some(tx) = member_relay.shutdown.take() {
                            let _ = tx.send(());
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(1), &mut member_relay.task).await;
                    }
                    let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
                        prepared.outbound,
                        state.traffic.clone(),
                        Some(member.id.clone()),
                        false,
                    ));
                    members.push((member.name.clone(), counted));
                }
                Err(e) => tracing::warn!("负载均衡: 跳过节点「{}」: {e}", member.name),
            }
        }
        if members.is_empty() {
            return Err("负载均衡失败：分组内节点均无法构建出站".to_string());
        }
        let names: Vec<String> = members.iter().map(|(name, _)| name.clone()).collect();
        tracing::info!("已启用负载均衡（轮询 {} 个节点）: {}", members.len(), names.join(", "));
        (
            Arc::new(PolicyOutbound::new(members)) as Arc<dyn Outbound>,
            format!("负载均衡({} 个节点)", names.len()),
            node.id.clone(),
        )
    } else {
        let prepared = prepare_node_outbound_raw(&node, &settings, resolver.as_ref())
            .await
            .map_err(|e| {
                tracing::error!("{e}");
                e
            })?;
        exclude_hosts.extend(prepared.exclude_hosts);
        relay = prepared.relay;
        let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
            prepared.outbound,
            state.traffic.clone(),
            Some(node.id.clone()),
            false,
        ));
        (counted, node.name.clone(), node.id.clone())
    };
    let mut groups: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    let mut named_nodes: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    let mut named_chains: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    if settings.routing_enabled && routing_mode_of(&settings) != ROUTING_MODE_GLOBAL {
        if let Ok(rules) = parse_rules(&settings.routing_rules) {
            let mut group_names: Vec<String> = Vec::new();
            let mut node_names: Vec<String> = Vec::new();
            let mut chain_names: Vec<String> = Vec::new();
            for rule in &rules {
                match &rule.action {
                    RouteAction::Group(name) => {
                        if !group_names.contains(name) {
                            group_names.push(name.clone());
                        }
                    }
                    RouteAction::Node(name) => {
                        if !node_names.contains(name) {
                            node_names.push(name.clone());
                        }
                    }
                    RouteAction::Chain(name) => {
                        if !chain_names.contains(name) {
                            chain_names.push(name.clone());
                        }
                    }
                    _ => {}
                }
            }
            for name in group_names {
                let Some(group_nodes) = resolve_group_nodes(&name, &all_nodes, &all_subs) else {
                    tracing::warn!("路由分组「{name}」未找到对应的订阅分组");
                    continue;
                };
                let mut members: Vec<(String, Arc<dyn Outbound>)> = Vec::new();
                for member in &group_nodes {
                    match prepare_node_outbound_raw(member, &settings, resolver.as_ref()).await {
                        Ok(prepared) => {
                            exclude_hosts.extend(prepared.exclude_hosts.clone());
                            if let Some(mut member_relay) = prepared.relay {
                                if let Some(tx) = member_relay.shutdown.take() {
                                    let _ = tx.send(());
                                }
                                let _ = tokio::time::timeout(Duration::from_secs(1), &mut member_relay.task).await;
                            }
                            let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
                                prepared.outbound,
                                state.traffic.clone(),
                                Some(member.id.clone()),
                                false,
                            ));
                            members.push((member.name.clone(), counted));
                        }
                        Err(e) => tracing::warn!("路由分组「{name}」跳过节点「{}」: {e}", member.name),
                    }
                }
                if members.is_empty() {
                    tracing::warn!("路由分组「{name}」没有可用节点，命中时将回退到活动节点");
                    continue;
                }
                tracing::info!("已加载路由分组「{name}」（{} 个节点，轮询）", members.len());
                groups.insert(name, Arc::new(PolicyOutbound::new(members)) as Arc<dyn Outbound>);
            }
            let find_named_node = |name: &str| -> Option<Node> {
                let trimmed = name.trim();
                let lower = trimmed.to_ascii_lowercase();
                all_nodes
                    .iter()
                    .find(|n| n.id == trimmed || n.name.trim().to_ascii_lowercase() == lower)
                    .cloned()
            };
            for name in node_names {
                let Some(target) = find_named_node(&name) else {
                    tracing::warn!("指定出站「{name}」未找到对应节点，命中时将回退到活动节点");
                    continue;
                };
                match prepare_node_outbound_raw(&target, &settings, resolver.as_ref()).await {
                    Ok(prepared) => {
                        exclude_hosts.extend(prepared.exclude_hosts.clone());
                        if let Some(mut member_relay) = prepared.relay {
                            if let Some(tx) = member_relay.shutdown.take() {
                                let _ = tx.send(());
                            }
                            let _ = tokio::time::timeout(Duration::from_secs(1), &mut member_relay.task).await;
                        }
                        let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
                            prepared.outbound,
                            state.traffic.clone(),
                            Some(target.id.clone()),
                            false,
                        ));
                        tracing::info!("已加载指定出站「{name}」→ 节点「{}」", target.name);
                        named_nodes.insert(name, counted);
                    }
                    Err(e) => tracing::warn!("指定出站「{name}」构建失败（节点「{}」）: {e}", target.name),
                }
            }
            for name in chain_names {
                if let Some(target) = find_named_node(&name) {
                    match prepare_node_outbound_raw(&target, &settings, resolver.as_ref()).await {
                        Ok(prepared) => {
                            exclude_hosts.extend(prepared.exclude_hosts.clone());
                            if let Some(mut member_relay) = prepared.relay {
                                if let Some(tx) = member_relay.shutdown.take() {
                                    let _ = tx.send(());
                                }
                                let _ = tokio::time::timeout(Duration::from_secs(1), &mut member_relay.task).await;
                            }
                            let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
                                prepared.outbound,
                                state.traffic.clone(),
                                Some(target.id.clone()),
                                false,
                            ));
                            tracing::info!("已加载链式出站「{name}」→ 节点「{}」（沿用前置链式代理配置）", target.name);
                            named_chains.insert(name, counted);
                        }
                        Err(e) => tracing::warn!("链式出站「{name}」构建失败（节点「{}」）: {e}", target.name),
                    }
                    continue;
                }
                if !settings.chain_proxy.trim().is_empty() {
                    match parse_chain_spec(&settings.chain_proxy)
                        .and_then(|spec| build_chain_outbound(&spec))
                    {
                        Ok(outbound) => {
                            let counted: Arc<dyn Outbound> = Arc::new(CountingOutbound::new(
                                outbound,
                                state.traffic.clone(),
                                None,
                                false,
                            ));
                            tracing::info!("已加载链式出站「{name}」→ 前置链式代理 {}", settings.chain_proxy.trim());
                            named_chains.insert(name, counted);
                        }
                        Err(e) => tracing::warn!("链式出站「{name}」构建失败: {e}"),
                    }
                } else {
                    tracing::warn!("链式出站「{name}」未找到对应节点，且未配置前置链式代理，命中时将回退到活动节点");
                }
            }
        }
    }
    let outbound = wrap_routing(
        primary,
        &settings,
        geo,
        groups,
        named_nodes,
        named_chains,
        Some(state.traffic.clone()),
        resolver.clone(),
    )
    .map_err(|e| {
        tracing::error!("{e}");
        e
    })?;
    let socks_outbound: Arc<dyn Outbound> = outbound.clone();
    let http_outbound: Arc<dyn Outbound> = outbound.clone();
    let mut tun_stack: Option<tun::TunStack> = None;
    let mut tun_error: Option<String> = None;
    if settings.tun_enabled {
        match tun::start_platform_tun(
            socks_outbound.clone(),
            exclude_hosts.clone(),
            Some(state.resource_dir.clone()),
        )
        .await
        {
            Ok(stack) => {
                tracing::info!("TUN 模式已启动");
                tun_stack = Some(stack);
            }
            Err(e) => {
                tracing::warn!("TUN 模式启动失败: {e}");
                tun_error = Some(e);
            }
        }
    }
    *state.tun_error.lock().unwrap_or_else(|e| e.into_inner()) = tun_error;
    let auth_enabled = socks_auth.is_some();
    let mixed_listener = TcpListener::bind(("127.0.0.1", listen_port))
        .await
        .map_err(|e| {
            let message = format!("启动本地混合入站失败（127.0.0.1:{listen_port}）: {e}");
            tracing::error!("{message}");
            message
        })?;
    let addr = mixed_listener.local_addr().map_err(|e| e.to_string())?;
    let registry = state.connections.clone();
    let mixed_server = http_inbound::MixedServer::new(
        mixed_listener,
        http_outbound.clone(),
        registry.clone(),
        display_name.clone(),
        display_id.clone(),
        socks_auth.clone(),
    );
    let (mtx, mrx) = oneshot::channel::<()>();
    let mixed_task = tokio::spawn(async move {
        mixed_server
            .run_with_shutdown(async move {
                let _ = mrx.await;
            })
            .await;
        tracing::info!("本地混合入站已停止");
    });
    let (http_shutdown, http_task, http_addr) = if http_port != 0 {
        match TcpListener::bind(("127.0.0.1", http_port)).await {
            Ok(listener) => {
                let http_local = listener.local_addr().map_err(|e| e.to_string())?;
                let second = http_inbound::MixedServer::new(
                    listener,
                    http_outbound,
                    registry.clone(),
                    display_name.clone(),
                    display_id.clone(),
                    socks_auth.clone(),
                );
                let (htx, hrx) = oneshot::channel::<()>();
                let htask = tokio::spawn(async move {
                    second
                        .run_with_shutdown(async move {
                            let _ = hrx.await;
                        })
                        .await;
                    tracing::info!("第二个本地入站已停止");
                });
                (Some(htx), Some(htask), Some(format!("http://{http_local}")))
            }
            Err(e) => {
                tracing::warn!("启动第二个本地入站失败（127.0.0.1:{http_port}）: {e}");
                (None, None, None)
            }
        }
    } else {
        (None, None, None)
    };
    let addr_text = format!("mixed://{addr}");
    tracing::info!(
        "已连接节点「{}」({} {}:{}, TLS={}, 认证={}), 本地混合入站监听 127.0.0.1:{}（SOCKS5 + HTTP）",
        display_name,
        node.protocol.to_uppercase(),
        node.server,
        node.port,
        node.tls,
        if auth_enabled { "开" } else { "关" },
        addr.port()
    );
    if let Some(http_text) = &http_addr {
        tracing::info!("第二个本地入站监听 {http_text}（SOCKS5 + HTTP）");
    }
    if let Err(e) = platform::apply_sys_proxy_mode(state, &sys_proxy_mode).await {
        tracing::warn!("设置系统代理失败: {e}");
    }
    let notify_name = display_name.clone();
    *state.conn.lock().await = Some(ActiveConn {
        shutdown: Some(mtx),
        task: mixed_task,
        http_shutdown,
        http_task,
        addr: addr_text,
        http_addr,
        node_id: display_id,
        node_name: display_name,
        relay,
        tun: tun_stack,
    });
    platform::notify_state(
        state,
        "已连接",
        &format!("已连接到节点「{notify_name}」（本地入站 127.0.0.1:{}）", addr.port()),
    );
    Ok(build_snapshot(state).await)
}

async fn do_disconnect(state: &AppState) -> Result<Snapshot, String> {
    stop_conn(state).await;
    tracing::info!("已断开连接");
    platform::notify_state(state, "已断开连接", "代理连接已断开");
    Ok(build_snapshot(state).await)
}

#[tauri::command(rename_all = "snake_case")]
async fn get_snapshot(
    state: State<'_, AppState>,
    since_store_rev: Option<u64>,
    since_logs_rev: Option<u64>,
) -> Result<Snapshot, String> {
    Ok(build_snapshot_since(&state, since_store_rev, since_logs_rev).await)
}

#[tauri::command]
fn import_links(
    state: State<'_, AppState>,
    text: String,
    source: Option<String>,
) -> Result<ImportResult, String> {
    let (nodes, errors) = parse_import_text(&text, source);
    let result = apply_import(&state, nodes, errors);
    if result.added > 0 {
        tracing::info!("{}", result.message);
    } else {
        tracing::warn!("{}", result.message);
    }
    Ok(result)
}

fn read_system_clipboard() -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        let candidates: [(&str, &[&str]); 3] = [
            ("xclip", &["-selection", "clipboard", "-o"]),
            ("xsel", &["--clipboard", "--output"]),
            ("wl-paste", &["--no-newline"]),
        ];
        for (cmd, args) in candidates {
            if let Ok(out) = std::process::Command::new(cmd).args(args).output() {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                }
            }
        }
        Err("读取系统剪贴板失败：需要安装 xclip、xsel 或 wl-paste 之一".to_string())
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw",
            ])
            .output()
            .map_err(|e| format!("读取系统剪贴板失败: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "读取系统剪贴板失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("pbpaste")
            .output()
            .map_err(|e| format!("读取系统剪贴板失败: {e}"))?;
        if !out.status.success() {
            return Err("读取系统剪贴板失败".to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Err("移动端暂不支持读取系统剪贴板，请在「添加」中粘贴链接".to_string())
    }
}

#[tauri::command]
fn import_clipboard(state: State<'_, AppState>) -> Result<ImportResult, String> {
    let text = read_system_clipboard()?;
    if text.trim().is_empty() {
        return Err("剪贴板为空".to_string());
    }
    let (nodes, errors) = parse_import_text(&text, None);
    let result = apply_import(&state, nodes, errors);
    if result.added > 0 {
        tracing::info!("从剪贴板导入：{}", result.message);
    } else {
        tracing::warn!("从剪贴板导入：{}", result.message);
    }
    Ok(result)
}

fn filter_alias(nodes: Vec<Node>, pattern: &str) -> Result<Vec<Node>, String> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Ok(nodes);
    }
    let re = regex::Regex::new(pattern).map_err(|e| format!("别名正则过滤无效: {e}"))?;
    Ok(nodes.into_iter().filter(|n| re.is_match(&n.name)).collect())
}

async fn fetch_sub_nodes(
    state: &AppState,
    sub: &Subscription,
    via_proxy: bool,
) -> Result<(Vec<Node>, Vec<String>), String> {
    let url = sub.url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("订阅地址需以 http:// 或 https:// 开头".to_string());
    }
    let ua = if sub.user_agent.trim().is_empty() {
        None
    } else {
        Some(sub.user_agent.trim().to_string())
    };
    let headers = sub.headers.trim().to_string();
    parse_sub_headers(&headers)?;
    let proxy = if via_proxy {
        Some(
            state
                .proxy_endpoint()
                .await
                .ok_or_else(|| "未连接节点，无法通过代理更新订阅".to_string())?,
        )
    } else {
        None
    };
    let fetch_url = url.clone();
    let body = tokio::task::spawn_blocking(move || {
        fetch_subscription(&fetch_url, ua.as_deref(), &headers, proxy.as_deref())
    })
    .await
    .map_err(|e| format!("订阅任务失败: {e}"))??;
    let format = subscription_format_of(&sub.sub_type);
    let (nodes, errors) = parse_import_text_with_format(&body, Some(sub.id.clone()), format);
    let mut nodes = filter_alias(nodes, &sub.alias_filter)?;
    if sub.pre_resolve {
        let mut resolved: Vec<Node> = Vec::with_capacity(nodes.len());
        let mut iter = nodes.into_iter();
        loop {
            let chunk: Vec<Node> = iter.by_ref().take(8).collect();
            if chunk.is_empty() {
                break;
            }
            let out = futures::future::join_all(chunk.into_iter().map(preresolve_node)).await;
            resolved.extend(out);
        }
        nodes = resolved;
    }
    Ok((nodes, errors))
}

async fn update_subscription_inner(
    state: &AppState,
    id: &str,
    via_proxy: bool,
) -> Result<ImportResult, String> {
    let sub = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .cloned()
            .ok_or_else(|| "订阅分组不存在".to_string())?
    };
    tracing::info!(
        "正在更新订阅「{}」{}: {}",
        sub.remarks,
        if via_proxy { "（通过当前代理）" } else { "" },
        sub.url
    );
    let (nodes, errors) = fetch_sub_nodes(state, &sub, via_proxy).await?;
    if nodes.is_empty() {
        let detail = errors
            .first()
            .map(|e| format!("（{e}）"))
            .unwrap_or_default();
        let message = format!("订阅内容中没有解析到可用节点{detail}");
        tracing::warn!("{message}");
        return Err(message);
    }
    let new_links: HashSet<String> = nodes.iter().map(|n| n.link.clone()).collect();
    let removed_ids: Vec<String> = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let stale: Vec<String> = store
            .nodes
            .iter()
            .filter(|n| n.source.as_deref() == Some(id) && !new_links.contains(&n.link))
            .map(|n| n.id.clone())
            .collect();
        store
            .nodes
            .retain(|n| !(n.source.as_deref() == Some(id) && !new_links.contains(&n.link)));
        if store
            .selected_id
            .as_ref()
            .map(|sid| stale.contains(sid))
            .unwrap_or(false)
        {
            store.selected_id = store
                .nodes
                .iter()
                .find(|n| n.supported)
                .or_else(|| store.nodes.first())
                .map(|n| n.id.clone());
        }
        stale
    };
    if !removed_ids.is_empty() {
        let active_removed = {
            let guard = state.conn.lock().await;
            guard
                .as_ref()
                .map(|active| removed_ids.contains(&active.node_id))
                .unwrap_or(false)
        };
        if active_removed {
            stop_conn(state).await;
            tracing::info!("已断开连接（活动节点已从订阅移除）");
        }
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for rid in &removed_ids {
            latency.remove(rid);
        }
    }
    let removed = removed_ids.len();
    let mut result = apply_import(state, nodes, errors);
    let suffix = if removed > 0 {
        format!("，移除 {removed} 个失效节点")
    } else {
        String::new()
    };
    result.message = format!("订阅「{}」已更新：{}{suffix}", sub.remarks, result.message);
    tracing::info!("{}", result.message);
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = store.subscriptions.iter_mut().find(|s| s.id == id) {
            entry.last_update = now_ms();
        }
    }
    state.save();
    platform::notify_state(state, "订阅已更新", &result.message);
    Ok(result)
}

#[tauri::command]
async fn add_subscription(
    state: State<'_, AppState>,
    remarks: String,
    url: String,
    sub: Option<Subscription>,
) -> Result<Snapshot, String> {
    let url = url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("订阅地址需以 http:// 或 https:// 开头".to_string());
    }
    let mut remarks = remarks.trim().to_string();
    if remarks.is_empty() {
        let index = {
            let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
            store.subscriptions.len() + 1
        };
        remarks = subscription_default_name(&url, index);
    }
    let id = format!("sub-{}", &hash_id(&format!("{url}-{}", now_ms()))[..12]);
    let mut entry = Subscription {
        id: id.clone(),
        remarks: remarks.clone(),
        url,
        enabled: true,
        auto_update_interval: 0,
        alias_filter: String::new(),
        user_agent: String::new(),
        pre_resolve: false,
        headers: String::new(),
        memo: String::new(),
        sub_type: String::new(),
        last_update: 0,
    };
    if let Some(extra) = sub {
        parse_sub_headers(&extra.headers)?;
        if !extra.alias_filter.trim().is_empty() {
            regex::Regex::new(extra.alias_filter.trim())
                .map_err(|e| format!("别名正则过滤无效: {e}"))?;
        }
        entry.enabled = extra.enabled;
        entry.auto_update_interval = extra.auto_update_interval;
        entry.alias_filter = extra.alias_filter.trim().to_string();
        entry.user_agent = extra.user_agent.trim().to_string();
        entry.pre_resolve = extra.pre_resolve;
        entry.headers = extra.headers.trim().to_string();
        entry.memo = extra.memo.trim().to_string();
        entry.sub_type = extra.sub_type.trim().to_string();
    }
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.subscriptions.push(entry);
    }
    state.save();
    tracing::info!("已添加订阅分组「{remarks}」");
    match update_subscription_inner(&state, &id, false).await {
        Ok(result) => {
            tracing::info!("{}", result.message);
            Ok(build_snapshot(&state).await)
        }
        Err(e) => Err(format!("订阅分组已添加，但首次获取失败: {e}")),
    }
}

#[tauri::command]
async fn edit_subscription(
    state: State<'_, AppState>,
    sub: Subscription,
) -> Result<Snapshot, String> {
    let url = sub.url.trim().to_string();
    if !url.is_empty() && !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("订阅地址需以 http:// 或 https:// 开头".to_string());
    }
    if !sub.alias_filter.trim().is_empty() {
        regex::Regex::new(sub.alias_filter.trim())
            .map_err(|e| format!("别名正则过滤无效: {e}"))?;
    }
    parse_sub_headers(&sub.headers)?;
    let remarks = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let target = store
            .subscriptions
            .iter_mut()
            .find(|s| s.id == sub.id)
            .ok_or_else(|| "订阅分组不存在".to_string())?;
        target.remarks = if sub.remarks.trim().is_empty() {
            subscription_default_name(&url, 1)
        } else {
            sub.remarks.trim().to_string()
        };
        target.url = url;
        target.enabled = sub.enabled;
        target.auto_update_interval = sub.auto_update_interval;
        target.alias_filter = sub.alias_filter.trim().to_string();
        target.user_agent = sub.user_agent.trim().to_string();
        target.pre_resolve = sub.pre_resolve;
        target.headers = sub.headers.trim().to_string();
        target.memo = sub.memo.trim().to_string();
        target.sub_type = sub.sub_type.trim().to_string();
        target.remarks.clone()
    };
    state.save();
    tracing::info!("已修改订阅分组「{remarks}」");
    Ok(build_snapshot(&state).await)
}

async fn update_subscription_command(
    state: &AppState,
    id: &str,
    via_proxy: bool,
) -> Result<Snapshot, String> {
    match update_subscription_inner(state, id, via_proxy).await {
        Ok(result) => {
            tracing::info!("{}", result.message);
            Ok(build_snapshot(state).await)
        }
        Err(e) => {
            tracing::warn!("更新订阅失败: {e}");
            Err(e)
        }
    }
}

#[tauri::command]
async fn update_subscription(state: State<'_, AppState>, id: String) -> Result<Snapshot, String> {
    update_subscription_command(&state, &id, false).await
}

#[tauri::command]
async fn update_subscription_via_proxy(
    state: State<'_, AppState>,
    id: String,
) -> Result<Snapshot, String> {
    update_subscription_command(&state, &id, true).await
}

async fn update_all_subscriptions_inner(state: &AppState, via_proxy: bool) -> Result<String, String> {
    let ids: Vec<String> = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .subscriptions
            .iter()
            .filter(|s| s.enabled && !s.url.trim().is_empty())
            .map(|s| s.id.clone())
            .collect()
    };
    if ids.is_empty() {
        return Err("没有启用的订阅分组".to_string());
    }
    if via_proxy && state.proxy_endpoint().await.is_none() {
        return Err("未连接节点，无法通过代理更新订阅".to_string());
    }
    let mut added = 0usize;
    let mut failed = Vec::new();
    for id in &ids {
        match update_subscription_inner(state, id, via_proxy).await {
            Ok(result) => added += result.added,
            Err(e) => failed.push(e),
        }
    }
    let mut message = format!("已更新 {} 个订阅分组，新增 {added} 个节点", ids.len() - failed.len());
    if !failed.is_empty() {
        message.push_str(&format!("，失败 {} 个：{}", failed.len(), failed.join("；")));
    }
    tracing::info!("{message}");
    Ok(message)
}

#[tauri::command]
async fn update_all_subscriptions(state: State<'_, AppState>) -> Result<String, String> {
    update_all_subscriptions_inner(&state, false).await
}

#[tauri::command]
async fn update_all_subscriptions_via_proxy(
    state: State<'_, AppState>,
) -> Result<String, String> {
    update_all_subscriptions_inner(&state, true).await
}

#[tauri::command]
async fn remove_subscription(state: State<'_, AppState>, id: String) -> Result<Snapshot, String> {
    let (removed_ids, remarks) = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let remarks = store
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.remarks.clone())
            .unwrap_or_else(|| id.clone());
        store.subscriptions.retain(|s| s.id != id);
        let ids: Vec<String> = store
            .nodes
            .iter()
            .filter(|n| n.source.as_deref() == Some(id.as_str()))
            .map(|n| n.id.clone())
            .collect();
        store
            .nodes
            .retain(|n| n.source.as_deref() != Some(id.as_str()));
        if store
            .selected_id
            .as_ref()
            .map(|sid| ids.contains(sid))
            .unwrap_or(false)
        {
            store.selected_id = store
                .nodes
                .iter()
                .find(|n| n.supported)
                .or_else(|| store.nodes.first())
                .map(|n| n.id.clone());
        }
        (ids, remarks)
    };
    let active_removed = {
        let guard = state.conn.lock().await;
        guard
            .as_ref()
            .map(|active| removed_ids.contains(&active.node_id))
            .unwrap_or(false)
    };
    if active_removed {
        stop_conn(&state).await;
        tracing::info!("已断开连接（订阅分组已删除）");
    }
    {
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for rid in &removed_ids {
            latency.remove(rid);
        }
    }
    state.save();
    tracing::info!("已删除订阅分组「{remarks}」（{} 个节点）", removed_ids.len());
    Ok(build_snapshot(&state).await)
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_insecure_node(node: &Node) -> bool {
    if !matches!(node.protocol.as_str(), "vless" | "trojan") || node.tls {
        return false;
    }
    let host = node.server.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return !is_private_ip(ip);
    }
    let domain = host.trim_end_matches('.').to_ascii_lowercase();
    const PRIVATE_DOMAINS: [&str; 9] = [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    if !domain.contains('.') {
        return false;
    }
    !PRIVATE_DOMAINS
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
}

#[tauri::command]
async fn update_node(
    state: State<'_, AppState>,
    id: String,
    link: String,
    source: Option<String>,
) -> Result<Snapshot, String> {
    let link = link.trim().to_string();
    if link.is_empty() {
        return Err("分享链接不能为空".to_string());
    }
    let parsed = node_from_link(&link, source.clone());
    let name = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sub) = &source {
            if !store.subscriptions.iter().any(|s| &s.id == sub) {
                return Err("订阅分组不存在".to_string());
            }
        }
        if store
            .nodes
            .iter()
            .any(|n| n.id != id && n.link == link)
        {
            return Err("已存在相同配置的节点".to_string());
        }
        let pos = store
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or_else(|| "节点不存在".to_string())?;
        let old = store.nodes[pos].clone();
        let mut updated = parsed;
        updated.id = old.id;
        updated.name = if updated.name.trim().is_empty() {
            old.name
        } else {
            updated.name
        };
        updated.source = source;
        let name = updated.name.clone();
        store.nodes[pos] = updated;
        name
    };
    state.save();
    tracing::info!("已更新节点「{name}」");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn clone_node(state: State<'_, AppState>, id: String) -> Result<Snapshot, String> {
    let name = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let pos = store
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or_else(|| "节点不存在".to_string())?;
        let mut copy = store.nodes[pos].clone();
        let seed = format!("{}-{}-{}", copy.link, now_ms(), store.nodes.len());
        copy.id = hash_id(&seed);
        copy.name = format!("{} 副本", copy.name);
        let name = copy.name.clone();
        store.nodes.insert(pos + 1, copy);
        name
    };
    state.save();
    tracing::info!("已克隆节点「{name}」");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn move_node(
    state: State<'_, AppState>,
    id: String,
    to: String,
) -> Result<Snapshot, String> {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let pos = store
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or_else(|| "节点不存在".to_string())?;
        let source = store.nodes[pos].source.clone();
        let same: Vec<usize> = store
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.source == source)
            .map(|(i, _)| i)
            .collect();
        let idx_in = same
            .iter()
            .position(|&i| i == pos)
            .ok_or_else(|| "节点不存在".to_string())?;
        let target_in = match to.as_str() {
            "top" => 0,
            "up" => idx_in.saturating_sub(1),
            "down" => (idx_in + 1).min(same.len().saturating_sub(1)),
            "bottom" => same.len().saturating_sub(1),
            _ => return Err("未知的移动方向".to_string()),
        };
        if target_in != idx_in {
            let target_orig = same[target_in];
            let node = store.nodes.remove(pos);
            let insert_at = target_orig.min(store.nodes.len());
            store.nodes.insert(insert_at, node);
        }
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn move_node_to_sub(
    state: State<'_, AppState>,
    id: String,
    sub_id: Option<String>,
) -> Result<Snapshot, String> {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sub) = &sub_id {
            if !store.subscriptions.iter().any(|s| &s.id == sub) {
                return Err("订阅分组不存在".to_string());
            }
        }
        let node = store
            .nodes
            .iter_mut()
            .find(|n| n.id == id)
            .ok_or_else(|| "节点不存在".to_string())?;
        node.source = sub_id;
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn remove_duplicate_nodes(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let removed = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen: HashSet<String> = HashSet::new();
        let before = store.nodes.len();
        store.nodes.retain(|n| seen.insert(n.link.clone()));
        let removed = before - store.nodes.len();
        if let Some(sel) = &store.selected_id {
            if !store.nodes.iter().any(|n| &n.id == sel) {
                store.selected_id = store
                    .nodes
                    .iter()
                    .find(|n| n.supported)
                    .or_else(|| store.nodes.first())
                    .map(|n| n.id.clone());
            }
        }
        removed
    };
    state.save();
    tracing::info!("已移除 {removed} 个重复节点");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn remove_insecure_nodes(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let (removed_ids, removed) = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<String> = store
            .nodes
            .iter()
            .filter(|n| is_insecure_node(n))
            .map(|n| n.id.clone())
            .collect();
        store.nodes.retain(|n| !ids.contains(&n.id));
        if let Some(sel) = &store.selected_id {
            if ids.contains(sel) {
                store.selected_id = store
                    .nodes
                    .iter()
                    .find(|n| n.supported)
                    .or_else(|| store.nodes.first())
                    .map(|n| n.id.clone());
            }
        }
        let count = ids.len();
        (ids, count)
    };
    if !removed_ids.is_empty() {
        let active_removed = {
            let guard = state.conn.lock().await;
            guard
                .as_ref()
                .map(|active| removed_ids.contains(&active.node_id))
                .unwrap_or(false)
        };
        if active_removed {
            stop_conn(&state).await;
            tracing::info!("已断开连接（活动节点被移除）");
        }
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for rid in &removed_ids {
            latency.remove(rid);
        }
        state.save();
    }
    tracing::info!("已移除 {removed} 个不安全的配置");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn remove_invalid_nodes(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let (removed_ids, removed) = {
        let latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<String> = store
            .nodes
            .iter()
            .filter(|n| {
                latency
                    .get(&n.id)
                    .map(|r| !r.ok || r.ms.unwrap_or(0) == 0)
                    .unwrap_or(false)
            })
            .map(|n| n.id.clone())
            .collect();
        store.nodes.retain(|n| !ids.contains(&n.id));
        if let Some(sel) = &store.selected_id {
            if ids.contains(sel) {
                store.selected_id = store
                    .nodes
                    .iter()
                    .find(|n| n.supported)
                    .or_else(|| store.nodes.first())
                    .map(|n| n.id.clone());
            }
        }
        let count = ids.len();
        (ids, count)
    };
    if !removed_ids.is_empty() {
        let active_removed = {
            let guard = state.conn.lock().await;
            guard
                .as_ref()
                .map(|active| removed_ids.contains(&active.node_id))
                .unwrap_or(false)
        };
        if active_removed {
            stop_conn(&state).await;
            tracing::info!("已断开连接（活动节点被移除）");
        }
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for rid in &removed_ids {
            latency.remove(rid);
        }
        state.save();
    }
    tracing::info!("已按测试结果移除 {removed} 个无效节点");
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn sort_nodes_by_delay(state: State<'_, AppState>) -> Result<Snapshot, String> {
    {
        let latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.nodes.sort_by_key(|n| match latency.get(&n.id) {
            Some(r) if r.ok => (0u8, r.ms.unwrap_or(u64::MAX)),
            Some(_) => (2u8, 0u64),
            None => (1u8, 0u64),
        });
    }
    state.save();
    tracing::info!("已按测试结果排序节点");
    Ok(build_snapshot(&state).await)
}

#[allow(dead_code)]
async fn tcping_node(node: &Node, timeout: Duration) -> Result<u64, String> {
    tcping_node_with_resolver(node, timeout, None).await
}

async fn tcping_node_with_resolver(
    node: &Node,
    timeout: Duration,
    resolver: Option<&Arc<DnsResolver>>,
) -> Result<u64, String> {
    let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
    if let Some(resolver) = resolver {
        if let Ok(ips) = resolver.resolve(&node.server).await {
            addrs = ips
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, node.port))
                .collect();
        }
    }
    if addrs.is_empty() {
        addrs = tokio::net::lookup_host((node.server.as_str(), node.port))
            .await
            .map_err(|e| format!("解析地址失败: {e}"))?
            .collect();
    }
    if addrs.is_empty() {
        return Err("无法解析服务器地址".to_string());
    }
    let started = Instant::now();
    let mut last_err = "连接失败".to_string();
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(started.elapsed().as_millis() as u64),
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "超时".to_string(),
        }
    }
    Err(last_err)
}

#[tauri::command]
async fn test_tcping(
    state: State<'_, AppState>,
    ids: Option<Vec<String>>,
) -> Result<usize, String> {
    let (candidates, timeout, resolver) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let selected: Vec<Node> = match &ids {
            Some(list) => store
                .nodes
                .iter()
                .filter(|n| list.contains(&n.id))
                .cloned()
                .collect(),
            None => store.nodes.clone(),
        };
        let timeout = Duration::from_secs(store.settings.test_timeout_secs.clamp(1, 60));
        let settings = store.settings.clone();
        drop(store);
        (selected, timeout, state.dns_resolver_for(&settings))
    };
    let supported: Vec<Node> = candidates.into_iter().filter(|n| n.supported).collect();
    if supported.is_empty() {
        return Err("没有可测速的节点".to_string());
    }
    let semaphore = Arc::new(Semaphore::new(MAX_LATENCY_CONCURRENCY));
    let mut started = 0usize;
    for node in supported {
        {
            let mut testing = state.testing.lock().unwrap_or_else(|e| e.into_inner());
            if !testing.insert(node.id.clone()) {
                continue;
            }
        }
        started += 1;
        let latency = state.latency.clone();
        let testing = state.testing.clone();
        let semaphore = semaphore.clone();
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            let result = tcping_node_with_resolver(&node, timeout, resolver.as_ref()).await;
            let entry = match result {
                Ok(ms) => {
                    tracing::info!("节点「{}」Tcping {} ms", node.name, ms);
                    LatencyResult {
                        id: node.id.clone(),
                        ok: true,
                        ms: Some(ms),
                        error: None,
                        ts: now_ms(),
                    }
                }
                Err(e) => {
                    tracing::warn!("节点「{}」Tcping 失败: {}", node.name, e);
                    LatencyResult {
                        id: node.id.clone(),
                        ok: false,
                        ms: None,
                        error: Some(e),
                        ts: now_ms(),
                    }
                }
            };
            latency
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(node.id.clone(), entry);
            testing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&node.id);
        });
    }
    if started > 0 {
        tracing::info!("开始 Tcping 测试 {started} 个节点（超时 {}s）", timeout.as_secs());
    }
    Ok(started)
}

fn node_export_config(node: &Node) -> Result<serde_json::Value, String> {
    let cfg = parse_share_link(&node.link).map_err(|e| format!("解析节点失败: {e}"))?;
    let (protocol, settings) = match &cfg.protocol {
        ProtocolConfig::Vless { uuid } => (
            "vless",
            serde_json::json!({
                "vnext": [{
                    "address": cfg.server,
                    "port": cfg.port,
                    "users": [{ "id": uuid, "encryption": "none", "flow": "" }]
                }]
            }),
        ),
        ProtocolConfig::Trojan { password } => (
            "trojan",
            serde_json::json!({
                "servers": [{ "address": cfg.server, "port": cfg.port, "password": password }]
            }),
        ),
        ProtocolConfig::Shadowsocks { password, method: _ } => (
            "shadowsocks",
            serde_json::json!({
                "servers": [{
                    "address": cfg.server,
                    "port": cfg.port,
                    "method": cipher_name(&cfg.protocol).unwrap_or_default(),
                    "password": password
                }]
            }),
        ),
    };
    let mut stream = serde_json::json!({
        "network": transport_name(cfg.transport),
        "security": if cfg.tls { "tls" } else { "none" }
    });
    if cfg.tls {
        stream["tlsSettings"] = serde_json::json!({
            "serverName": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
            "allowInsecure": cfg.allow_insecure,
            "alpn": cfg.alpn,
        });
    }
    match cfg.transport {
        TransportKind::Ws => {
            stream["wsSettings"] = serde_json::json!({
                "path": cfg.ws_path,
                "headers": { "Host": cfg.ws_host.clone().unwrap_or_default() }
            });
        }
        TransportKind::Grpc => {
            stream["grpcSettings"] = serde_json::json!({
                "serviceName": cfg.ws_path.trim_start_matches('/'),
                "authority": cfg.ws_host.clone().unwrap_or_default()
            });
        }
        TransportKind::Xhttp => {
            stream["xhttpSettings"] = serde_json::json!({
                "path": cfg.ws_path,
                "host": cfg.ws_host.clone().unwrap_or_default()
            });
        }
    }
    Ok(serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "socks",
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": { "udp": true }
        }],
        "outbounds": [{
            "tag": "proxy",
            "protocol": protocol,
            "settings": settings,
            "streamSettings": stream
        }]
    }))
}

#[tauri::command]
fn export_node_config(state: State<'_, AppState>, id: String) -> Result<String, String> {
    let node = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .nodes
            .iter()
            .find(|n| n.id == id)
            .cloned()
            .ok_or_else(|| "节点不存在".to_string())?
    };
    let value = node_export_config(&node)?;
    serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_node_config_to_file(state: State<'_, AppState>, id: String) -> Result<String, String> {
    let (node, data_dir) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let node = store
            .nodes
            .iter()
            .find(|n| n.id == id)
            .cloned()
            .ok_or_else(|| "节点不存在".to_string())?;
        (node, state.data_dir.clone())
    };
    let value = node_export_config(&node)?;
    let text = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    let safe: String = node
        .name
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let dir = data_dir.join("exports");
    fs::create_dir_all(&dir).map_err(|e| format!("创建导出目录失败: {e}"))?;
    let path = dir.join(format!("{}.json", if safe.is_empty() { node.id.clone() } else { safe }));
    fs::write(&path, text).map_err(|e| format!("写入配置文件失败: {e}"))?;
    tracing::info!("已导出节点配置到 {}", path.display());
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
fn export_links_base64(state: State<'_, AppState>, ids: Vec<String>) -> Result<String, String> {
    let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    let links: Vec<String> = store
        .nodes
        .iter()
        .filter(|n| ids.contains(&n.id))
        .map(|n| n.link.clone())
        .collect();
    if links.is_empty() {
        return Err("请先选择节点".to_string());
    }
    Ok(STANDARD.encode(links.join("\n").as_bytes()))
}

#[tauri::command]
fn export_inner_links(state: State<'_, AppState>, ids: Vec<String>) -> Result<String, String> {
    let nodes: Vec<Node> = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .nodes
            .iter()
            .filter(|n| ids.contains(&n.id))
            .cloned()
            .collect()
    };
    if nodes.is_empty() {
        return Err("请先选择节点".to_string());
    }
    let text = inner_share::export_inner_links(&nodes)?;
    tracing::info!("已导出 {} 条 v2rayN 内部分享链接", text.lines().count());
    Ok(text)
}

#[tauri::command]
async fn export_backup(state: State<'_, AppState>) -> Result<String, String> {
    let store = {
        let guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    };
    let path = backup::write_backup_file(
        &state.data_dir,
        &store,
        env!("CARGO_PKG_VERSION"),
        now_ms(),
    )?;
    tracing::info!(
        "已导出配置备份（{} 个节点、{} 个订阅分组）到 {}",
        store.nodes.len(),
        store.subscriptions.len(),
        path.display()
    );
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
fn list_backups(state: State<'_, AppState>) -> Result<Vec<backup::BackupFileView>, String> {
    Ok(backup::list_backup_files(&state.data_dir))
}

#[tauri::command]
async fn import_backup(
    state: State<'_, AppState>,
    path: String,
    mode: String,
) -> Result<backup::BackupImportView, String> {
    let mode_norm = match mode.trim().to_ascii_lowercase().as_str() {
        "merge" => "merge",
        "overwrite" | "replace" => "overwrite",
        other => return Err(format!("未知的恢复模式: {other}（支持 overwrite / merge）")),
    };
    let resolved = backup::resolve_backup_path(&state.data_dir, &path);
    let bytes = fs::read(&resolved)
        .map_err(|e| format!("读取备份文件失败（{}）: {e}", resolved.display()))?;
    let (manifest, incoming) = backup::parse_backup_zip(&bytes)?;
    if mode_norm == "overwrite" {
        stop_conn(&state).await;
    }
    let (restored, stats) = {
        let current = {
            let guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        backup::restore_store(&current, incoming, mode_norm)?
    };
    let valid_ids: HashSet<String> = restored.nodes.iter().map(|n| n.id.clone()).collect();
    {
        let mut guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
        *guard = restored;
    }
    state.save();
    {
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        latency.retain(|id, _| valid_ids.contains(id));
        let mut speed = state.speed.lock().unwrap_or_else(|e| e.into_inner());
        speed.retain(|id, _| valid_ids.contains(id));
    }
    let message = if mode_norm == "overwrite" {
        format!(
            "已从备份恢复 {} 个节点、{} 个订阅分组（覆盖模式，设置已恢复；备份版本 {} / {}）",
            stats.added_nodes, stats.added_subs, manifest.version, manifest.app_version
        )
    } else {
        format!(
            "已合并备份：新增 {} 个节点（跳过 {} 个重复）、{} 个订阅分组（跳过 {} 个重复），保留当前设置",
            stats.added_nodes, stats.skipped_nodes, stats.added_subs, stats.skipped_subs
        )
    };
    tracing::info!("{message}");
    Ok(backup::BackupImportView {
        mode: mode_norm.to_string(),
        added_nodes: stats.added_nodes,
        skipped_nodes: stats.skipped_nodes,
        added_subs: stats.added_subs,
        skipped_subs: stats.skipped_subs,
        settings_restored: stats.settings_restored,
        message,
    })
}

#[tauri::command]
fn list_connections(state: State<'_, AppState>) -> Vec<ConnectionView> {
    state.connections.views()
}

#[tauri::command]
fn close_connection(state: State<'_, AppState>, id: u64) -> bool {
    let closed = state.connections.close(id);
    if closed {
        tracing::info!("已关闭连接 #{id}");
    }
    closed
}

#[tauri::command]
fn close_all_connections(state: State<'_, AppState>) -> usize {
    let closed = state.connections.close_all();
    tracing::info!("已关闭 {closed} 个活动连接");
    closed
}

#[tauri::command]
async fn exit_app(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(state) = app.try_state::<AppState>() {
        stop_conn(&state).await;
        clear_system_proxy(&state);
    }
    app.exit(0);
    Ok(())
}

async fn auto_update_tick(state: &AppState) {
    let now = now_ms();
    let due: Vec<(String, String)> = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store
            .subscriptions
            .iter()
            .filter(|s| s.enabled && !s.url.trim().is_empty() && s.auto_update_interval > 0)
            .filter(|s| {
                now.saturating_sub(s.last_update) >= s.auto_update_interval as u64 * 60_000
            })
            .map(|s| (s.id.clone(), s.remarks.clone()))
            .collect()
    };
    for (id, remarks) in due {
        tracing::info!("订阅「{remarks}」到达自动更新间隔（分钟），开始更新");
        match update_subscription_inner(state, &id, false).await {
            Ok(result) => tracing::info!("{}", result.message),
            Err(e) => {
                tracing::warn!("订阅「{remarks}」自动更新失败: {e}");
                let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = store.subscriptions.iter_mut().find(|s| s.id == id) {
                    entry.last_update = now_ms();
                }
            }
        }
    }
    auto_update_rulesets_tick(state).await;
}

async fn auto_update_rulesets_tick(state: &AppState) {
    let now = now_ms();
    let (hours, last, custom_geoip, custom_geosite, geoip_cached, geosite_cached) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let settings = &store.settings;
        (
            settings.ruleset_auto_update_hours,
            store.ruleset_last_update,
            !parse_url_list(&settings.geoip_urls).is_empty(),
            !parse_url_list(&settings.geosite_urls).is_empty(),
            state.rulesets.geoip_cache_exists(),
            state.rulesets.geosite_cache_exists(),
        )
    };
    if hours == 0 {
        return;
    }
    let interval_ms = hours.saturating_mul(3_600_000);
    if now.saturating_sub(last) < interval_ms {
        return;
    }
    let update_geoip = custom_geoip || geoip_cached;
    let update_geosite = custom_geosite || geosite_cached;
    if !update_geoip && !update_geosite {
        return;
    }
    tracing::info!(
        "规则集到达自动更新间隔（{hours} 小时），开始后台更新（GeoIP={update_geoip}，GeoSite={update_geosite}）"
    );
    let warnings = update_rulesets_inner(state, update_geoip, update_geosite, true, false).await;
    if warnings.is_empty() {
        tracing::info!("规则集后台自动更新完成");
    } else {
        for w in &warnings {
            tracing::warn!("规则集后台自动更新: {w}");
        }
    }
}

fn decode_qr_bytes(bytes: &[u8]) -> Result<String, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("图片解码失败: {e}"))?;
    let gray = img.to_luma8();
    let (w, h) = gray.dimensions();
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
            gray.get_pixel(x as u32, y as u32).0[0]
        });
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err("未在图片中识别到二维码".to_string());
    }
    let mut found: Vec<String> = Vec::new();
    for grid in grids {
        match grid.decode() {
            Ok((_meta, content)) => {
                if !content.trim().is_empty() {
                    found.push(content);
                }
            }
            Err(e) => return Err(format!("二维码解码失败: {e}")),
        }
    }
    if found.is_empty() {
        return Err("二维码内容为空".to_string());
    }
    Ok(found.join("\n"))
}

fn read_clipboard_image() -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        let output = std::process::Command::new("xclip")
            .args(["-selection", "clipboard", "-t", "image/png", "-o"])
            .output()
            .map_err(|e| format!("读取剪贴板图片失败: {e}"))?;
        if !output.status.success() || output.stdout.is_empty() {
            return Err("剪贴板中没有图片（可先截图或复制二维码图片）".to_string());
        }
        Ok(output.stdout)
    }
    #[cfg(target_os = "windows")]
    {
        let tmp = std::env::temp_dir().join(format!("v2rayn-qr-{}.png", now_ms()));
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $img=[System.Windows.Forms.Clipboard]::GetImage(); if($img){{ $img.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png) }}",
            tmp.display()
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .map_err(|e| format!("读取剪贴板图片失败: {e}"))?;
        if !output.status.success() {
            return Err("读取剪贴板图片失败".to_string());
        }
        let bytes = fs::read(&tmp)
            .map_err(|_| "剪贴板中没有图片（可先截图或复制二维码图片）".to_string())?;
        let _ = fs::remove_file(&tmp);
        Ok(bytes)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err("当前平台不支持读取剪贴板图片".to_string())
    }
}

#[tauri::command]
fn scan_qr_image(path: Option<String>) -> Result<String, String> {
    let bytes = match path.as_deref().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        Some(p) => fs::read(p).map_err(|e| format!("读取图片失败: {e}"))?,
        None => read_clipboard_image()?,
    };
    let text = decode_qr_bytes(&bytes)?;
    tracing::info!("已从图片识别二维码内容（{} 字符）", text.chars().count());
    Ok(text)
}

#[tauri::command]
fn qr_svg(text: String) -> Result<String, String> {
    if text.trim().is_empty() {
        return Err("内容为空".to_string());
    }
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|e| format!("生成二维码失败: {e}"))?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(qrcode::render::svg::Color("#000000"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build())
}

fn fetch_latest_release() -> Result<UpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .user_agent(&format!("v2rayN-Rust/{current}"))
        .build();
    let resp = agent
        .get("https://api.github.com/repos/dzh996214/2rayn-rs/releases/latest")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("检查更新失败: {e}"))?;
    let text = resp
        .into_string()
        .map_err(|e| format!("读取更新信息失败: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("解析更新信息失败: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_start_matches('v')
        .to_string();
    let latest = if tag.is_empty() { current.clone() } else { tag };
    let has_update = version_newer(&latest, &current);
    let assets: Vec<platform::UpdateAsset> = value
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(platform::UpdateAsset {
                        name: item.get("name")?.as_str()?.to_string(),
                        url: item.get("browser_download_url")?.as_str()?.to_string(),
                        size: item.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let picked = platform::pick_asset_for(platform_name(), &assets);
    Ok(UpdateInfo {
        current,
        latest,
        has_update,
        url: value
            .get("html_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://github.com/dzh996214/2rayn-rs/releases")
            .to_string(),
        published_at: value
            .get("published_at")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        notes: value
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(2000)
            .collect(),
        download_name: picked.as_ref().map(|a| a.name.clone()),
        download_url: picked.as_ref().map(|a| a.url.clone()),
        download_size: picked.as_ref().map(|a| a.size).unwrap_or(0),
    })
}

#[tauri::command]
fn check_update(state: State<'_, AppState>) -> Result<UpdateInfo, String> {
    let info = fetch_latest_release()?;
    if info.has_update {
        if state.platform.should_notify_version(&info.latest) {
            platform::notify_state(
                &state,
                "发现新版本",
                &format!("v2rayN-Rust v{} 已发布（当前 v{}）", info.latest, info.current),
            );
        }
    }
    Ok(info)
}

#[tauri::command]
async fn download_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<platform::UpdateProgress, String> {
    let info = fetch_latest_release()?;
    let (Some(name), Some(url)) = (info.download_name.clone(), info.download_url.clone()) else {
        return Err("未找到适用于当前系统的安装包，请前往发布页手动下载".to_string());
    };
    if !info.has_update {
        return Err(format!("当前已是最新版本 v{}", info.current));
    }
    let dest = state.data_dir.join("updates").join(&name);
    let progress_event = |phase: &str, downloaded: u64, total: u64, message: String, path: Option<String>| {
        platform::UpdateProgress {
            phase: phase.to_string(),
            downloaded,
            total,
            message,
            path,
        }
    };
    platform::emit_update_progress(
        &app,
        &progress_event(
            "downloading",
            0,
            info.download_size,
            format!("正在下载 {name}…"),
            None,
        ),
    );
    let app_for_task = app.clone();
    let dest_for_task = dest.clone();
    let url_for_task = url.clone();
    let total_hint = info.download_size;
    let download_result = tauri::async_runtime::spawn_blocking(move || {
        let mut last_emit = Instant::now();
        platform::download_file_with_progress(&url_for_task, &dest_for_task, |downloaded, total| {
            if last_emit.elapsed() < Duration::from_millis(120) {
                return;
            }
            last_emit = Instant::now();
            let total = if total > 0 { total } else { total_hint };
            let message = if total > 0 {
                format!("正在下载 {name}… {:.1}%", downloaded as f64 * 100.0 / total as f64)
            } else {
                format!("正在下载 {name}… {} KB", downloaded / 1024)
            };
            platform::emit_update_progress(
                &app_for_task,
                &platform::UpdateProgress {
                    phase: "downloading".to_string(),
                    downloaded,
                    total,
                    message,
                    path: None,
                },
            );
        })
    })
    .await
    .map_err(|e| format!("下载任务失败: {e}"))?;

    match download_result {
        Ok(bytes) => {
            let message = format!("安装包已下载到 {}", dest.display());
            let progress = progress_event(
                "downloaded",
                bytes,
                bytes,
                message,
                Some(dest.to_string_lossy().to_string()),
            );
            platform::emit_update_progress(&app, &progress);
            tracing::info!("{}", progress.message);
            platform::notify_state(
                &state,
                "更新已下载",
                &format!("v{} 安装包已下载完成，可在检查更新窗口安装", info.latest),
            );
            Ok(progress)
        }
        Err(e) => {
            tracing::warn!("下载更新失败: {e}");
            platform::emit_update_progress(
                &app,
                &platform::UpdateProgress {
                    phase: "error".to_string(),
                    message: e.clone(),
                    ..Default::default()
                },
            );
            platform::notify_state(&state, "更新下载失败", &e);
            Err(e)
        }
    }
}

#[tauri::command]
async fn install_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<platform::InstallOutcome, String> {
    let package = PathBuf::from(path.trim());
    if !package.is_file() {
        return Err(format!("安装包不存在: {}", package.display()));
    }
    platform::emit_update_progress(
        &app,
        &platform::UpdateProgress {
            phase: "installing".to_string(),
            message: "正在启动安装程序…".to_string(),
            path: Some(package.to_string_lossy().to_string()),
            ..Default::default()
        },
    );
    let outcome = match platform::install_update(&package) {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("安装更新失败: {e}");
            platform::emit_update_progress(
                &app,
                &platform::UpdateProgress {
                    phase: "error".to_string(),
                    message: e.clone(),
                    ..Default::default()
                },
            );
            platform::notify_state(&state, "更新安装失败", &e);
            return Err(e);
        }
    };
    tracing::info!("{}", outcome.message);
    platform::emit_update_progress(
        &app,
        &platform::UpdateProgress {
            phase: if outcome.restart_required { "restart" } else { "done" }.to_string(),
            message: outcome.message.clone(),
            path: Some(package.to_string_lossy().to_string()),
            ..Default::default()
        },
    );
    platform::notify_state(&state, "更新已就绪", &outcome.message);
    if outcome.exit_app {
        stop_conn(&state).await;
        clear_system_proxy(&state);
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            handle.exit(0);
        });
    }
    Ok(outcome)
}

#[tauri::command]
fn notify_user(state: State<'_, AppState>, title: String, body: String) {
    platform::notify_state(&state, &title, &body);
}

#[tauri::command]
async fn restart_as_admin(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    stop_conn(&state).await;
    clear_system_proxy(&state);
    platform::spawn_elevated_restart(&app)?;
    tracing::info!("正在以管理员身份重启应用…");
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        handle.exit(0);
    });
    Ok(())
}

fn version_newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.split('.')
            .map(|p| p.trim_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().unwrap_or(0))
            .collect()
    };
    let a = parse(latest);
    let b = parse(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

fn spawn_opener(target: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", target])
            .spawn()
            .map_err(|e| format!("打开失败: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("打开失败: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android"), not(target_os = "ios")))]
    {
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("打开失败: {e}"))?;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = target;
        return Err("移动端不支持打开文件管理器".to_string());
    }
    Ok(())
}

#[tauri::command]
fn open_data_dir(state: State<'_, AppState>) -> Result<String, String> {
    let path = state.data_dir.to_string_lossy().to_string();
    spawn_opener(&path)?;
    Ok(path)
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let url = url.trim().to_string();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("仅支持打开 http/https 链接".to_string());
    }
    spawn_opener(&url)
}

#[tauri::command]
async fn set_sys_proxy_mode(state: State<'_, AppState>, mode: String) -> Result<Snapshot, String> {
    let mode = match mode.trim() {
        "clear" => "clear",
        "nothing" => "nothing",
        "pac" => "pac",
        "set" => "set",
        other => return Err(format!("未知的系统代理模式: {other}")),
    };
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.sys_proxy_mode = mode.to_string();
        store.settings.system_proxy = mode == "set";
    }
    state.save();
    tracing::info!("系统代理设置改变 - {mode}");
    let result = platform::apply_sys_proxy_mode(&state, mode).await;
    if let Err(e) = &result {
        tracing::warn!("应用系统代理模式失败: {e}");
    }
    let snapshot = build_snapshot(&state).await;
    result?;
    Ok(snapshot)
}

#[tauri::command]
async fn remove_nodes(state: State<'_, AppState>, ids: Vec<String>) -> Result<Snapshot, String> {
    if ids.is_empty() {
        return Ok(build_snapshot(&state).await);
    }
    let active_removed = {
        let guard = state.conn.lock().await;
        guard
            .as_ref()
            .map(|active| ids.contains(&active.node_id))
            .unwrap_or(false)
    };
    if active_removed {
        stop_conn(&state).await;
        tracing::info!("已断开连接（活动节点被删除）");
    }
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.nodes.retain(|n| !ids.contains(&n.id));
        if store
            .selected_id
            .as_ref()
            .map(|id| ids.contains(id))
            .unwrap_or(false)
        {
            store.selected_id = store
                .nodes
                .iter()
                .find(|n| n.supported)
                .or_else(|| store.nodes.first())
                .map(|n| n.id.clone());
        }
    }
    {
        let mut latency = state.latency.lock().unwrap_or_else(|e| e.into_inner());
        for id in &ids {
            latency.remove(id);
        }
    }
    state.save();
    tracing::info!("已删除 {} 个节点", ids.len());
    Ok(build_snapshot(&state).await)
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
    state
        .latency
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    state
        .testing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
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
    do_connect(&state, id, port).await
}

#[tauri::command]
async fn disconnect(state: State<'_, AppState>) -> Result<Snapshot, String> {
    do_disconnect(&state).await
}

#[tauri::command]
async fn update_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    mut settings: Settings,
) -> Result<Snapshot, String> {
    if settings.listen_port == 0 {
        return Err("端口需为 1-65535 之间的整数".to_string());
    }
    if !(1..=60).contains(&settings.test_timeout_secs) {
        return Err("测速超时需在 1-60 秒之间".to_string());
    }
    if settings.http_port != 0 && settings.http_port == settings.listen_port {
        return Err("HTTP 代理端口不能与 SOCKS5 入站端口相同".to_string());
    }
    settings.test_url = settings.test_url.trim().to_string();
    if !settings.test_url.starts_with("http://") {
        return Err("测速地址需以 http:// 开头（通过代理请求 HTTP 响应测速）".to_string());
    }
    settings.socks_username = settings.socks_username.trim().to_string();
    if settings.socks_username.is_empty() != settings.socks_password.is_empty() {
        return Err("SOCKS5 用户名与密码需同时填写或同时留空".to_string());
    }
    settings.chain_proxy = settings.chain_proxy.trim().to_string();
    if !settings.chain_proxy.is_empty() {
        parse_chain_spec(&settings.chain_proxy)?;
    }
    settings.trojan_fallback = settings.trojan_fallback.trim().to_string();
    if !settings.trojan_fallback.is_empty() {
        parse_trojan_fallback(&settings.trojan_fallback)?;
    }
    settings.proxy_ips = settings.proxy_ips.trim().to_string();
    parse_proxy_ip_list(&settings.proxy_ips)?;
    settings.doh_servers = settings.doh_servers.trim().to_string();
    parse_doh_servers(&settings.doh_servers)?;
    settings.dns_servers = settings.dns_servers.trim().to_string();
    settings.dns_rules = settings.dns_rules.trim().to_string();
    settings.dns_hosts = settings.dns_hosts.trim().to_string();
    let parsed_dns_servers = parse_dns_servers(&settings.dns_servers)
        .map_err(|e| format!("DNS 服务器列表无效: {e}"))?;
    parse_dns_rules(&settings.dns_rules, &parsed_dns_servers)
        .map_err(|e| format!("DNS 分流规则无效: {e}"))?;
    parse_dns_hosts(&settings.dns_hosts).map_err(|e| format!("hosts 映射无效: {e}"))?;
    if settings.dns_cache_min_ttl == 0 || settings.dns_cache_min_ttl > 604_800 {
        return Err("DNS 缓存最小 TTL 需在 1-604800 秒之间".to_string());
    }
    if settings.dns_cache_max_ttl < settings.dns_cache_min_ttl
        || settings.dns_cache_max_ttl > 2_592_000
    {
        return Err("DNS 缓存最大 TTL 需不小于最小 TTL 且不超过 2592000 秒".to_string());
    }
    if settings.dns_cache_size > 100_000 {
        return Err("DNS 缓存条目数不能超过 100000".to_string());
    }
    settings.dns_domain_strategy = match settings.dns_domain_strategy.trim().to_ascii_lowercase().as_str() {
        "ipifnonmatch" => "ipifnonmatch".to_string(),
        "ipondemand" => "ipondemand".to_string(),
        "" | "asis" => "asis".to_string(),
        other => {
            return Err(format!(
                "未知的域名解析策略: {other}（支持 asis / ipifnonmatch / ipondemand）"
            ))
        }
    };
    if settings.ruleset_auto_update_hours > 720 {
        return Err("规则集自动更新间隔不能超过 720 小时".to_string());
    }
    settings.preferred_ips = settings.preferred_ips.trim().to_string();
    settings.routing_rules = settings.routing_rules.trim().to_string();
    parse_rules(&settings.routing_rules)?;
    settings.routing_mode = match settings.routing_mode.trim() {
        ROUTING_MODE_BLACKLIST => ROUTING_MODE_BLACKLIST.to_string(),
        ROUTING_MODE_GLOBAL => ROUTING_MODE_GLOBAL.to_string(),
        "" | ROUTING_MODE_BYPASS => ROUTING_MODE_BYPASS.to_string(),
        other => return Err(format!("未知的路由模式: {other}（支持 bypass / blacklist / global）")),
    };
    settings.sys_proxy_mode = match settings.sys_proxy_mode.trim() {
        "clear" => "clear".to_string(),
        "nothing" => "nothing".to_string(),
        "pac" => "pac".to_string(),
        "" | "set" => "set".to_string(),
        other => return Err(format!("未知的系统代理模式: {other}")),
    };
    settings.system_proxy = settings.sys_proxy_mode == "set";
    settings.main_layout = match settings.main_layout.trim() {
        "horizontal" => "horizontal".to_string(),
        "tab" => "tab".to_string(),
        _ => "vertical".to_string(),
    };
    settings.geoip_urls = settings.geoip_urls.trim().to_string();
    settings.geosite_urls = settings.geosite_urls.trim().to_string();
    for (label, text) in [("GeoIP", &settings.geoip_urls), ("GeoSite", &settings.geosite_urls)] {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.starts_with("http://") && !line.starts_with("https://") {
                return Err(format!("{label} 自定义规则集地址需以 http:// 或 https:// 开头: {line}"));
            }
        }
    }
    settings.policy_mode = match settings.policy_mode.trim() {
        "auto" => "auto".to_string(),
        "balance" => "balance".to_string(),
        "" | "off" => "off".to_string(),
        other => return Err(format!("未知的节点选择策略: {other}（支持 off / auto / balance）")),
    };
    settings.policy_group = settings.policy_group.trim().to_string();
    settings.speed_test_url = settings.speed_test_url.trim().to_string();
    if settings.speed_test_url.is_empty() {
        settings.speed_test_url = default_speed_test_url();
    }
    probe::parse_speed_url(&settings.speed_test_url)?;
    if !(1..=16).contains(&settings.speed_test_concurrency) {
        return Err("测速并发数量需在 1-16 之间".to_string());
    }
    settings.udp_test_target = settings.udp_test_target.trim().to_string();
    if settings.udp_test_target.is_empty() {
        settings.udp_test_target = default_udp_test_target();
    }
    probe::parse_udp_target(&settings.udp_test_target)?;
    settings.hotkey_show_window = settings.hotkey_show_window.trim().to_string();
    settings.hotkey_toggle_node = settings.hotkey_toggle_node.trim().to_string();
    settings.hotkey_toggle_routing = settings.hotkey_toggle_routing.trim().to_string();
    settings.hotkey_toggle_sysproxy = settings.hotkey_toggle_sysproxy.trim().to_string();
    #[cfg(desktop)]
    for (label, value) in [
        ("显示/隐藏主窗口", &settings.hotkey_show_window),
        ("切换活动节点", &settings.hotkey_toggle_node),
        ("切换路由模式", &settings.hotkey_toggle_routing),
        ("开关系统代理", &settings.hotkey_toggle_sysproxy),
    ] {
        if !value.is_empty() {
            value
                .parse::<tauri_plugin_global_shortcut::Shortcut>()
                .map_err(|e| {
                    format!("热键「{label}」格式无效: {e}（示例: CommandOrControl+Shift+V）")
                })?;
        }
    }
    let log_to_file = settings.log_to_file;
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings = settings;
    }
    state.save();
    state.logs.set_dir(if log_to_file {
        Some(state.data_dir.join("logs"))
    } else {
        None
    });
    state.traffic.flush();
    state.invalidate_dns();
    #[cfg(desktop)]
    platform::apply_global_shortcuts(&app);
    #[cfg(not(desktop))]
    let _ = &app;
    tracing::info!("设置已保存");
    Ok(build_snapshot(&state).await)
}

async fn start_node_tests(
    state: &AppState,
    supported: Vec<Node>,
    settings: Settings,
    geo: Option<Arc<GeoRules>>,
    timeout: Duration,
    mode: &'static str,
    resolver: Option<Arc<DnsResolver>>,
) -> usize {
    let semaphore = Arc::new(Semaphore::new(MAX_LATENCY_CONCURRENCY));
    let mut started = 0usize;
    for node in supported {
        {
            let mut testing = state.testing.lock().unwrap_or_else(|e| e.into_inner());
            if !testing.insert(node.id.clone()) {
                continue;
            }
        }
        started += 1;
        let latency = state.latency.clone();
        let testing = state.testing.clone();
        let settings = settings.clone();
        let geo = geo.clone();
        let resolver = resolver.clone();
        let semaphore = semaphore.clone();
        tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            let result = if mode == "udp" {
                measure_udp_node(&node, &settings, timeout, geo).await
            } else {
                measure_node_with_resolver(&node, &settings, timeout, geo, resolver).await
            };
            let label = if mode == "udp" { "UDP 延迟" } else { "延迟" };
            let entry = match result {
                Ok(ms) => {
                    tracing::info!("节点「{}」{} {} ms", node.name, label, ms);
                    LatencyResult {
                        id: node.id.clone(),
                        ok: true,
                        ms: Some(ms),
                        error: None,
                        ts: now_ms(),
                    }
                }
                Err(e) => {
                    tracing::warn!("节点「{}」{}测试失败: {}", node.name, label, e);
                    LatencyResult {
                        id: node.id.clone(),
                        ok: false,
                        ms: None,
                        error: Some(e),
                        ts: now_ms(),
                    }
                }
            };
            latency
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(node.id.clone(), entry);
            testing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&node.id);
        });
    }
    if started > 0 {
        let target = if mode == "udp" {
            settings.udp_test_target.clone()
        } else {
            settings.test_url.clone()
        };
        tracing::info!(
            "开始{}测试 {started} 个节点（{}，超时 {}s）",
            if mode == "udp" { " UDP 延迟" } else { "真连接延迟" },
            target,
            timeout.as_secs()
        );
    }
    started
}

async fn start_speed_tests(
    state: &AppState,
    supported: Vec<Node>,
    settings: Settings,
    geo: Option<Arc<GeoRules>>,
    target: probe::SpeedTarget,
    concurrency: usize,
    timeout: Duration,
) -> Result<usize, String> {
    if supported.is_empty() {
        return Err("没有可测速的节点".to_string());
    }
    let semaphore = Arc::new(Semaphore::new(MAX_SPEED_NODE_CONCURRENCY));
    let mut started = 0usize;
    for node in supported {
        {
            let mut testing = state.testing.lock().unwrap_or_else(|e| e.into_inner());
            if !testing.insert(node.id.clone()) {
                continue;
            }
        }
        started += 1;
        let speed = state.speed.clone();
        let testing = state.testing.clone();
        let settings = settings.clone();
        let geo = geo.clone();
        let semaphore = semaphore.clone();
        let target = target.clone();
        tokio::spawn(async move {
            let _permit = semaphore.acquire_owned().await.ok();
            let result = measure_speed_node(&node, &settings, geo, &target, concurrency, timeout).await;
            let entry = match result {
                Ok((mbps, bytes, elapsed_ms)) => {
                    tracing::info!(
                        "节点「{}」速度 {:.2} MB/s（{} 字节 / {} ms，{} 并发）",
                        node.name,
                        mbps,
                        bytes,
                        elapsed_ms,
                        concurrency
                    );
                    SpeedResult {
                        id: node.id.clone(),
                        ok: true,
                        mbps: Some(mbps),
                        bytes,
                        elapsed_ms,
                        error: None,
                        ts: now_ms(),
                    }
                }
                Err(e) => {
                    tracing::warn!("节点「{}」速度测试失败: {}", node.name, e);
                    SpeedResult {
                        id: node.id.clone(),
                        ok: false,
                        mbps: None,
                        bytes: 0,
                        elapsed_ms: 0,
                        error: Some(e),
                        ts: now_ms(),
                    }
                }
            };
            speed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(node.id.clone(), entry);
            testing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&node.id);
        });
    }
    if started > 0 {
        tracing::info!(
            "开始速度测试 {started} 个节点（{} 并发，{}）",
            concurrency,
            target.host
        );
    }
    Ok(started)
}

fn select_test_candidates(store: &Store, ids: &Option<Vec<String>>) -> Vec<Node> {
    match ids {
        Some(list) => store
            .nodes
            .iter()
            .filter(|n| list.contains(&n.id) && n.supported)
            .cloned()
            .collect(),
        None => store.nodes.iter().filter(|n| n.supported).cloned().collect(),
    }
}

#[tauri::command]
async fn test_nodes(
    state: State<'_, AppState>,
    ids: Option<Vec<String>>,
) -> Result<usize, String> {
    let (supported, settings) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (select_test_candidates(&store, &ids), store.settings.clone())
    };
    if supported.is_empty() {
        return Err("没有可测速的节点".to_string());
    }
    let timeout = Duration::from_secs(settings.test_timeout_secs.clamp(1, 60));
    let geo = geo_for_settings(&state, &settings).await;
    let resolver = state.dns_resolver_for(&settings);
    Ok(start_node_tests(&state, supported, settings, geo, timeout, "latency", resolver).await)
}

#[tauri::command]
async fn test_udp(
    state: State<'_, AppState>,
    ids: Option<Vec<String>>,
) -> Result<usize, String> {
    let (supported, settings) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (select_test_candidates(&store, &ids), store.settings.clone())
    };
    if supported.is_empty() {
        return Err("没有可测试的节点".to_string());
    }
    probe::parse_udp_target(&settings.udp_test_target)?;
    let timeout = Duration::from_secs(settings.test_timeout_secs.clamp(1, 60));
    let geo = geo_for_settings(&state, &settings).await;
    Ok(start_node_tests(&state, supported, settings, geo, timeout, "udp", None).await)
}

#[tauri::command]
async fn test_speed(
    state: State<'_, AppState>,
    ids: Option<Vec<String>>,
    concurrency: Option<u32>,
    url: Option<String>,
) -> Result<usize, String> {
    let (supported, settings) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (select_test_candidates(&store, &ids), store.settings.clone())
    };
    if supported.is_empty() {
        return Err("没有可测速的节点".to_string());
    }
    let url = url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| settings.speed_test_url.clone());
    let target = probe::parse_speed_url(&url)?;
    let concurrency = concurrency
        .unwrap_or(settings.speed_test_concurrency)
        .clamp(1, 16) as usize;
    let timeout = Duration::from_secs(settings.test_timeout_secs.clamp(1, 60));
    let geo = geo_for_settings(&state, &settings).await;
    start_speed_tests(&state, supported, settings, geo, target, concurrency, timeout).await
}

#[tauri::command]
async fn test_policy_group(
    state: State<'_, AppState>,
    mode: Option<String>,
) -> Result<usize, String> {
    let (supported, settings) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        (
            policy_candidates(&store.nodes, &store.settings),
            store.settings.clone(),
        )
    };
    if supported.is_empty() {
        return Err("策略分组内没有可用节点".to_string());
    }
    let timeout = Duration::from_secs(settings.test_timeout_secs.clamp(1, 60));
    let geo = geo_for_settings(&state, &settings).await;
    if mode.as_deref() == Some("speed") {
        let target = probe::parse_speed_url(&settings.speed_test_url)?;
        let concurrency = settings.speed_test_concurrency.clamp(1, 16) as usize;
        start_speed_tests(&state, supported, settings, geo, target, concurrency, timeout).await
    } else {
        let resolver = state.dns_resolver_for(&settings);
        Ok(start_node_tests(&state, supported, settings, geo, timeout, "latency", resolver).await)
    }
}

#[tauri::command]
fn clear_latency(state: State<'_, AppState>) -> Result<(), String> {
    state
        .latency
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    Ok(())
}

#[tauri::command]
fn get_autostart(app: tauri::AppHandle) -> Result<bool, String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        let _ = &app;
        return platform::autostart_is_enabled();
    }
    #[cfg(target_os = "macos")]
    {
        use tauri_plugin_autostart::ManagerExt;
        return app.autolaunch().is_enabled().map_err(|e| e.to_string());
    }
    #[cfg(not(desktop))]
    {
        let _ = &app;
        Ok(false)
    }
}

#[tauri::command]
fn set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        let _ = &app;
        platform::autostart_set(enabled).map_err(|e| format!("设置开机自启失败: {e}"))?;
        tracing::info!("开机自启已{}（静默启动 --silent）", if enabled { "开启" } else { "关闭" });
        return Ok(enabled);
    }
    #[cfg(target_os = "macos")]
    {
        use tauri_plugin_autostart::ManagerExt;
        let manager = app.autolaunch();
        if enabled {
            manager
                .enable()
                .map_err(|e| format!("开启开机自启失败: {e}"))?;
            tracing::info!("已开启开机自启");
        } else {
            manager
                .disable()
                .map_err(|e| format!("关闭开机自启失败: {e}"))?;
            tracing::info!("已关闭开机自启");
        }
        return Ok(enabled);
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, enabled);
        Err("当前平台不支持开机自启设置".to_string())
    }
}

async fn update_rulesets_inner(
    state: &AppState,
    update_geoip: bool,
    update_geosite: bool,
    include_custom: bool,
    force_load: bool,
) -> Vec<String> {
    let (needed, custom_geoip, custom_geosite) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let needed = parse_rules(&store.settings.routing_rules)
            .map(|rules| geo_codes(&rules))
            .unwrap_or_default();
        (
            needed,
            parse_url_list(&store.settings.geoip_urls),
            parse_url_list(&store.settings.geosite_urls),
        )
    };
    let mut warnings: Vec<String> = Vec::new();
    let mut updated_any = false;

    if update_geoip {
        let mut urls: Vec<String> = Vec::new();
        if include_custom {
            urls.extend(custom_geoip.iter().cloned());
        }
        urls.extend(state.rulesets.geoip_urls.iter().cloned());
        match download_ruleset(&urls, state.rulesets.timeout, state.rulesets.max_bytes).await {
            Ok(bytes) => match geo::load_geoip_selective(&bytes, &needed.0) {
                Ok((db, meta)) => {
                    let path = state.rulesets.geoip_cache_path();
                    if let Err(e) = write_ruleset_cache(&path, &bytes) {
                        warnings.push(format!("写入 GeoIP 规则集缓存失败: {e}"));
                    }
                    tracing::info!(
                        "GeoIP 规则集已更新（共 {} 个代码，按规则载入 {} 个，来源：在线下载）",
                        meta.total_codes,
                        db.len()
                    );
                    updated_any = true;
                }
                Err(e) => warnings.push(format!("GeoIP 规则集更新失败: {e}")),
            },
            Err(download_error) => {
                let path = state.rulesets.geoip_cache_path();
                let cached = fs::read(&path)
                    .map_err(|e| format!("read cache {}: {e}", path.display()))
                    .and_then(|bytes| geo::load_geoip_selective(&bytes, &needed.0));
                match cached {
                    Ok((db, meta)) => {
                        warnings.push(format!(
                            "geoip 下载失败，保留并使用本地缓存 {}: {download_error}",
                            path.display()
                        ));
                        tracing::info!(
                            "GeoIP 规则集回退本地缓存（共 {} 个代码，按规则载入 {} 个）",
                            meta.total_codes,
                            db.len()
                        );
                    }
                    Err(cache_error) => warnings.push(format!(
                        "GeoIP 规则集更新失败: {download_error}; 缓存回退失败: {cache_error}"
                    )),
                }
            }
        }
    }

    if update_geosite {
        let mut urls: Vec<String> = Vec::new();
        if include_custom {
            urls.extend(custom_geosite.iter().cloned());
        }
        urls.extend(state.rulesets.geosite_urls.iter().cloned());
        match download_ruleset(&urls, state.rulesets.timeout, state.rulesets.max_bytes).await {
            Ok(bytes) => match geo::load_geosite_selective(&bytes, &needed.1) {
                Ok((db, meta)) => {
                    let path = state.rulesets.geosite_cache_path();
                    if let Err(e) = write_ruleset_cache(&path, &bytes) {
                        warnings.push(format!("写入 GeoSite 规则集缓存失败: {e}"));
                    }
                    tracing::info!(
                        "GeoSite 规则集已更新（共 {} 个代码，按规则载入 {} 个，来源：在线下载）",
                        meta.total_codes,
                        db.len()
                    );
                    updated_any = true;
                }
                Err(e) => warnings.push(format!("GeoSite 规则集更新失败: {e}")),
            },
            Err(download_error) => {
                let path = state.rulesets.geosite_cache_path();
                let cached = fs::read(&path)
                    .map_err(|e| format!("read cache {}: {e}", path.display()))
                    .and_then(|bytes| geo::load_geosite_selective(&bytes, &needed.1));
                match cached {
                    Ok((db, meta)) => {
                        warnings.push(format!(
                            "geosite 下载失败，保留并使用本地缓存 {}: {download_error}",
                            path.display()
                        ));
                        tracing::info!(
                            "GeoSite 规则集回退本地缓存（共 {} 个代码，按规则载入 {} 个）",
                            meta.total_codes,
                            db.len()
                        );
                    }
                    Err(cache_error) => warnings.push(format!(
                        "GeoSite 规则集更新失败: {download_error}; 缓存回退失败: {cache_error}"
                    )),
                }
            }
        }
    }

    let was_loaded = state.geo.lock().await.is_some();
    if updated_any && (force_load || was_loaded) {
        *state.geo.lock().await = None;
        let _ = state.geo_rules(&needed).await;
    } else if updated_any && !was_loaded {
        *state.geo.lock().await = None;
    }
    *state.ruleset_warning.lock().unwrap_or_else(|e| e.into_inner()) =
        if warnings.is_empty() { None } else { Some(warnings.join("；")) };
    for w in &warnings {
        tracing::warn!("{w}");
    }
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.ruleset_last_update = now_ms();
    }
    state.save();
    warnings
}

#[tauri::command]
async fn update_rulesets(state: State<'_, AppState>) -> Result<Snapshot, String> {
    tracing::info!("正在更新 GeoIP / GeoSite 规则集…");
    let warnings = update_rulesets_inner(&state, true, true, true, true).await;
    if warnings.is_empty() {
        tracing::info!("GeoIP / GeoSite 规则集更新完成");
    }
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
fn preview_routing_rules(text: String) -> Result<Vec<RouteRuleView>, String> {
    Ok(rule_views(&parse_rules(&text)?))
}

#[tauri::command]
fn routing_rules_to_specs(text: String) -> Result<Vec<RuleSpec>, String> {
    rules_to_specs(&text)
}

#[tauri::command]
fn specs_to_routing_rules(specs: Vec<RuleSpec>) -> Result<String, String> {
    specs_to_rules(&specs)
}

#[tauri::command]
fn import_routing_rules_text(text: String) -> Result<Vec<RuleSpec>, String> {
    import_routing_rules(&text)
}

#[tauri::command]
fn export_routing_rules_text(specs: Vec<RuleSpec>, format: String) -> Result<String, String> {
    export_routing_rules(&specs, &format)
}

#[tauri::command]
fn parse_preferred_ips(text: String) -> Vec<PreferredIpView> {
    preferred_views(&text)
}

#[tauri::command]
async fn set_node_preferred_ip(
    state: State<'_, AppState>,
    id: String,
    key: Option<String>,
) -> Result<Snapshot, String> {
    {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let valid_keys: HashSet<String> = parse_preferred_ip_list(&store.settings.preferred_ips)
            .iter()
            .map(entry_key)
            .collect();
        if let Some(k) = &key {
            if !valid_keys.contains(k) {
                return Err("优选 IP 不在当前列表中，请先在设置页保存优选 IP 列表".to_string());
            }
        }
        let Some(node) = store.nodes.iter_mut().find(|n| n.id == id) else {
            return Err("节点不存在".to_string());
        };
        node.preferred_ip = key;
    }
    state.save();
    Ok(build_snapshot(&state).await)
}

#[tauri::command]
async fn test_doh(state: State<'_, AppState>, domain: Option<String>) -> Result<Vec<String>, String> {
    let settings = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.clone()
    };
    let domain = domain
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "cloudflare.com".to_string());
    let doh = parse_doh_servers(&settings.doh_servers)?;
    let resolver = DohResolver::new(doh);
    let started = Instant::now();
    let addrs = tokio::time::timeout(Duration::from_secs(10), resolver.resolve(&domain))
        .await
        .map_err(|_| format!("DoH 解析 {domain} 超时"))?
        .map_err(|e| format!("DoH 解析 {domain} 失败: {e}"))?;
    let ips: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
    tracing::info!(
        "DoH 解析 {domain} → {}（{} ms）",
        ips.join(", "),
        started.elapsed().as_millis()
    );
    Ok(ips)
}

#[tauri::command]
async fn test_dns(state: State<'_, AppState>, domain: Option<String>) -> Result<Vec<String>, String> {
    let settings = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        store.settings.clone()
    };
    let domain = domain
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "cloudflare.com".to_string());
    let resolver = state
        .dns_resolver_for(&settings)
        .ok_or_else(|| "未配置自定义 DNS（请在 DNS 设置中填写服务器列表或启用 DoH）".to_string())?;
    let server = resolver.server_for(&domain);
    let started = Instant::now();
    let addrs = tokio::time::timeout(Duration::from_secs(10), resolver.resolve(&domain))
        .await
        .map_err(|_| format!("DNS 解析 {domain} 超时"))?
        .map_err(|e| format!("DNS 解析 {domain} 失败: {e}"))?;
    let ips: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
    tracing::info!(
        "DNS 解析 {domain} → {}（服务器：{}，{} ms）",
        ips.join(", "),
        server.name,
        started.elapsed().as_millis()
    );
    Ok(ips)
}

#[tauri::command]
fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.logs.clear();
    Ok(())
}

#[cfg(target_os = "windows")]
fn tune_webview_memory(window: &tauri::WebviewWindow) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
    };
    use windows::core::Interface;
    let result = window.with_webview(|webview| {
        let controller = webview.controller();
        let core = match unsafe { controller.CoreWebView2() } {
            Ok(core) => core,
            Err(e) => {
                tracing::warn!("获取 WebView2 CoreWebView2 失败: {e}");
                return;
            }
        };
        if let Ok(settings) = unsafe { core.Settings() } {
            let _ = unsafe { settings.SetAreDefaultContextMenusEnabled(false) };
            let _ = unsafe { settings.SetIsStatusBarEnabled(false) };
        }
        match core.cast::<ICoreWebView2_19>() {
            Ok(webview19) => {
                if let Err(e) = unsafe {
                    webview19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW)
                } {
                    tracing::warn!("设置 WebView2 低内存模式失败: {e}");
                }
            }
            Err(e) => tracing::warn!("当前 WebView2 运行时版本不支持低内存模式: {e}"),
        }
    });
    if let Err(e) = result {
        tracing::warn!("应用 WebView2 低内存配置失败: {e}");
    }
}

#[cfg(desktop)]
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                show_main_window(app);
            }))
            .plugin(tauri_plugin_autostart::init(
                tauri_plugin_autostart::MacosLauncher::LaunchAgent,
                None,
            ))
            .plugin(tauri_plugin_global_shortcut::Builder::new().build());
    }
    builder = builder.plugin(tauri_plugin_notification::init());
    #[cfg(target_os = "android")]
    {
        builder = builder.plugin(
            tauri::plugin::Builder::<tauri::Wry>::new("vpn")
                .setup(|_app, api| {
                    let handle = api.register_android_plugin("com.v2rayn.rs", "VpnPlugin")?;
                    tun::android::set_plugin_handle(handle);
                    Ok(())
                })
                .build(),
        );
    }
    let app = builder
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
            let resource_dir = app
                .path()
                .resource_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let state = AppState::new(data_dir, logs, resource_dir);
            let silent_arg = std::env::args().any(|arg| arg == "--silent");
            let start_hidden = silent_arg || {
                let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                store.settings.silent_start
            };
            tracing::info!(
                "v2rayN Rust {} 已启动 ({}){}",
                env!("CARGO_PKG_VERSION"),
                platform_name(),
                if silent_arg { " --silent" } else { "" }
            );
            #[cfg(desktop)]
            state.platform.set_app(app.handle().clone());
            app.manage(state);
            {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        let state = handle.state::<AppState>();
                        auto_update_tick(&state).await;
                        state.traffic.flush();
                    }
                });
            }
            #[cfg(desktop)]
            {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_title(&format!(
                        "v2rayN - V{} - X64",
                        env!("CARGO_PKG_VERSION")
                    ));
                    if start_hidden {
                        let _ = window.hide();
                    }
                    #[cfg(target_os = "windows")]
                    tune_webview_memory(&window);
                }
                if let Err(e) = platform::setup_tray(app) {
                    tracing::warn!("初始化系统托盘失败: {e}");
                }
                platform::apply_global_shortcuts(app.handle());
                let tray_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        platform::refresh_tray_menu(&tray_handle);
                    }
                });
            }
            #[cfg(not(desktop))]
            let _ = start_hidden;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if let Some(state) = window.try_state::<AppState>() {
                    let minimize = {
                        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                        store.settings.minimize_to_tray
                    };
                    if minimize {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            import_links,
            import_clipboard,
            update_subscription,
            remove_subscription,
            remove_nodes,
            remove_node,
            select_node,
            connect,
            disconnect,
            update_settings,
            test_nodes,
            clear_latency,
            get_autostart,
            set_autostart,
            clear_logs,
            parse_preferred_ips,
            set_node_preferred_ip,
            test_doh,
            update_rulesets,
            preview_routing_rules,
            routing_rules_to_specs,
            specs_to_routing_rules,
            import_routing_rules_text,
            export_routing_rules_text,
            test_dns,
            add_subscription,
            edit_subscription,
            update_all_subscriptions,
            update_node,
            clone_node,
            move_node,
            move_node_to_sub,
            remove_duplicate_nodes,
            remove_insecure_nodes,
            remove_invalid_nodes,
            sort_nodes_by_delay,
            test_tcping,
            test_udp,
            test_speed,
            test_policy_group,
            update_subscription_via_proxy,
            update_all_subscriptions_via_proxy,
            export_node_config,
            export_node_config_to_file,
            export_links_base64,
            export_inner_links,
            export_backup,
            list_backups,
            import_backup,
            list_connections,
            close_connection,
            close_all_connections,
            qr_svg,
            exit_app,
            check_update,
            download_update,
            install_update,
            restart_as_admin,
            notify_user,
            open_data_dir,
            open_url,
            set_sys_proxy_mode,
            scan_qr_image
        ])
        .build(tauri::generate_context!())
        .expect("error while building v2rayN Rust application");
    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<AppState>() {
                tauri::async_runtime::block_on(async {
                    stop_conn(&state).await;
                });
                clear_system_proxy(&state);
                state.traffic.flush();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2rayn_core::Socks5Server;

    const VLESS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws%3Fed%3D2048#Tokyo-01";
    const TROJAN: &str = "trojan://secret-pass@trojan.example.com:443?security=tls&type=ws&path=%2Ftr#Trojan-01";
    const SS: &str = "ss://YWVzLTEyOC1nY206cGFzcw==@ss.example.com:443#SS-01";
    const VLESS_XHTTP: &str = "vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?encryption=none&security=tls&sni=xhttp.example.com&type=xhttp&host=xhttp.example.com&path=%2Fxhttp%3Fmode%3Dstream-one#XHTTP-01";
    const TROJAN_GRPC: &str = "trojan://secret-pass@grpc.example.com:443?security=tls&type=grpc&servicename=mysvc&authority=grpc.example.com#gRPC-01";
    const VLESS_ECH: &str = "vless://11111111-2222-3333-4444-555555555555@ech.example.com:443?encryption=none&security=tls&sni=ech.example.com&type=ws&path=%2Fws&ech=cloudflare.com%2Bhttps%3A%2F%2Fcloudflare-dns.com%2Fdns-query#ECH-01";
    const VLESS_SS_ENC: &str = "vless://11111111-2222-3333-4444-555555555555@ssws.example.com:443?encryption=none&security=tls&sni=ssws.example.com&type=ws&path=%2Fss%3Fenc%3Daes-256-gcm&enc=aes-256-gcm#SS-WS-01";
    const VLESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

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
        assert_eq!(vless.transport, "ws");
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
    fn supports_phase2_protocols_and_transports() {
        let ss = node_from_link(SS, None);
        assert!(ss.supported, "ss error: {:?}", ss.error);
        assert_eq!(ss.protocol, "ss");
        assert_eq!(ss.transport, "ws");
        assert_eq!(ss.cipher.as_deref(), Some("aes-128-gcm"));
        assert_eq!(ss.name, "SS-01");
        assert_eq!(ss.server, "ss.example.com");

        let xhttp = node_from_link(VLESS_XHTTP, None);
        assert!(xhttp.supported, "xhttp error: {:?}", xhttp.error);
        assert_eq!(xhttp.transport, "xhttp");
        assert_eq!(xhttp.name, "XHTTP-01");
        assert!(xhttp.ws_path.starts_with("/xhttp"), "ws_path={}", xhttp.ws_path);

        let grpc = node_from_link(TROJAN_GRPC, None);
        assert!(grpc.supported, "grpc error: {:?}", grpc.error);
        assert_eq!(grpc.protocol, "trojan");
        assert_eq!(grpc.transport, "grpc");
        assert_eq!(grpc.name, "gRPC-01");
        assert_eq!(grpc.ws_path, "/mysvc");
        assert_eq!(grpc.ws_host.as_deref(), Some("grpc.example.com"));

        let ech = node_from_link(VLESS_ECH, None);
        assert!(ech.supported, "ech error: {:?}", ech.error);
        assert_eq!(
            ech.ech.as_deref(),
            Some("cloudflare.com+https://cloudflare-dns.com/dns-query")
        );

        let ss_enc = node_from_link(VLESS_SS_ENC, None);
        assert!(ss_enc.supported, "enc error: {:?}", ss_enc.error);
        assert_eq!(ss_enc.protocol, "ss");
        assert_eq!(ss_enc.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(ss_enc.transport, "ws");
    }

    #[test]
    fn vmess_is_marked_unsupported() {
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
    fn rebuilt_links_roundtrip_through_core_parser() {
        for link in [VLESS, TROJAN, SS, VLESS_XHTTP, TROJAN_GRPC, VLESS_ECH, VLESS_SS_ENC] {
            let cfg = parse_share_link(link).expect("parse original link");
            let rebuilt = link_from_config(&cfg, "round-trip");
            let cfg2 = parse_share_link(&rebuilt)
                .unwrap_or_else(|e| panic!("rebuilt link failed to parse: {e}\n{rebuilt}"));
            assert_eq!(protocol_name(&cfg.protocol), protocol_name(&cfg2.protocol), "link={link}");
            assert_eq!(cfg.transport, cfg2.transport, "link={link}");
            assert_eq!(cfg.server, cfg2.server, "link={link}");
            assert_eq!(cfg.port, cfg2.port, "link={link}");
            assert_eq!(cfg.tls, cfg2.tls, "link={link}");
            assert_eq!(cfg.sni, cfg2.sni, "link={link}");
            assert_eq!(cfg.ws_path, cfg2.ws_path, "link={link}");
            assert_eq!(cfg.ws_host, cfg2.ws_host, "link={link}");
            assert_eq!(cfg.early_data, cfg2.early_data, "link={link}");
            assert_eq!(ech_label(&cfg), ech_label(&cfg2), "link={link}");
            assert_eq!(cfg.allow_insecure, cfg2.allow_insecure, "link={link}");
            assert_eq!(cfg.ech_config_list, cfg2.ech_config_list, "link={link}");
            let node = node_from_link(&rebuilt, None);
            assert!(node.supported, "rebuilt node unsupported: {:?} link={rebuilt}", node.error);
            assert_eq!(node.name, "round-trip");
        }
    }

    #[test]
    fn subscription_allow_insecure_and_ech_survive_import() {
        let ech_bytes = vec![0xfe, 0x0d, 0x00, 0x41, 0x01, 0x02, 0x03];
        let ech_b64 = STANDARD.encode(&ech_bytes);
        let clash = format!(
            r#"proxies:
  - name: clash-insecure
    type: vless
    server: insecure.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: insecure.example.com
    network: ws
    ws-opts:
      path: /ws
    skip-cert-verify: true
    ech-opts:
      enable: true
      config: "{ech_b64}"
"#
        );
        let (nodes, errors) = parse_import_text(&clash, Some("clash".into()));
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!(nodes.len(), 1, "nodes: {nodes:?}");
        let node = &nodes[0];
        assert!(node.supported, "error: {:?}", node.error);
        assert_eq!(
            node.ech.as_deref(),
            Some(format!("ECHConfigList ({} 字节)", ech_bytes.len()).as_str())
        );
        assert!(node.link.contains("allowInsecure=1"), "link={}", node.link);
        assert!(node.link.contains("ech_config="), "link={}", node.link);
        let cfg = parse_share_link(&node.link).expect("rebuilt link parses");
        assert!(cfg.allow_insecure, "link={}", node.link);
        assert_eq!(cfg.ech_config_list.as_deref(), Some(ech_bytes.as_slice()), "link={}", node.link);
    }

    #[test]
    fn imports_dedups_and_selects_first_supported() {
        let dir = std::env::temp_dir().join(format!("v2rayn-app-test-{}", now_ms()));
        let state = AppState::new(dir.clone(), Arc::new(LogBuffer::default()), PathBuf::new());
        let text = format!("{SS}\n{VLESS}\n{TROJAN}\n{VLESS}");
        let (nodes, errors) = parse_import_text(&text, Some("unit".into()));
        assert_eq!(nodes.len(), 3);
        assert!(errors.is_empty());
        let result = apply_import(&state, nodes, errors);
        assert_eq!(result.added, 3);
        assert_eq!(result.unsupported, 0);
        let (nodes2, errors2) = parse_import_text(&text, Some("unit".into()));
        let result2 = apply_import(&state, nodes2, errors2);
        assert_eq!(result2.added, 0);
        assert_eq!(result2.duplicates, 3);
        let store = state.store.lock().unwrap();
        assert_eq!(store.nodes.len(), 3);
        let selected = store.selected_id.clone().expect("selection");
        let node = store.nodes.iter().find(|n| n.id == selected).unwrap();
        assert!(node.supported);
        assert_eq!(node.name, "SS-01");
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn imports_clash_and_singbox_subscriptions_via_core_parser() {
        let clash = r#"
proxies:
  - name: clash-xhttp
    type: vless
    server: clash.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: xhttp
    tls: true
    servername: clash.example.com
    ws-opts:
      path: /clash-xhttp
      headers:
        Host: clash.example.com
"#;
        let (nodes, errors) = parse_import_text(clash, Some("clash".into()));
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!(nodes.len(), 1, "nodes: {nodes:?}");
        let node = &nodes[0];
        assert!(node.supported, "error: {:?}", node.error);
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.transport, "xhttp");
        assert_eq!(node.server, "clash.example.com");
        assert_eq!(node.ws_path, "/clash-xhttp");
        let reparsed = parse_share_link(&node.link).expect("rebuilt clash link parses");
        assert_eq!(transport_name(reparsed.transport), "xhttp");

        let singbox = r#"{
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "sb-ss",
      "server": "sb.example.com",
      "server_port": 443,
      "method": "aes-256-gcm",
      "password": "11111111-2222-3333-4444-555555555555",
      "plugin": "v2ray-plugin",
      "plugin_opts": "tls;host=sb.example.com;path=/sb"
    }
  ]
}"#;
        let (nodes, errors) = parse_import_text(singbox, Some("singbox".into()));
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!(nodes.len(), 1, "nodes: {nodes:?}");
        let node = &nodes[0];
        assert!(node.supported, "error: {:?}", node.error);
        assert_eq!(node.protocol, "ss");
        assert_eq!(node.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(node.server, "sb.example.com");
        assert!(node.tls);
        let reparsed = parse_share_link(&node.link).expect("rebuilt sing-box link parses");
        assert_eq!(protocol_name(&reparsed.protocol), "ss");
    }

    #[test]
    fn legacy_store_json_uses_defaults_for_new_settings() {
        let store: Store = serde_json::from_str(
            r#"{"nodes":[],"selected_id":null,"settings":{"listen_port":1080}}"#,
        )
        .unwrap();
        assert_eq!(store.settings.listen_port, 1080);
        assert_eq!(store.settings.http_port, 10809);
        assert_eq!(store.settings.test_url, "http://www.gstatic.com/generate_204");
        assert_eq!(store.settings.test_timeout_secs, 5);
        assert!(store.settings.system_proxy);
        assert!(!store.settings.minimize_to_tray);
        assert!(store.settings.socks_username.is_empty());
        assert!(store.settings.socks_password.is_empty());
        assert!(store.settings.chain_proxy.is_empty());
        assert!(store.settings.trojan_fallback.is_empty());
        assert!(store.settings.proxy_ips.is_empty());
        assert!(store.settings.doh_servers.is_empty());
        assert!(!store.settings.use_doh);
        assert!(store.settings.preferred_ips.is_empty());
        assert!(store.settings.routing_enabled);
        assert!(store.settings.routing_rules.contains("ip:192.168.0.0/16,direct"));
        assert!(store.settings.routing_rules.contains("domain:cn,direct"));
        assert_eq!(store.settings.routing_mode, "bypass");
        assert!(!store.settings.tun_enabled);
        assert_eq!(store.settings.speed_test_url, "https://speed.cloudflare.com/__down?bytes=10000000");
        assert_eq!(store.settings.speed_test_concurrency, 4);
        assert_eq!(store.settings.udp_test_target, "dns:8.8.8.8");
    }

    #[test]
    fn legacy_node_json_defaults_transport_fields() {
        let node: Node = serde_json::from_str(
            r#"{"id":"x","name":"old","link":"vless://a@b:443","protocol":"vless","server":"b","port":443,"tls":true,"sni":null,"ws_path":"/","ws_host":null,"early_data":null,"supported":true,"error":null}"#,
        )
        .unwrap();
        assert_eq!(node.transport, "ws");
        assert!(node.cipher.is_none());
        assert!(node.ech.is_none());
        assert!(node.preferred_ip.is_none());
    }

    #[test]
    fn parses_chain_fallback_and_doh_settings() {
        let socks = parse_chain_spec("socks5://user:p%40ss@127.0.0.1:1080").unwrap();
        assert_eq!(socks.kind, "socks5");
        assert_eq!(socks.host, "127.0.0.1");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.username.as_deref(), Some("user"));
        assert_eq!(socks.password.as_deref(), Some("p@ss"));

        let http = parse_chain_spec("http://proxy.example.com").unwrap();
        assert_eq!((http.kind.as_str(), http.host.as_str(), http.port), ("http", "proxy.example.com", 80));
        assert!(http.username.is_none());

        let https = parse_chain_spec("https://u:p@edge.example.com:8443").unwrap();
        assert_eq!((https.kind.as_str(), https.port), ("https", 8443));
        assert_eq!(https.username.as_deref(), Some("u"));

        assert!(parse_chain_spec("").is_err());
        assert!(parse_chain_spec("turn://u:p@h:3478").is_err());
        assert!(parse_chain_spec("socks5://host:0").is_err());

        let (host, port, password) = parse_trojan_fallback("trojan://sec%40ret@trojan.example.com:443").unwrap();
        assert_eq!((host.as_str(), port, password.as_str()), ("trojan.example.com", 443, "sec@ret"));
        assert!(parse_trojan_fallback("trojan://@host:443").is_err());
        assert!(parse_trojan_fallback("socks5://x@h:1").is_err());

        let ips = parse_proxy_ip_list("ProxyIP.US.CMLiussss.net\n1.2.3.4:8443, [2001:db8::1]:443\n# comment\n1.2.3.4:8443").unwrap();
        assert_eq!(
            ips,
            vec![
                "ProxyIP.US.CMLiussss.net:443".to_string(),
                "1.2.3.4:8443".to_string(),
                "[2001:db8::1]:443".to_string()
            ]
        );
        assert!(parse_proxy_ip_list("bad:port").is_err());

        let doh = parse_doh_servers("https://223.5.5.5/dns-query, https://dns.alidns.com/resolve\nhttps://223.5.5.5/dns-query").unwrap();
        assert_eq!(
            doh,
            vec![
                "https://223.5.5.5/dns-query".to_string(),
                "https://dns.alidns.com/resolve".to_string()
            ]
        );
        assert!(parse_doh_servers("223.5.5.5").is_err());
        assert!(parse_doh_servers("ftp://x/y").is_err());
    }

    #[test]
    fn preferred_ip_views_parse_chain_and_mask_password() {
        let text = "1.2.3.4#node-one\n5.6.7.8:8443#node-two$socks5://user:pass@proxy.example.com:1080,9.9.9.9:443#node-three";
        let views = preferred_views(text);
        assert_eq!(views.len(), 3);
        assert_eq!(views[0].key, "1.2.3.4:443");
        assert_eq!(views[0].name, "node-one");
        assert!(views[0].chain.is_none());
        assert_eq!(views[1].key, "5.6.7.8:8443");
        assert_eq!(views[1].name, "node-two");
        assert_eq!(views[1].chain.as_deref(), Some("socks5://user:***@proxy.example.com:1080"));
        assert_eq!(views[2].key, "9.9.9.9:443");
        assert!(views[2].chain.is_none());
    }

    #[test]
    fn preferred_ip_override_keeps_authority_and_sni() {
        let link = "vless://11111111-2222-3333-4444-555555555555@edge.example.com:8443?encryption=none&security=tls&type=ws&path=%2Fws#Edge";
        let mut cfg = parse_share_link(link).unwrap();
        assert_eq!(cfg.host_header(), "edge.example.com:8443");
        assert!(cfg.sni.is_none());
        let mut node = node_from_link(link, None);
        node.preferred_ip = Some("1.2.3.4:2053".to_string());
        let mut settings = Settings::default();
        settings.preferred_ips = "1.2.3.4:2053#HK-01$socks5://user:pass@127.0.0.1:1080\n5.6.7.8#JP".to_string();

        let chain = apply_preferred_ip(&mut cfg, &node, &settings)
            .unwrap()
            .expect("chain from preferred entry");
        assert_eq!(chain.kind, "socks5");
        assert_eq!(chain.host, "127.0.0.1");
        assert_eq!(chain.port, 1080);
        assert_eq!(chain.username.as_deref(), Some("user"));
        assert_eq!(chain.password.as_deref(), Some("pass"));
        assert_eq!(cfg.server, "1.2.3.4");
        assert_eq!(cfg.port, 2053);
        assert_eq!(cfg.ws_host.as_deref(), Some("edge.example.com:8443"));
        assert_eq!(cfg.sni.as_deref(), Some("edge.example.com"));
        assert_eq!(cfg.host_header(), "edge.example.com:8443");

        point_config_at_relay(&mut cfg, 55555);
        assert_eq!(cfg.server, "127.0.0.1");
        assert_eq!(cfg.port, 55555);
        assert_eq!(cfg.host_header(), "edge.example.com:8443");
        assert_eq!(cfg.sni.as_deref(), Some("edge.example.com"));

        node.preferred_ip = Some("9.9.9.9:443".to_string());
        let mut cfg2 = parse_share_link(link).unwrap();
        assert!(apply_preferred_ip(&mut cfg2, &node, &settings).is_err());
    }

    async fn echo_roundtrip_via(outbound: &Arc<dyn Outbound>, echo_port: u16) -> Vec<u8> {
        let target = TargetAddr::from_host_port("127.0.0.1", echo_port);
        let transport = outbound.connect_tcp(&target).await.expect("connect through outbound");
        let (mut reader, mut writer) = transport.split();
        writer.send(Bytes::from_static(b"hello-chain")).await.unwrap();
        let payload = tokio::time::timeout(Duration::from_secs(10), async {
            let mut got = Vec::new();
            while got.len() < b"hello-chain".len() {
                match reader.recv().await.unwrap() {
                    Some(chunk) => got.extend_from_slice(&chunk),
                    None => break,
                }
            }
            got
        })
        .await
        .expect("echo timeout");
        let _ = writer.close().await;
        payload
    }

    #[tokio::test]
    async fn front_chain_relay_through_socks5_preserves_host_header() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID)).await.unwrap();
        let worker_addr = worker.local_addr();
        let records = worker.records.clone();
        worker.spawn();

        let proxy = Socks5Server::bind(
            ("127.0.0.1", 0),
            None,
            Arc::new(v2rayn_core::DirectOutbound::default()),
        )
        .await
        .unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = proxy.run_with_shutdown(std::future::pending::<()>()).await;
        });

        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{}?encryption=none&security=none&type=ws&host=example.com&path=%2Fvideo%2Ftest%3Fed%3D2560#Chain-Node",
            worker_addr.port()
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);
        let mut settings = Settings::default();
        settings.routing_enabled = false;
        settings.chain_proxy = format!("socks5://127.0.0.1:{}", proxy_addr.port());
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let outbound = prepared.outbound.clone();
        let echoed = echo_roundtrip_via(&outbound, echo_addr.port()).await;
        assert_eq!(&echoed, b"hello-chain");

        let records = records.lock().unwrap().clone();
        let last = records.last().expect("worker record");
        assert_eq!(last.host_header, "example.com");
        assert!(last.path.starts_with("/video/test"), "path={}", last.path);
        assert!(last.early_data, "early data should be used: {last:?}");
    }

    #[tokio::test]
    async fn routing_rules_direct_and_block_bypass_the_node() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{dead_port}?encryption=none&security=none&type=ws&path=%2Fvideo%2Ftest#Dead-Node"
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);

        let mut settings = Settings::default();
        settings.routing_enabled = true;
        settings.routing_rules = "127.0.0.1,direct".to_string();
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let outbound = prepared.outbound.clone();
        let echoed = echo_roundtrip_via(&outbound, echo_addr.port()).await;
        assert_eq!(&echoed, b"hello-chain");

        settings.routing_rules = "127.0.0.1,block".to_string();
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let err = prepared
            .outbound
            .connect_tcp(&TargetAddr::from_host_port("127.0.0.1", echo_addr.port()))
            .await
            .err()
            .expect("blocked")
            .to_string();
        assert!(err.contains("阻止"), "block error: {err}");

        // routing disabled: the dead node is used, so the connection fails.
        settings.routing_enabled = false;
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        assert!(prepared
            .outbound
            .connect_tcp(&TargetAddr::from_host_port("127.0.0.1", echo_addr.port()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn trojan_fallback_and_proxyip_fallback_take_over_when_node_fails() {
        use v2rayn_core::protocol::trojan::parse_request;

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };

        // Raw Trojan fallback server: parses the Trojan request and echoes the rest.
        let trojan_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trojan_port = trojan_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = trojan_listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let raw_index = loop {
                        let mut tmp = [0u8; 4096];
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Ok(parsed) = parse_request(&buf, VLESS_UUID) {
                            break parsed.raw_index;
                        }
                    };
                    if buf.len() > raw_index {
                        let rest = buf.split_off(raw_index);
                        let _ = stream.write_all(&rest).await;
                    }
                    let mut tmp = [0u8; 4096];
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&tmp[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{dead_port}?encryption=none&security=none&type=ws&path=%2Fvideo%2Ftest#Dead-Node"
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);

        let mut settings = Settings::default();
        settings.routing_enabled = false;
        settings.trojan_fallback = format!("trojan://{VLESS_UUID}@127.0.0.1:{trojan_port}");
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let outbound = prepared.outbound.clone();
        let echoed = echo_roundtrip_via(&outbound, echo_addr.port()).await;
        assert_eq!(&echoed, b"hello-chain");

        // ProxyIP fallback: direct connect to a dead target fails, so the candidate echo server is used.
        let mut settings = Settings::default();
        settings.routing_enabled = false;
        settings.proxy_ips = format!("127.0.0.1:{}", echo_addr.port());
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let outbound = prepared.outbound.clone();
        let echoed = echo_roundtrip_via(&outbound, dead_port).await;
        assert_eq!(&echoed, b"hello-chain");
    }

    async fn spawn_test_http_server(
        response: Option<&'static [u8]>,
    ) -> (u16, Arc<Mutex<Vec<usize>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counts: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let counts_task = counts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let counts = counts_task.clone();
                tokio::spawn(async move {
                    let idx = {
                        let mut guard = counts.lock().unwrap();
                        guard.push(0);
                        guard.len() - 1
                    };
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let n = match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..pos + 4);
                            counts.lock().unwrap()[idx] += 1;
                            if let Some(resp) = response {
                                if stream.write_all(resp).await.is_err() {
                                    return;
                                }
                                let _ = stream.flush().await;
                                let text = String::from_utf8_lossy(resp).to_ascii_lowercase();
                                if text.contains("connection: close") {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (port, counts)
    }

    async fn mock_latency_node(worker_port: u16, http_port: u16, name: &str) -> (Node, Settings) {
        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{worker_port}?encryption=none&security=none&type=ws&path=%2Fvideo%2Ftest%3Fed%3D2048#{name}"
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);
        let mut settings = Settings::default();
        settings.routing_enabled = false;
        settings.test_url = format!("http://127.0.0.1:{http_port}/generate_204");
        (node, settings)
    }

    #[tokio::test]
    async fn measure_node_reports_warm_keepalive_ttfb() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let (http_port, counts) = spawn_test_http_server(Some(
            b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
        ))
        .await;
        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
            .await
            .unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, settings) = mock_latency_node(worker_port, http_port, "KeepAlive").await;
        let ms = measure_node(&node, &settings, Duration::from_secs(5), None)
            .await
            .unwrap();
        assert!(ms < 1000, "warm ping should be quick, got {ms}ms");
        assert_eq!(
            counts.lock().unwrap().clone(),
            vec![2],
            "warmup and measured request should share one keep-alive tunnel"
        );
    }

    #[tokio::test]
    async fn measure_node_handles_connection_close() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let (http_port, counts) = spawn_test_http_server(Some(
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        ))
        .await;
        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
            .await
            .unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, settings) = mock_latency_node(worker_port, http_port, "Close").await;
        let ms = measure_node(&node, &settings, Duration::from_secs(5), None)
            .await
            .unwrap();
        assert!(ms < 1000, "got {ms}ms");
        assert_eq!(counts.lock().unwrap().clone(), vec![1]);
    }

    #[tokio::test]
    async fn measure_node_drains_keepalive_body_before_second_request() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let responses: [&'static [u8]; 2] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ];
        for response in responses {
            let (http_port, counts) = spawn_test_http_server(Some(response)).await;
            let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
                .await
                .unwrap();
            let worker_port = worker.local_addr().port();
            worker.spawn();
            let (node, settings) = mock_latency_node(worker_port, http_port, "Body").await;
            let ms = measure_node(&node, &settings, Duration::from_secs(5), None)
                .await
                .unwrap();
            assert!(ms < 1000, "got {ms}ms");
            assert_eq!(
                counts.lock().unwrap().clone(),
                vec![2],
                "second request should reuse the tunnel after draining the body"
            );
        }
    }

    #[tokio::test]
    async fn measure_node_rejects_non_http_response() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let (http_port, _) = spawn_test_http_server(Some(b"NOT HTTP\r\n\r\n")).await;
        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
            .await
            .unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, settings) = mock_latency_node(worker_port, http_port, "Garbage").await;
        let err = measure_node(&node, &settings, Duration::from_secs(5), None)
            .await
            .unwrap_err();
        assert!(err.contains("代理返回的不是 HTTP 响应"), "err={err}");
    }

    #[tokio::test]
    async fn measure_node_times_out_when_no_response() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let (http_port, _) = spawn_test_http_server(None).await;
        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
            .await
            .unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, settings) = mock_latency_node(worker_port, http_port, "Hang").await;
        let err = measure_node(&node, &settings, Duration::from_millis(400), None)
            .await
            .unwrap_err();
        assert_eq!(err, "超时");
    }

    #[tokio::test]
    async fn tcping_node_connects_to_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{port}?encryption=none&security=none&type=ws#Tcp"
        );
        let node = node_from_link(&link, None);
        let ms = tcping_node(&node, Duration::from_secs(2)).await.unwrap();
        assert!(ms < 1000, "got {ms}ms");
    }

    #[tokio::test]
    async fn incremental_snapshot_skips_unchanged_store_and_logs() {
        let dir = std::env::temp_dir().join(format!("v2rayn-app-snap-test-{}", now_ms()));
        let logs = Arc::new(LogBuffer::default());
        let state = AppState::new(dir.clone(), logs.clone(), PathBuf::new());
        logs.push("info", "first");
        let first = build_snapshot_since(&state, None, None).await;
        assert_eq!(first.logs.len(), 1);
        assert!(first.logs_rev > 0);

        let second = build_snapshot_since(
            &state,
            Some(first.store_rev),
            Some(first.logs_rev),
        )
        .await;
        assert!(second.logs.is_empty());
        assert_eq!(second.logs_rev, first.logs_rev);
        assert_eq!(second.store_rev, first.store_rev);

        logs.push("info", "second");
        let third = build_snapshot_since(
            &state,
            Some(first.store_rev),
            Some(first.logs_rev),
        )
        .await;
        assert_eq!(third.logs.len(), 2);
        assert!(third.logs_rev > first.logs_rev);

        {
            let mut store = state.store.lock().unwrap();
            store.nodes.push(node_from_link(VLESS, None));
        }
        state.save();
        let fourth = build_snapshot_since(
            &state,
            Some(third.store_rev),
            Some(third.logs_rev),
        )
        .await;
        assert_eq!(fourth.nodes.len(), 1);
        assert!(fourth.store_rev > third.store_rev);
        assert!(fourth.logs.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_sub_headers_validates_json() {
        assert!(parse_sub_headers("").unwrap().is_empty());
        let headers = parse_sub_headers(r#"{"X-hwid":"dev-1","X-Count":3}"#).unwrap();
        assert_eq!(
            headers,
            vec![
                ("X-Count".to_string(), "3".to_string()),
                ("X-hwid".to_string(), "dev-1".to_string())
            ]
        );
        assert!(parse_sub_headers("not json").is_err());
        assert!(parse_sub_headers("[1,2]").is_err());
        assert!(parse_sub_headers(r#"{"Bad Header":"x"}"#).is_err());
        assert!(parse_sub_headers(r#"{"X-Test":"a\r\nb"}"#).is_err());
        assert!(parse_sub_headers(r#"{"X-Test":{"nested":1}}"#).is_err());
    }

    #[test]
    fn subscription_formats_select_explicit_parsers() {
        assert_eq!(subscription_format_of(""), SubscriptionFormat::Auto);
        assert_eq!(subscription_format_of("V2rayN"), SubscriptionFormat::Auto);
        assert_eq!(subscription_format_of("Clash"), SubscriptionFormat::Clash);
        assert_eq!(subscription_format_of("sing-box"), SubscriptionFormat::SingBox);
        assert_eq!(subscription_format_of("原样"), SubscriptionFormat::Plain);

        let clash = "proxies:\n  - name: c1\n    type: vless\n    server: clash.example.com\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    network: ws\n    tls: true\n    servername: clash.example.com\n    ws-opts:\n      path: /ws\n";
        let (nodes, errors) =
            parse_import_text_with_format(clash, Some("sub".into()), SubscriptionFormat::Clash);
        assert!(errors.is_empty(), "errors={errors:?}");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].server, "clash.example.com");
        assert!(nodes[0].supported);

        let (nodes, errors) = parse_import_text_with_format(
            &format!("{VLESS}\n{TROJAN}"),
            None,
            SubscriptionFormat::Plain,
        );
        assert!(errors.is_empty());
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "Tokyo-01");

        // Explicit clash parser rejects a plain link list instead of silently auto-detecting.
        let (nodes, errors) =
            parse_import_text_with_format(VLESS, None, SubscriptionFormat::Clash);
        assert!(nodes.is_empty());
        assert!(!errors.is_empty());
    }

    #[tokio::test]
    async fn preresolve_node_rewrites_domain_and_keeps_sni_host() {
        let link = "vless://11111111-2222-3333-4444-555555555555@localhost:443?encryption=none&security=tls&type=ws&path=%2Fws#Local-01";
        let node = node_from_link(link, Some("sub-1".into()));
        assert_eq!(node.server, "localhost");
        let resolved = preresolve_node(node).await;
        assert_eq!(resolved.server, "127.0.0.1");
        assert!(resolved.supported, "error: {:?}", resolved.error);
        assert_eq!(resolved.tls, true);
        assert_eq!(resolved.sni.as_deref(), Some("localhost"));
        assert_eq!(resolved.ws_host.as_deref(), Some("localhost"));
        assert_eq!(resolved.name, "Local-01");
        assert_eq!(resolved.source.as_deref(), Some("sub-1"));

        let ip_link = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?encryption=none&security=tls&type=ws&path=%2Fws#IP-01";
        let ip_node = node_from_link(ip_link, None);
        let unchanged = preresolve_node(ip_node).await;
        assert_eq!(unchanged.server, "1.2.3.4");
    }

    async fn spawn_tcp_dns_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut query = vec![0u8; len];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let mut resp = vec![0u8; 12];
                    resp[0] = query[0];
                    resp[1] = query[1];
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    let mut out = Vec::new();
                    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp);
                    let _ = stream.write_all(&out).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn measure_udp_node_reports_dns_rtt() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        let dns_addr = spawn_tcp_dns_server().await;
        let mut config = MockWorkerConfig::new(VLESS_UUID);
        config.dns_upstream = Some(dns_addr);
        let worker = MockWorker::bind("127.0.0.1:0", config).await.unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, mut settings) = mock_latency_node(worker_port, 0, "UDP-Node").await;
        settings.udp_test_target = format!("dns:127.0.0.1:53");
        let ms = measure_udp_node(&node, &settings, Duration::from_secs(5), None)
            .await
            .unwrap();
        assert!(ms < 2000, "got {ms}ms");

        let (bad_node, mut bad_settings) = mock_latency_node(worker_port, 0, "Bad").await;
        bad_settings.udp_test_target = "ntp:pool.ntp.org".to_string();
        assert!(measure_udp_node(&bad_node, &bad_settings, Duration::from_secs(5), None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn measure_speed_node_downloads_multiple_streams() {
        use v2rayn_core::mock_worker::{MockWorker, MockWorkerConfig};
        const BODY_LEN: usize = 1024 * 1024;
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {BODY_LEN}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        response.extend(std::iter::repeat(b'x').take(BODY_LEN));
        let leaked: &'static [u8] = Box::leak(response.into_boxed_slice());
        let (http_port, counts) = spawn_test_http_server(Some(leaked)).await;
        let worker = MockWorker::bind("127.0.0.1:0", MockWorkerConfig::new(VLESS_UUID))
            .await
            .unwrap();
        let worker_port = worker.local_addr().port();
        worker.spawn();
        let (node, settings) = mock_latency_node(worker_port, http_port, "Speed-Node").await;
        let target = probe::parse_speed_url(&format!("http://127.0.0.1:{http_port}/speed.bin")).unwrap();
        let (mbps, bytes, elapsed_ms) =
            measure_speed_node(&node, &settings, None, &target, 2, Duration::from_secs(5))
                .await
                .unwrap();
        assert_eq!(bytes, (BODY_LEN * 2) as u64, "two concurrent streams should each download the body");
        assert!(mbps > 0.0, "mbps={mbps}");
        assert!(elapsed_ms > 0);
        assert_eq!(counts.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn mixed_inbound_tracks_and_closes_connections() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let registry = Arc::new(ConnectionRegistry::new());
        let server = http_inbound::MixedServer::new(
            listener,
            Arc::new(v2rayn_core::DirectOutbound::default()),
            registry.clone(),
            "Test-Node".to_string(),
            "node-1".to_string(),
            None,
        );
        tokio::spawn(async move {
            let _ = server.run_with_shutdown(std::future::pending::<()>()).await;
        });

        // HTTP CONNECT through the mixed inbound.
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(head.starts_with("HTTP/1.1 200"), "head={head}");
        client.write_all(b"ping-http").await.unwrap();
        let mut echoed = [0u8; 9];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-http");

        // SOCKS5 CONNECT through the mixed inbound.
        let mut socks = TcpStream::connect(proxy_addr).await.unwrap();
        socks.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        socks
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, (echo_port >> 8) as u8, (echo_port & 0xff) as u8])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        socks.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [5, 0]);
        socks.write_all(b"socks-ok").await.unwrap();
        let mut echoed = [0u8; 8];
        socks.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks-ok");

        let views = registry.views();
        assert_eq!(views.len(), 2, "views={views:?}");
        let http_conn = views.iter().find(|v| v.protocol == "http-connect").unwrap();
        assert_eq!(http_conn.node, "Test-Node");
        assert_eq!(http_conn.node_id, "node-1");
        assert_eq!(http_conn.target, format!("127.0.0.1:{echo_port}"));
        assert!(http_conn.source.starts_with("127.0.0.1:"));
        assert!(http_conn.up >= 9);
        assert!(http_conn.down >= 9);
        let socks_conn = views.iter().find(|v| v.protocol == "socks5").unwrap();
        assert!(socks_conn.up >= 8);
        assert!(socks_conn.down >= 8);

        assert!(registry.close(http_conn.id));
        let mut tmp = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match client.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "closing the connection should end the tunnel");
        let gone = tokio::time::timeout(Duration::from_secs(3), async {
            while registry.count() > 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(gone.is_ok(), "closed connection should be removed from the registry");
        assert!(registry.close(socks_conn.id));
        let gone = tokio::time::timeout(Duration::from_secs(3), async {
            while registry.count() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(gone.is_ok());
    }

    #[tokio::test]
    async fn fetch_subscription_via_local_proxy_sends_custom_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_task = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let seen = seen_task.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    seen.lock().unwrap().push(String::from_utf8_lossy(&buf).to_string());
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let body = "vless://11111111-2222-3333-4444-555555555555@proxy.example.com:443?encryption=none&security=tls&type=ws&path=%2Fws#ViaProxy";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let registry = Arc::new(ConnectionRegistry::new());
        let server = http_inbound::MixedServer::new(
            proxy_listener,
            Arc::new(v2rayn_core::DirectOutbound::default()),
            registry.clone(),
            "Proxy-Node".to_string(),
            "node-1".to_string(),
            None,
        );
        tokio::spawn(async move {
            let _ = server.run_with_shutdown(std::future::pending::<()>()).await;
        });

        let url = format!("http://127.0.0.1:{target_port}/sub");
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let fetch_task = tokio::task::spawn_blocking(move || {
            fetch_subscription(&url, Some("CustomUA/1.0"), r#"{"X-hwid":"dev-9"}"#, Some(&proxy))
        });
        let active = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let views = registry.views();
                if !views.is_empty() {
                    return views;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("proxy connection should be registered while the fetch is in flight");
        assert_eq!(active[0].node, "Proxy-Node");
        assert_eq!(active[0].protocol, "http");
        assert_eq!(active[0].target, format!("127.0.0.1:{target_port}"));
        let body = fetch_task.await.unwrap().unwrap();
        assert!(body.contains("proxy.example.com"), "body={body}");
        let request = seen.lock().unwrap().clone().join("\n");
        assert!(request.starts_with("GET /sub HTTP/1.1"), "request={request}");
        assert!(request.to_lowercase().contains("user-agent: customua/1.0"), "request={request}");
        assert!(request.to_lowercase().contains("x-hwid: dev-9"), "request={request}");
    }

    #[tokio::test]
    async fn dns_split_config_builds_and_resolves_hosts() {
        let mut settings = Settings::default();
        settings.dns_servers = "ali@udp://223.5.5.5:53\nsys@system".to_string();
        settings.dns_rules = "domain:cn,ali\nfull:exact.test,sys".to_string();
        settings.dns_hosts = "mapped.test=10.1.2.3".to_string();
        settings.dns_cache_enabled = false;
        let resolver = build_dns_resolver(&settings).unwrap().expect("resolver");
        assert_eq!(resolver.server_for("www.baidu.com").name, "ali");
        assert_eq!(resolver.server_for("www.cn").name, "ali");
        assert_eq!(resolver.server_for("exact.test").name, "sys");
        assert_eq!(resolver.server_for("other.test").name, "ali");
        let addrs = resolver.resolve("mapped.test").await.unwrap();
        assert_eq!(addrs, vec!["10.1.2.3".parse::<IpAddr>().unwrap()]);

        settings.dns_enabled = false;
        assert!(build_dns_resolver(&settings).unwrap().is_none());

        settings.dns_enabled = true;
        settings.use_doh = true;
        settings.doh_servers = "https://1.1.1.1/dns-query".to_string();
        settings.dns_servers = String::new();
        let resolver = build_dns_resolver(&settings).unwrap().unwrap();
        assert_eq!(resolver.config().servers[0].kind, DnsServerKind::Doh);
        assert_eq!(resolver.config().servers[0].address, "https://1.1.1.1/dns-query");

        settings.dns_servers = "tcp://1.1.1.1:53".to_string();
        settings.use_doh = false;
        assert!(build_dns_resolver(&settings).is_err());
    }

    #[tokio::test]
    async fn auto_update_rulesets_keeps_cache_on_failure_and_respects_interval() {
        let dir = std::env::temp_dir().join(format!("v2rayn-ruleset-test-{}", now_ms()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("rulesets")).unwrap();
        fs::write(dir.join("rulesets").join("geoip.dat"), b"1.0.1.0/24\n").unwrap();
        let logs = Arc::new(LogBuffer::default());
        let mut state = AppState::new(dir.clone(), logs, PathBuf::new());
        state.rulesets.geoip_urls = vec!["http://127.0.0.1:1/geoip.dat".to_string()];
        state.rulesets.geosite_urls = vec!["http://127.0.0.1:1/geosite.dat".to_string()];
        state.rulesets.timeout = Duration::from_millis(500);
        {
            let mut store = state.store.lock().unwrap();
            store.settings.geoip_urls = "http://127.0.0.1:1/custom-geoip.dat".to_string();
            store.settings.ruleset_auto_update_hours = 24;
            store.settings.routing_rules = "geoip:cn,direct".to_string();
            store.ruleset_last_update = 0;
        }
        auto_update_rulesets_tick(&state).await;
        assert_eq!(
            fs::read(dir.join("rulesets").join("geoip.dat")).unwrap(),
            b"1.0.1.0/24\n"
        );
        let last = state.store.lock().unwrap().ruleset_last_update;
        assert!(last > 0);
        let status = state.ruleset_status();
        assert!(status.geoip_cached);
        assert_eq!(status.auto_update_hours, 24);
        assert_eq!(status.last_update, last);
        let warning = state
            .ruleset_warning
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        assert!(
            warning.contains("geoip") || warning.contains("GeoIP"),
            "warning: {warning}"
        );
        auto_update_rulesets_tick(&state).await;
        assert_eq!(state.store.lock().unwrap().ruleset_last_update, last);
        {
            let mut store = state.store.lock().unwrap();
            store.settings.ruleset_auto_update_hours = 0;
            store.ruleset_last_update = 0;
        }
        auto_update_rulesets_tick(&state).await;
        assert_eq!(state.store.lock().unwrap().ruleset_last_update, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dns_hosts_and_port_rule_drive_routing_and_speedtest() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                    )
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{dead_port}?encryption=none&security=none&type=ws&path=%2Fvideo%2Ftest#Dead-Node"
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);

        let mut settings = Settings::default();
        settings.routing_enabled = true;
        settings.routing_rules = format!("ip:127.0.0.1,direct,port={port}");
        settings.dns_domain_strategy = "ipifnonmatch".to_string();
        settings.dns_hosts = "speed.test=127.0.0.1".to_string();
        settings.test_url = format!("http://speed.test:{port}/");
        let resolver = build_dns_resolver(&settings).unwrap();
        assert!(resolver.is_some());
        let ms = measure_node_with_resolver(
            &node,
            &settings,
            Duration::from_secs(5),
            None,
            resolver,
        )
        .await
        .expect("speedtest should route direct via DNS hosts + port/IP rule");
        assert!(ms < 5000);

        // Port rule mismatch -> falls back to proxy (dead node) -> fails.
        settings.routing_rules = format!("ip:127.0.0.1,direct,port={}", port.wrapping_add(1));
        let resolver = build_dns_resolver(&settings).unwrap();
        let result = measure_node_with_resolver(
            &node,
            &settings,
            Duration::from_secs(2),
            None,
            resolver,
        )
        .await;
        assert!(result.is_err(), "port mismatch should not match direct rule");
    }

    #[tokio::test]
    async fn http_proxy_port_rule_routes_direct_and_falls_back_to_proxy() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = origin.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                        )
                        .await;
                });
            }
        });
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let link = format!(
            "vless://{VLESS_UUID}@127.0.0.1:{dead_port}?encryption=none&security=none&type=ws&path=%2Fvideo%2Ftest#Dead-Node"
        );
        let node = node_from_link(&link, None);
        assert!(node.supported, "node error: {:?}", node.error);

        let request = format!(
            "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        let proxy_request = |mixed: std::net::SocketAddr, request: String| async move {
            let mut client = TcpStream::connect(mixed).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                client.read_to_end(&mut response),
            )
            .await;
            String::from_utf8_lossy(&response).to_string()
        };

        // Rule matches port -> direct to local origin, bypassing the dead node.
        let mut settings = Settings::default();
        settings.routing_enabled = true;
        settings.routing_rules = format!("ip:127.0.0.1,direct,port={origin_port}");
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = listener.local_addr().unwrap();
        let server = http_inbound::MixedServer::new(listener, prepared.outbound.clone(), Arc::new(ConnectionRegistry::new()), "Test-Node".to_string(), "node-1".to_string(), None);
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            server
                .run_with_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        let response = proxy_request(mixed_addr, request.clone()).await;
        assert!(
            response.contains("origin-ok"),
            "direct via port rule should reach origin, got: {response}"
        );

        // Port rule mismatch -> falls back to proxy (dead node) -> no origin response.
        settings.routing_rules = format!("ip:127.0.0.1,direct,port={}", origin_port.wrapping_add(1));
        let prepared = prepare_node_outbound(&node, &settings).await.unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr2 = listener2.local_addr().unwrap();
        let server2 = http_inbound::MixedServer::new(listener2, prepared.outbound.clone(), Arc::new(ConnectionRegistry::new()), "Test-Node".to_string(), "node-1".to_string(), None);
        let (tx2, rx2) = oneshot::channel::<()>();
        tokio::spawn(async move {
            server2
                .run_with_shutdown(async move {
                    let _ = rx2.await;
                })
                .await;
        });
        let response2 = proxy_request(mixed_addr2, request).await;
        assert!(
            !response2.contains("origin-ok"),
            "port mismatch must not bypass dead node, got: {response2}"
        );
        let _ = tx.send(());
        let _ = tx2.send(());
    }
}
