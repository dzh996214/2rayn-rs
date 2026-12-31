use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use v2rayn_core::addr::{Address, TargetAddr};
use v2rayn_core::dns::DnsResolver;
use v2rayn_core::geodata::{GeoIpDatabase, GeoSiteDatabase};
use v2rayn_core::outbound::{DirectOutbound, Outbound};
use v2rayn_core::transport::BoxedTransport;
use v2rayn_core::{Error as CoreError, Result as CoreResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Direct,
    Proxy,
    Block,
    /// Route through the nodes of a subscription group (remarks or id).
    Group(String),
    /// Route through a specific named node / outbound.
    Node(String),
    /// Route through a named node using the configured chain proxy (chain outbound).
    Chain(String),
}

impl RouteAction {
    pub fn as_str(&self) -> String {
        match self {
            RouteAction::Direct => "direct".to_string(),
            RouteAction::Proxy => "proxy".to_string(),
            RouteAction::Block => "block".to_string(),
            RouteAction::Group(name) => format!("group:{name}"),
            RouteAction::Node(name) => format!("node:{name}"),
            RouteAction::Chain(name) => format!("chain:{name}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IpMatcher {
    Exact(IpAddr),
    Cidr { network: IpAddr, prefix: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortMatcher {
    ranges: Vec<(u16, u16)>,
}

impl PortMatcher {
    fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("端口不能为空".to_string());
        }
        let mut ranges = Vec::new();
        for part in trimmed.split(|c| c == '/' || c == ';' || c == ',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (start, end) = if let Some((a, b)) = part.split_once('-') {
                let start: u16 = a
                    .trim()
                    .parse()
                    .map_err(|_| format!("无效的端口: {part}"))?;
                let end: u16 = b
                    .trim()
                    .parse()
                    .map_err(|_| format!("无效的端口: {part}"))?;
                if start == 0 || end == 0 || start > end {
                    return Err(format!("无效的端口范围: {part}"));
                }
                (start, end)
            } else {
                let port: u16 = part
                    .parse()
                    .map_err(|_| format!("无效的端口: {part}"))?;
                if port == 0 {
                    return Err(format!("无效的端口: {part}"));
                }
                (port, port)
            };
            ranges.push((start, end));
        }
        if ranges.is_empty() {
            return Err("端口不能为空".to_string());
        }
        Ok(Self { ranges })
    }

    fn matches(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }

    fn as_string(&self) -> String {
        self.ranges
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetworkSet {
    tcp: bool,
    udp: bool,
}

impl Default for NetworkSet {
    fn default() -> Self {
        Self {
            tcp: true,
            udp: true,
        }
    }
}

impl NetworkSet {
    fn parse(spec: &str) -> Result<Self, String> {
        let mut set = Self {
            tcp: false,
            udp: false,
        };
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("network 不能为空".to_string());
        }
        for part in trimmed.split(|c| c == '/' || c == '+' || c == '|' || c == ',') {
            match part.trim().to_ascii_lowercase().as_str() {
                "tcp" => set.tcp = true,
                "udp" => set.udp = true,
                "" => {}
                other => return Err(format!("未知网络类型: {other}（支持 tcp / udp）")),
            }
        }
        if !set.tcp && !set.udp {
            return Err("network 不能为空".to_string());
        }
        Ok(set)
    }

    fn matches(&self, network: Network) -> bool {
        match network {
            Network::Tcp => self.tcp,
            Network::Udp => self.udp,
        }
    }

    fn as_string(&self) -> String {
        match (self.tcp, self.udp) {
            (true, true) => "tcp/udp".to_string(),
            (true, false) => "tcp".to_string(),
            (false, true) => "udp".to_string(),
            (false, false) => "tcp/udp".to_string(),
        }
    }

    fn is_both(&self) -> bool {
        self.tcp && self.udp
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Matcher {
    DomainSuffix(String),
    DomainFull(String),
    Keyword(String),
    Regexp(String),
    Ip(IpMatcher),
    GeoIp(String),
    GeoSite(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    matcher: Matcher,
    port: Option<PortMatcher>,
    network: NetworkSet,
    pub action: RouteAction,
    pub raw: String,
    pub line: usize,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteRuleView {
    pub line: usize,
    pub kind: String,
    pub pattern: String,
    pub port: String,
    pub network: String,
    pub action: String,
    pub enabled: bool,
    pub text: String,
}

fn parse_ip_matcher(input: &str) -> Result<IpMatcher, String> {
    if let Some((addr, prefix)) = input.split_once('/') {
        let network: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("无效的 IP 地址: {addr}"))?;
        let prefix: u8 = prefix
            .trim()
            .parse()
            .map_err(|_| format!("无效的 CIDR 前缀: {prefix}"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("CIDR 前缀超出范围（最大 {max}）: {input}"));
        }
        Ok(IpMatcher::Cidr { network, prefix })
    } else {
        let ip: IpAddr = input
            .trim()
            .parse()
            .map_err(|_| format!("无效的 IP 地址: {input}"))?;
        Ok(IpMatcher::Exact(ip))
    }
}

fn parse_action(action_raw: &str, line_no: usize) -> Result<RouteAction, String> {
    let trimmed = action_raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for (prefix, kind) in [
        ("group:", 0u8),
        ("分组:", 0u8),
        ("node:", 1u8),
        ("节点:", 1u8),
        ("chain:", 2u8),
        ("链式:", 2u8),
        ("outbound:", 3u8),
        ("出站:", 3u8),
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let name = trimmed[trimmed.len() - rest.len()..].trim().to_string();
            if name.is_empty() {
                return Err(format!("第 {line_no} 行: {prefix} 需要指定名称"));
            }
            return Ok(match kind {
                0 => RouteAction::Group(name),
                1 => RouteAction::Node(name),
                2 => RouteAction::Chain(name),
                _ => match name.to_ascii_lowercase().as_str() {
                    "direct" | "直连" => RouteAction::Direct,
                    "proxy" | "代理" => RouteAction::Proxy,
                    "block" | "阻止" => RouteAction::Block,
                    _ => RouteAction::Node(name),
                },
            });
        }
    }
    match lower.as_str() {
        "direct" | "直连" => Ok(RouteAction::Direct),
        "proxy" | "代理" => Ok(RouteAction::Proxy),
        "block" | "阻止" => Ok(RouteAction::Block),
        other => Err(format!(
            "第 {line_no} 行: 未知动作 {other}（可用 direct / proxy / block / group:<分组名> / node:<节点名> / chain:<名称>）"
        )),
    }
}

fn is_port_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '/')
        && token.chars().any(|c| c.is_ascii_digit())
}

fn is_network_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    !lower.is_empty()
        && lower
            .split(|c| c == '/' || c == '+' || c == '|')
            .all(|p| p == "tcp" || p == "udp")
}

fn parse_rule_line(line: &str, line_no: usize) -> Result<RouteRule, String> {
    let tokens: Vec<&str> = line
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(format!("第 {line_no} 行: 空规则"));
    }
    let mut pattern: Option<&str> = None;
    let mut action: Option<RouteAction> = None;
    let mut port: Option<PortMatcher> = None;
    let mut network = NetworkSet::default();
    let mut enabled = true;
    let mut idx = 0usize;
    while idx < tokens.len() {
        let token = tokens[idx];
        let lower = token.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("port:").or_else(|| lower.strip_prefix("port=")) {
            let mut spec = token[token.len() - rest.len()..].to_string();
            let mut next = idx + 1;
            while next < tokens.len() && is_port_token(tokens[next]) {
                spec.push('/');
                spec.push_str(tokens[next]);
                next += 1;
            }
            port = Some(PortMatcher::parse(&spec).map_err(|e| format!("第 {line_no} 行: {e}"))?);
            idx = next;
            continue;
        }
        if let Some(rest) = lower
            .strip_prefix("network:")
            .or_else(|| lower.strip_prefix("network="))
        {
            let mut spec = token[token.len() - rest.len()..].to_string();
            let mut next = idx + 1;
            while next < tokens.len() && is_network_token(tokens[next]) {
                spec.push('/');
                spec.push_str(tokens[next]);
                next += 1;
            }
            network = NetworkSet::parse(&spec).map_err(|e| format!("第 {line_no} 行: {e}"))?;
            idx = next;
            continue;
        }
        if let Some(rest) = lower
            .strip_prefix("action:")
            .or_else(|| lower.strip_prefix("action="))
        {
            let value = &token[token.len() - rest.len()..];
            action = Some(parse_action(value, line_no)?);
            idx += 1;
            continue;
        }
        if lower == "disabled" || lower == "enabled=false" || lower == "enabled=0" {
            enabled = false;
            idx += 1;
            continue;
        }
        if lower == "enabled" || lower == "enabled=true" || lower == "enabled=1" {
            enabled = true;
            idx += 1;
            continue;
        }
        if pattern.is_none() {
            pattern = Some(token);
        } else if action.is_none() {
            action = Some(parse_action(token, line_no)?);
        } else {
            return Err(format!(
                "第 {line_no} 行: 规则格式应为「匹配模式,动作[,port=...][,network=...][,enabled=false]」，多余内容: {line}"
            ));
        }
        idx += 1;
    }
    let pattern = match pattern {
        Some(p) if !p.trim().is_empty() => p.trim(),
        _ => return Err(format!("第 {line_no} 行: 空规则")),
    };
    let action = match action {
        Some(a) => a,
        None => {
            return Err(format!(
                "第 {line_no} 行: 缺少动作（direct / proxy / block）: {line}"
            ))
        }
    };
    let lower = pattern.to_ascii_lowercase();
    let matcher = if let Some(rest) = lower.strip_prefix("domain:") {
        let suffix = rest.trim().trim_start_matches('.').trim_start_matches("*.").to_string();
        if suffix.is_empty() {
            return Err(format!("第 {line_no} 行: 域名后缀为空"));
        }
        Matcher::DomainSuffix(suffix)
    } else if let Some(rest) = lower.strip_prefix("full:") {
        let domain = rest.trim().to_string();
        if domain.is_empty() {
            return Err(format!("第 {line_no} 行: 完整域名为空"));
        }
        Matcher::DomainFull(domain)
    } else if let Some(rest) = lower.strip_prefix("keyword:") {
        let keyword = rest.trim().to_string();
        if keyword.is_empty() {
            return Err(format!("第 {line_no} 行: 关键字为空"));
        }
        Matcher::Keyword(keyword)
    } else if let Some(rest) = pattern
        .get(7..)
        .filter(|_| lower.starts_with("regexp:"))
    {
        let regex = rest.trim().to_string();
        if regex.is_empty() {
            return Err(format!("第 {line_no} 行: 正则表达式为空"));
        }
        regex::Regex::new(&regex)
            .map_err(|e| format!("第 {line_no} 行: 无效的正则表达式: {e}"))?;
        Matcher::Regexp(regex)
    } else if let Some(rest) = lower.strip_prefix("geoip:") {
        let code = rest.trim().trim_start_matches("!").to_string();
        if code.is_empty() {
            return Err(format!("第 {line_no} 行: geoip 代码为空"));
        }
        Matcher::GeoIp(code)
    } else if let Some(rest) = lower.strip_prefix("geosite:") {
        let code = rest.trim().trim_start_matches("!").to_string();
        if code.is_empty() {
            return Err(format!("第 {line_no} 行: geosite 代码为空"));
        }
        Matcher::GeoSite(code)
    } else if let Some(rest) = lower.strip_prefix("ip:") {
        Matcher::Ip(parse_ip_matcher(rest).map_err(|e| format!("第 {line_no} 行: {e}"))?)
    } else if let Some(rest) = lower.strip_prefix("cidr:") {
        if !rest.contains('/') {
            return Err(format!("第 {line_no} 行: cidr: 需要网段/前缀 形式: {pattern}"));
        }
        Matcher::Ip(parse_ip_matcher(rest).map_err(|e| format!("第 {line_no} 行: {e}"))?)
    } else if pattern.contains('/') || pattern.parse::<IpAddr>().is_ok() {
        Matcher::Ip(parse_ip_matcher(&lower).map_err(|e| format!("第 {line_no} 行: {e}"))?)
    } else {
        Matcher::DomainSuffix(lower.trim_start_matches('.').trim_start_matches("*.").to_string())
    };
    let mut raw = format!("{},{}", pattern, action.as_str());
    if let Some(port) = &port {
        raw.push_str(&format!(",port={}", port.as_string()));
    }
    if !network.is_both() {
        raw.push_str(&format!(",network={}", network.as_string()));
    }
    if !enabled {
        raw.push_str(",enabled=false");
    }
    Ok(RouteRule {
        matcher,
        port,
        network,
        action,
        raw,
        line: line_no,
        enabled,
    })
}

/// Parses routing rules, one per line: `pattern,action[,port=...][,network=...][,enabled=false]`.
/// Supports `domain:` (suffix), `full:`, `keyword:`, `regexp:`, `ip:` / bare IP / CIDR,
/// `geoip:` / `geosite:`; actions `direct` / `proxy` / `block` / `group:<name>` /
/// `node:<name>` / `chain:<name>`.
pub fn parse_rules(text: &str) -> Result<Vec<RouteRule>, String> {
    let mut rules = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        rules.push(parse_rule_line(line, line_no)?);
    }
    Ok(rules)
}

fn rule_view(rule: &RouteRule) -> RouteRuleView {
    let (kind, pattern) = match &rule.matcher {
        Matcher::DomainSuffix(s) => ("domain", s.clone()),
        Matcher::DomainFull(s) => ("full", s.clone()),
        Matcher::Keyword(s) => ("keyword", s.clone()),
        Matcher::Regexp(s) => ("regexp", s.clone()),
        Matcher::Ip(IpMatcher::Exact(ip)) => ("ip", ip.to_string()),
        Matcher::Ip(IpMatcher::Cidr { network, prefix }) => {
            ("cidr", format!("{network}/{prefix}"))
        }
        Matcher::GeoIp(code) => ("geoip", code.clone()),
        Matcher::GeoSite(code) => ("geosite", code.clone()),
    };
    RouteRuleView {
        line: rule.line,
        kind: kind.to_string(),
        pattern,
        port: rule.port.as_ref().map(PortMatcher::as_string).unwrap_or_default(),
        network: rule.network.as_string(),
        action: rule.action.as_str(),
        enabled: rule.enabled,
        text: rule.raw.clone(),
    }
}

pub fn rule_views(rules: &[RouteRule]) -> Vec<RouteRuleView> {
    rules.iter().map(rule_view).collect()
}

fn ip_matches(matcher: &IpMatcher, ip: IpAddr) -> bool {
    match matcher {
        IpMatcher::Exact(expected) => *expected == ip,
        IpMatcher::Cidr { network, prefix } => match (network, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - *prefix as u32)
                };
                (u32::from(*n) & mask) == (u32::from(i) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - *prefix as u32)
                };
                (u128::from(*n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        },
    }
}

/// Loaded GeoIP / GeoSite databases used by `geoip:<code>` / `geosite:<code>` rules.
/// Databases may be selectively loaded: only codes referenced by the active rules are parsed,
/// while `geoip_codes` / `geosite_codes` record every code present in the source files.
pub struct GeoRules {
    pub geoip: Option<GeoIpDatabase>,
    pub geosite: Option<GeoSiteDatabase>,
    geoip_codes: HashSet<String>,
    geosite_codes: HashSet<String>,
    geoip_total: usize,
    geosite_total: usize,
}

impl GeoRules {
    pub fn new(geoip: Option<GeoIpDatabase>, geosite: Option<GeoSiteDatabase>) -> Self {
        let geoip_meta = geoip
            .as_ref()
            .map(|db| crate::geo::DbMeta::from_codes(db.codes(), db.len()))
            .unwrap_or_default();
        let geosite_meta = geosite
            .as_ref()
            .map(|db| crate::geo::DbMeta::from_codes(db.codes(), db.len()))
            .unwrap_or_default();
        Self::with_meta(geoip, geosite, geoip_meta, geosite_meta)
    }

    pub fn with_meta(
        geoip: Option<GeoIpDatabase>,
        geosite: Option<GeoSiteDatabase>,
        geoip_meta: crate::geo::DbMeta,
        geosite_meta: crate::geo::DbMeta,
    ) -> Self {
        Self {
            geoip,
            geosite,
            geoip_codes: geoip_meta.codes,
            geosite_codes: geosite_meta.codes,
            geoip_total: geoip_meta.total_codes,
            geosite_total: geosite_meta.total_codes,
        }
    }

    pub fn has_geoip_code(&self, code: &str) -> bool {
        self.geoip_codes
            .contains(&code.trim().to_ascii_uppercase())
    }

    pub fn has_geosite_code(&self, code: &str) -> bool {
        self.geosite_codes
            .contains(&code.trim().to_ascii_uppercase())
    }

    pub fn geoip_total_codes(&self) -> usize {
        self.geoip_total
    }

    pub fn geosite_total_codes(&self) -> usize {
        self.geosite_total
    }
}

/// Codes referenced by `geoip:` / `geosite:` rules, uppercased.
pub fn geo_codes(rules: &[RouteRule]) -> (HashSet<String>, HashSet<String>) {
    let mut geoip = HashSet::new();
    let mut geosite = HashSet::new();
    for rule in rules {
        match &rule.matcher {
            Matcher::GeoIp(code) => {
                geoip.insert(code.trim().to_ascii_uppercase());
            }
            Matcher::GeoSite(code) => {
                geosite.insert(code.trim().to_ascii_uppercase());
            }
            _ => {}
        }
    }
    (geoip, geosite)
}

/// True when any rule needs a GeoIP / GeoSite database.
pub fn uses_geo_rules(rules: &[RouteRule]) -> bool {
    rules
        .iter()
        .any(|rule| matches!(rule.matcher, Matcher::GeoIp(_) | Matcher::GeoSite(_)))
}

fn regex_matches(pattern: &str, host: &str) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<String, regex::Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(re) = guard.get(pattern) {
            return re.is_match(host);
        }
    }
    match regex::Regex::new(pattern) {
        Ok(re) => {
            let matched = re.is_match(host);
            if let Ok(mut guard) = cache.lock() {
                if guard.len() > 256 {
                    guard.clear();
                }
                guard.insert(pattern.to_string(), re);
            }
            matched
        }
        Err(_) => false,
    }
}

fn rule_matches(
    rule: &RouteRule,
    target: &TargetAddr,
    geo: Option<&GeoRules>,
    network: Network,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if let Some(port) = &rule.port {
        if !port.matches(target.port) {
            return false;
        }
    }
    if !rule.network.matches(network) {
        return false;
    }
    let host = target.host_string().to_ascii_lowercase();
    let ip = match &target.address {
        Address::Ip(ip) => Some(*ip),
        Address::Domain(_) => host.parse::<IpAddr>().ok(),
    };
    match &rule.matcher {
        Matcher::DomainSuffix(suffix) => {
            if ip.is_some() {
                return false;
            }
            host == *suffix || host.ends_with(&format!(".{suffix}"))
        }
        Matcher::DomainFull(domain) => ip.is_none() && host == *domain,
        Matcher::Keyword(keyword) => ip.is_none() && host.contains(keyword.as_str()),
        Matcher::Regexp(pattern) => ip.is_none() && regex_matches(pattern, &host),
        Matcher::Ip(matcher) => ip.map(|ip| ip_matches(matcher, ip)).unwrap_or(false),
        Matcher::GeoIp(code) => match (geo.and_then(|g| g.geoip.as_ref()), ip) {
            (Some(db), Some(ip)) => db.match_ip(code, ip),
            _ => false,
        },
        Matcher::GeoSite(code) => match (geo.and_then(|g| g.geosite.as_ref()), ip) {
            (Some(db), None) => db.match_domain(code, &host),
            _ => false,
        },
    }
}

/// Returns the action of the first matching rule for a TCP connection, or `None` when nothing matches.
pub fn rule_action(
    rules: &[RouteRule],
    target: &TargetAddr,
    geo: Option<&GeoRules>,
) -> Option<RouteAction> {
    rule_action_net(rules, target, geo, Network::Tcp)
}

/// Returns the action of the first matching rule for the given network, or `None` when nothing matches.
pub fn rule_action_net(
    rules: &[RouteRule],
    target: &TargetAddr,
    geo: Option<&GeoRules>,
    network: Network,
) -> Option<RouteAction> {
    for rule in rules {
        if rule_matches(rule, target, geo, network) {
            return Some(rule.action.clone());
        }
    }
    None
}

/// Returns the action of the first matching rule, or `Proxy` when nothing matches.
pub fn match_action(rules: &[RouteRule], target: &TargetAddr) -> RouteAction {
    rule_action(rules, target, None).unwrap_or(RouteAction::Proxy)
}

/// Like `match_action` but with GeoIP / GeoSite databases available.
pub fn match_action_with(
    rules: &[RouteRule],
    target: &TargetAddr,
    geo: Option<&GeoRules>,
) -> RouteAction {
    rule_action(rules, target, geo).unwrap_or(RouteAction::Proxy)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStrategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl DomainStrategy {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "ipifnonmatch" | "ip_if_non_match" | "ip-if-non-match" => DomainStrategy::IpIfNonMatch,
            "ipondemand" | "ip_on_demand" | "ip-on-demand" => DomainStrategy::IpOnDemand,
            _ => DomainStrategy::AsIs,
        }
    }
}

/// Outbound wrapper that routes each connection by target host (domain / IP / CIDR):
/// `direct` → DirectOutbound, `proxy` → the node outbound chain, `block` → error.
pub struct RoutingOutbound {
    rules: Vec<RouteRule>,
    proxy: Arc<dyn Outbound>,
    direct: DirectOutbound,
    default_action: RouteAction,
    geo: Option<Arc<GeoRules>>,
    groups: HashMap<String, Arc<dyn Outbound>>,
    nodes: HashMap<String, Arc<dyn Outbound>>,
    chains: HashMap<String, Arc<dyn Outbound>>,
    resolver: Option<Arc<DnsResolver>>,
    domain_strategy: DomainStrategy,
    direct_counter: Option<Arc<crate::traffic::TrafficStats>>,
}

impl RoutingOutbound {
    pub fn new(rules: Vec<RouteRule>, proxy: Arc<dyn Outbound>) -> Self {
        Self::new_with_default(rules, proxy, RouteAction::Proxy)
    }

    /// `default_action` applies when no rule matches: `Proxy` for bypass/whitelist modes,
    /// `Direct` for blacklist mode (listed targets go to the proxy / block rules).
    pub fn new_with_default(
        rules: Vec<RouteRule>,
        proxy: Arc<dyn Outbound>,
        default_action: RouteAction,
    ) -> Self {
        Self {
            rules,
            proxy,
            direct: DirectOutbound::default(),
            default_action,
            geo: None,
            groups: HashMap::new(),
            nodes: HashMap::new(),
            chains: HashMap::new(),
            resolver: None,
            domain_strategy: DomainStrategy::AsIs,
            direct_counter: None,
        }
    }

    /// Attaches loaded GeoIP / GeoSite databases for `geoip:` / `geosite:` rules.
    pub fn with_geo(mut self, geo: Arc<GeoRules>) -> Self {
        self.geo = Some(geo);
        self
    }

    /// Attaches per-group outbounds used by `group:<name>` rules.
    pub fn with_groups(mut self, groups: HashMap<String, Arc<dyn Outbound>>) -> Self {
        self.groups = groups;
        self
    }

    /// Attaches named outbounds used by `node:<name>` rules.
    pub fn with_named_outbounds(mut self, nodes: HashMap<String, Arc<dyn Outbound>>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Attaches named chain outbounds used by `chain:<name>` rules.
    pub fn with_chain_outbounds(mut self, chains: HashMap<String, Arc<dyn Outbound>>) -> Self {
        self.chains = chains;
        self
    }

    /// Attaches the DNS resolver used for direct connections and `ipifnonmatch` / `ipondemand`
    /// domain-to-IP routing.
    pub fn with_resolver(mut self, resolver: Arc<DnsResolver>) -> Self {
        self.direct = self.direct.with_resolver(resolver.clone());
        self.resolver = Some(resolver);
        self
    }

    pub fn with_domain_strategy(mut self, strategy: DomainStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// Counts direct (bypassed) traffic into the shared traffic statistics.
    pub fn with_direct_counter(mut self, stats: Arc<crate::traffic::TrafficStats>) -> Self {
        self.direct_counter = Some(stats);
        self
    }

    fn lookup_named<'a>(
        map: &'a HashMap<String, Arc<dyn Outbound>>,
        name: &str,
    ) -> Option<Arc<dyn Outbound>> {
        if let Some(outbound) = map.get(name) {
            return Some(outbound.clone());
        }
        let lower = name.to_ascii_lowercase();
        map.iter()
            .find(|(key, _)| key.to_ascii_lowercase() == lower)
            .map(|(_, outbound)| outbound.clone())
    }

    fn group(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        Self::lookup_named(&self.groups, name)
    }

    fn node(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        Self::lookup_named(&self.nodes, name)
    }

    fn chain(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        Self::lookup_named(&self.chains, name)
    }

    async fn resolve_for_routing(&self, target: &TargetAddr) -> Option<TargetAddr> {
        if self.domain_strategy == DomainStrategy::AsIs {
            return None;
        }
        let resolver = self.resolver.as_ref()?;
        let host = match &target.address {
            Address::Domain(domain) => domain.clone(),
            Address::Ip(_) => return None,
        };
        match resolver.resolve(&host).await {
            Ok(addrs) => addrs.first().map(|ip| TargetAddr::ip(*ip, target.port)),
            Err(e) => {
                tracing::debug!("路由域名解析 {host} 失败（按原域名匹配）: {e}");
                None
            }
        }
    }

    async fn resolve_action(&self, target: &TargetAddr, network: Network) -> RouteAction {
        let geo = self.geo.as_deref();
        if let Some(action) = rule_action_net(&self.rules, target, geo, network) {
            return action;
        }
        if let Some(ip_target) = self.resolve_for_routing(target).await {
            if let Some(action) = rule_action_net(&self.rules, &ip_target, geo, network) {
                return action;
            }
        }
        self.default_action.clone()
    }

    async fn direct_connect(&self, target: &TargetAddr) -> CoreResult<BoxedTransport> {
        match &self.direct_counter {
            Some(stats) => {
                let outbound: Arc<dyn Outbound> = Arc::new(self.direct.clone());
                let counted = crate::traffic::CountingOutbound::new(outbound, stats.clone(), None, true);
                counted.connect_tcp(target).await
            }
            None => self.direct.connect_tcp(target).await,
        }
    }
}

#[async_trait::async_trait]
impl Outbound for RoutingOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> CoreResult<BoxedTransport> {
        match self.resolve_action(target, Network::Tcp).await {
            RouteAction::Direct => {
                tracing::debug!("路由: {target} → 直连");
                self.direct_connect(target).await
            }
            RouteAction::Block => {
                tracing::info!("路由: {target} → 阻止");
                Err(CoreError::Protocol(format!("已按路由规则阻止: {target}")))
            }
            RouteAction::Proxy => self.proxy.connect_tcp(target).await,
            RouteAction::Group(name) => match self.group(&name) {
                Some(outbound) => {
                    tracing::debug!("路由: {target} → 分组「{name}」");
                    outbound.connect_tcp(target).await
                }
                None => {
                    tracing::warn!("路由分组「{name}」不存在，回退到活动节点");
                    self.proxy.connect_tcp(target).await
                }
            },
            RouteAction::Node(name) => match self.node(&name).or_else(|| self.group(&name)) {
                Some(outbound) => {
                    tracing::debug!("路由: {target} → 指定出站「{name}」");
                    outbound.connect_tcp(target).await
                }
                None => {
                    tracing::warn!("指定出站「{name}」不存在，回退到活动节点");
                    self.proxy.connect_tcp(target).await
                }
            },
            RouteAction::Chain(name) => match self.chain(&name).or_else(|| self.node(&name)) {
                Some(outbound) => {
                    tracing::debug!("路由: {target} → 链式出站「{name}」");
                    outbound.connect_tcp(target).await
                }
                None => {
                    tracing::warn!("链式出站「{name}」不存在，回退到活动节点");
                    self.proxy.connect_tcp(target).await
                }
            },
        }
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> CoreResult<Bytes> {
        match self.resolve_action(server, Network::Udp).await {
            RouteAction::Direct => self.direct.dns_query(server, query).await,
            RouteAction::Block => Err(CoreError::Protocol(format!(
                "已按路由规则阻止 DNS 查询: {server}"
            ))),
            RouteAction::Proxy => self.proxy.dns_query(server, query).await,
            RouteAction::Group(name) => match self.group(&name) {
                Some(outbound) => outbound.dns_query(server, query).await,
                None => self.proxy.dns_query(server, query).await,
            },
            RouteAction::Node(name) => match self.node(&name).or_else(|| self.group(&name)) {
                Some(outbound) => outbound.dns_query(server, query).await,
                None => self.proxy.dns_query(server, query).await,
            },
            RouteAction::Chain(name) => match self.chain(&name).or_else(|| self.node(&name)) {
                Some(outbound) => outbound.dns_query(server, query).await,
                None => self.proxy.dns_query(server, query).await,
            },
        }
    }
}

fn default_rule_kind() -> String {
    "domain".to_string()
}

fn default_rule_action() -> String {
    "direct".to_string()
}

fn default_rule_enabled() -> bool {
    true
}

/// Structured rule representation used by the rule-table editor and v2rayN import/export.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleSpec {
    #[serde(default = "default_rule_kind")]
    pub kind: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub network: String,
    #[serde(default = "default_rule_action")]
    pub action: String,
    #[serde(default = "default_rule_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: String,
}

const RULE_KINDS: &[&str] = &[
    "domain", "full", "keyword", "regexp", "geosite", "geoip", "ip", "cidr",
];

impl RuleSpec {
    pub fn new() -> Self {
        Self {
            kind: default_rule_kind(),
            pattern: String::new(),
            port: String::new(),
            network: "tcp/udp".to_string(),
            action: default_rule_action(),
            enabled: true,
            comment: String::new(),
        }
    }

    fn to_line(&self) -> Result<String, String> {
        let kind = self.kind.trim().to_ascii_lowercase();
        let kind = if kind.is_empty() {
            default_rule_kind()
        } else {
            kind
        };
        if !RULE_KINDS.contains(&kind.as_str()) {
            return Err(format!(
                "未知匹配类型: {kind}（可用 domain / full / keyword / regexp / geosite / geoip / ip / cidr）"
            ));
        }
        let pattern = self.pattern.trim();
        if pattern.is_empty() {
            return Err("匹配内容不能为空".to_string());
        }
        let action = normalize_action_text(self.action.trim())?;
        let mut line = format!("{kind}:{pattern},{action}");
        if !self.port.trim().is_empty() {
            let port = PortMatcher::parse(self.port.trim())?;
            line.push_str(&format!(",port={}", port.as_string()));
        }
        let network_text = self.network.trim();
        if !network_text.is_empty() {
            let network = NetworkSet::parse(network_text)?;
            if !network.is_both() {
                line.push_str(&format!(",network={}", network.as_string()));
            }
        }
        if !self.enabled {
            line.push_str(",enabled=false");
        }
        Ok(line)
    }
}

impl Default for RuleSpec {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_action_text(action: &str) -> Result<String, String> {
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return Err("动作不能为空".to_string());
    }
    let parsed = parse_action(trimmed, 0)?;
    Ok(parsed.as_str())
}

fn spec_from_rule(rule: &RouteRule, comment: String) -> RuleSpec {
    let view = rule_view(rule);
    RuleSpec {
        kind: view.kind,
        pattern: view.pattern,
        port: view.port,
        network: view.network,
        action: view.action,
        enabled: view.enabled,
        comment,
    }
}

/// Parses routing rule text into structured specs, preserving preceding comment lines.
pub fn rules_to_specs(text: &str) -> Result<Vec<RuleSpec>, String> {
    let mut specs = Vec::new();
    let mut pending_comments: Vec<String> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            pending_comments.clear();
            continue;
        }
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            pending_comments.push(trimmed.to_string());
            continue;
        }
        let line = trimmed.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            pending_comments.clear();
            continue;
        }
        let rule = parse_rule_line(line, line_no)?;
        let comment = if pending_comments.is_empty() {
            String::new()
        } else {
            pending_comments.join("\n")
        };
        pending_comments.clear();
        specs.push(spec_from_rule(&rule, comment));
    }
    Ok(specs)
}

/// Serializes structured specs into canonical routing rule text (with comments preserved).
pub fn specs_to_rules(specs: &[RuleSpec]) -> Result<String, String> {
    let mut lines: Vec<String> = Vec::new();
    for (idx, spec) in specs.iter().enumerate() {
        let line = spec
            .to_line()
            .map_err(|e| format!("第 {} 条规则: {e}", idx + 1))?;
        parse_rule_line(&line, idx + 1).map_err(|e| format!("第 {} 条规则: {e}", idx + 1))?;
        if !spec.comment.trim().is_empty() {
            for comment_line in spec.comment.lines() {
                let c = comment_line.trim();
                if !c.is_empty() {
                    lines.push(c.to_string());
                }
            }
        }
        lines.push(line);
    }
    Ok(lines.join("\n"))
}

fn kind_from_pattern(pattern: &str) -> (String, String) {
    let lower = pattern.to_ascii_lowercase();
    for prefix in ["domain:", "full:", "keyword:", "regexp:", "geosite:", "geoip:", "ip:", "cidr:"] {
        if lower.starts_with(prefix) {
            let rest = pattern[prefix.len()..].trim().to_string();
            return (prefix.trim_end_matches(':').to_string(), rest);
        }
    }
    if pattern.contains('/') || pattern.parse::<IpAddr>().is_ok() {
        if pattern.contains('/') {
            ("cidr".to_string(), pattern.to_string())
        } else {
            ("ip".to_string(), pattern.to_string())
        }
    } else {
        ("domain".to_string(), pattern.to_string())
    }
}

fn json_string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(serde_json::Value::String(s)) => {
            if s.trim().is_empty() {
                Vec::new()
            } else {
                vec![s.trim().to_string()]
            }
        }
        _ => Vec::new(),
    }
}

fn json_value_to_string(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(s)) => s.trim().to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Imports routing rules from either our line-based text format or v2rayN JSON routing rules
/// (`[{"type":"field","domain":[...],"ip":[...],"port":"80,443","network":"tcp,udp",
/// "outboundTag":"direct"}]` or `{"rules":[...]}`).
pub fn import_routing_rules(text: &str) -> Result<Vec<RuleSpec>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let value: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("v2rayN 规则 JSON 解析失败: {e}"))?;
        let rules_value = if let Some(rules) = value.get("rules") {
            rules.clone()
        } else if value.is_array() {
            value
        } else {
            serde_json::Value::Array(vec![value])
        };
        let array = rules_value
            .as_array()
            .ok_or_else(|| "v2rayN 规则 JSON 应为规则数组或包含 rules 数组".to_string())?;
        let mut specs = Vec::new();
        for (idx, rule) in array.iter().enumerate() {
            let obj = rule
                .as_object()
                .ok_or_else(|| format!("第 {} 条 v2rayN 规则不是对象", idx + 1))?;
            let outbound = ["outboundTag", "outbound_tag", "outbound", "action"]
                .iter()
                .find_map(|key| obj.get(*key))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| "proxy".to_string());
            let action = if outbound.is_empty() {
                "proxy".to_string()
            } else {
                let lower = outbound.to_ascii_lowercase();
                if ["direct", "proxy", "block", "group:", "node:", "chain:", "outbound:"]
                    .iter()
                    .any(|p| lower.starts_with(p))
                    || outbound == "直连"
                    || outbound == "代理"
                    || outbound == "阻止"
                {
                    normalize_action_text(&outbound)
                        .map_err(|e| format!("第 {} 条 v2rayN 规则: {e}", idx + 1))?
                } else {
                    format!("node:{outbound}")
                }
            };
            let port_raw = ["port", "ports"]
                .iter()
                .find_map(|key| obj.get(*key))
                .map(|v| json_value_to_string(Some(v)))
                .unwrap_or_default();
            let port = if port_raw.is_empty() {
                String::new()
            } else {
                PortMatcher::parse(&port_raw)
                    .map_err(|e| format!("第 {} 条 v2rayN 规则端口: {e}", idx + 1))?
                    .as_string()
            };
            let network_raw = obj
                .get("network")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let network = if network_raw.is_empty() {
                "tcp/udp".to_string()
            } else {
                NetworkSet::parse(&network_raw)
                    .map_err(|e| format!("第 {} 条 v2rayN 规则网络: {e}", idx + 1))?
                    .as_string()
            };
            let enabled = obj
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let domains = json_string_array(obj.get("domain").or_else(|| obj.get("domains")));
            let ips = json_string_array(obj.get("ip").or_else(|| obj.get("ips")));
            if domains.is_empty() && ips.is_empty() {
                return Err(format!(
                    "第 {} 条 v2rayN 规则缺少 domain / ip 匹配条件",
                    idx + 1
                ));
            }
            for domain in domains {
                let (kind, pattern) = kind_from_pattern(&domain);
                specs.push(RuleSpec {
                    kind,
                    pattern,
                    port: port.clone(),
                    network: network.clone(),
                    action: action.clone(),
                    enabled,
                    comment: String::new(),
                });
            }
            for ip in ips {
                let (kind, pattern) = kind_from_pattern(&ip);
                specs.push(RuleSpec {
                    kind,
                    pattern,
                    port: port.clone(),
                    network: network.clone(),
                    action: action.clone(),
                    enabled,
                    comment: String::new(),
                });
            }
        }
        return Ok(specs);
    }
    rules_to_specs(trimmed)
}

/// Exports structured specs either as v2rayN JSON (`format = "v2rayn"` / `"json"`) or canonical
/// line-based rule text.
pub fn export_routing_rules(specs: &[RuleSpec], format: &str) -> Result<String, String> {
    let normalized_format = format.trim().to_ascii_lowercase();
    if normalized_format == "json" || normalized_format == "v2rayn" {
        let mut rules = Vec::new();
        for (idx, spec) in specs.iter().enumerate() {
            spec.to_line()
                .map_err(|e| format!("第 {} 条规则: {e}", idx + 1))?;
            let kind = if spec.kind.trim().is_empty() {
                default_rule_kind()
            } else {
                spec.kind.trim().to_ascii_lowercase()
            };
            let pattern = spec.pattern.trim();
            let is_domain = matches!(kind.as_str(), "domain" | "full" | "keyword" | "regexp" | "geosite");
            let entry = if kind == "geoip" {
                format!("geoip:{pattern}")
            } else if is_domain {
                format!("{kind}:{pattern}")
            } else {
                pattern.to_string()
            };
            let port = if spec.port.trim().is_empty() {
                String::new()
            } else {
                PortMatcher::parse(spec.port.trim())?.as_string().replace('/', ",")
            };
            let network = if spec.network.trim().is_empty() {
                "tcp,udp".to_string()
            } else {
                NetworkSet::parse(spec.network.trim())?.as_string().replace('/', ",")
            };
            let action = normalize_action_text(&spec.action)?;
            let mut obj = serde_json::Map::new();
            obj.insert("type".to_string(), serde_json::Value::String("field".to_string()));
            if is_domain {
                obj.insert(
                    "domain".to_string(),
                    serde_json::Value::Array(vec![serde_json::Value::String(entry)]),
                );
            } else {
                obj.insert(
                    "ip".to_string(),
                    serde_json::Value::Array(vec![serde_json::Value::String(entry)]),
                );
            }
            if !port.is_empty() {
                obj.insert("port".to_string(), serde_json::Value::String(port));
            }
            obj.insert("network".to_string(), serde_json::Value::String(network));
            obj.insert("outboundTag".to_string(), serde_json::Value::String(action));
            obj.insert("enabled".to_string(), serde_json::Value::Bool(spec.enabled));
            rules.push(serde_json::Value::Object(obj));
        }
        return serde_json::to_string_pretty(&serde_json::Value::Array(rules))
            .map_err(|e| format!("导出 v2rayN 规则失败: {e}"));
    }
    specs_to_rules(specs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16) -> TargetAddr {
        TargetAddr::from_host_port(host, port)
    }

    #[test]
    fn parses_rules_and_matches_first_hit() {
        let text = r#"
# 注释
domain:example.com,direct
full:www.google.com,block
keyword:ads,block
ip:10.0.0.0/8,direct
192.168.1.5,block
2001:db8::/32,direct
sub.test.org proxy
"#;
        let rules = parse_rules(text).unwrap();
        let views = rule_views(&rules);
        assert_eq!(views.len(), 7);
        assert_eq!(views[0].line, 3);
        assert_eq!(
            (views[0].kind.as_str(), views[0].pattern.as_str(), views[0].action.as_str()),
            ("domain", "example.com", "direct")
        );
        assert_eq!((views[3].kind.as_str(), views[3].pattern.as_str()), ("cidr", "10.0.0.0/8"));
        assert_eq!(views[4].kind, "ip");
        assert_eq!(views[5].kind, "cidr");
        assert_eq!(views[6].kind, "domain");

        assert_eq!(match_action(&rules, &target("example.com", 443)), RouteAction::Direct);
        assert_eq!(match_action(&rules, &target("a.b.example.com", 443)), RouteAction::Direct);
        assert_eq!(match_action(&rules, &target("notexample.com", 443)), RouteAction::Proxy);
        assert_eq!(match_action(&rules, &target("www.google.com", 443)), RouteAction::Block);
        assert_eq!(match_action(&rules, &target("mail.google.com", 443)), RouteAction::Proxy);
        assert_eq!(match_action(&rules, &target("cdn-ads-server.net", 443)), RouteAction::Block);
        assert_eq!(match_action(&rules, &target("10.1.2.3", 80)), RouteAction::Direct);
        assert_eq!(match_action(&rules, &target("192.168.1.5", 80)), RouteAction::Block);
        assert_eq!(match_action(&rules, &target("192.168.1.6", 80)), RouteAction::Proxy);
        assert_eq!(match_action(&rules, &target("2001:db8::5", 443)), RouteAction::Direct);
        assert_eq!(match_action(&rules, &target("sub.test.org", 443)), RouteAction::Proxy);
        // first match wins: example.com rule precedes keyword ads
        let ordered = parse_rules("keyword:ads,block\ndomain:ads.example.com,direct").unwrap();
        assert_eq!(match_action(&ordered, &target("ads.example.com", 443)), RouteAction::Block);
        let ordered2 = parse_rules("domain:ads.example.com,direct\nkeyword:ads,block").unwrap();
        assert_eq!(match_action(&ordered2, &target("ads.example.com", 443)), RouteAction::Direct);
        // domain rules never match IP literals
        let only_domain = parse_rules("domain:1.2.3.4,direct").unwrap();
        assert_eq!(match_action(&only_domain, &target("1.2.3.4", 443)), RouteAction::Proxy);
    }

    #[test]
    fn reports_rule_errors_with_line_numbers() {
        assert!(parse_rules("domain:example.com").unwrap_err().contains("第 1 行"));
        assert!(parse_rules("domain:example.com,drop").unwrap_err().contains("未知动作"));
        assert!(parse_rules("ip:999.1.1.1,direct").unwrap_err().contains("无效的 IP"));
        assert!(parse_rules("10.0.0.0/33,direct").unwrap_err().contains("CIDR"));
        assert!(parse_rules("domain:example.com,direct,extra").unwrap_err().contains("多余内容"));
        assert!(parse_rules("cidr:10.0.0.1,direct").unwrap_err().contains("cidr:"));
        assert!(parse_rules("domain:,direct").is_err());
        assert!(parse_rules("# only comment\n\n// another\n").unwrap().is_empty());
    }

    struct RecordingOutbound {
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Outbound for RecordingOutbound {
        async fn connect_tcp(&self, target: &TargetAddr) -> CoreResult<BoxedTransport> {
            self.calls.lock().unwrap().push(format!("tcp:{target}"));
            Err(CoreError::Protocol("proxy-called".into()))
        }

        async fn dns_query(&self, server: &TargetAddr, _query: &[u8]) -> CoreResult<Bytes> {
            self.calls.lock().unwrap().push(format!("dns:{server}"));
            Err(CoreError::Protocol("proxy-called".into()))
        }
    }

    #[tokio::test]
    async fn routing_outbound_dispatches_direct_proxy_block() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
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
        let recorder = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let rules = parse_rules(&format!(
            "127.0.0.1,direct\nblocked.test,block\ndomain:proxied.test,proxy"
        ))
        .unwrap();
        let outbound = RoutingOutbound::new(rules, recorder.clone());

        let transport = outbound
            .connect_tcp(&TargetAddr::ip(echo_addr.ip(), echo_addr.port()))
            .await
            .map_err(|e| e.to_string())
            .expect("direct connect");
        let (mut reader, mut writer) = transport.split();
        writer.send(Bytes::from_static(b"ping")).await.unwrap();
        let chunk = reader.recv().await.unwrap().unwrap();
        assert_eq!(&chunk[..], b"ping");

        let blocked = outbound
            .connect_tcp(&TargetAddr::domain("blocked.test", 443))
            .await
            .err()
            .expect("blocked")
            .to_string();
        assert!(blocked.contains("阻止"), "blocked error: {blocked}");

        let proxied = outbound
            .connect_tcp(&TargetAddr::domain("www.proxied.test", 443))
            .await
            .err()
            .expect("proxied")
            .to_string();
        assert!(proxied.contains("proxy-called"), "proxied error: {proxied}");

        let default_err = outbound
            .connect_tcp(&TargetAddr::domain("unmatched.example", 443))
            .await
            .err()
            .expect("default")
            .to_string();
        assert!(default_err.contains("proxy-called"), "default error: {default_err}");

        let dns_err = outbound
            .dns_query(&TargetAddr::domain("blocked.test", 53), b"q")
            .await
            .err()
            .expect("dns blocked")
            .to_string();
        assert!(dns_err.contains("阻止 DNS"), "dns error: {dns_err}");

        let calls = recorder.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                "tcp:www.proxied.test:443".to_string(),
                "tcp:unmatched.example:443".to_string()
            ]
        );
    }
    #[tokio::test]
    async fn routing_outbound_dispatches_group_rules() {
        let proxy = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let group = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let rules = parse_rules("domain:grouped.test,group:HK\ndomain:missing.test,group:NoSuchGroup").unwrap();
        let views = rule_views(&rules);
        assert_eq!(views[0].action, "group:HK");
        assert_eq!(views[1].action, "group:NoSuchGroup");
        let mut groups: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        groups.insert("hk".to_string(), group.clone() as Arc<dyn Outbound>);
        let outbound = RoutingOutbound::new(rules, proxy.clone()).with_groups(groups);

        let grouped = outbound
            .connect_tcp(&TargetAddr::domain("www.grouped.test", 443))
            .await
            .err()
            .expect("grouped")
            .to_string();
        assert!(grouped.contains("proxy-called"), "grouped error: {grouped}");
        assert_eq!(
            group.calls.lock().unwrap().clone(),
            vec!["tcp:www.grouped.test:443".to_string()]
        );

        let missing = outbound
            .connect_tcp(&TargetAddr::domain("missing.test", 443))
            .await
            .err()
            .expect("missing group falls back to proxy")
            .to_string();
        assert!(missing.contains("proxy-called"), "missing error: {missing}");
        assert_eq!(
            proxy.calls.lock().unwrap().clone(),
            vec!["tcp:missing.test:443".to_string()]
        );
    }

    #[test]
    fn default_action_can_be_direct_for_blacklist_mode() {
        let rules = parse_rules("domain:google.com,proxy\nkeyword:ads,block").unwrap();
        let target_proxy = target("www.google.com", 443);
        let target_ads = target("cdn-ads.net", 443);
        let target_other = target("example.cn", 443);
        assert_eq!(rule_action(&rules, &target_proxy, None), Some(RouteAction::Proxy));
        assert_eq!(rule_action(&rules, &target_ads, None), Some(RouteAction::Block));
        assert_eq!(rule_action(&rules, &target_other, None), None);
        assert_eq!(match_action(&rules, &target_other), RouteAction::Proxy);
    }

    #[test]
    fn geoip_and_geosite_rules_parse_and_match() {
        let rules = parse_rules(
            "geoip:cn,direct\ngeosite:cn,direct\ngeosite:category-ads-all,block\ngeosite:gfw,proxy",
        )
        .unwrap();
        assert!(uses_geo_rules(&rules));
        let views = rule_views(&rules);
        assert_eq!((views[0].kind.as_str(), views[0].pattern.as_str()), ("geoip", "cn"));
        assert_eq!((views[1].kind.as_str(), views[1].pattern.as_str()), ("geosite", "cn"));
        assert_eq!(
            (views[2].kind.as_str(), views[2].pattern.as_str()),
            ("geosite", "category-ads-all")
        );
        assert_eq!((views[3].kind.as_str(), views[3].pattern.as_str()), ("geosite", "gfw"));
        assert!(parse_rules("geoip:  ,direct").is_err());
        assert!(parse_rules("geosite:,direct").is_err());

        let geoip = GeoIpDatabase::parse_text("1.0.1.0/24\n10.0.0.0/8\n", "cn").unwrap();
        let geosite = GeoSiteDatabase::parse_text(
            "baidu.com\nfull:ads.example.com\n",
            "cn",
        )
        .unwrap();
        let ads = GeoSiteDatabase::parse_text("doubleclick.net\n", "category-ads-all").unwrap();
        let mut merged = geosite;
        for code in ads.codes() {
            if let Some(set) = ads.get(code) {
                merged.insert(code, set.clone());
            }
        }
        let gfw = GeoSiteDatabase::parse_text("google.com\n", "gfw").unwrap();
        for code in gfw.codes() {
            if let Some(set) = gfw.get(code) {
                merged.insert(code, set.clone());
            }
        }
        let geo = GeoRules::new(Some(geoip), Some(merged));
        assert!(geo.has_geoip_code("cn"));
        assert!(geo.has_geosite_code("cn"));
        assert!(geo.has_geosite_code("gfw"));
        assert!(!geo.has_geosite_code("missing"));

        assert_eq!(match_action_with(&rules, &target("1.0.1.8", 443), Some(&geo)), RouteAction::Direct);
        assert_eq!(match_action_with(&rules, &target("www.baidu.com", 443), Some(&geo)), RouteAction::Direct);
        assert_eq!(match_action_with(&rules, &target("ad.doubleclick.net", 443), Some(&geo)), RouteAction::Block);
        assert_eq!(match_action_with(&rules, &target("www.google.com", 443), Some(&geo)), RouteAction::Proxy);
        assert_eq!(match_action_with(&rules, &target("unmatched.example", 443), Some(&geo)), RouteAction::Proxy);
        // Without databases geo rules never match.
        assert_eq!(match_action_with(&rules, &target("www.baidu.com", 443), None), RouteAction::Proxy);
        // Domain rules must not match IP literals and vice versa.
        let only_site = parse_rules("geosite:cn,direct").unwrap();
        assert_eq!(match_action_with(&only_site, &target("1.0.1.8", 443), Some(&geo)), RouteAction::Proxy);
        let only_ip = parse_rules("geoip:cn,direct").unwrap();
        assert_eq!(match_action_with(&only_ip, &target("www.baidu.com", 443), Some(&geo)), RouteAction::Proxy);
    }

    #[test]
    fn port_network_regexp_and_enabled_rules() {
        let rules = parse_rules(
            "regexp:^ads\\d+\\.example\\.com$,block,port=80/443/8000-8100,network=tcp\n\
             domain:udp-only.test,direct,network=udp\n\
             domain:disabled.test,direct,enabled=false\n\
             domain:port-only.test,block,port=443",
        )
        .unwrap();
        let views = rule_views(&rules);
        assert_eq!(views[0].kind, "regexp");
        assert_eq!(views[0].pattern, "^ads\\d+\\.example\\.com$");
        assert_eq!(views[0].port, "80/443/8000-8100");
        assert_eq!(views[0].network, "tcp");
        assert!(!rules[2].enabled);
        assert_eq!(views[2].kind, "domain");
        assert_eq!(views[3].port, "443");

        assert_eq!(
            match_action(&rules, &target("ads12.example.com", 443)),
            RouteAction::Block
        );
        assert_eq!(
            match_action(&rules, &target("ads12.example.com", 8080)),
            RouteAction::Block
        );
        assert_eq!(
            match_action(&rules, &target("ads12.example.com", 9000)),
            RouteAction::Proxy
        );
        assert_eq!(
            rule_action_net(&rules, &target("udp-only.test", 53), None, Network::Tcp),
            None
        );
        assert_eq!(
            rule_action_net(&rules, &target("udp-only.test", 53), None, Network::Udp),
            Some(RouteAction::Direct)
        );
        assert_eq!(
            rule_action(&rules, &target("disabled.test", 443), None),
            None
        );
        assert_eq!(
            match_action(&rules, &target("port-only.test", 443)),
            RouteAction::Block
        );
        assert_eq!(
            match_action(&rules, &target("port-only.test", 8443)),
            RouteAction::Proxy
        );
        // port mismatch falls through to next rules / default
        let port_rules = parse_rules("domain:only443.test,block,port=443\ndomain:only443.test,direct").unwrap();
        assert_eq!(match_action(&port_rules, &target("only443.test", 443)), RouteAction::Block);
        assert_eq!(match_action(&port_rules, &target("only443.test", 80)), RouteAction::Direct);

        assert!(parse_rules("regexp:[,block").unwrap_err().contains("正则"));
        assert!(parse_rules("domain:a.test,direct,port=99999").unwrap_err().contains("端口"));
        assert!(parse_rules("domain:a.test,direct,port=90-80").is_err());
        assert!(parse_rules("domain:a.test,direct,network=icmp").unwrap_err().contains("网络"));
        assert!(parse_rules("domain:a.test,direct,port=").is_err());
        assert!(parse_rules("domain:a.test,direct,extra").unwrap_err().contains("多余内容"));
    }

    #[test]
    fn named_outbound_actions_parse_and_dispatch() {
        let rules = parse_rules(
            "domain:node.test,node:HK-01\ndomain:chain.test,chain:HK-01\ndomain:out.test,outbound:direct",
        )
        .unwrap();
        let views = rule_views(&rules);
        assert_eq!(views[0].action, "node:HK-01");
        assert_eq!(views[1].action, "chain:HK-01");
        assert_eq!(views[2].action, "direct");
        assert_eq!(match_action(&rules, &target("out.test", 443)), RouteAction::Direct);
        assert!(parse_rules("domain:x.test,node:").is_err());
    }

    #[test]
    fn specs_roundtrip_and_v2rayn_import_export() {
        let text = r#"# 注释保留
domain:example.com,direct
regexp:^ads\d+\.example\.com$,block,port=80/443,network=tcp,enabled=false
ip:10.0.0.0/8,proxy,port=1000-2000
geosite:gfw,group:HK
"#;
        let specs = rules_to_specs(text).unwrap();
        assert_eq!(specs.len(), 4);
        assert_eq!(specs[0].comment, "# 注释保留");
        assert_eq!(specs[0].kind, "domain");
        assert_eq!(specs[1].kind, "regexp");
        assert_eq!(specs[1].port, "80/443");
        assert_eq!(specs[1].network, "tcp");
        assert!(!specs[1].enabled);
        assert_eq!(specs[2].kind, "cidr");
        assert_eq!(specs[2].action, "proxy");
        assert_eq!(specs[3].action, "group:HK");
        let rendered = specs_to_rules(&specs).unwrap();
        assert!(rendered.contains("# 注释保留"));
        assert!(rendered.contains("regexp:^ads\\d+\\.example\\.com$,block,port=80/443,network=tcp,enabled=false"));
        let reparsed = rules_to_specs(&rendered).unwrap();
        assert_eq!(reparsed, specs);

        let json = export_routing_rules(&specs, "v2rayn").unwrap();
        assert!(json.contains("\"outboundTag\": \"direct\""));
        assert!(json.contains("\"domain\""));
        let imported = import_routing_rules(&json).unwrap();
        assert_eq!(imported.len(), 4);
        assert_eq!(imported[0].kind, "domain");
        assert_eq!(imported[0].pattern, "example.com");
        assert_eq!(imported[1].kind, "regexp");
        assert_eq!(imported[1].port, "80/443");
        assert_eq!(imported[1].network, "tcp");
        assert!(!imported[1].enabled);
        assert_eq!(imported[3].kind, "geosite");
        assert_eq!(imported[3].action, "group:HK");

        let v2rayn = r#"[{"type":"field","domain":["domain:google.com","full:www.google.com"],"port":"443,8443","network":"tcp,udp","outboundTag":"proxy"},{"type":"field","ip":["geoip:cn","10.0.0.0/8"],"outboundTag":"direct","enabled":false}]"#;
        let specs = import_routing_rules(v2rayn).unwrap();
        assert_eq!(specs.len(), 4);
        assert_eq!((specs[0].kind.as_str(), specs[0].pattern.as_str()), ("domain", "google.com"));
        assert_eq!((specs[1].kind.as_str(), specs[1].pattern.as_str()), ("full", "www.google.com"));
        assert_eq!(specs[0].port, "443/8443");
        assert_eq!(specs[0].network, "tcp/udp");
        assert_eq!(specs[0].action, "proxy");
        assert_eq!((specs[2].kind.as_str(), specs[2].pattern.as_str()), ("geoip", "cn"));
        assert_eq!((specs[3].kind.as_str(), specs[3].pattern.as_str()), ("cidr", "10.0.0.0/8"));
        assert!(!specs[2].enabled);
        assert_eq!(specs[2].action, "direct");
        assert!(import_routing_rules(r#"[{"type":"field","outboundTag":"direct"}]"#).is_err());
    }

    #[tokio::test]
    async fn domain_strategy_resolves_domain_with_configured_dns() {
        use v2rayn_core::dns::{DnsConfig, DnsResolver};
        let mut config = DnsConfig::default();
        config.hosts.insert(
            "internal.test".to_string(),
            vec!["10.9.8.7".parse::<IpAddr>().unwrap()],
        );
        let resolver = Arc::new(DnsResolver::new(config));
        let proxy = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let rules = parse_rules("ip:10.9.8.7,direct\ndomain:other.test,proxy").unwrap();
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Target host internal.test resolves to 10.9.8.7 -> matched by IP rule -> direct connect to
        // 10.9.8.7 fails (not routable here) but must not hit the proxy outbound.
        let outbound = RoutingOutbound::new(rules, proxy.clone())
            .with_resolver(resolver)
            .with_domain_strategy(DomainStrategy::IpIfNonMatch);
        let err = outbound
            .connect_tcp(&TargetAddr::domain("internal.test", echo.local_addr().unwrap().port()))
            .await
            .err()
            .expect("direct connect to unroutable IP fails")
            .to_string();
        assert!(!err.contains("proxy-called"), "should not use proxy: {err}");
        assert!(proxy.calls.lock().unwrap().is_empty());
        // AsIs strategy does not resolve -> falls back to proxy
        let asis = RoutingOutbound::new(
            parse_rules("ip:10.9.8.7,direct").unwrap(),
            proxy.clone(),
        )
        .with_resolver(Arc::new(DnsResolver::new(DnsConfig::default())));
        let err = asis
            .connect_tcp(&TargetAddr::domain("internal.test", 443))
            .await
            .err()
            .expect("proxy fallback")
            .to_string();
        assert!(err.contains("proxy-called"), "asis error: {err}");
    }

    #[tokio::test]
    async fn routing_outbound_dispatches_named_and_chain_outbounds() {
        let proxy = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let node = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let chain = Arc::new(RecordingOutbound {
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let rules = parse_rules("domain:n.test,node:HK\ndomain:c.test,chain:CH\ndomain:missing.test,node:nope").unwrap();
        let mut nodes: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        nodes.insert("HK".to_string(), node.clone() as Arc<dyn Outbound>);
        let mut chains: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        chains.insert("CH".to_string(), chain.clone() as Arc<dyn Outbound>);
        let outbound = RoutingOutbound::new(rules, proxy.clone())
            .with_named_outbounds(nodes)
            .with_chain_outbounds(chains);
        let _ = outbound.connect_tcp(&TargetAddr::domain("n.test", 443)).await;
        let _ = outbound.connect_tcp(&TargetAddr::domain("c.test", 443)).await;
        let _ = outbound.connect_tcp(&TargetAddr::domain("missing.test", 443)).await;
        assert_eq!(node.calls.lock().unwrap().as_slice(), &["tcp:n.test:443".to_string()]);
        assert_eq!(chain.calls.lock().unwrap().as_slice(), &["tcp:c.test:443".to_string()]);
        assert_eq!(proxy.calls.lock().unwrap().as_slice(), &["tcp:missing.test:443".to_string()]);
    }

}
