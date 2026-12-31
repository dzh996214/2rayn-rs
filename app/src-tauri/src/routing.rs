use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use serde::Serialize;
use v2rayn_core::addr::{Address, TargetAddr};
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
}

impl RouteAction {
    pub fn as_str(&self) -> String {
        match self {
            RouteAction::Direct => "direct".to_string(),
            RouteAction::Proxy => "proxy".to_string(),
            RouteAction::Block => "block".to_string(),
            RouteAction::Group(name) => format!("group:{name}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IpMatcher {
    Exact(IpAddr),
    Cidr { network: IpAddr, prefix: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Matcher {
    DomainSuffix(String),
    DomainFull(String),
    Keyword(String),
    Ip(IpMatcher),
    GeoIp(String),
    GeoSite(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRule {
    matcher: Matcher,
    pub action: RouteAction,
    pub raw: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteRuleView {
    pub line: usize,
    pub kind: String,
    pub pattern: String,
    pub action: String,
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

fn parse_rule_line(line: &str, line_no: usize) -> Result<RouteRule, String> {
    let parts: Vec<&str> = line
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(format!("第 {line_no} 行: 空规则"));
    }
    if parts.len() < 2 {
        return Err(format!(
            "第 {line_no} 行: 缺少动作（direct / proxy / block）: {line}"
        ));
    }
    if parts.len() > 2 {
        return Err(format!(
            "第 {line_no} 行: 规则格式应为「匹配模式,动作」（group:<分组名> 中间不能有空格），多余内容: {line}"
        ));
    }
    let action_raw = parts[1].trim();
    let action = if let Some(rest) = action_raw
        .strip_prefix("group:")
        .or_else(|| action_raw.strip_prefix("GROUP:"))
        .or_else(|| action_raw.strip_prefix("分组:"))
    {
        let name = rest.trim();
        if name.is_empty() {
            return Err(format!("第 {line_no} 行: group: 需要指定订阅分组名或 id"));
        }
        RouteAction::Group(name.to_string())
    } else {
        match action_raw.to_ascii_lowercase().as_str() {
            "direct" | "直连" => RouteAction::Direct,
            "proxy" | "代理" => RouteAction::Proxy,
            "block" | "阻止" => RouteAction::Block,
            other => {
                return Err(format!(
                    "第 {line_no} 行: 未知动作 {other}（可用 direct / proxy / block / group:<分组名>）"
                ))
            }
        }
    };
    let pattern = parts[0].trim();
    if pattern.is_empty() {
        return Err(format!("第 {line_no} 行: 匹配模式为空"));
    }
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
    Ok(RouteRule {
        matcher,
        raw: format!("{},{}", pattern, action.as_str()),
        action,
        line: line_no,
    })
}

/// Parses routing rules, one per line: `pattern,action` where action is `direct` / `proxy` /
/// `block`. Supports `domain:` (suffix), `full:`, `keyword:`, `ip:` / bare IP / CIDR.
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
        action: rule.action.as_str(),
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

fn rule_matches(rule: &RouteRule, target: &TargetAddr, geo: Option<&GeoRules>) -> bool {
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

/// Returns the action of the first matching rule, or `None` when nothing matches.
pub fn rule_action(
    rules: &[RouteRule],
    target: &TargetAddr,
    geo: Option<&GeoRules>,
) -> Option<RouteAction> {
    for rule in rules {
        if rule_matches(rule, target, geo) {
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

/// Outbound wrapper that routes each connection by target host (domain / IP / CIDR):
/// `direct` → DirectOutbound, `proxy` → the node outbound chain, `block` → error.
pub struct RoutingOutbound {
    rules: Vec<RouteRule>,
    proxy: Arc<dyn Outbound>,
    direct: DirectOutbound,
    default_action: RouteAction,
    geo: Option<Arc<GeoRules>>,
    groups: HashMap<String, Arc<dyn Outbound>>,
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

    /// Counts direct (bypassed) traffic into the shared traffic statistics.
    pub fn with_direct_counter(mut self, stats: Arc<crate::traffic::TrafficStats>) -> Self {
        self.direct_counter = Some(stats);
        self
    }

    fn group(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        if let Some(outbound) = self.groups.get(name) {
            return Some(outbound.clone());
        }
        let lower = name.to_ascii_lowercase();
        self.groups
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == lower)
            .map(|(_, outbound)| outbound.clone())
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
        match rule_action(&self.rules, target, self.geo.as_deref()).unwrap_or(self.default_action.clone()) {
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
        }
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> CoreResult<Bytes> {
        match rule_action(&self.rules, server, self.geo.as_deref()).unwrap_or(self.default_action.clone()) {
            RouteAction::Direct => self.direct.dns_query(server, query).await,
            RouteAction::Block => Err(CoreError::Protocol(format!(
                "已按路由规则阻止 DNS 查询: {server}"
            ))),
            RouteAction::Proxy => self.proxy.dns_query(server, query).await,
            RouteAction::Group(name) => match self.group(&name) {
                Some(outbound) => outbound.dns_query(server, query).await,
                None => self.proxy.dns_query(server, query).await,
            },
        }
    }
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

}
