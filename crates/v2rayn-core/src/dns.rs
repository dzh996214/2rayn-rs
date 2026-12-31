use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Method;
use rand::Rng;
use url::Url;

use crate::error::{Error, Result};
use crate::proxy::EchConfigLink;
use crate::transport::{
    build_client_tls_config, connect_tcp, connect_tls, h2_unary_request, AsyncStream,
};

pub const DEFAULT_DOH_SERVERS: [&str; 3] = [
    "https://223.5.5.5/dns-query",
    "https://1.1.1.1/dns-query",
    "https://dns.alidns.com/resolve",
];

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    pub text: Option<String>,
}

fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(Error::Dns(format!("invalid dns label in {name}")));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

pub fn build_query(name: &str, qtype: u16, id: u16) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(name, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn parse_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut p = start;
    let mut jumped = false;
    let mut end_pos = None;
    let mut safe = 128;
    while p < buf.len() && safe > 0 {
        safe -= 1;
        let len = buf[p];
        if len == 0 {
            if !jumped {
                end_pos = Some(p + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if p + 1 >= buf.len() {
                return None;
            }
            if !jumped {
                end_pos = Some(p + 2);
            }
            p = (((len & 0x3f) as usize) << 8) | buf[p + 1] as usize;
            jumped = true;
            continue;
        }
        let len = len as usize;
        if p + 1 + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[p + 1..p + 1 + len]).into_owned());
        p += 1 + len;
    }
    let end = end_pos.unwrap_or(p + 1);
    Some((labels.join("."), end))
}

pub fn parse_response(buf: &[u8]) -> Result<Vec<DnsAnswer>> {
    if buf.len() < 12 {
        return Err(Error::Dns("dns response too short".into()));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, end) = parse_name(buf, offset).ok_or_else(|| Error::Dns("bad question name".into()))?;
        offset = end + 4;
        if offset > buf.len() {
            return Err(Error::Dns("truncated question".into()));
        }
    }
    let mut answers = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        if offset >= buf.len() {
            break;
        }
        let (name, end) =
            parse_name(buf, offset).ok_or_else(|| Error::Dns("bad answer name".into()))?;
        offset = end;
        if offset + 10 > buf.len() {
            return Err(Error::Dns("truncated answer".into()));
        }
        let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        offset += 2;
        offset += 2; // class
        let ttl = u32::from_be_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        offset += 4;
        let rdlen = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
        if offset + rdlen > buf.len() {
            return Err(Error::Dns("truncated rdata".into()));
        }
        let rdata = buf[offset..offset + rdlen].to_vec();
        let text = match rtype {
            1 if rdlen == 4 => Some(
                Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            ),
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rdata);
                Some(Ipv6Addr::from(octets).to_string())
            }
            16 => {
                let mut t_off = 0usize;
                let mut parts = Vec::new();
                while t_off < rdata.len() {
                    let t_len = rdata[t_off] as usize;
                    t_off += 1;
                    if t_off + t_len > rdata.len() {
                        break;
                    }
                    parts.push(String::from_utf8_lossy(&rdata[t_off..t_off + t_len]).into_owned());
                    t_off += t_len;
                }
                Some(parts.join(""))
            }
            5 => parse_name(buf, offset).map(|(cname, _)| cname),
            _ => None,
        };
        offset += rdlen;
        answers.push(DnsAnswer {
            name,
            rtype,
            ttl,
            rdata,
            text,
        });
    }
    Ok(answers)
}

pub async fn doh_post(server_url: &str, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let url = Url::parse(server_url).map_err(|e| Error::Dns(format!("invalid DoH url: {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| Error::Dns("DoH url missing host".into()))?
        .to_string();
    let https = url.scheme() == "https";
    let port = url
        .port()
        .unwrap_or(if https { 443 } else { 80 });
    let path = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_string(),
    };
    let tcp = connect_tcp(&host, port, timeout).await?;
    let stream: Box<dyn AsyncStream> = if https {
        let config = build_client_tls_config(&["h2".to_string()], None)?;
        let tls = connect_tls(tcp, &host, config).await?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };
    let authority = if (https && port == 443) || (!https && port == 80) {
        host
    } else {
        format!("{host}:{port}")
    };
    let headers = vec![
        ("content-type".to_string(), "application/dns-message".to_string()),
        ("accept".to_string(), "application/dns-message".to_string()),
        ("user-agent".to_string(), "v2rayn-rs".to_string()),
    ];
    let result = tokio::time::timeout(
        timeout,
        h2_unary_request(
            stream,
            Method::POST,
            if https { "https" } else { "http" },
            &authority,
            &path,
            headers,
            Bytes::copy_from_slice(query),
        ),
    )
    .await
    .map_err(|_| Error::Timeout)??;
    let (status, _, body) = result;
    if status != http::StatusCode::OK {
        return Err(Error::Dns(format!("DoH status {status}")));
    }
    Ok(body.to_vec())
}

pub struct DohResolver {
    pub servers: Vec<String>,
    pub timeout: Duration,
    cache: Mutex<HashMap<(String, u16), (Instant, Vec<DnsAnswer>)>>,
}

impl std::fmt::Debug for DohResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DohResolver").field("servers", &self.servers).finish()
    }
}

impl DohResolver {
    pub fn new(servers: Vec<String>) -> Self {
        Self {
            servers: if servers.is_empty() {
                DEFAULT_DOH_SERVERS.iter().map(|s| s.to_string()).collect()
            } else {
                servers
            },
            timeout: Duration::from_secs(5),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn default_servers() -> Self {
        Self::new(Vec::new())
    }

    pub async fn query(&self, name: &str, qtype: u16) -> Result<Vec<DnsAnswer>> {
        let normalized = name.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if let Ok(cache) = self.cache.lock() {
            if let Some((expires, answers)) = cache.get(&(normalized.clone(), qtype)) {
                if Instant::now() < *expires {
                    return Ok(answers.clone());
                }
            }
        }
        let id: u16 = rand::thread_rng().gen();
        let query = build_query(&normalized, qtype, id)?;
        let mut last_err = None;
        for server in &self.servers {
            match doh_post(server, &query, self.timeout).await {
                Ok(body) => match parse_response(&body) {
                    Ok(answers) => {
                        let related: Vec<&DnsAnswer> =
                            answers.iter().filter(|a| a.rtype == qtype).collect();
                        let min_ttl = related.iter().map(|a| a.ttl).min().unwrap_or(0);
                        let ttl = min_ttl.max(300) as u64;
                        if let Ok(mut cache) = self.cache.lock() {
                            if cache.len() >= 256 {
                                cache.clear();
                            }
                            cache.insert(
                                (normalized.clone(), qtype),
                                (Instant::now() + Duration::from_secs(ttl), answers.clone()),
                            );
                        }
                        return Ok(answers);
                    }
                    Err(e) => last_err = Some(e),
                },
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Dns("all DoH servers failed".into())))
    }

    pub async fn query_text(&self, name: &str, qtype: u16) -> Result<Vec<String>> {
        let answers = self.query(name, qtype).await?;
        Ok(answers
            .into_iter()
            .filter(|a| a.rtype == qtype)
            .filter_map(|a| a.text)
            .collect())
    }

    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let a = self.query_text(host, TYPE_A).await.unwrap_or_default();
        let mut out: Vec<IpAddr> = a
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok().map(IpAddr::V4))
            .collect();
        if out.is_empty() {
            let aaaa = self.query_text(host, TYPE_AAAA).await.unwrap_or_default();
            out.extend(
                aaaa.iter()
                    .filter_map(|s| s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)),
            );
        }
        if out.is_empty() {
            return Err(Error::Dns(format!("no A/AAAA records for {host}")));
        }
        Ok(out)
    }
}

// ---------------- Split DNS resolver (UDP / DoH / system + rules + hosts + cache) ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsServerKind {
    System,
    Udp,
    Doh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    pub name: String,
    pub kind: DnsServerKind,
    pub address: String,
}

fn dns_err(message: impl Into<String>) -> Error {
    Error::Dns(message.into())
}

fn split_host_port(address: &str, default_port: u16) -> Result<(String, u16)> {
    let a = address.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = match tail.strip_prefix(':') {
                Some(p) => p
                    .parse::<u16>()
                    .map_err(|_| dns_err(format!("invalid port in dns server: {address}")))?,
                None if tail.is_empty() => default_port,
                None => return Err(dns_err(format!("invalid dns server address: {address}"))),
            };
            if port == 0 {
                return Err(dns_err(format!("invalid port in dns server: {address}")));
            }
            return Ok((host.to_string(), port));
        }
        return Err(dns_err(format!("invalid IPv6 dns server address: {address}")));
    }
    if a.parse::<IpAddr>().is_ok() {
        return Ok((a.to_string(), default_port));
    }
    if let Some((host, port)) = a.rsplit_once(':') {
        if !host.contains(':') {
            let port: u16 = port
                .parse()
                .map_err(|_| dns_err(format!("invalid port in dns server: {address}")))?;
            if port == 0 || host.trim().is_empty() {
                return Err(dns_err(format!("invalid dns server address: {address}")));
            }
            return Ok((host.trim().to_string(), port));
        }
        return Err(dns_err(format!(
            "IPv6 address with port must be bracketed: {address}"
        )));
    }
    if a.is_empty() {
        return Err(dns_err("empty dns server address"));
    }
    Ok((a.to_string(), default_port))
}

impl DnsServer {
    pub fn system() -> Self {
        Self {
            name: "system".to_string(),
            kind: DnsServerKind::System,
            address: String::new(),
        }
    }

    pub fn parse_line(line: &str) -> Result<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(dns_err("empty dns server"));
        }
        let (explicit_name, spec) = match trimmed.split_once('@') {
            Some((name, rest))
                if !name.trim().is_empty() && !name.contains('/') && !name.contains(':') =>
            {
                (Some(name.trim().to_string()), rest.trim())
            }
            _ => (None, trimmed),
        };
        if spec.is_empty() {
            return Err(dns_err(format!("dns server spec is empty: {line}")));
        }
        let lower = spec.to_ascii_lowercase();
        let (kind, address) = if lower == "system"
            || lower == "local"
            || lower == "system://"
            || lower == "local://"
        {
            (DnsServerKind::System, String::new())
        } else if let Some(rest) = lower.strip_prefix("doh:") {
            let url = spec[spec.len() - rest.len()..].trim().to_string();
            validate_doh_url(&url)?;
            (DnsServerKind::Doh, url)
        } else if lower.starts_with("https://") || lower.starts_with("http://") {
            validate_doh_url(spec)?;
            (DnsServerKind::Doh, spec.to_string())
        } else if lower.starts_with("udp://") {
            let (host, port) = split_host_port(&spec[6..], 53)?;
            (DnsServerKind::Udp, format_host_port(&host, port))
        } else if lower.starts_with("tcp://")
            || lower.starts_with("tls://")
            || lower.starts_with("quic://")
            || lower.starts_with("h3://")
        {
            return Err(dns_err(format!(
                "unsupported dns server type (only udp / doh / system): {spec}"
            )));
        } else {
            let (host, port) = split_host_port(spec, 53)?;
            (DnsServerKind::Udp, format_host_port(&host, port))
        };
        let name = explicit_name.unwrap_or_else(|| match kind {
            DnsServerKind::System => "system".to_string(),
            _ => address.clone(),
        });
        Ok(Self {
            name,
            kind,
            address,
        })
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn validate_doh_url(url: &str) -> Result<()> {
    let parsed = Url::parse(url).map_err(|e| dns_err(format!("invalid DoH url {url}: {e}")))?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(dns_err(format!(
            "DoH url must start with https:// or http://: {url}"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(dns_err(format!("DoH url missing host: {url}")));
    }
    Ok(())
}

/// Parses a multi-line DNS server list. Each line is `[name@]spec` where spec is
/// `udp://ip:port` (or a bare IP / `host:port`), `doh:https://...` / `https://...`, or `system`.
pub fn parse_dns_servers(text: &str) -> Result<Vec<DnsServer>> {
    let mut servers: Vec<DnsServer> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let server = DnsServer::parse_line(line).map_err(|e| dns_err(format!("line {line_no}: {e}")))?;
        if servers
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(&server.name))
        {
            return Err(dns_err(format!(
                "line {line_no}: duplicate dns server name: {}",
                server.name
            )));
        }
        servers.push(server);
    }
    Ok(servers)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsMatcher {
    Suffix(String),
    Full(String),
    Keyword(String),
}

impl DnsMatcher {
    pub fn parse(token: &str) -> Result<Self> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(dns_err("empty dns domain rule"));
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("domain:") {
            let suffix = rest
                .trim()
                .trim_start_matches('.')
                .trim_start_matches("*.")
                .to_string();
            if suffix.is_empty() {
                return Err(dns_err("empty domain suffix in dns rule"));
            }
            Ok(DnsMatcher::Suffix(suffix))
        } else if let Some(rest) = lower.strip_prefix("full:") {
            let domain = rest.trim().to_string();
            if domain.is_empty() {
                return Err(dns_err("empty full domain in dns rule"));
            }
            Ok(DnsMatcher::Full(domain))
        } else if let Some(rest) = lower.strip_prefix("keyword:") {
            let keyword = rest.trim().to_string();
            if keyword.is_empty() {
                return Err(dns_err("empty keyword in dns rule"));
            }
            Ok(DnsMatcher::Keyword(keyword))
        } else if lower.starts_with("geosite:") || lower.starts_with("regexp:") {
            Err(dns_err(format!(
                "unsupported dns rule matcher (use domain/full/keyword): {token}"
            )))
        } else {
            Ok(DnsMatcher::Suffix(
                lower
                    .trim_start_matches('.')
                    .trim_start_matches("*.")
                    .to_string(),
            ))
        }
    }

    pub fn matches(&self, host: &str) -> bool {
        match self {
            DnsMatcher::Suffix(suffix) => {
                host == suffix || host.ends_with(&format!(".{suffix}"))
            }
            DnsMatcher::Full(domain) => host == domain,
            DnsMatcher::Keyword(keyword) => host.contains(keyword.as_str()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRule {
    pub matcher: DnsMatcher,
    pub server: DnsServer,
}

/// Parses `domain suffix / full / keyword -> server` lines: `<matcher>,<server>` where server is a
/// name from `servers` or an inline server spec (`udp://...`, `doh:...`, `system`, bare IP).
pub fn parse_dns_rules(text: &str, servers: &[DnsServer]) -> Result<Vec<DnsRule>> {
    let mut rules = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (matcher_part, server_part) = match line.split_once(',') {
            Some((left, right)) => (left.trim(), right.trim()),
            None => match line.split_once(char::is_whitespace) {
                Some((left, right)) => (left.trim(), right.trim()),
                None => {
                    return Err(dns_err(format!(
                        "line {line_no}: dns rule should be <domain>,<server>: {line}"
                    )))
                }
            },
        };
        let matcher = DnsMatcher::parse(matcher_part)
            .map_err(|e| dns_err(format!("line {line_no}: {e}")))?;
        if server_part.is_empty() {
            return Err(dns_err(format!("line {line_no}: dns rule missing server")));
        }
        let inline_ok = server_part.contains(':')
            || server_part.parse::<IpAddr>().is_ok()
            || matches!(
                server_part.to_ascii_lowercase().as_str(),
                "system" | "local"
            );
        let server = servers
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(server_part))
            .cloned()
            .or_else(|| {
                if inline_ok {
                    DnsServer::parse_line(server_part).ok()
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                dns_err(format!(
                    "line {line_no}: unknown dns server reference: {server_part}"
                ))
            })?;
        rules.push(DnsRule { matcher, server });
    }
    Ok(rules)
}

/// Parses hosts entries: `example.com=1.2.3.4`, `1.2.3.4 example.com`, or `example.com 1.2.3.4`.
/// Multiple IPs may be separated by commas or whitespace.
pub fn parse_dns_hosts(text: &str) -> Result<HashMap<String, Vec<IpAddr>>> {
    let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (domains, ip_tokens): (Vec<String>, Vec<String>) = if let Some((left, right)) = line.split_once('=') {
            let domain = left.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
            if domain.is_empty() {
                return Err(dns_err(format!("line {line_no}: hosts entry missing domain")));
            }
            let ips = right
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|t| !t.is_empty())
                .map(|t| t.to_string())
                .collect();
            (vec![domain], ips)
        } else {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 2 {
                return Err(dns_err(format!(
                    "line {line_no}: hosts entry should be <domain>=<ip> or <ip> <domain>"
                )));
            }
            if tokens[0].parse::<IpAddr>().is_ok() {
                let ips: Vec<String> = tokens
                    .iter()
                    .take_while(|t| t.parse::<IpAddr>().is_ok())
                    .map(|t| t.to_string())
                    .collect();
                let domains = tokens
                    .iter()
                    .skip(ips.len())
                    .map(|t| t.to_ascii_lowercase().trim_end_matches('.').to_string())
                    .filter(|d| !d.is_empty())
                    .collect();
                (domains, ips)
            } else {
                let domain = tokens[0].to_ascii_lowercase().trim_end_matches('.').to_string();
                let ips = tokens[1..].iter().map(|t| t.to_string()).collect();
                (vec![domain], ips)
            }
        };
        if ip_tokens.is_empty() {
            return Err(dns_err(format!("line {line_no}: hosts entry missing IP")));
        }
        let mut parsed_ips = Vec::new();
        for token in &ip_tokens {
            let ip: IpAddr = token
                .parse()
                .map_err(|_| dns_err(format!("line {line_no}: invalid IP address: {token}")))?;
            if !parsed_ips.contains(&ip) {
                parsed_ips.push(ip);
            }
        }
        for domain in domains {
            if domain.is_empty() {
                return Err(dns_err(format!("line {line_no}: empty hosts domain")));
            }
            let entry = hosts.entry(domain).or_default();
            for ip in &parsed_ips {
                if !entry.contains(ip) {
                    entry.push(*ip);
                }
            }
        }
    }
    Ok(hosts)
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub servers: Vec<DnsServer>,
    pub rules: Vec<DnsRule>,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub cache_enabled: bool,
    pub cache_min_ttl: u64,
    pub cache_max_ttl: u64,
    pub cache_size: usize,
    pub timeout: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: vec![DnsServer::system()],
            rules: Vec::new(),
            hosts: HashMap::new(),
            cache_enabled: true,
            cache_min_ttl: 60,
            cache_max_ttl: 86_400,
            cache_size: 512,
            timeout: Duration::from_secs(5),
        }
    }
}

pub struct DnsResolver {
    config: DnsConfig,
    cache: Mutex<HashMap<(String, u16), (Instant, Vec<DnsAnswer>)>>,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("servers", &self.config.servers)
            .field("rules", &self.config.rules.len())
            .field("hosts", &self.config.hosts.len())
            .finish()
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

impl DnsResolver {
    pub fn new(config: DnsConfig) -> Self {
        let mut config = config;
        if config.cache_min_ttl == 0 {
            config.cache_min_ttl = 1;
        }
        if config.cache_max_ttl < config.cache_min_ttl {
            config.cache_max_ttl = config.cache_min_ttl;
        }
        Self {
            config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &DnsConfig {
        &self.config
    }

    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Server chosen for a hostname (first matching rule, otherwise the first configured server).
    pub fn server_for(&self, host: &str) -> DnsServer {
        let normalized = normalize_host(host);
        for rule in &self.config.rules {
            if rule.matcher.matches(&normalized) {
                return rule.server.clone();
            }
        }
        self.config
            .servers
            .first()
            .cloned()
            .unwrap_or_else(DnsServer::system)
    }

    fn server_order(&self, host: &str) -> Vec<DnsServer> {
        let primary = self.server_for(host);
        let mut order = vec![primary];
        for server in &self.config.servers {
            if !order.contains(server) {
                order.push(server.clone());
            }
        }
        if order.is_empty() {
            order.push(DnsServer::system());
        }
        order
    }

    async fn query_server(
        &self,
        server: &DnsServer,
        host: &str,
        qtype: u16,
        packet: &[u8],
    ) -> Result<Vec<DnsAnswer>> {
        match server.kind {
            DnsServerKind::System => {
                let lookup = tokio::net::lookup_host((host, 0));
                let addrs: Vec<SocketAddr> = tokio::time::timeout(self.config.timeout, lookup)
                    .await
                    .map_err(|_| Error::Timeout)??
                    .collect();
                let mut answers = Vec::new();
                for addr in addrs {
                    let ip = addr.ip();
                    let (rtype, text) = match ip {
                        IpAddr::V4(v4) => (TYPE_A, v4.to_string()),
                        IpAddr::V6(v6) => (TYPE_AAAA, v6.to_string()),
                    };
                    if rtype != qtype {
                        continue;
                    }
                    answers.push(DnsAnswer {
                        name: host.to_string(),
                        rtype,
                        ttl: self.config.cache_min_ttl.min(u32::MAX as u64) as u32,
                        rdata: Vec::new(),
                        text: Some(text),
                    });
                }
                Ok(answers)
            }
            DnsServerKind::Udp => {
                let body = udp_dns_query(&server.address, packet, self.config.timeout).await?;
                parse_response(&body)
            }
            DnsServerKind::Doh => {
                let body = doh_post(&server.address, packet, self.config.timeout).await?;
                parse_response(&body)
            }
        }
    }

    pub async fn query(&self, name: &str, qtype: u16) -> Result<Vec<DnsAnswer>> {
        let normalized = normalize_host(name);
        if normalized.is_empty() {
            return Err(dns_err("empty dns query name"));
        }
        if self.config.cache_enabled && self.config.cache_size > 0 {
            if let Ok(cache) = self.cache.lock() {
                if let Some((expires, answers)) = cache.get(&(normalized.clone(), qtype)) {
                    if Instant::now() < *expires {
                        return Ok(answers.clone());
                    }
                }
            }
        }
        let id: u16 = rand::thread_rng().gen();
        let packet = build_query(&normalized, qtype, id)?;
        let mut last_err = None;
        for server in self.server_order(&normalized) {
            match self.query_server(&server, &normalized, qtype, &packet).await {
                Ok(answers) => {
                    let related: Vec<&DnsAnswer> =
                        answers.iter().filter(|a| a.rtype == qtype).collect();
                    if !related.is_empty()
                        && self.config.cache_enabled
                        && self.config.cache_size > 0
                    {
                        let raw_ttl = related
                            .iter()
                            .map(|a| a.ttl as u64)
                            .filter(|t| *t > 0)
                            .min()
                            .unwrap_or(self.config.cache_min_ttl);
                        let ttl = raw_ttl.clamp(
                            self.config.cache_min_ttl,
                            self.config.cache_max_ttl,
                        );
                        if let Ok(mut cache) = self.cache.lock() {
                            if cache.len() >= self.config.cache_size {
                                cache.clear();
                            }
                            cache.insert(
                                (normalized.clone(), qtype),
                                (Instant::now() + Duration::from_secs(ttl), answers.clone()),
                            );
                        }
                    }
                    return Ok(answers);
                }
                Err(e) => {
                    tracing::debug!(
                        "DNS server {} ({:?}) failed for {normalized}: {e}",
                        server.name,
                        server.kind
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| dns_err("all DNS servers failed")))
    }

    pub async fn query_text(&self, name: &str, qtype: u16) -> Result<Vec<String>> {
        let answers = self.query(name, qtype).await?;
        Ok(answers
            .into_iter()
            .filter(|a| a.rtype == qtype)
            .filter_map(|a| a.text)
            .collect())
    }

    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let normalized = normalize_host(trimmed);
        if normalized.is_empty() {
            return Err(dns_err("empty host"));
        }
        if let Some(ips) = self.config.hosts.get(&normalized) {
            if !ips.is_empty() {
                return Ok(ips.clone());
            }
        }
        let mut out: Vec<IpAddr> = Vec::new();
        if let Ok(a) = self.query_text(&normalized, TYPE_A).await {
            for text in a {
                if let Ok(v4) = text.parse::<Ipv4Addr>() {
                    let ip = IpAddr::V4(v4);
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        if out.is_empty() {
            if let Ok(aaaa) = self.query_text(&normalized, TYPE_AAAA).await {
                for text in aaaa {
                    if let Ok(v6) = text.parse::<Ipv6Addr>() {
                        let ip = IpAddr::V6(v6);
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
        if out.is_empty() {
            return Err(dns_err(format!("no A/AAAA records for {host}")));
        }
        Ok(out)
    }
}

async fn udp_dns_query(address: &str, query: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    let (host, port) = split_host_port(address, 53)?;
    let target: SocketAddr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => {
            let lookup = tokio::net::lookup_host((host.as_str(), port));
            let mut addrs = tokio::time::timeout(timeout, lookup)
                .await
                .map_err(|_| Error::Timeout)??;
            addrs
                .next()
                .ok_or_else(|| dns_err(format!("cannot resolve DNS server host: {address}")))?
        }
    };
    let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| Error::Timeout)??;
    if n >= 2 && query.len() >= 2 && buf[0..2] != query[0..2] {
        return Err(dns_err("DNS response id mismatch"));
    }
    Ok(buf[..n].to_vec())
}

/// Extracts the `ech` SvcParam (key 5) from an HTTPS/SVCB record rdata.
pub fn parse_https_ech(rdata: &[u8]) -> Option<Vec<u8>> {
    if rdata.len() < 3 {
        return None;
    }
    let mut p = 2usize; // SvcPriority
    // TargetName: uncompressed labels terminated by 0.
    while p < rdata.len() {
        let len = rdata[p] as usize;
        p += 1;
        if len == 0 {
            break;
        }
        p += len;
        if p > rdata.len() {
            return None;
        }
    }
    while p + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[p], rdata[p + 1]]);
        let len = u16::from_be_bytes([rdata[p + 2], rdata[p + 3]]) as usize;
        p += 4;
        if p + len > rdata.len() {
            return None;
        }
        if key == 5 {
            return Some(rdata[p..p + len].to_vec());
        }
        p += len;
    }
    None
}

/// Fetches the ECHConfigList via a DoH HTTPS (type 65) query.
pub async fn fetch_ech_config_list(ech: &EchConfigLink) -> Result<Vec<u8>> {
    let domain = ech
        .sni
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cloudflare-ech.com".to_string());
    let server = if ech.doh.trim().is_empty() {
        DEFAULT_DOH_SERVERS[0].to_string()
    } else {
        ech.doh.clone()
    };
    let resolver = DohResolver::new(vec![server]);
    let answers = resolver.query(&domain, TYPE_HTTPS).await?;
    for answer in answers {
        if answer.rtype == TYPE_HTTPS {
            if let Some(ech_bytes) = parse_https_ech(&answer.rdata) {
                return Ok(ech_bytes);
            }
        }
    }
    Err(Error::Dns(format!(
        "no ech config found in HTTPS record for {domain}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn mock_dns_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[0..2]);
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // question section from query (12..end)
        let question = &query[12..];
        resp.extend_from_slice(question);
        // answer: pointer to name at 0x0c, type A, class IN, ttl 120, rdlen 4, ip
        resp.extend_from_slice(&0xc00cu16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    async fn spawn_mock_dns(ip: [u8; 4]) -> (String, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let query = buf[..n].to_vec();
                // only answer A queries; for AAAA return empty answer section
                let qtype = if query.len() >= 4 {
                    u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]])
                } else {
                    0
                };
                let resp = if qtype == TYPE_A {
                    count_clone.fetch_add(1, Ordering::SeqCst);
                    mock_dns_response(&query, ip)
                } else {
                    let mut r = Vec::new();
                    r.extend_from_slice(&query[0..2]);
                    r.extend_from_slice(&0x8180u16.to_be_bytes());
                    r.extend_from_slice(&1u16.to_be_bytes());
                    r.extend_from_slice(&0u16.to_be_bytes());
                    r.extend_from_slice(&0u16.to_be_bytes());
                    r.extend_from_slice(&0u16.to_be_bytes());
                    r.extend_from_slice(&query[12..]);
                    r
                };
                let _ = socket.send_to(&resp, peer).await;
            }
        });
        (format!("udp://127.0.0.1:{}", addr.port()), count)
    }

    #[test]
    fn parses_dns_servers_rules_and_hosts() {
        let servers = parse_dns_servers(
            "# comment\nali@udp://223.5.5.5:53\ncf@doh:https://1.1.1.1/dns-query\nsys@system\n8.8.8.8\n",
        )
        .unwrap();
        assert_eq!(servers.len(), 4);
        assert_eq!(servers[0].name, "ali");
        assert_eq!(servers[0].kind, DnsServerKind::Udp);
        assert_eq!(servers[0].address, "223.5.5.5:53");
        assert_eq!(servers[1].kind, DnsServerKind::Doh);
        assert_eq!(servers[1].address, "https://1.1.1.1/dns-query");
        assert_eq!(servers[2].kind, DnsServerKind::System);
        assert_eq!(servers[3].kind, DnsServerKind::Udp);
        assert_eq!(servers[3].address, "8.8.8.8:53");
        assert!(parse_dns_servers("dup@udp://1.1.1.1:53\ndup@system").is_err());
        assert!(parse_dns_servers("tcp://1.1.1.1:53").is_err());
        assert!(parse_dns_servers("ali@udp://1.1.1.1:99999").is_err());

        let rules = parse_dns_rules(
            "domain:cn,ali\nfull:example.com,cf\nkeyword:ads,8.8.8.8\nexample.org,sys\n",
            &servers,
        )
        .unwrap();
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].server.name, "ali");
        assert_eq!(rules[1].server.name, "cf");
        assert_eq!(rules[2].server.address, "8.8.8.8:53");
        assert_eq!(rules[3].server.name, "sys");
        assert!(parse_dns_rules("domain:cn,missing", &servers).is_err());
        assert!(parse_dns_rules("geosite:cn,ali", &servers).is_err());

        let hosts = parse_dns_hosts(
            "example.com=1.2.3.4,5.6.7.8\n9.9.9.9 host.test\nother.test 10.0.0.1\n",
        )
        .unwrap();
        assert_eq!(hosts.get("example.com").unwrap().len(), 2);
        assert_eq!(hosts.get("host.test").unwrap()[0].to_string(), "9.9.9.9");
        assert_eq!(hosts.get("other.test").unwrap()[0].to_string(), "10.0.0.1");
        assert!(parse_dns_hosts("example.com=not-an-ip").is_err());
    }

    #[tokio::test]
    async fn split_resolver_selects_server_applies_hosts_and_caches() {
        let (server_a, count_a) = spawn_mock_dns([1, 1, 1, 1]).await;
        let (server_b, count_b) = spawn_mock_dns([2, 2, 2, 2]).await;
        let servers = vec![
            DnsServer::parse_line(&format!("a@{server_a}")).unwrap(),
            DnsServer::parse_line(&format!("b@{server_b}")).unwrap(),
        ];
        let rules = parse_dns_rules("domain:special.test,b\nfull:exact.test,b\n", &servers).unwrap();
        let mut hosts = HashMap::new();
        hosts.insert(
            "mapped.test".to_string(),
            vec!["9.9.9.9".parse::<IpAddr>().unwrap()],
        );
        let config = DnsConfig {
            servers,
            rules,
            hosts,
            cache_enabled: true,
            cache_min_ttl: 60,
            cache_max_ttl: 3600,
            cache_size: 16,
            timeout: Duration::from_secs(2),
        };
        let resolver = DnsResolver::new(config);
        assert_eq!(resolver.server_for("www.special.test").name, "b");
        assert_eq!(resolver.server_for("special.test").name, "b");
        assert_eq!(resolver.server_for("exact.test").name, "b");
        assert_eq!(resolver.server_for("other.test").name, "a");
        assert_eq!(resolver.server_for("www.exact.test").name, "a");

        let normal = resolver.resolve("normal.test").await.unwrap();
        assert_eq!(normal, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(count_a.load(Ordering::SeqCst), 1);
        let special = resolver.resolve("www.special.test").await.unwrap();
        assert_eq!(special, vec!["2.2.2.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(count_b.load(Ordering::SeqCst), 1);
        // cached second lookup does not hit the server again
        let again = resolver.resolve("normal.test").await.unwrap();
        assert_eq!(again, normal);
        assert_eq!(count_a.load(Ordering::SeqCst), 1);
        // hosts mapping wins without querying DNS
        let mapped = resolver.resolve("mapped.test").await.unwrap();
        assert_eq!(mapped, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(count_a.load(Ordering::SeqCst), 1);
        assert_eq!(count_b.load(Ordering::SeqCst), 1);
        // IP literal resolves to itself
        assert_eq!(
            resolver.resolve("10.1.2.3").await.unwrap(),
            vec!["10.1.2.3".parse::<IpAddr>().unwrap()]
        );
    }
}
