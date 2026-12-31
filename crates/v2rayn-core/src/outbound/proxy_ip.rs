use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use super::{DirectOutbound, Outbound};
use crate::addr::TargetAddr;
use crate::dns::{DohResolver, TYPE_TXT};
use crate::error::{Error, Result};
use crate::transport::{connect_tcp, BoxedTransport, StreamTransport};

/// One entry of the Worker's preferred-IP list format:
/// `IP:port#remark$socks5|http|https|turn|sstp://user:pass@host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferredIpEntry {
    pub address: String,
    pub port: u16,
    pub name: String,
    pub chain: Option<ChainProxy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainProxy {
    pub kind: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub hostname: String,
    pub port: u16,
}

fn split_preferred_entries(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.replace('\u{feff}', "").lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line.starts_with('#') && !line.contains(':') {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut buf = String::new();
        let mut in_chain = false;
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            if !in_chain && ch == '$' {
                let rest: String = chars[i + 1..].iter().collect();
                let lower = rest.to_ascii_lowercase();
                if lower.starts_with("socks5://")
                    || lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("turn://")
                    || lower.starts_with("sstp://")
                {
                    in_chain = true;
                }
            }
            if ch == ',' && !in_chain {
                let trimmed = buf.trim().to_string();
                if !trimmed.is_empty() {
                    out.push(trimmed);
                }
                buf.clear();
                i += 1;
                continue;
            }
            if ch == ',' && in_chain {
                let rest: String = chars[i + 1..].iter().collect();
                let rest = rest.trim_start();
                if looks_like_entry_start(rest) {
                    let trimmed = buf.trim().to_string();
                    if !trimmed.is_empty() {
                        out.push(trimmed);
                    }
                    buf.clear();
                    in_chain = false;
                    i += 1;
                    continue;
                }
            }
            buf.push(ch);
            i += 1;
        }
        let trimmed = buf.trim().to_string();
        if !trimmed.is_empty() {
            out.push(trimmed);
        }
    }
    out
}

fn looks_like_entry_start(rest: &str) -> bool {
    if rest.is_empty() {
        return false;
    }
    if rest.starts_with('[') {
        return true;
    }
    let host_part = rest.split('#').next().unwrap_or("");
    let host_part = host_part.split(':').next().unwrap_or("");
    if host_part.is_empty() {
        return false;
    }
    host_part
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '*' | '_' | '-'))
}

fn parse_chain_account(kind: &str, account: &str) -> Result<ChainProxy> {
    let mut addr = account.trim().to_string();
    for prefix in ["socks5://", "http://", "https://", "turn://", "sstp://"] {
        if addr.to_ascii_lowercase().starts_with(prefix) {
            addr = addr[prefix.len()..].to_string();
            break;
        }
    }
    if let Some((before, _)) = addr.split_once('#') {
        addr = before.to_string();
    }
    let addr = addr.trim().to_string();
    let (auth, host_part) = match addr.rsplit_once('@') {
        Some((auth, host)) => (Some(auth.to_string()), host.to_string()),
        None => (None, addr),
    };
    let host_part = host_part.split('/').next().unwrap_or("").to_string();
    let mut hostname = host_part.clone();
    let mut port: Option<u16> = None;
    if host_part.starts_with('[') {
        let (host, rest) = host_part
            .split_once(']')
            .ok_or_else(|| Error::Config("bad chain host".into()))?;
        hostname = host[1..].to_string();
        if let Some(p) = rest.strip_prefix(':') {
            port = p.parse::<u16>().ok();
        }
    } else if let Some((host, p)) = host_part.rsplit_once(':') {
        if !host.contains(':') && p.chars().all(|c| c.is_ascii_digit()) {
            hostname = host.to_string();
            port = p.parse::<u16>().ok();
        }
    }
    if hostname.is_empty() {
        return Err(Error::Config("bad chain host".into()));
    }
    let default_port = match kind {
        "socks5" => 1080,
        "http" => 80,
        _ => 443,
    };
    let (username, password) = match auth {
        Some(auth) => match auth.split_once(':') {
            Some((u, p)) => (
                Some(percent_encoding::percent_decode_str(u).decode_utf8_lossy().into_owned()),
                Some(percent_encoding::percent_decode_str(p).decode_utf8_lossy().into_owned()),
            ),
            None => (
                Some(percent_encoding::percent_decode_str(&auth).decode_utf8_lossy().into_owned()),
                None,
            ),
        },
        None => (None, None),
    };
    Ok(ChainProxy {
        kind: kind.to_string(),
        username,
        password,
        hostname,
        port: port.unwrap_or(default_port),
    })
}

fn parse_preferred_entry(item: &str) -> Option<PreferredIpEntry> {
    let (addr_part, raw_remark) = match item.split_once('#') {
        Some((addr, remark)) => (addr.trim(), remark.trim()),
        None => (item.trim(), ""),
    };
    let mut remark = raw_remark.to_string();
    let mut chain = None;
    let lower = remark.to_ascii_lowercase();
    if let Some(dollar) = lower.find('$') {
        let candidate = &remark[dollar + 1..];
        let cand_lower = candidate.to_ascii_lowercase();
        for kind in ["socks5", "https", "http", "turn", "sstp"] {
            let prefix = format!("{kind}://");
            if cand_lower.starts_with(&prefix) {
                let account: String = candidate[prefix.len()..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if let Ok(parsed) = parse_chain_account(kind, &account) {
                    chain = Some(parsed);
                }
                remark = remark[..dollar].trim().to_string();
                break;
            }
        }
    }
    let target = TargetAddr::parse(addr_part)
        .or_else(|_| TargetAddr::parse(&format!("{addr_part}:443")))
        .ok()?;
    let name = if remark.is_empty() {
        format!("自定义优选-{}:{}", target.host_string(), target.port)
    } else {
        remark
    };
    Some(PreferredIpEntry {
        address: target.host_string(),
        port: target.port,
        name,
        chain,
    })
}

pub fn parse_preferred_ip_list(text: &str) -> Vec<PreferredIpEntry> {
    split_preferred_entries(text)
        .iter()
        .filter_map(|item| parse_preferred_entry(item))
        .collect()
}

fn parse_txt_chain_records(values: &[String]) -> Vec<TargetAddr> {
    let mut out = Vec::new();
    for value in values {
        let mut data = value.trim().to_string();
        if data.starts_with('"') && data.ends_with('"') && data.len() >= 2 {
            data = data[1..data.len() - 1].to_string();
        }
        let data = data.replace("\\010", ",").replace('\n', ",");
        for part in data.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let candidate = if part.contains(':') {
                part.to_string()
            } else {
                format!("{part}:443")
            };
            if let Ok(addr) = TargetAddr::parse(&candidate) {
                out.push(addr);
            }
        }
    }
    out
}

pub struct ProxyIpOutbound {
    pub direct: DirectOutbound,
    pub proxy_ips: Vec<String>,
    pub resolver: Option<Arc<DohResolver>>,
    pub connect_timeout: Duration,
}

impl ProxyIpOutbound {
    pub fn new(proxy_ips: Vec<String>) -> Self {
        Self {
            direct: DirectOutbound::default(),
            proxy_ips,
            resolver: None,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_resolver(mut self, resolver: Arc<DohResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    async fn resolve_candidates(&self) -> Vec<TargetAddr> {
        let mut out: Vec<TargetAddr> = Vec::new();
        for raw in &self.proxy_ips {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let candidate = if raw.contains(':') && !raw.starts_with('[') {
                raw.to_string()
            } else if raw.starts_with('[') {
                raw.to_string()
            } else {
                format!("{raw}:443")
            };
            let target = TargetAddr::parse(&candidate);
            let target = match target {
                Ok(t) => t,
                Err(_) => continue,
            };
            if matches!(target.address, crate::addr::Address::Ip(_)) {
                out.push(target);
                continue;
            }
            if let Some(resolver) = &self.resolver {
                let host = target.host_string();
                if let Ok(txt) = resolver.query_text(&host, TYPE_TXT).await {
                    let parsed = parse_txt_chain_records(&txt);
                    if !parsed.is_empty() {
                        out.extend(parsed);
                        continue;
                    }
                }
                if let Ok(addrs) = resolver.resolve(&host).await {
                    if !addrs.is_empty() {
                        for ip in addrs {
                            out.push(TargetAddr::ip(ip, target.port));
                        }
                        continue;
                    }
                }
            }
            out.push(target);
        }
        out.truncate(8);
        out
    }

    async fn connect_fallback(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let candidates = self.resolve_candidates().await;
        if candidates.is_empty() {
            return Err(Error::Config("no proxyip candidates configured".into()));
        }
        let mut last_err = None;
        for candidate in candidates {
            let host = candidate.host_string();
            match connect_tcp(&host, candidate.port, self.connect_timeout).await {
                Ok(stream) => {
                    let _ = target;
                    return Ok(Box::new(StreamTransport::new(stream)));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::Protocol("all proxyip candidates failed".into())))
    }
}

#[async_trait]
impl Outbound for ProxyIpOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        match self.direct.connect_tcp(target).await {
            Ok(transport) => Ok(transport),
            Err(_) => self.connect_fallback(target).await,
        }
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        self.direct.dns_query(server, query).await
    }
}
