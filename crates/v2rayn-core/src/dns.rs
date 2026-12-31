use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
