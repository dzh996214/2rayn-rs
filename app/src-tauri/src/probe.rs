use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeedTarget {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub host_header: String,
}

/// Parses a speed-test URL (http or https) into the pieces needed to issue a raw GET over a tunnel.
pub fn parse_speed_url(input: &str) -> Result<SpeedTarget, String> {
    let url = Url::parse(input.trim()).map_err(|e| format!("测速文件地址无效: {e}"))?;
    let tls = match url.scheme() {
        "http" => false,
        "https" => true,
        other => return Err(format!("测速文件地址仅支持 http:// 或 https://（当前：{other}）")),
    };
    let host = url
        .host_str()
        .ok_or_else(|| "测速文件地址缺少主机名".to_string())?
        .to_string();
    let port = url.port().unwrap_or(if tls { 443 } else { 80 });
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let default_port = if tls { 443 } else { 80 };
    let host_for_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };
    Ok(SpeedTarget {
        tls,
        host,
        port,
        path,
        host_header,
    })
}

/// Parses a UDP test target. Only DNS targets are supported: `dns:host`, `dns:host:port`,
/// `host:port` or a bare IP/host (defaults to port 53).
pub fn parse_udp_target(input: &str) -> Result<(String, u16), String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("UDP 测试地址不能为空".into());
    }
    let mut body = text;
    if let Some((prefix, rest)) = text.split_once(':') {
        let lower = prefix.to_ascii_lowercase();
        if lower == "dns" {
            body = rest.trim();
        } else if matches!(lower.as_str(), "ntp" | "stun" | "mcbe") {
            return Err(format!(
                "UDP 测试当前仅支持 DNS 查询测速（如 dns:8.8.8.8），不支持 {lower}: 目标"
            ));
        }
    }
    if body.is_empty() {
        return Err("UDP 测试地址缺少主机".into());
    }
    let (host, port) = if let Some(rest) = body.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| "UDP 测试地址 IPv6 格式无效".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| "UDP 测试地址端口无效".to_string())?,
            None => 53,
        };
        (h.to_string(), port)
    } else if body.matches(':').count() == 1 {
        let (h, p) = body.split_once(':').unwrap();
        let port = p
            .parse::<u16>()
            .map_err(|_| "UDP 测试地址端口无效".to_string())?;
        (h.to_string(), port)
    } else {
        (body.to_string(), 53)
    };
    if host.trim().is_empty() {
        return Err("UDP 测试地址缺少主机".into());
    }
    if port == 0 {
        return Err("UDP 测试地址端口需为 1-65535".into());
    }
    Ok((host.trim().to_string(), port))
}

/// Builds a minimal DNS A query (recursion desired) for the given domain.
pub fn build_dns_query(id: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + domain.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 6]);
    for label in domain.split('.').filter(|s| !s.is_empty()) {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// Checks that a DNS response matches the query id and carries a response flag.
pub fn valid_dns_response(id: u16, response: &[u8]) -> bool {
    response.len() >= 12
        && u16::from_be_bytes([response[0], response[1]]) == id
        && response[2] & 0x80 != 0
}

pub fn speed_mbps(bytes: u64, elapsed_ms: u64) -> f64 {
    if bytes == 0 || elapsed_ms == 0 {
        return 0.0;
    }
    bytes as f64 / (elapsed_ms as f64 / 1000.0) / (1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_speed_urls() {
        let t = parse_speed_url("https://speed.cloudflare.com/__down?bytes=10000000").unwrap();
        assert!(t.tls);
        assert_eq!(t.host, "speed.cloudflare.com");
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/__down?bytes=10000000");
        assert_eq!(t.host_header, "speed.cloudflare.com");

        let t = parse_speed_url("http://example.com:8080/file.bin").unwrap();
        assert!(!t.tls);
        assert_eq!(t.port, 8080);
        assert_eq!(t.host_header, "example.com:8080");
        assert_eq!(t.path, "/file.bin");

        let t = parse_speed_url("http://[2001:db8::1]/x").unwrap();
        assert_eq!(t.host, "[2001:db8::1]");
        assert_eq!(t.path, "/x");
        assert!(parse_speed_url("ftp://x/y").is_err());
        assert!(parse_speed_url("not a url").is_err());
    }

    #[test]
    fn parses_udp_targets() {
        assert_eq!(parse_udp_target("dns:8.8.8.8").unwrap(), ("8.8.8.8".into(), 53));
        assert_eq!(parse_udp_target("dns:1.1.1.1:5353").unwrap(), ("1.1.1.1".into(), 5353));
        assert_eq!(parse_udp_target("8.8.8.8").unwrap(), ("8.8.8.8".into(), 53));
        assert_eq!(parse_udp_target("dns:[2001:db8::1]:53").unwrap(), ("2001:db8::1".into(), 53));
        assert_eq!(parse_udp_target("dns:dns.google").unwrap(), ("dns.google".into(), 53));
        assert!(parse_udp_target("").is_err());
        assert!(parse_udp_target("ntp:pool.ntp.org").is_err());
        assert!(parse_udp_target("dns:8.8.8.8:0").is_err());
    }

    #[test]
    fn builds_and_validates_dns_query() {
        let q = build_dns_query(0x1234, "www.gstatic.com");
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert!(q.ends_with(&[0, 0, 1, 0, 1]));
        assert!(q.contains(&3) && q.windows(3).any(|w| w == b"www"));

        let mut resp = vec![0u8; 12];
        resp[0] = 0x12;
        resp[1] = 0x34;
        resp[2] = 0x81;
        assert!(valid_dns_response(0x1234, &resp));
        assert!(!valid_dns_response(0x1235, &resp));
        assert!(!valid_dns_response(0x1234, &resp[..8]));
        resp[2] = 0x01;
        assert!(!valid_dns_response(0x1234, &resp));
    }

    #[test]
    fn computes_speed() {
        assert!((speed_mbps(10 * 1024 * 1024, 1000) - 10.0).abs() < 1e-6);
        assert_eq!(speed_mbps(0, 1000), 0.0);
        assert_eq!(speed_mbps(100, 0), 0.0);
    }
}
