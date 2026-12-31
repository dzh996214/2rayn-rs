use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    pub address: Address,
    pub port: u16,
}

impl TargetAddr {
    pub fn ip(ip: impl Into<IpAddr>, port: u16) -> Self {
        Self { address: Address::Ip(ip.into()), port }
    }

    pub fn domain(domain: impl Into<String>, port: u16) -> Self {
        Self { address: Address::Domain(domain.into()), port }
    }

    pub fn from_host_port(host: &str, port: u16) -> Self {
        match IpAddr::from_str(host) {
            Ok(ip) => Self::ip(ip, port),
            Err(_) => Self::domain(host, port),
        }
    }

    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        if let Some(rest) = s.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| Error::Address(format!("invalid address: {input}")))?;
            let port = tail
                .strip_prefix(':')
                .ok_or_else(|| Error::Address(format!("missing port: {input}")))?
                .parse::<u16>()
                .map_err(|_| Error::Address(format!("invalid port: {input}")))?;
            let ip = Ipv6Addr::from_str(host)
                .map_err(|_| Error::Address(format!("invalid ipv6 address: {input}")))?;
            return Ok(Self::ip(ip, port));
        }
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| Error::Address(format!("missing port: {input}")))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::Address(format!("invalid port: {input}")))?;
        if host.is_empty() {
            return Err(Error::Address(format!("empty host: {input}")));
        }
        if host.contains(':') {
            let ip = Ipv6Addr::from_str(host)
                .map_err(|_| Error::Address(format!("invalid ipv6 address: {input}")))?;
            return Ok(Self::ip(ip, port));
        }
        Ok(Self::from_host_port(host, port))
    }

    pub fn host_string(&self) -> String {
        match &self.address {
            Address::Ip(ip) => ip.to_string(),
            Address::Domain(d) => d.clone(),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.address {
            Address::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Address::Ip(ip) => write!(f, "{ip}:{}", self.port),
            Address::Domain(d) => write!(f, "{d}:{}", self.port),
        }
    }
}

/// Encodes a target address in SOCKS5 / Trojan form (ATYP + ADDR, without port).
pub fn encode_socks5_address(address: &Address, out: &mut Vec<u8>) -> Result<()> {
    match address {
        Address::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(Error::Address(format!("invalid domain length: {}", bytes.len())));
            }
            out.push(3);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    Ok(())
}

/// Decodes a SOCKS5 / Trojan address (ATYP + ADDR + PORT) from the start of `data`.
/// Returns the target and the number of bytes consumed.
pub fn decode_socks5_address(data: &[u8]) -> Result<(TargetAddr, usize)> {
    if data.is_empty() {
        return Err(Error::Address("empty address".into()));
    }
    let atyp = data[0];
    let mut cursor = 1usize;
    let address = match atyp {
        1 => {
            if data.len() < cursor + 4 {
                return Err(Error::Address("truncated ipv4 address".into()));
            }
            let ip = Ipv4Addr::new(data[cursor], data[cursor + 1], data[cursor + 2], data[cursor + 3]);
            cursor += 4;
            Address::Ip(IpAddr::V4(ip))
        }
        3 => {
            if data.len() < cursor + 1 {
                return Err(Error::Address("truncated domain length".into()));
            }
            let len = data[cursor] as usize;
            cursor += 1;
            if data.len() < cursor + len {
                return Err(Error::Address("truncated domain".into()));
            }
            let domain = String::from_utf8_lossy(&data[cursor..cursor + len]).into_owned();
            if domain.is_empty() {
                return Err(Error::Address("empty domain".into()));
            }
            cursor += len;
            Address::Domain(domain)
        }
        4 => {
            if data.len() < cursor + 16 {
                return Err(Error::Address("truncated ipv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[cursor..cursor + 16]);
            cursor += 16;
            Address::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => return Err(Error::Address(format!("unsupported address type: {other}"))),
    };
    if data.len() < cursor + 2 {
        return Err(Error::Address("truncated port".into()));
    }
    let port = u16::from_be_bytes([data[cursor], data[cursor + 1]]);
    cursor += 2;
    Ok((TargetAddr { address, port }, cursor))
}
