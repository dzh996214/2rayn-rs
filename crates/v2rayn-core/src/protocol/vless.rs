use std::net::{IpAddr, Ipv4Addr};

use bytes::{Buf, Bytes, BytesMut};

use super::{Command, ProxyProtocol};
use crate::addr::{Address, TargetAddr};
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uuid([u8; 16]);

fn hex_nibble(code: u8) -> Option<u8> {
    match code {
        b'0'..=b'9' => Some(code - b'0'),
        b'a'..=b'f' => Some(code - b'a' + 10),
        b'A'..=b'F' => Some(code - b'A' + 10),
        _ => None,
    }
}

impl Uuid {
    /// Port of the Worker's `获取UUID字节`: strips dashes and parses 32 hex characters.
    pub fn parse(input: &str) -> Result<Self> {
        let clean: String = input.chars().filter(|c| *c != '-').collect();
        if clean.len() != 32 {
            return Err(Error::Config(format!("invalid uuid: {input}")));
        }
        let bytes = clean.as_bytes();
        let mut out = [0u8; 16];
        for i in 0..16 {
            let high = hex_nibble(bytes[i * 2])
                .ok_or_else(|| Error::Config(format!("invalid uuid: {input}")))?;
            let low = hex_nibble(bytes[i * 2 + 1])
                .ok_or_else(|| Error::Config(format!("invalid uuid: {input}")))?;
            out[i] = (high << 4) | low;
        }
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hyphenated_lower(&self) -> String {
        let hex: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }
}

#[derive(Debug, Clone)]
pub struct VlessProtocol {
    uuid: Uuid,
}

impl VlessProtocol {
    pub fn new(uuid: Uuid) -> Self {
        Self { uuid }
    }

    pub fn from_str(uuid: &str) -> Result<Self> {
        Ok(Self { uuid: Uuid::parse(uuid)? })
    }
}

impl ProxyProtocol for VlessProtocol {
    fn name(&self) -> &'static str {
        "vless"
    }

    fn encode_request(
        &self,
        target: &TargetAddr,
        command: Command,
        payload: &[u8],
    ) -> Result<Bytes> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.push(0u8);
        out.extend_from_slice(self.uuid.as_bytes());
        out.push(0u8);
        out.push(match command {
            Command::Tcp => 1,
            Command::Udp => 2,
        });
        out.extend_from_slice(&target.port.to_be_bytes());
        match &target.address {
            Address::Ip(IpAddr::V4(ip)) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            Address::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(Error::Address(format!(
                        "invalid domain length: {}",
                        bytes.len()
                    )));
                }
                out.push(2);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
            Address::Ip(IpAddr::V6(ip)) => {
                out.push(3);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(payload);
        Ok(Bytes::from(out))
    }

    fn response_header_len(&self) -> usize {
        2
    }

    fn validate_response_header(&self, header: &[u8]) -> Result<()> {
        if header.len() >= 2 && header[1] == 0 {
            Ok(())
        } else {
            Err(Error::Protocol("invalid vless response header".into()))
        }
    }

    fn early_data_min_len(&self) -> usize {
        18
    }

    fn encode_udp(&self, _target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
        if payload.len() > u16::MAX as usize {
            return Err(Error::Protocol("udp payload too large".into()));
        }
        let mut out = Vec::with_capacity(2 + payload.len());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        Ok(Bytes::from(out))
    }

    fn decode_udp(
        &self,
        default_target: &TargetAddr,
        data: &mut BytesMut,
    ) -> Result<Vec<(TargetAddr, Bytes)>> {
        let mut out = Vec::new();
        while data.len() >= 2 {
            let len = u16::from_be_bytes([data[0], data[1]]) as usize;
            if data.len() < 2 + len {
                break;
            }
            data.advance(2);
            let payload = data.split_to(len).freeze();
            out.push((default_target.clone(), payload));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVlessRequest {
    pub version: u8,
    pub address_type: u8,
    pub port: u16,
    pub hostname: String,
    pub is_udp: bool,
    pub raw_index: usize,
}

/// Port of the Worker's `解析魏烈思请求` (_worker.js, 2026-12-15).
pub fn parse_request(data: &[u8], uuid: &str) -> std::result::Result<ParsedVlessRequest, String> {
    let length = data.len();
    if length < 24 {
        return Err("Invalid data".into());
    }
    let version = data[0];
    let parsed_uuid = Uuid::parse(uuid).map_err(|_| "Invalid uuid".to_string())?;
    if length < 1 + 16 || &data[1..17] != parsed_uuid.as_bytes() {
        return Err("Invalid uuid".into());
    }
    let opt_len = data[17] as usize;
    let cmd_index = 18 + opt_len;
    if length < cmd_index + 4 {
        return Err("Invalid data".into());
    }
    let cmd = data[cmd_index];
    let is_udp = match cmd {
        1 => false,
        2 => true,
        _ => return Err("Invalid command".into()),
    };
    let port_idx = cmd_index + 1;
    let port = u16::from_be_bytes([data[port_idx], data[port_idx + 1]]);
    let mut addr_val_idx = port_idx + 3;
    let address_type = data[port_idx + 2];
    let addr_len;
    let hostname = match address_type {
        1 => {
            addr_len = 4usize;
            if length < addr_val_idx + addr_len {
                return Err("Invalid IPv4 address length".into());
            }
            let ip = Ipv4Addr::new(
                data[addr_val_idx],
                data[addr_val_idx + 1],
                data[addr_val_idx + 2],
                data[addr_val_idx + 3],
            );
            ip.to_string()
        }
        2 => {
            if length < addr_val_idx + 1 {
                return Err("Invalid domain length".into());
            }
            addr_len = data[addr_val_idx] as usize;
            addr_val_idx += 1;
            if length < addr_val_idx + addr_len {
                return Err("Invalid domain data".into());
            }
            String::from_utf8_lossy(&data[addr_val_idx..addr_val_idx + addr_len]).into_owned()
        }
        3 => {
            addr_len = 16usize;
            if length < addr_val_idx + addr_len {
                return Err("Invalid IPv6 address length".into());
            }
            let mut groups = Vec::with_capacity(8);
            for i in 0..8 {
                let base = addr_val_idx + i * 2;
                let group = u16::from_be_bytes([data[base], data[base + 1]]);
                groups.push(format!("{group:x}"));
            }
            groups.join(":")
        }
        other => return Err(format!("Invalid address type: {other}")),
    };
    if hostname.is_empty() {
        return Err(format!("Invalid address: {address_type}"));
    }
    let raw_index = addr_val_idx + addr_len;
    Ok(ParsedVlessRequest {
        version,
        address_type,
        port,
        hostname,
        is_udp,
        raw_index,
    })
}
