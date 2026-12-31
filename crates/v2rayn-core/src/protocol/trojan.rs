use std::net::IpAddr;

use bytes::{Buf, Bytes, BytesMut};
use sha2::{Digest, Sha224};

use super::{Command, ProxyProtocol};
use crate::addr::{encode_socks5_address, Address, TargetAddr};
use crate::error::{Error, Result};

/// Lowercase hex SHA-224, matching the Worker's `sha224(password)`.
pub fn sha224_hex(input: &str) -> String {
    let mut hasher = Sha224::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(56);
    for byte in digest.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[derive(Debug, Clone)]
pub struct TrojanProtocol {
    password: String,
    password_hash: String,
}

impl TrojanProtocol {
    pub fn new(password: impl Into<String>) -> Self {
        let password = password.into();
        let password_hash = sha224_hex(&password);
        Self { password, password_hash }
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl ProxyProtocol for TrojanProtocol {
    fn name(&self) -> &'static str {
        "trojan"
    }

    fn encode_request(
        &self,
        target: &TargetAddr,
        command: Command,
        payload: &[u8],
    ) -> Result<Bytes> {
        let mut out = Vec::with_capacity(80 + payload.len());
        out.extend_from_slice(self.password_hash.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.push(match command {
            Command::Tcp => 1,
            Command::Udp => 3,
        });
        encode_socks5_address(&target.address, &mut out)?;
        out.extend_from_slice(&target.port.to_be_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(payload);
        Ok(Bytes::from(out))
    }

    fn response_header_len(&self) -> usize {
        0
    }

    fn validate_response_header(&self, _header: &[u8]) -> Result<()> {
        Ok(())
    }

    fn early_data_min_len(&self) -> usize {
        58
    }

    fn encode_udp(&self, target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
        if payload.len() > u16::MAX as usize {
            return Err(Error::Protocol("udp payload too large".into()));
        }
        let mut out = Vec::with_capacity(64 + payload.len());
        encode_socks5_address(&target.address, &mut out)?;
        out.extend_from_slice(&target.port.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(payload);
        Ok(Bytes::from(out))
    }

    fn decode_udp(
        &self,
        _default_target: &TargetAddr,
        data: &mut BytesMut,
    ) -> Result<Vec<(TargetAddr, Bytes)>> {
        let mut out = Vec::new();
        loop {
            let frame = &data[..];
            if frame.is_empty() {
                break;
            }
            let atype = frame[0];
            let mut cursor = 1usize;
            let address = match atype {
                1 => {
                    if frame.len() < cursor + 4 + 6 {
                        break;
                    }
                    let ip = std::net::Ipv4Addr::new(
                        frame[cursor],
                        frame[cursor + 1],
                        frame[cursor + 2],
                        frame[cursor + 3],
                    );
                    cursor += 4;
                    Address::Ip(IpAddr::V4(ip))
                }
                4 => {
                    if frame.len() < cursor + 16 + 6 {
                        break;
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&frame[cursor..cursor + 16]);
                    cursor += 16;
                    Address::Ip(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
                }
                3 => {
                    if frame.len() < cursor + 1 {
                        break;
                    }
                    let len = frame[cursor] as usize;
                    if frame.len() < cursor + 1 + len + 6 {
                        break;
                    }
                    let domain = String::from_utf8_lossy(&frame[cursor + 1..cursor + 1 + len])
                        .into_owned();
                    cursor += 1 + len;
                    Address::Domain(domain)
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "invalid trojan udp addressType: {other}"
                    )))
                }
            };
            let port = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]);
            let payload_len = u16::from_be_bytes([frame[cursor + 2], frame[cursor + 3]]) as usize;
            if frame[cursor + 4] != 0x0d || frame[cursor + 5] != 0x0a {
                return Err(Error::Protocol("invalid trojan udp delimiter".into()));
            }
            let payload_start = cursor + 6;
            let payload_end = payload_start + payload_len;
            if frame.len() < payload_end {
                break;
            }
            let payload = Bytes::copy_from_slice(&frame[payload_start..payload_end]);
            data.advance(payload_end);
            out.push((TargetAddr { address, port }, payload));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTrojanRequest {
    pub address_type: u8,
    pub port: u16,
    pub hostname: String,
    pub is_udp: bool,
    pub raw_index: usize,
}

/// Port of the Worker's `解析木马请求` (_worker.js, 2026-12-15).
pub fn parse_request(
    data: &[u8],
    password: &str,
) -> std::result::Result<ParsedTrojanRequest, String> {
    let password_hash = sha224_hex(password);
    if data.len() < 58 {
        return Err("invalid data".into());
    }
    if data[56] != 0x0d || data[57] != 0x0a {
        return Err("invalid header format".into());
    }
    if data[..56] != *password_hash.as_bytes() {
        return Err("invalid password".into());
    }
    let socks5_index = 58usize;
    if data.len() < socks5_index + 6 {
        return Err("invalid S5 request data".into());
    }
    let cmd = data[socks5_index];
    let is_udp = match cmd {
        1 => false,
        3 => true,
        _ => return Err("unsupported command, only TCP/UDP is allowed".into()),
    };
    let atype = data[socks5_index + 1];
    let address_length: usize;
    let mut address_index = socks5_index + 2;
    let address: String;
    match atype {
        1 => {
            address_length = 4usize;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".into());
            }
            address = format!(
                "{}.{}.{}.{}",
                data[address_index],
                data[address_index + 1],
                data[address_index + 2],
                data[address_index + 3]
            );
        }
        3 => {
            if data.len() < address_index + 1 {
                return Err("invalid S5 request data".into());
            }
            address_length = data[address_index] as usize;
            address_index += 1;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".into());
            }
            address = String::from_utf8_lossy(&data[address_index..address_index + address_length])
                .into_owned();
        }
        4 => {
            address_length = 16usize;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".into());
            }
            let mut groups = Vec::with_capacity(8);
            for i in 0..8 {
                let base = address_index + i * 2;
                let group = u16::from_be_bytes([data[base], data[base + 1]]);
                groups.push(format!("{group:x}"));
            }
            address = groups.join(":");
        }
        other => return Err(format!("invalid addressType is {other}")),
    }
    if address.is_empty() {
        return Err(format!("address is empty, addressType is {atype}"));
    }
    let port_index = address_index + address_length;
    if data.len() < port_index + 4 {
        return Err("invalid S5 request data".into());
    }
    let port = u16::from_be_bytes([data[port_index], data[port_index + 1]]);
    Ok(ParsedTrojanRequest {
        address_type: atype,
        port,
        hostname: address,
        is_udp,
        raw_index: port_index + 4,
    })
}
