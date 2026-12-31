use bytes::{Bytes, BytesMut};

use super::{Command, ProxyProtocol};
use crate::addr::{encode_socks5_address, TargetAddr};
use crate::error::{Error, Result};
use crate::transport::ss::SsMethod;

#[derive(Debug, Clone)]
pub struct ShadowsocksProtocol {
    method: SsMethod,
    password: String,
}

impl ShadowsocksProtocol {
    pub fn new(password: impl Into<String>, method: SsMethod) -> Self {
        Self {
            method,
            password: password.into(),
        }
    }

    pub fn method(&self) -> SsMethod {
        self.method
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl ProxyProtocol for ShadowsocksProtocol {
    fn name(&self) -> &'static str {
        "shadowsocks"
    }

    fn encode_request(
        &self,
        target: &TargetAddr,
        command: Command,
        payload: &[u8],
    ) -> Result<Bytes> {
        if command == Command::Udp {
            return Err(Error::Protocol(
                "shadowsocks over WS only supports TCP".into(),
            ));
        }
        let mut out = Vec::with_capacity(32 + payload.len());
        encode_socks5_address(&target.address, &mut out)?;
        out.extend_from_slice(&target.port.to_be_bytes());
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
        usize::MAX
    }

    fn encode_udp(&self, _target: &TargetAddr, _payload: &[u8]) -> Result<Bytes> {
        Err(Error::Protocol(
            "shadowsocks over WS does not support UDP".into(),
        ))
    }

    fn decode_udp(
        &self,
        _default_target: &TargetAddr,
        _data: &mut BytesMut,
    ) -> Result<Vec<(TargetAddr, Bytes)>> {
        Err(Error::Protocol(
            "shadowsocks over WS does not support UDP".into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSsRequest {
    pub address_type: u8,
    pub hostname: String,
    pub port: u16,
    pub raw_index: usize,
}

/// Port of the Worker's first-packet parsing inside `处理SS数据`.
pub fn parse_request(data: &[u8]) -> std::result::Result<ParsedSsRequest, String> {
    if data.len() < 3 {
        return Err("invalid ss data".into());
    }
    let address_type = data[0];
    let mut cursor = 1usize;
    let hostname = match address_type {
        1 => {
            if data.len() < cursor + 4 + 2 {
                return Err("invalid ss ipv4 length".into());
            }
            let host = format!(
                "{}.{}.{}.{}",
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3]
            );
            cursor += 4;
            host
        }
        3 => {
            if data.len() < cursor + 1 {
                return Err("invalid ss domain length".into());
            }
            let domain_len = data[cursor] as usize;
            cursor += 1;
            if data.len() < cursor + domain_len + 2 {
                return Err("invalid ss domain data".into());
            }
            let host =
                String::from_utf8_lossy(&data[cursor..cursor + domain_len]).into_owned();
            cursor += domain_len;
            host
        }
        4 => {
            if data.len() < cursor + 16 + 2 {
                return Err("invalid ss ipv6 length".into());
            }
            let mut groups = Vec::with_capacity(8);
            for i in 0..8 {
                let base = cursor + i * 2;
                let group = u16::from_be_bytes([data[base], data[base + 1]]);
                groups.push(format!("{group:x}"));
            }
            cursor += 16;
            groups.join(":")
        }
        other => return Err(format!("invalid ss addressType: {other}")),
    };
    if hostname.is_empty() {
        return Err(format!("invalid ss address: {address_type}"));
    }
    let port = u16::from_be_bytes([data[cursor], data[cursor + 1]]);
    cursor += 2;
    Ok(ParsedSsRequest {
        address_type,
        hostname,
        port,
        raw_index: cursor,
    })
}
