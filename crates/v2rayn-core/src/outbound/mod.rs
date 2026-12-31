pub mod http;
pub mod proxy_ip;
pub mod socks5;
pub mod trojan_fallback;

use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};

use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::transport::{
    connect_tcp, BoxedTransport, StreamTransport, Transport, TransportRead, TransportWrite,
};

pub use http::HttpConnectOutbound;
pub use proxy_ip::{parse_preferred_ip_list, PreferredIpEntry, ProxyIpOutbound};
pub use socks5::Socks5Outbound;
pub use trojan_fallback::{RawTrojanOutbound, TrojanFallbackOutbound};

#[async_trait]
pub trait Outbound: Send + Sync {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport>;
    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes>;
}

#[derive(Debug, Clone)]
pub struct DirectOutbound {
    pub connect_timeout: Duration,
    pub dns_timeout: Duration,
}

impl Default for DirectOutbound {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            dns_timeout: Duration::from_secs(5),
        }
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let tcp = connect_tcp(&target.host_string(), target.port, self.connect_timeout).await?;
        Ok(Box::new(StreamTransport::new(tcp)))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        let host = server.host_string();
        let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), server.port)).await?.collect();
        let mut last_err = None;
        for addr in addrs {
            socket.send_to(query, addr).await?;
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(self.dns_timeout, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => return Ok(Bytes::copy_from_slice(&buf[..n])),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => return Err(Error::Timeout),
            }
        }
        Err(Error::Io(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "dns query failed")
        })))
    }
}

pub(crate) struct PrefixedReader {
    prefix: Option<Bytes>,
    inner: Box<dyn TransportRead>,
}

#[async_trait]
impl TransportRead for PrefixedReader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        if let Some(prefix) = self.prefix.take() {
            if !prefix.is_empty() {
                return Ok(Some(prefix));
            }
        }
        self.inner.recv().await
    }
}

pub(crate) struct PrefixedTransport {
    prefix: Bytes,
    inner: BoxedTransport,
}

impl PrefixedTransport {
    pub fn new(prefix: Bytes, inner: BoxedTransport) -> Self {
        Self { prefix, inner }
    }
}

impl Transport for PrefixedTransport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        let (inner, writer) = self.inner.split();
        let prefix = if self.prefix.is_empty() {
            None
        } else {
            Some(self.prefix)
        };
        (Box::new(PrefixedReader { prefix, inner }), writer)
    }
}

/// Sends a length-prefixed DNS-over-TCP query on an established transport and returns the raw response.
pub(crate) async fn tcp_dns_query_via_transport(
    transport: BoxedTransport,
    query: &[u8],
    timeout: Duration,
) -> Result<Bytes> {
    if query.len() > u16::MAX as usize {
        return Err(Error::Dns("dns query too large".into()));
    }
    let (mut reader, mut writer) = transport.split();
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    writer.send(Bytes::from(framed)).await?;
    let result = tokio::time::timeout(timeout, async {
        let mut buf = BytesMut::new();
        loop {
            if buf.len() >= 2 {
                let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                if buf.len() >= 2 + len {
                    let mut out = buf.split_off(2);
                    out.truncate(len);
                    return Ok::<Bytes, Error>(out.freeze());
                }
            }
            match reader.recv().await? {
                Some(chunk) => buf.extend_from_slice(&chunk),
                None => return Err(Error::Dns("dns tcp connection closed".into())),
            }
        }
    })
    .await;
    let _ = writer.close().await;
    match result {
        Ok(res) => res,
        Err(_) => Err(Error::Timeout),
    }
}
