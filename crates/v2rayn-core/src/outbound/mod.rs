pub mod http;
pub mod proxy_ip;
pub mod socks5;
pub mod trojan_fallback;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};

use crate::addr::{Address, TargetAddr};
use crate::dns::DnsResolver;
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
    pub resolver: Option<Arc<DnsResolver>>,
}

impl Default for DirectOutbound {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            dns_timeout: Duration::from_secs(5),
            resolver: None,
        }
    }
}

impl DirectOutbound {
    pub fn with_resolver(mut self, resolver: Arc<DnsResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    async fn resolve_host(&self, host: &str) -> Vec<std::net::IpAddr> {
        if let Some(resolver) = &self.resolver {
            match resolver.resolve(host).await {
                Ok(addrs) if !addrs.is_empty() => return addrs,
                Ok(_) => {}
                Err(e) => tracing::debug!("自定义 DNS 解析 {host} 失败，回退系统 DNS: {e}"),
            }
        }
        match tokio::net::lookup_host((host, 0)).await {
            Ok(addrs) => addrs.map(|a| a.ip()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let host = match &target.address {
            Address::Ip(ip) => ip.to_string(),
            Address::Domain(domain) => {
                let addrs = self.resolve_host(domain).await;
                match addrs.first() {
                    Some(ip) => ip.to_string(),
                    None => domain.clone(),
                }
            }
        };
        let tcp = connect_tcp(&host, target.port, self.connect_timeout).await?;
        Ok(Box::new(StreamTransport::new(tcp)))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let bind = match &server.address {
            Address::Ip(std::net::IpAddr::V6(_)) => "[::]:0",
            _ => "0.0.0.0:0",
        };
        let socket = tokio::net::UdpSocket::bind(bind).await?;
        let host = server.host_string();
        let addrs: Vec<SocketAddr> = match &server.address {
            Address::Ip(ip) => vec![SocketAddr::new(*ip, server.port)],
            Address::Domain(domain) => self
                .resolve_host(domain)
                .await
                .into_iter()
                .map(|ip| SocketAddr::new(ip, server.port))
                .collect(),
        };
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
            std::io::Error::new(std::io::ErrorKind::Other, format!("dns query failed for {host}"))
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
