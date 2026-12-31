use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::transport::{connect_tcp, BoxedTransport, StreamTransport};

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
