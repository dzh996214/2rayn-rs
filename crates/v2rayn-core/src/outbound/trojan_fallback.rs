use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};

use super::Outbound;
use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::protocol::trojan::TrojanProtocol;
use crate::protocol::{Command, ProxyProtocol};
use crate::transport::{connect_tcp, BoxedTransport, StreamTransport, TransportWrite};

/// Connects to a raw (non-WebSocket) Trojan server: sends the Trojan request directly over TCP.
#[derive(Debug, Clone)]
pub struct RawTrojanOutbound {
    pub server: TargetAddr,
    pub password: String,
    pub connect_timeout: Duration,
    pub dns_timeout: Duration,
}

impl RawTrojanOutbound {
    pub fn new(server: TargetAddr, password: impl Into<String>) -> Self {
        Self {
            server,
            password: password.into(),
            connect_timeout: Duration::from_secs(10),
            dns_timeout: Duration::from_secs(5),
        }
    }
}

#[async_trait]
impl Outbound for RawTrojanOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let protocol = TrojanProtocol::new(self.password.clone());
        let request = protocol.encode_request(target, Command::Tcp, &[])?;
        let mut stream =
            connect_tcp(&self.server.host_string(), self.server.port, self.connect_timeout).await?;
        use tokio::io::AsyncWriteExt;
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(Box::new(StreamTransport::new(stream)))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let protocol = TrojanProtocol::new(self.password.clone());
        let frame = protocol.encode_udp(server, query)?;
        let request = protocol.encode_request(server, Command::Udp, &frame)?;
        let mut stream =
            connect_tcp(&self.server.host_string(), self.server.port, self.connect_timeout).await?;
        use tokio::io::AsyncWriteExt;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let transport: BoxedTransport = Box::new(StreamTransport::new(stream));
        let (mut reader, mut writer) = transport.split();
        let mut buf = BytesMut::new();
        let result = tokio::time::timeout(self.dns_timeout, async {
            loop {
                match reader.recv().await? {
                    Some(chunk) => {
                        buf.extend_from_slice(&chunk);
                        let frames = protocol.decode_udp(server, &mut buf)?;
                        if let Some((_, payload)) = frames.into_iter().next() {
                            return Ok::<Bytes, Error>(payload);
                        }
                    }
                    None => return Err(Error::Dns("trojan fallback closed before dns response".into())),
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
}

/// Client-side Trojan fallback: tries the primary outbound first and falls back to a raw
/// Trojan server (the Worker's `/trojan=host:port` fallback target) on failure.
pub struct TrojanFallbackOutbound {
    pub primary: Arc<dyn Outbound>,
    pub fallback: RawTrojanOutbound,
}

impl TrojanFallbackOutbound {
    pub fn new(primary: Arc<dyn Outbound>, fallback: RawTrojanOutbound) -> Self {
        Self { primary, fallback }
    }
}

#[async_trait]
impl Outbound for TrojanFallbackOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        match self.primary.connect_tcp(target).await {
            Ok(transport) => Ok(transport),
            Err(primary_err) => match self.fallback.connect_tcp(target).await {
                Ok(transport) => Ok(transport),
                Err(fallback_err) => Err(Error::Protocol(format!(
                    "primary outbound failed ({primary_err}); trojan fallback failed ({fallback_err})"
                ))),
            },
        }
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        match self.primary.dns_query(server, query).await {
            Ok(resp) => Ok(resp),
            Err(_) => self.fallback.dns_query(server, query).await,
        }
    }
}
