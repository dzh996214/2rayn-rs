use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{tcp_dns_query_via_transport, Outbound};
use crate::addr::{encode_socks5_address, TargetAddr};
use crate::error::{Error, Result};
use crate::transport::{connect_tcp, BoxedTransport, StreamTransport};

#[derive(Debug, Clone)]
pub struct Socks5Outbound {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub connect_timeout: Duration,
}

impl Socks5Outbound {
    pub fn new(server: impl Into<String>, port: u16) -> Self {
        Self {
            server: server.into(),
            port,
            username: None,
            password: None,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    async fn open_stream(&self, target: &TargetAddr) -> Result<TcpStream> {
        let mut stream = connect_tcp(&self.server, self.port, self.connect_timeout).await?;
        let has_auth = self.username.is_some() && self.password.is_some();
        let greeting: &[u8] = if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(greeting).await?;
        stream.flush().await?;
        let mut sel = [0u8; 2];
        stream.read_exact(&mut sel).await?;
        if sel[0] != 5 {
            return Err(Error::Protocol(format!("socks5 bad version: {}", sel[0])));
        }
        match sel[1] {
            0x00 => {}
            0x02 => {
                let (Some(user), Some(pass)) = (&self.username, &self.password) else {
                    return Err(Error::Protocol("socks5 proxy requires authentication".into()));
                };
                if user.len() > 255 || pass.len() > 255 {
                    return Err(Error::Config("socks5 credentials too long".into()));
                }
                let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                auth.push(1);
                auth.push(user.len() as u8);
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await?;
                stream.flush().await?;
                let mut resp = [0u8; 2];
                stream.read_exact(&mut resp).await?;
                if resp[1] != 0 {
                    return Err(Error::Protocol("socks5 authentication failed".into()));
                }
            }
            other => {
                return Err(Error::Protocol(format!(
                    "socks5 unsupported auth method: {other}"
                )))
            }
        }
        let mut req = vec![5, 1, 0];
        encode_socks5_address(&target.address, &mut req)?;
        req.extend_from_slice(&target.port.to_be_bytes());
        stream.write_all(&req).await?;
        stream.flush().await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 5 {
            return Err(Error::Protocol("socks5 invalid reply".into()));
        }
        if head[1] != 0 {
            return Err(Error::Protocol(format!(
                "socks5 connect failed with reply code {}",
                head[1]
            )));
        }
        match head[3] {
            1 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await?;
            }
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await?;
            }
            other => {
                return Err(Error::Protocol(format!(
                    "socks5 invalid reply address type: {other}"
                )))
            }
        }
        Ok(stream)
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let stream = self.open_stream(target).await?;
        Ok(Box::new(StreamTransport::new(stream)))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let stream = self.open_stream(server).await?;
        tcp_dns_query_via_transport(
            Box::new(StreamTransport::new(stream)),
            query,
            Duration::from_secs(5),
        )
        .await
    }
}
