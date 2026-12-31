use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{tcp_dns_query_via_transport, Outbound, PrefixedTransport};
use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::transport::{
    build_client_tls_config, connect_tcp, connect_tls, BoxedTransport, StreamTransport,
};

#[derive(Debug, Clone)]
pub struct HttpConnectOutbound {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: bool,
    pub sni: Option<String>,
    pub ca_pem: Option<String>,
    pub connect_timeout: Duration,
}

impl HttpConnectOutbound {
    pub fn new(server: impl Into<String>, port: u16, tls: bool) -> Self {
        Self {
            server: server.into(),
            port,
            username: None,
            password: None,
            tls,
            sni: None,
            ca_pem: None,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    async fn open_connect(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        let tcp = connect_tcp(&self.server, self.port, self.connect_timeout).await?;
        let mut stream: Box<dyn crate::transport::AsyncStream> = if self.tls {
            let config = build_client_tls_config(
                &["http/1.1".to_string()],
                self.ca_pem.as_deref(),
            )?;
            let sni = self.sni.clone().unwrap_or_else(|| self.server.clone());
            Box::new(connect_tls(tcp, &sni, config).await?)
        } else {
            Box::new(tcp)
        };
        let authority = target.to_string();
        let auth = match (&self.username, &self.password) {
            (Some(user), Some(pass)) => {
                let token =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                format!("Proxy-Authorization: Basic {token}\r\n")
            }
            _ => String::new(),
        };
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut buf = BytesMut::with_capacity(2048);
        let header_end = loop {
            if let Some(pos) = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                break pos + 4;
            }
            if buf.len() > 8192 {
                return Err(Error::Protocol("HTTP CONNECT response header too large".into()));
            }
            let n = stream.read_buf(&mut buf).await?;
            if n == 0 {
                return Err(Error::Protocol(
                    "HTTP CONNECT proxy closed before response".into(),
                ));
            }
        };
        let head = buf.split_to(header_end);
        let head_str = String::from_utf8_lossy(&head);
        let status_line = head_str.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| Error::Protocol(format!("invalid CONNECT response: {status_line}")))?;
        if !(200..300).contains(&status) {
            return Err(Error::Protocol(format!("CONNECT failed with HTTP {status}")));
        }
        let leftover = buf.freeze();
        Ok(Box::new(PrefixedTransport::new(
            leftover,
            Box::new(StreamTransport::new(stream)),
        )))
    }
}

#[async_trait]
impl Outbound for HttpConnectOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        self.open_connect(target).await
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let transport = self.open_connect(server).await?;
        tcp_dns_query_via_transport(transport, query, Duration::from_secs(5)).await
    }
}
