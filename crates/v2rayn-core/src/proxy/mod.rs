use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};

use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::outbound::Outbound;
use crate::protocol::trojan::TrojanProtocol;
use crate::protocol::vless::VlessProtocol;
use crate::protocol::{Command, ProxyProtocol};
use crate::transport::{
    build_client_tls_config, connect_tcp, connect_tls, ws_connect, AsyncStream, BoxedTransport,
    Transport, TransportRead, TransportWrite, WsConnectOptions, EARLY_DATA_MAX_BYTES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolConfig {
    Vless { uuid: String },
    Trojan { password: String },
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub protocol: ProtocolConfig,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub early_data: Option<usize>,
    pub ca_pem: Option<String>,
    pub connect_timeout: Duration,
    pub user_agent: Option<String>,
}

impl ProxyConfig {
    pub fn new(protocol: ProtocolConfig, server: impl Into<String>, port: u16) -> Self {
        Self {
            protocol,
            server: server.into(),
            port,
            tls: true,
            sni: None,
            alpn: Vec::new(),
            ws_path: "/".to_string(),
            ws_host: None,
            early_data: None,
            ca_pem: None,
            connect_timeout: Duration::from_secs(10),
            user_agent: None,
        }
    }

    pub fn build_protocol(&self) -> Result<Arc<dyn ProxyProtocol>> {
        match &self.protocol {
            ProtocolConfig::Vless { uuid } => Ok(Arc::new(VlessProtocol::from_str(uuid)?)),
            ProtocolConfig::Trojan { password } => {
                if password.is_empty() {
                    return Err(Error::Config("empty trojan password".into()));
                }
                Ok(Arc::new(TrojanProtocol::new(password.clone())))
            }
        }
    }

    /// Returns the WebSocket request path (with `ed` ensured) and the early-data byte limit.
    pub fn ws_request_path(&self) -> (String, Option<usize>) {
        let mut path = self.ws_path.trim().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let (base, query) = match path.split_once('?') {
            Some((base, query)) => (base.to_string(), Some(query.to_string())),
            None => (path.clone(), None),
        };
        let mut params: Vec<(String, String)> = Vec::new();
        if let Some(query) = &query {
            for part in query.split('&') {
                if part.is_empty() {
                    continue;
                }
                match part.split_once('=') {
                    Some((k, v)) => params.push((k.to_string(), v.to_string())),
                    None => params.push((part.to_string(), String::new())),
                }
            }
        }
        let existing_ed = params
            .iter()
            .find(|(k, _)| k == "ed")
            .map(|(_, v)| v.clone());
        let limit = match self.early_data {
            Some(0) => None,
            Some(n) => Some(n.min(EARLY_DATA_MAX_BYTES)),
            None => existing_ed.as_ref().map(|v| {
                v.parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .unwrap_or(2560)
                    .min(EARLY_DATA_MAX_BYTES)
            }),
        };
        if let Some(limit) = limit {
            if existing_ed.is_none() {
                params.push(("ed".to_string(), limit.to_string()));
            }
        }
        let query_str = if params.is_empty() {
            String::new()
        } else {
            let mut s = String::from("?");
            for (i, (k, v)) in params.iter().enumerate() {
                if i > 0 {
                    s.push('&');
                }
                s.push_str(k);
                if !v.is_empty() {
                    s.push('=');
                    s.push_str(v);
                }
            }
            s
        };
        (format!("{base}{query_str}"), limit)
    }
}

pub struct ProxyOutbound {
    config: ProxyConfig,
    protocol: Arc<dyn ProxyProtocol>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    dns_timeout: Duration,
}

impl ProxyOutbound {
    pub fn new(config: ProxyConfig) -> Result<Self> {
        if config.server.is_empty() {
            return Err(Error::Config("empty server host".into()));
        }
        if config.port == 0 {
            return Err(Error::Config("invalid server port".into()));
        }
        let protocol = config.build_protocol()?;
        let tls_config = if config.tls {
            let alpn = if config.alpn.is_empty() {
                vec!["http/1.1".to_string()]
            } else {
                config.alpn.clone()
            };
            Some(build_client_tls_config(&alpn, config.ca_pem.as_deref())?)
        } else {
            None
        };
        Ok(Self {
            config,
            protocol,
            tls_config,
            dns_timeout: Duration::from_secs(5),
        })
    }

    pub fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = timeout;
        self
    }

    pub fn config(&self) -> &ProxyConfig {
        &self.config
    }

    async fn open_transport(
        &self,
        target: &TargetAddr,
        command: Command,
        initial_payload: &[u8],
    ) -> Result<BoxedTransport> {
        let tcp = connect_tcp(&self.config.server, self.config.port, self.config.connect_timeout).await?;
        let stream: Box<dyn AsyncStream> = if let Some(tls_config) = &self.tls_config {
            let sni = self
                .config
                .sni
                .clone()
                .unwrap_or_else(|| self.config.server.clone());
            let tls_stream = connect_tls(tcp, &sni, tls_config.clone()).await?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };

        let header_only = self.protocol.encode_request(target, command, &[])?;
        let request = if initial_payload.is_empty() {
            header_only.clone()
        } else {
            self.protocol.encode_request(target, command, initial_payload)?
        };
        let (path, early_limit) = self.config.ws_request_path();
        let mut early = None;
        let mut remainder = request.clone();
        if let Some(limit) = early_limit {
            let take = limit.min(request.len());
            if take >= header_only.len() && take >= self.protocol.early_data_min_len() {
                early = Some(request[..take].to_vec());
                remainder = request.slice(take..);
            }
        }

        let server_for_header = if self.config.server.contains(':')
            && !self.config.server.starts_with('[')
        {
            format!("[{}]", self.config.server)
        } else {
            self.config.server.clone()
        };
        let host_header = match &self.config.ws_host {
            Some(host) => host.clone(),
            None => {
                let default_port = if self.config.tls { 443 } else { 80 };
                if self.config.port == default_port {
                    server_for_header
                } else {
                    format!("{server_for_header}:{}", self.config.port)
                }
            }
        };
        let opts = WsConnectOptions {
            host_header,
            path,
            early_data: early,
            user_agent: self.config.user_agent.clone(),
        };
        let conn = ws_connect(stream, &opts).await?;
        let mut writer = conn.writer;
        if !remainder.is_empty() {
            writer.send(remainder).await?;
        }
        let reader = ProxyReader {
            inner: Box::new(conn.reader),
            protocol: self.protocol.clone(),
            header_remaining: self.protocol.response_header_len(),
            buf: BytesMut::new(),
        };
        let writer = ProxyWriter { inner: Box::new(writer) };
        Ok(Box::new(ProxyStream { read: reader, write: writer }))
    }
}

#[async_trait]
impl Outbound for ProxyOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxedTransport> {
        self.open_transport(target, Command::Tcp, &[]).await
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> Result<Bytes> {
        let frame = self.protocol.encode_udp(server, query)?;
        let transport = self.open_transport(server, Command::Udp, &frame).await?;
        let (mut reader, mut writer) = transport.split();
        let mut buf = BytesMut::new();
        let result = tokio::time::timeout(self.dns_timeout, async {
            loop {
                match reader.recv().await? {
                    Some(chunk) => {
                        buf.extend_from_slice(&chunk);
                        let frames = self.protocol.decode_udp(server, &mut buf)?;
                        if let Some((_, payload)) = frames.into_iter().next() {
                            return Ok::<Bytes, Error>(payload);
                        }
                    }
                    None => return Err(Error::Dns("connection closed before dns response".into())),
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

struct ProxyReader {
    inner: Box<dyn TransportRead>,
    protocol: Arc<dyn ProxyProtocol>,
    header_remaining: usize,
    buf: BytesMut,
}

#[async_trait]
impl TransportRead for ProxyReader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            if self.header_remaining > 0 {
                if self.buf.len() < self.header_remaining {
                    match self.inner.recv().await? {
                        Some(chunk) => {
                            self.buf.extend_from_slice(&chunk);
                            continue;
                        }
                        None => {
                            return Err(Error::Protocol(
                                "connection closed before response header".into(),
                            ))
                        }
                    }
                }
                let header = self.buf.split_to(self.header_remaining);
                self.protocol.validate_response_header(&header)?;
                self.header_remaining = 0;
                if !self.buf.is_empty() {
                    return Ok(Some(self.buf.split().freeze()));
                }
                continue;
            }
            match self.inner.recv().await? {
                Some(chunk) if chunk.is_empty() => continue,
                other => return Ok(other),
            }
        }
    }
}

struct ProxyWriter {
    inner: Box<dyn TransportWrite>,
}

#[async_trait]
impl TransportWrite for ProxyWriter {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        self.inner.send(data).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

struct ProxyStream {
    read: ProxyReader,
    write: ProxyWriter,
}

impl Transport for ProxyStream {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        (Box::new(self.read), Box::new(self.write))
    }
}
