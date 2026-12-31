use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};

use crate::addr::TargetAddr;
use crate::error::{Error, Result};
use crate::outbound::Outbound;
use crate::protocol::shadowsocks::ShadowsocksProtocol;
use crate::protocol::trojan::TrojanProtocol;
use crate::protocol::vless::VlessProtocol;
use crate::protocol::{Command, ProxyProtocol};
use crate::transport::ss::{derive_master_key, SsMethod, SsReader, SsWriter};
use crate::transport::xhttp::{build_xhttp_padding_header, xhttp_identifiers};
use crate::transport::{
    build_client_tls_config_options, connect_tcp, connect_tls, encode_grpc_frame, h2_open_post, ws_connect,
    AsyncStream, BoxedTransport, GrpcTransport, H2RequestOptions, Transport, TransportRead,
    TransportWrite, WsConnectOptions, EARLY_DATA_MAX_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Ws,
    Xhttp,
    Grpc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfigLink {
    pub sni: Option<String>,
    pub doh: String,
}

impl EchConfigLink {
    /// Parses `SNI+DoH` (the Worker's `ech=` link parameter).
    pub fn parse(value: &str) -> Self {
        let trimmed = value.trim();
        match trimmed.split_once('+') {
            Some((sni, doh)) if !doh.is_empty() => Self {
                sni: if sni.is_empty() { None } else { Some(sni.to_string()) },
                doh: doh.to_string(),
            },
            _ => Self {
                sni: None,
                doh: trimmed.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolConfig {
    Vless { uuid: String },
    Trojan { password: String },
    Shadowsocks { password: String, method: SsMethod },
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub protocol: ProtocolConfig,
    pub transport: TransportKind,
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ws_path: String,
    pub ws_host: Option<String>,
    pub early_data: Option<usize>,
    pub ca_pem: Option<String>,
    pub allow_insecure: bool,
    pub connect_timeout: Duration,
    pub user_agent: Option<String>,
    pub ech: Option<EchConfigLink>,
    pub ech_config_list: Option<Vec<u8>>,
}

impl ProxyConfig {
    pub fn new(protocol: ProtocolConfig, server: impl Into<String>, port: u16) -> Self {
        Self {
            protocol,
            transport: TransportKind::Ws,
            server: server.into(),
            port,
            tls: true,
            sni: None,
            alpn: Vec::new(),
            ws_path: "/".to_string(),
            ws_host: None,
            early_data: None,
            ca_pem: None,
            allow_insecure: false,
            connect_timeout: Duration::from_secs(10),
            user_agent: None,
            ech: None,
            ech_config_list: None,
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
            ProtocolConfig::Shadowsocks { password, method } => Ok(Arc::new(
                ShadowsocksProtocol::new(password.clone(), *method),
            )),
        }
    }

    pub fn xhttp_identifiers(&self) -> Result<(String, String)> {
        match &self.protocol {
            ProtocolConfig::Vless { uuid } => Ok(xhttp_identifiers(uuid)),
            ProtocolConfig::Trojan { password } => Ok(xhttp_identifiers(password)),
            ProtocolConfig::Shadowsocks { .. } => Err(Error::Config(
                "xhttp transport does not support shadowsocks".into(),
            )),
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

    pub fn normalized_path(&self) -> String {
        let mut path = self.ws_path.trim().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        path
    }

    pub fn grpc_path(&self) -> String {
        let path = self.normalized_path();
        let base = path.split('?').next().unwrap_or("/");
        if base.is_empty() {
            "/".to_string()
        } else {
            base.to_string()
        }
    }

    pub fn host_header(&self) -> String {
        let server_for_header = if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        match &self.ws_host {
            Some(host) => host.clone(),
            None => {
                let default_port = if self.tls { 443 } else { 80 };
                if self.port == default_port {
                    server_for_header
                } else {
                    format!("{server_for_header}:{}", self.port)
                }
            }
        }
    }
}

fn resolved_alpn(config: &ProxyConfig) -> Vec<String> {
    if !config.alpn.is_empty() {
        config.alpn.clone()
    } else {
        match config.transport {
            TransportKind::Ws => vec!["http/1.1".to_string()],
            TransportKind::Xhttp | TransportKind::Grpc => vec!["h2".to_string()],
        }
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
        if matches!(config.protocol, ProtocolConfig::Shadowsocks { .. })
            && config.transport != TransportKind::Ws
        {
            return Err(Error::Config(
                "shadowsocks is only supported over WebSocket".into(),
            ));
        }
        let protocol = config.build_protocol()?;
        let tls_config = if config.tls {
            let alpn = resolved_alpn(&config);
            Some(build_client_tls_config_options(
                &alpn,
                config.ca_pem.as_deref(),
                config.ech_config_list.as_deref(),
                config.allow_insecure,
            )?)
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

    pub fn config_mut(&mut self) -> &mut ProxyConfig {
        &mut self.config
    }

    /// Resolves the ECHConfigList from the configured `ech=SNI+DoH` source, stores it, and
    /// rebuilds the TLS client config with ECH enabled.
    pub async fn prepare_ech(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(ech) = self.config.ech.clone() else {
            return Ok(None);
        };
        let list = crate::dns::fetch_ech_config_list(&ech).await?;
        self.config.ech_config_list = Some(list.clone());
        if self.config.tls {
            let alpn = resolved_alpn(&self.config);
            self.tls_config = Some(build_client_tls_config_options(
                &alpn,
                self.config.ca_pem.as_deref(),
                Some(&list),
                self.config.allow_insecure,
            )?);
        }
        Ok(Some(list))
    }

    fn authority(&self) -> String {
        self.config.host_header()
    }

    fn user_agent(&self) -> String {
        self.config.user_agent.clone().unwrap_or_else(|| {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_string()
        })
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

        match self.config.transport {
            TransportKind::Ws => {
                self.open_ws(stream, request, header_only.len()).await
            }
            TransportKind::Xhttp => {
                let (header_name, key) = self.config.xhttp_identifiers()?;
                let header_value = build_xhttp_padding_header(&key);
                let scheme = if self.config.tls { "https" } else { "http" };
                let headers = vec![
                    ("content-type".to_string(), "application/grpc".to_string()),
                    (header_name, header_value),
                    ("user-agent".to_string(), self.user_agent()),
                ];
                let opts = H2RequestOptions {
                    scheme: scheme.to_string(),
                    authority: self.authority(),
                    path: self.config.normalized_path(),
                    headers,
                    initial_body: request,
                };
                let h2 = h2_open_post(stream, opts).await?;
                let (reader, writer) = Box::new(h2).split();
                Ok(self.wrap_proxy_stream(reader, writer))
            }
            TransportKind::Grpc => {
                let scheme = if self.config.tls { "https" } else { "http" };
                let headers = vec![
                    ("content-type".to_string(), "application/grpc".to_string()),
                    ("te".to_string(), "trailers".to_string()),
                    ("user-agent".to_string(), self.user_agent()),
                ];
                let opts = H2RequestOptions {
                    scheme: scheme.to_string(),
                    authority: self.authority(),
                    path: self.config.grpc_path(),
                    headers,
                    initial_body: encode_grpc_frame(&request),
                };
                let h2 = h2_open_post(stream, opts).await?;
                let grpc = GrpcTransport::new(Box::new(h2));
                let (reader, writer) = Box::new(grpc).split();
                Ok(self.wrap_proxy_stream(reader, writer))
            }
        }
    }

    async fn open_ws(
        &self,
        stream: Box<dyn AsyncStream>,
        request: Bytes,
        header_len: usize,
    ) -> Result<BoxedTransport> {
        let ss_info = match &self.config.protocol {
            ProtocolConfig::Shadowsocks { password, method } => Some((*method, password.clone())),
            _ => None,
        };
        let (path, early_limit) = self.config.ws_request_path();
        let mut early = None;
        let mut remainder = request.clone();
        if ss_info.is_none() {
            if let Some(limit) = early_limit {
                let take = limit.min(request.len());
                if take >= header_len && take >= self.protocol.early_data_min_len() {
                    early = Some(request[..take].to_vec());
                    remainder = request.slice(take..);
                }
            }
        }
        let opts = WsConnectOptions {
            host_header: self.authority(),
            path,
            early_data: early,
            user_agent: Some(self.user_agent()),
        };
        let conn = ws_connect(stream, &opts).await?;
        if let Some((method, password)) = ss_info {
            let master_key = derive_master_key(&password, method);
            let mut writer = SsWriter::new(conn.writer, method, master_key.clone());
            if !remainder.is_empty() {
                writer.send(remainder).await?;
            }
            let reader = SsReader::new(conn.reader, method, master_key);
            return Ok(self.wrap_proxy_stream(Box::new(reader), Box::new(writer)));
        }
        let mut writer = conn.writer;
        if !remainder.is_empty() {
            writer.send(remainder).await?;
        }
        Ok(self.wrap_proxy_stream(Box::new(conn.reader), Box::new(writer)))
    }

    fn wrap_proxy_stream(
        &self,
        reader: Box<dyn TransportRead>,
        writer: Box<dyn TransportWrite>,
    ) -> BoxedTransport {
        let reader = ProxyReader {
            inner: reader,
            protocol: self.protocol.clone(),
            header_remaining: self.protocol.response_header_len(),
            buf: BytesMut::new(),
        };
        let writer = ProxyWriter { inner: writer };
        Box::new(ProxyStream { read: reader, write: writer })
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
