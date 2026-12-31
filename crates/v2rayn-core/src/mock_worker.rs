use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::addr::{encode_socks5_address, TargetAddr};
use crate::error::{Error, Result};
use crate::protocol::trojan::{self, TrojanProtocol};
use crate::protocol::vless::{self, VlessProtocol};
use crate::protocol::{Command, ProxyProtocol};
use crate::transport::ws::{
    decode_early_data, encode_frame, find_subsequence, read_frame, ws_accept, OP_BINARY, OP_CLOSE,
    OP_CONT, OP_PING, OP_PONG, OP_TEXT,
};
use crate::transport::AsyncStream;

/// Builds a rustls server config for the mock Worker (tests use a self-signed CA).
#[allow(deprecated)]
pub fn build_server_tls_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    alpn: Option<Vec<Vec<u8>>>,
) -> std::result::Result<Arc<rustls::ServerConfig>, String> {
    crate::transport::ensure_crypto_provider();
    let cert = rustls::pki_types::CertificateDer::from(cert_der);
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
    );
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .map_err(|e| e.to_string())?;
    config.alpn_protocols = alpn.unwrap_or_default();
    Ok(Arc::new(config))
}

#[derive(Clone)]
pub struct MockWorkerConfig {
    pub uuid: String,
    pub trojan_password: String,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub dns_upstream: Option<SocketAddr>,
    pub require_alpn_http11: bool,
    pub connect_timeout: Duration,
}

impl MockWorkerConfig {
    pub fn new(uuid: impl Into<String>) -> Self {
        let uuid = uuid.into();
        Self {
            trojan_password: uuid.clone(),
            uuid,
            tls: None,
            dns_upstream: None,
            require_alpn_http11: false,
            connect_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub protocol: &'static str,
    pub hostname: String,
    pub port: u16,
    pub command: Command,
    pub early_data: bool,
    pub path: String,
    pub host_header: String,
    pub request_len: usize,
    pub payload_len: usize,
}

pub struct MockWorker {
    pub listener: TcpListener,
    pub config: Arc<MockWorkerConfig>,
    pub records: Arc<Mutex<Vec<WorkerRecord>>>,
}

impl MockWorker {
    pub async fn bind(addr: &str, config: MockWorkerConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            records: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr().expect("listener has local addr")
    }

    pub fn records(&self) -> Vec<WorkerRecord> {
        self.records.lock().expect("records lock").clone()
    }

    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _ = self.run().await;
        })
    }

    pub async fn run(self) -> std::io::Result<()> {
        let MockWorker {
            listener,
            config,
            records,
        } = self;
        loop {
            let (stream, _peer) = listener.accept().await?;
            let config = config.clone();
            let records = records.clone();
            tokio::spawn(async move {
                let _ = handle_conn(stream, config, records).await;
            });
        }
    }
}

async fn handle_conn(
    stream: TcpStream,
    config: Arc<MockWorkerConfig>,
    records: Arc<Mutex<Vec<WorkerRecord>>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let stream: Box<dyn AsyncStream> = if let Some(tls_config) = &config.tls {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.clone());
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|e| Error::Tls(e.to_string()))?;
        if config.require_alpn_http11 {
            let alpn = tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|p| p.to_vec());
            if alpn.as_deref() != Some(b"http/1.1") {
                return Err(Error::Tls(format!("unexpected alpn: {alpn:?}")));
            }
        }
        Box::new(tls_stream)
    } else {
        Box::new(stream)
    };
    handle_stream(stream, config, records).await
}

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

async fn read_http_request<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: &mut S,
) -> Result<(HttpRequest, BytesMut)> {
    let mut buf = BytesMut::with_capacity(4096);
    let head_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 32 * 1024 {
            return Err(Error::WebSocket("request header too large".into()));
        }
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(Error::Closed);
        }
    };
    let head = buf.split_to(head_end);
    let text = std::str::from_utf8(&head)
        .map_err(|_| Error::WebSocket("non-utf8 request head".into()))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((HttpRequest { method, target, headers }, buf))
}

struct ServerWsReader<R> {
    read: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin + Send> ServerWsReader<R> {
    async fn next_message(&mut self) -> Result<Option<Bytes>> {
        loop {
            let frame = match read_frame(&mut self.read, &mut self.buf).await? {
                Some(frame) => frame,
                None => return Ok(None),
            };
            match frame.opcode {
                OP_CLOSE => return Ok(None),
                OP_PING | OP_PONG => continue,
                OP_BINARY | OP_TEXT | OP_CONT => return Ok(Some(frame.payload)),
                _ => continue,
            }
        }
    }
}

struct ServerWsWriter<W> {
    write: W,
}

impl<W: AsyncWrite + Unpin> ServerWsWriter<W> {
    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let frame = encode_frame(opcode, payload, false);
        self.write.write_all(&frame).await?;
        self.write.flush().await?;
        Ok(())
    }

    async fn send_binary(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        for chunk in data.chunks(32 * 1024) {
            self.send_frame(OP_BINARY, chunk).await?;
        }
        Ok(())
    }
}

async fn handle_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    config: Arc<MockWorkerConfig>,
    records: Arc<Mutex<Vec<WorkerRecord>>>,
) -> Result<()> {
    let (req, leftover) = read_http_request(&mut stream).await?;
    if req.method != "GET" {
        return Err(Error::WebSocket("websocket upgrade must use GET".into()));
    }
    if !req
        .headers
        .get("upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
    {
        return Err(Error::WebSocket("missing websocket upgrade header".into()));
    }
    let key = req
        .headers
        .get("sec-websocket-key")
        .cloned()
        .ok_or_else(|| Error::WebSocket("missing sec-websocket-key".into()))?;
    let accept = ws_accept(&key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;

    let early = match req.headers.get("sec-websocket-protocol") {
        Some(header) => decode_early_data(header, &config.uuid, &config.trojan_password)
            .map_err(Error::WebSocket)?,
        None => None,
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = ServerWsReader { read: read_half, buf: leftover };
    let writer = ServerWsWriter { write: write_half };

    let (first_chunk, early_used) = match early {
        Some(bytes) if !bytes.is_empty() => (Bytes::from(bytes), true),
        _ => match reader.next_message().await? {
            Some(msg) => (msg, false),
            None => return Ok(()),
        },
    };

    let is_trojan = first_chunk.len() >= 58 && first_chunk[56] == 0x0d && first_chunk[57] == 0x0a;
    let (protocol_name, hostname, port, command, raw_index, version) = if is_trojan {
        let parsed =
            trojan::parse_request(&first_chunk, &config.trojan_password).map_err(Error::Protocol)?;
        (
            "trojan",
            parsed.hostname,
            parsed.port,
            if parsed.is_udp { Command::Udp } else { Command::Tcp },
            parsed.raw_index,
            0u8,
        )
    } else {
        let parsed = vless::parse_request(&first_chunk, &config.uuid).map_err(Error::Protocol)?;
        (
            "vless",
            parsed.hostname,
            parsed.port,
            if parsed.is_udp { Command::Udp } else { Command::Tcp },
            parsed.raw_index,
            parsed.version,
        )
    };
    if command == Command::Udp && !is_trojan && port != 53 {
        return Err(Error::Protocol("UDP is not supported".into()));
    }
    let payload = first_chunk.slice(raw_index..);
    records.lock().expect("records lock").push(WorkerRecord {
        protocol: protocol_name,
        hostname: hostname.clone(),
        port,
        command,
        early_data: early_used,
        path: req.target.clone(),
        host_header: req.headers.get("host").cloned().unwrap_or_default(),
        request_len: first_chunk.len(),
        payload_len: payload.len(),
    });

    match command {
        Command::Tcp => {
            let header_version = if is_trojan { None } else { Some(version) };
            handle_tcp(
                reader,
                writer,
                &config,
                &hostname,
                port,
                payload,
                header_version,
            )
            .await
        }
        Command::Udp => handle_udp(reader, writer, &config, is_trojan, version, payload).await,
    }
}

async fn handle_tcp<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut reader: ServerWsReader<ReadHalf<S>>,
    mut writer: ServerWsWriter<WriteHalf<S>>,
    config: &MockWorkerConfig,
    hostname: &str,
    port: u16,
    first_payload: Bytes,
    vless_version: Option<u8>,
) -> Result<()> {
    let upstream = tokio::time::timeout(
        config.connect_timeout,
        TcpStream::connect((hostname, port)),
    )
    .await
    .map_err(|_| Error::Timeout)??;
    let _ = upstream.set_nodelay(true);
    let (mut ur, mut uw) = upstream.into_split();
    if !first_payload.is_empty() {
        uw.write_all(&first_payload).await?;
        uw.flush().await?;
    }
    let up_to_ws = async {
        let mut buf = vec![0u8; 32 * 1024];
        let mut header = vless_version.map(|v| vec![v, 0u8]);
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = writer.send_frame(OP_CLOSE, &1000u16.to_be_bytes()).await;
                break;
            }
            if let Some(h) = header.take() {
                let mut combined = Vec::with_capacity(h.len() + n);
                combined.extend_from_slice(&h);
                combined.extend_from_slice(&buf[..n]);
                writer.send_binary(&combined).await?;
            } else {
                writer.send_binary(&buf[..n]).await?;
            }
        }
        Ok::<(), Error>(())
    };
    let ws_to_up = async {
        loop {
            match reader.next_message().await? {
                Some(msg) => {
                    if !msg.is_empty() {
                        uw.write_all(&msg).await?;
                        uw.flush().await?;
                    }
                }
                None => break,
            }
        }
        let _ = uw.shutdown().await;
        Ok::<(), Error>(())
    };
    tokio::pin!(up_to_ws);
    tokio::pin!(ws_to_up);
    tokio::select! {
        _ = &mut up_to_ws => {}
        _ = &mut ws_to_up => {}
    }
    Ok(())
}

async fn forward_dns(config: &MockWorkerConfig, tcp_query: &[u8]) -> Result<Bytes> {
    match config.dns_upstream {
        Some(addr) => {
            let mut upstream = TcpStream::connect(addr).await?;
            upstream.write_all(tcp_query).await?;
            upstream.flush().await?;
            let mut resp = Vec::new();
            tokio::time::timeout(
                Duration::from_millis(500),
                upstream.read_to_end(&mut resp),
            )
            .await
            .map_err(|_| Error::Timeout)??;
            Ok(Bytes::from(resp))
        }
        None => Ok(Bytes::copy_from_slice(tcp_query)),
    }
}

async fn handle_udp<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut reader: ServerWsReader<ReadHalf<S>>,
    mut writer: ServerWsWriter<WriteHalf<S>>,
    config: &MockWorkerConfig,
    is_trojan: bool,
    version: u8,
    first_payload: Bytes,
) -> Result<()> {
    let default_target = TargetAddr::ip("0.0.0.0".parse::<std::net::IpAddr>().expect("ip"), 0);
    if is_trojan {
        let proto = TrojanProtocol::new(config.trojan_password.clone());
        let mut buf = BytesMut::from(&first_payload[..]);
        loop {
            let frames = proto.decode_udp(&default_target, &mut buf)?;
            if frames.is_empty() {
                match reader.next_message().await? {
                    Some(msg) => {
                        buf.extend_from_slice(&msg);
                        continue;
                    }
                    None => break,
                }
            }
            for (target, dns_query) in frames {
                if target.port != 53 {
                    return Err(Error::Protocol("UDP is not supported".into()));
                }
                let mut tcp_query = Vec::with_capacity(2 + dns_query.len());
                tcp_query.extend_from_slice(&(dns_query.len() as u16).to_be_bytes());
                tcp_query.extend_from_slice(&dns_query);
                let resp = forward_dns(config, &tcp_query).await?;
                let dns_payload = if resp.len() >= 2 {
                    let len = u16::from_be_bytes([resp[0], resp[1]]) as usize;
                    if resp.len() >= 2 + len {
                        resp[2..2 + len].to_vec()
                    } else {
                        resp.to_vec()
                    }
                } else {
                    resp.to_vec()
                };
                let mut frame = Vec::new();
                encode_socks5_address(&target.address, &mut frame)?;
                frame.extend_from_slice(&target.port.to_be_bytes());
                frame.extend_from_slice(&(dns_payload.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(&dns_payload);
                writer.send_binary(&frame).await?;
            }
            break;
        }
    } else {
        let proto = VlessProtocol::from_str(&config.uuid)?;
        let mut buf = BytesMut::from(&first_payload[..]);
        loop {
            let frames = proto.decode_udp(&default_target, &mut buf)?;
            if frames.is_empty() {
                match reader.next_message().await? {
                    Some(msg) => {
                        buf.extend_from_slice(&msg);
                        continue;
                    }
                    None => break,
                }
            }
            for (_target, dns_query) in frames {
                let mut tcp_query = Vec::with_capacity(2 + dns_query.len());
                tcp_query.extend_from_slice(&(dns_query.len() as u16).to_be_bytes());
                tcp_query.extend_from_slice(&dns_query);
                let resp = forward_dns(config, &tcp_query).await?;
                let mut out = Vec::with_capacity(2 + resp.len());
                out.extend_from_slice(&[version, 0u8]);
                out.extend_from_slice(&resp);
                writer.send_binary(&out).await?;
            }
            break;
        }
    }
    let _ = writer.send_frame(OP_CLOSE, &1000u16.to_be_bytes()).await;
    Ok(())
}
