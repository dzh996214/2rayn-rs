use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use url::Url;
use v2rayn_core::outbound::Outbound;
use v2rayn_core::transport::BoxedTransport;
use v2rayn_core::TargetAddr;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(60);

pub struct HttpProxyServer {
    listener: TcpListener,
    outbound: Arc<dyn Outbound>,
}

impl HttpProxyServer {
    pub async fn bind(
        addr: impl ToSocketAddrs,
        outbound: Arc<dyn Outbound>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            outbound,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run_with_shutdown<F: Future<Output = ()>>(self, shutdown: F) {
        let HttpProxyServer {
            listener,
            outbound,
        } = self;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let outbound = outbound.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(stream, outbound).await {
                                    tracing::debug!("HTTP 代理连接 {peer} 结束: {e}");
                                }
                            });
                        }
                        Err(e) => tracing::warn!("HTTP 代理 accept 失败: {e}"),
                    }
                }
            }
        }
    }
}

/// Mixed local inbound: accepts both SOCKS5 and HTTP proxy connections on one port.
/// SOCKS5 connections are relayed to an internal core SOCKS5 listener; HTTP requests are
/// served in-process.
pub struct MixedServer {
    listener: TcpListener,
    outbound: Arc<dyn Outbound>,
    socks_upstream: SocketAddr,
}

impl MixedServer {
    pub fn new(
        listener: TcpListener,
        outbound: Arc<dyn Outbound>,
        socks_upstream: SocketAddr,
    ) -> Self {
        Self {
            listener,
            outbound,
            socks_upstream,
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run_with_shutdown<F: Future<Output = ()>>(self, shutdown: F) {
        let MixedServer {
            listener,
            outbound,
            socks_upstream,
        } = self;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let outbound = outbound.clone();
                            tokio::spawn(async move {
                                handle_mixed(stream, outbound, socks_upstream, peer).await;
                            });
                        }
                        Err(e) => tracing::warn!("混合入站 accept 失败: {e}"),
                    }
                }
            }
        }
    }
}

async fn handle_mixed(
    mut stream: TcpStream,
    outbound: Arc<dyn Outbound>,
    socks_upstream: SocketAddr,
    peer: SocketAddr,
) {
    let mut first = [0u8; 1];
    match stream.peek(&mut first).await {
        Ok(0) => return,
        Ok(_) => {}
        Err(e) => {
            tracing::debug!("混合入站读取首字节失败 {peer}: {e}");
            return;
        }
    }
    if first[0] == 0x05 {
        match TcpStream::connect(socks_upstream).await {
            Ok(mut upstream) => {
                if let Err(e) = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await {
                    tracing::debug!("SOCKS5 中继连接 {peer} 结束: {e}");
                }
            }
            Err(e) => tracing::warn!("连接内部 SOCKS5 监听失败: {e}"),
        }
    } else if let Err(e) = handle_connection(stream, outbound).await {
        tracing::debug!("HTTP 代理连接 {peer} 结束: {e}");
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn split_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    match target.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            let port = port.parse::<u16>().ok()?;
            Some((host.to_string(), port))
        }
        _ => Some((target.to_string(), default_port)),
    }
}

fn resolve_http_target(target: &str, headers: &[&str]) -> Result<(String, u16, String), String> {
    if target.starts_with("http://") {
        let url = Url::parse(target).map_err(|e| format!("请求地址无效: {e}"))?;
        let host = url
            .host_str()
            .ok_or_else(|| "请求地址缺少主机名".to_string())?
            .to_string();
        let port = url.port().unwrap_or(80);
        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        return Ok((host, port, path));
    }
    if target.starts_with('/') {
        for line in headers {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("host") {
                    let (host, port) =
                        split_host_port(value.trim(), 80).ok_or_else(|| "Host 头无效".to_string())?;
                    return Ok((host, port, target.to_string()));
                }
            }
        }
        return Err("缺少 Host 头".to_string());
    }
    Err("仅支持 http:// 代理请求或 CONNECT".to_string())
}

async fn send_error(
    client: &mut TcpStream,
    code: u16,
    reason: &str,
    detail: &str,
) -> Result<(), String> {
    let body = format!("{{\"error\":\"{}\"}}", detail.replace('"', "'"));
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
    Ok(())
}

async fn connect_target(
    outbound: &Arc<dyn Outbound>,
    host: &str,
    port: u16,
) -> Result<BoxedTransport, String> {
    let target = TargetAddr::from_host_port(host, port);
    match tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_tcp(&target)).await {
        Ok(Ok(transport)) => Ok(transport),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("连接目标超时".to_string()),
    }
}

async fn handle_connection(
    mut client: TcpStream,
    outbound: Arc<dyn Outbound>,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let head_end = tokio::time::timeout(CONNECT_TIMEOUT, async {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(pos) = find_head_end(&buf) {
                return Ok::<usize, String>(pos);
            }
            if buf.len() > MAX_HEAD_BYTES {
                return Err("请求头过大".to_string());
            }
            let n = client
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取客户端请求失败: {e}"))?;
            if n == 0 {
                return Err("客户端在发送完整请求前关闭".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| "读取请求头超时".to_string())??;

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let leftover = buf[head_end..].to_vec();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || target.is_empty() {
        return send_error(&mut client, 400, "Bad Request", "无法解析请求行").await;
    }
    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    if method == "CONNECT" {
        let (host, port) = split_host_port(target, 443)
            .ok_or_else(|| "CONNECT 目标格式无效".to_string())?;
        let transport = match connect_target(&outbound, &host, port).await {
            Ok(transport) => transport,
            Err(e) => {
                tracing::warn!("HTTP CONNECT 到 {host}:{port} 失败: {e}");
                return send_error(&mut client, 502, "Bad Gateway", &e).await;
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: v2rayN-Rust\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!("HTTP CONNECT {host}:{port} 隧道已建立");
        relay(client, transport, leftover).await;
        return Ok(());
    }

    let (host, port, origin_path) = resolve_http_target(target, &headers)?;
    let transport = match connect_target(&outbound, &host, port).await {
        Ok(transport) => transport,
        Err(e) => {
            tracing::warn!("HTTP 代理到 {host}:{port} 失败: {e}");
            return send_error(&mut client, 502, "Bad Gateway", &e).await;
        }
    };
    let mut out = Vec::with_capacity(head.len() + 64);
    out.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    for line in headers {
        let name = line
            .split_once(':')
            .map(|(n, _)| n.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "proxy-connection" | "proxy-authorization" | "connection"
        ) {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    tracing::info!("HTTP {method} {host}:{port}{origin_path}");
    relay(client, transport, out).await;
    Ok(())
}

async fn relay(client: TcpStream, transport: BoxedTransport, initial: Vec<u8>) {
    let (mut cr, mut cw) = client.into_split();
    let (mut tr, mut tw) = transport.split();
    if !initial.is_empty() && tw.send(Bytes::from(initial)).await.is_err() {
        let _ = tw.close().await;
        return;
    }
    {
        let c2s = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tw.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };
        let s2c = async {
            loop {
                match tr.recv().await {
                    Ok(Some(chunk)) => {
                        if cw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let _ = cw.shutdown().await;
        };
        tokio::pin!(c2s);
        tokio::pin!(s2c);
        tokio::select! {
            _ = &mut s2c => {}
            _ = &mut c2s => {
                let _ = tokio::time::timeout(HALF_CLOSE_GRACE, &mut s2c).await;
            }
        }
    }
    let _ = tw.close().await;
}
