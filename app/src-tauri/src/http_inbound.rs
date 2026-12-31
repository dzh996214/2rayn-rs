use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use tokio::sync::{oneshot, Semaphore};
use url::Url;
use v2rayn_core::addr::decode_socks5_address;
use v2rayn_core::outbound::Outbound;
use v2rayn_core::transport::BoxedTransport;
use v2rayn_core::{Socks5Auth, TargetAddr};

use crate::connections::{ConnectionEntry, ConnectionGuard, ConnectionRegistry};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(60);
const SOCKS5_VERSION: u8 = 5;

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
        let registry = Arc::new(ConnectionRegistry::new());
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let outbound = outbound.clone();
                            let registry = registry.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(
                                    stream,
                                    outbound,
                                    registry,
                                    String::new(),
                                    String::new(),
                                    peer,
                                ).await {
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
pub struct MixedServer {
    listener: TcpListener,
    outbound: Arc<dyn Outbound>,
    registry: Arc<ConnectionRegistry>,
    node_name: String,
    node_id: String,
    auth: Option<Socks5Auth>,
}

impl MixedServer {
    pub fn new(
        listener: TcpListener,
        outbound: Arc<dyn Outbound>,
        registry: Arc<ConnectionRegistry>,
        node_name: String,
        node_id: String,
        auth: Option<Socks5Auth>,
    ) -> Self {
        Self {
            listener,
            outbound,
            registry,
            node_name,
            node_id,
            auth,
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run_with_shutdown<F: Future<Output = ()>>(self, shutdown: F) {
        let MixedServer {
            listener,
            outbound,
            registry,
            node_name,
            node_id,
            auth,
        } = self;
        let auth = Arc::new(auth);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let outbound = outbound.clone();
                            let registry = registry.clone();
                            let node_name = node_name.clone();
                            let node_id = node_id.clone();
                            let auth = auth.clone();
                            tokio::spawn(async move {
                                handle_mixed(stream, outbound, registry, node_name, node_id, auth.as_ref().clone(), peer).await;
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
    stream: TcpStream,
    outbound: Arc<dyn Outbound>,
    registry: Arc<ConnectionRegistry>,
    node_name: String,
    node_id: String,
    auth: Option<Socks5Auth>,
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
    if first[0] == SOCKS5_VERSION {
        if let Err(e) = handle_socks5(stream, outbound, registry, node_name, node_id, auth, peer).await {
            tracing::debug!("SOCKS5 连接 {peer} 结束: {e}");
        }
    } else if let Err(e) = handle_connection(stream, outbound, registry, node_name, node_id, peer).await {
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
    registry: Arc<ConnectionRegistry>,
    node_name: String,
    node_id: String,
    peer: SocketAddr,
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
        let (conn, close_rx) = registry.register(
            peer.to_string(),
            format!("{host}:{port}"),
            &node_name,
            &node_id,
            "http-connect",
        );
        let _guard = ConnectionGuard::new(registry.clone(), conn.id);
        relay(client, transport, leftover, conn, close_rx).await;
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
    let (conn, close_rx) = registry.register(
        peer.to_string(),
        format!("{host}:{port}"),
        &node_name,
        &node_id,
        "http",
    );
    let _guard = ConnectionGuard::new(registry.clone(), conn.id);
    relay(client, transport, out, conn, close_rx).await;
    Ok(())
}

async fn relay(
    client: TcpStream,
    transport: BoxedTransport,
    initial: Vec<u8>,
    conn: Arc<ConnectionEntry>,
    mut close_rx: oneshot::Receiver<()>,
) {
    let (mut cr, mut cw) = client.into_split();
    let (mut tr, mut tw) = transport.split();
    if !initial.is_empty() {
        let len = initial.len() as u64;
        if tw.send(Bytes::from(initial)).await.is_err() {
            let _ = tw.close().await;
            return;
        }
        conn.add_up(len);
    }
    {
        let conn_up = conn.clone();
        let c2s = async {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tw.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                        conn_up.add_up(n as u64);
                    }
                }
            }
        };
        let conn_down = conn.clone();
        let s2c = async {
            loop {
                match tr.recv().await {
                    Ok(Some(chunk)) => {
                        let len = chunk.len() as u64;
                        if cw.write_all(&chunk).await.is_err() {
                            break;
                        }
                        conn_down.add_down(len);
                    }
                    _ => break,
                }
            }
            let _ = cw.shutdown().await;
        };
        tokio::pin!(c2s);
        tokio::pin!(s2c);
        tokio::select! {
            _ = &mut close_rx => {}
            _ = &mut s2c => {}
            _ = &mut c2s => {
                let _ = tokio::time::timeout(HALF_CLOSE_GRACE, &mut s2c).await;
            }
        }
    }
    let _ = tw.close().await;
}

async fn socks5_reply(stream: &mut TcpStream, rep: u8, bind: Option<SocketAddr>) -> Result<(), String> {
    let mut out = vec![SOCKS5_VERSION, rep, 0];
    match bind {
        Some(addr) => {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(1);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        None => out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]),
    }
    stream.write_all(&out).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn socks5_read_target(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr, String> {
    let mut raw = vec![atyp];
    match atyp {
        1 => {
            let mut b = [0u8; 4 + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            raw.extend_from_slice(&b);
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            raw.push(len[0]);
            let mut b = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            raw.extend_from_slice(&b);
        }
        4 => {
            let mut b = [0u8; 16 + 2];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            raw.extend_from_slice(&b);
        }
        other => return Err(format!("不支持的地址类型: {other}")),
    }
    let (target, _) = decode_socks5_address(&raw).map_err(|e| e.to_string())?;
    Ok(target)
}

async fn handle_socks5(
    mut stream: TcpStream,
    outbound: Arc<dyn Outbound>,
    registry: Arc<ConnectionRegistry>,
    node_name: String,
    node_id: String,
    auth: Option<Socks5Auth>,
    peer: SocketAddr,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[0] != SOCKS5_VERSION {
        return Err(format!("SOCKS5 版本不支持: {}", head[0]));
    }
    let mut methods = vec![0u8; head[1] as usize];
    if !methods.is_empty() {
        stream.read_exact(&mut methods).await.map_err(|e| e.to_string())?;
    }
    let want_method = if auth.is_some() { 0x02u8 } else { 0x00u8 };
    if !methods.contains(&want_method) {
        let _ = stream.write_all(&[SOCKS5_VERSION, 0xff]).await;
        return Err("没有可接受的认证方式".into());
    }
    stream
        .write_all(&[SOCKS5_VERSION, want_method])
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    if let Some(auth) = &auth {
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen).await.map_err(|e| e.to_string())?;
        if ver_ulen[0] != 1 {
            return Err("用户名密码认证版本无效".into());
        }
        let mut uname = vec![0u8; ver_ulen[1] as usize];
        stream.read_exact(&mut uname).await.map_err(|e| e.to_string())?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await.map_err(|e| e.to_string())?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut passwd).await.map_err(|e| e.to_string())?;
        let ok = uname == auth.username.as_bytes() && passwd == auth.password.as_bytes();
        stream
            .write_all(&[1, if ok { 0 } else { 1 }])
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        if !ok {
            return Err("SOCKS5 用户名密码认证失败".into());
        }
    }

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await.map_err(|e| e.to_string())?;
    if req_head[0] != SOCKS5_VERSION || req_head[2] != 0 {
        return Err("SOCKS5 请求头无效".into());
    }
    let cmd = req_head[1];
    let target = match socks5_read_target(&mut stream, req_head[3]).await {
        Ok(target) => target,
        Err(e) => {
            let _ = socks5_reply(&mut stream, 0x08, None).await;
            return Err(e);
        }
    };

    match cmd {
        0x01 => {
            let transport = match tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_tcp(&target)).await {
                Ok(Ok(transport)) => transport,
                Ok(Err(e)) => {
                    let rep = if matches!(e, v2rayn_core::Error::Timeout) { 0x06 } else { 0x04 };
                    let _ = socks5_reply(&mut stream, rep, None).await;
                    return Err(format!("SOCKS5 CONNECT {target} 失败: {e}"));
                }
                Err(_) => {
                    let _ = socks5_reply(&mut stream, 0x06, None).await;
                    return Err(format!("SOCKS5 CONNECT {target} 超时"));
                }
            };
            socks5_reply(&mut stream, 0x00, None).await?;
            tracing::info!("SOCKS5 CONNECT {target}");
            let (conn, close_rx) = registry.register(
                peer.to_string(),
                target.to_string(),
                &node_name,
                &node_id,
                "socks5",
            );
            let _guard = ConnectionGuard::new(registry.clone(), conn.id);
            relay(stream, transport, Vec::new(), conn, close_rx).await;
            Ok(())
        }
        0x03 => {
            let local = stream.local_addr().map_err(|e| e.to_string())?;
            let bind_ip = match local.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                ip => ip,
            };
            let udp = Arc::new(
                UdpSocket::bind(SocketAddr::new(bind_ip, 0))
                    .await
                    .map_err(|e| e.to_string())?,
            );
            let udp_addr = udp.local_addr().map_err(|e| e.to_string())?;
            socks5_reply(&mut stream, 0x00, Some(udp_addr)).await?;
            let (conn, mut close_rx) = registry.register(
                peer.to_string(),
                "DNS (UDP/53)".to_string(),
                &node_name,
                &node_id,
                "socks5-udp",
            );
            let _guard = ConnectionGuard::new(registry.clone(), conn.id);
            let hint = match &target.address {
                v2rayn_core::Address::Ip(ip) if target.port != 0 && !ip.is_unspecified() => {
                    Some(SocketAddr::new(*ip, target.port))
                }
                _ => None,
            };
            let sem = Arc::new(Semaphore::new(64));
            let udp_task = tokio::spawn(relay_udp_dns(udp.clone(), outbound.clone(), hint, sem));
            let mut buf = [0u8; 64];
            loop {
                tokio::select! {
                    _ = &mut close_rx => break,
                    res = stream.read(&mut buf) => match res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
            udp_task.abort();
            Ok(())
        }
        other => {
            let _ = socks5_reply(&mut stream, 0x07, None).await;
            Err(format!("不支持的 SOCKS5 命令: {other}"))
        }
    }
}

async fn relay_udp_dns(
    udp: Arc<UdpSocket>,
    outbound: Arc<dyn Outbound>,
    mut client_addr: Option<SocketAddr>,
    sem: Arc<Semaphore>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, src) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => break,
        };
        if let Some(expected) = client_addr {
            if expected != src {
                continue;
            }
        } else {
            client_addr = Some(src);
        }
        let data = &buf[..n];
        if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
            continue;
        }
        let (target, consumed) = match decode_socks5_address(&data[3..]) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if target.port != 53 {
            continue;
        }
        let payload = &data[3 + consumed..];
        if payload.is_empty() {
            continue;
        }
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let udp = udp.clone();
        let outbound = outbound.clone();
        let header = data[3..3 + consumed].to_vec();
        let payload = payload.to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            match outbound.dns_query(&target, &payload).await {
                Ok(resp) => {
                    let mut reply = Vec::with_capacity(3 + header.len() + resp.len());
                    reply.extend_from_slice(&[0, 0, 0]);
                    reply.extend_from_slice(&header);
                    reply.extend_from_slice(&resp);
                    let _ = udp.send_to(&reply, src).await;
                }
                Err(e) => tracing::debug!("UDP DNS 查询 {target} 失败: {e}"),
            }
        });
    }
}
