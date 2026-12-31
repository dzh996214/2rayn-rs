use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, ToSocketAddrs};
use tokio::sync::Semaphore;
use tracing::{debug, warn};

use crate::addr::{decode_socks5_address, Address, TargetAddr};
use crate::error::{Error, Result};
use crate::outbound::Outbound;
use crate::transport::BoxedTransport;

const SOCKS_VERSION: u8 = 5;

#[derive(Debug, Clone)]
pub struct Socks5Auth {
    pub username: String,
    pub password: String,
}

pub struct Socks5Server {
    listener: TcpListener,
    auth: Option<Socks5Auth>,
    outbound: Arc<dyn Outbound>,
    udp_allowed_ports: Vec<u16>,
}

impl Socks5Server {
    pub async fn bind(
        addr: impl ToSocketAddrs,
        auth: Option<Socks5Auth>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            auth,
            outbound,
            udp_allowed_ports: vec![53],
        })
    }

    pub fn with_udp_ports(mut self, ports: Vec<u16>) -> Self {
        self.udp_allowed_ports = ports;
        self
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        self.run_with_shutdown(std::future::pending::<()>()).await
    }

    pub async fn run_with_shutdown<F: Future<Output = ()>>(self, shutdown: F) -> Result<()> {
        let Socks5Server {
            listener,
            auth,
            outbound,
            udp_allowed_ports,
        } = self;
        let auth = Arc::new(auth);
        let udp_allowed_ports = Arc::new(udp_allowed_ports);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let auth = auth.clone();
                            let outbound = outbound.clone();
                            let ports = udp_allowed_ports.clone();
                            tokio::spawn(async move {
                                let result = handle_connection(
                                    stream,
                                    auth.as_ref().clone(),
                                    outbound,
                                    ports.as_ref().clone(),
                                ).await;
                                if let Err(e) = result {
                                    debug!(%peer, "socks5 connection ended: {e}");
                                }
                            });
                        }
                        Err(e) => warn!("socks5 accept error: {e}"),
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    auth: Option<Socks5Auth>,
    outbound: Arc<dyn Outbound>,
    udp_ports: Vec<u16>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(Error::Socks5(format!("unsupported version: {}", head[0])));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        stream.read_exact(&mut methods).await?;
    }
    let want_method = if auth.is_some() { 0x02u8 } else { 0x00u8 };
    if !methods.contains(&want_method) {
        let _ = stream.write_all(&[SOCKS_VERSION, 0xff]).await;
        let _ = stream.flush().await;
        return Err(Error::Socks5("no acceptable authentication method".into()));
    }
    stream.write_all(&[SOCKS_VERSION, want_method]).await?;
    stream.flush().await?;

    if let Some(auth) = &auth {
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 1 {
            return Err(Error::Socks5("invalid username/password auth version".into()));
        }
        let mut uname = vec![0u8; ver_ulen[1] as usize];
        stream.read_exact(&mut uname).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut passwd = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut passwd).await?;
        let ok = uname == auth.username.as_bytes() && passwd == auth.password.as_bytes();
        stream.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        stream.flush().await?;
        if !ok {
            return Err(Error::Socks5("username/password authentication failed".into()));
        }
    }

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS_VERSION {
        return Err(Error::Socks5(format!("invalid request version: {}", req_head[0])));
    }
    if req_head[2] != 0 {
        return Err(Error::Socks5("invalid reserved byte".into()));
    }
    let cmd = req_head[1];
    let target = match read_request_target(&mut stream, req_head[3]).await {
        Ok(target) => target,
        Err(e) => {
            let _ = send_reply(&mut stream, 0x08, None).await;
            return Err(e);
        }
    };

    match cmd {
        0x01 => handle_connect(stream, target, outbound).await,
        0x03 => handle_udp_associate(stream, target, outbound, udp_ports).await,
        other => {
            let _ = send_reply(&mut stream, 0x07, None).await;
            Err(Error::Socks5(format!("unsupported command: {other}")))
        }
    }
}

async fn read_request_target(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    let mut raw = vec![atyp];
    match atyp {
        1 => {
            let mut b = [0u8; 4 + 2];
            stream.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            raw.push(len[0]);
            let mut b = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        4 => {
            let mut b = [0u8; 16 + 2];
            stream.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
        }
        other => return Err(Error::Socks5(format!("unsupported address type: {other}"))),
    }
    let (target, _) = decode_socks5_address(&raw)?;
    Ok(target)
}

async fn send_reply(stream: &mut TcpStream, rep: u8, bind: Option<SocketAddr>) -> Result<()> {
    let mut out = vec![SOCKS_VERSION, rep, 0];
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
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_connect(
    mut stream: TcpStream,
    target: TargetAddr,
    outbound: Arc<dyn Outbound>,
) -> Result<()> {
    match outbound.connect_tcp(&target).await {
        Ok(proxy) => {
            send_reply(&mut stream, 0x00, None).await?;
            relay_tcp(stream, proxy).await
        }
        Err(e) => {
            debug!("socks5 connect to {target} failed: {e}");
            let rep = match e {
                Error::Timeout => 0x06,
                _ => 0x04,
            };
            let _ = send_reply(&mut stream, rep, None).await;
            Err(e)
        }
    }
}

async fn relay_tcp(client: TcpStream, proxy: BoxedTransport) -> Result<()> {
    let (mut cr, mut cw) = client.into_split();
    let (mut pr, mut pw) = proxy.split();
    let result = {
        let c2p = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match cr.read(&mut buf).await {
                    Ok(0) => return Ok::<(), Error>(()),
                    Ok(n) => pw.send(Bytes::copy_from_slice(&buf[..n])).await?,
                    Err(e) => return Err(Error::Io(e)),
                }
            }
        };
        let p2c = async {
            loop {
                match pr.recv().await {
                    Ok(Some(data)) => cw.write_all(&data).await?,
                    Ok(None) => {
                        let _ = cw.shutdown().await;
                        return Ok::<(), Error>(());
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        tokio::pin!(c2p);
        tokio::pin!(p2c);
        let mut c2p_done = false;
        let mut out: Result<()> = Ok(());
        loop {
            if c2p_done {
                match tokio::time::timeout(Duration::from_secs(30), &mut p2c).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => out = Err(e),
                    Err(_) => {}
                }
                break;
            }
            tokio::select! {
                res = &mut c2p => {
                    c2p_done = true;
                    if let Err(e) = res {
                        out = Err(e);
                        break;
                    }
                }
                res = &mut p2c => {
                    if let Err(e) = res {
                        out = Err(e);
                    }
                    break;
                }
            }
        }
        out
    };
    let _ = pw.close().await;
    result
}

async fn handle_udp_associate(
    mut stream: TcpStream,
    client_hint: TargetAddr,
    outbound: Arc<dyn Outbound>,
    udp_ports: Vec<u16>,
) -> Result<()> {
    let local = stream.local_addr()?;
    let bind_ip = match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
    let udp_addr = udp.local_addr()?;
    send_reply(&mut stream, 0x00, Some(udp_addr)).await?;

    let hint = match &client_hint.address {
        Address::Ip(ip) if client_hint.port != 0 && !ip.is_unspecified() => {
            Some(SocketAddr::new(*ip, client_hint.port))
        }
        _ => None,
    };
    let sem = Arc::new(Semaphore::new(64));
    let udp_task = tokio::spawn(relay_udp(udp.clone(), outbound, hint, udp_ports, sem));

    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    udp_task.abort();
    Ok(())
}

async fn relay_udp(
    udp: Arc<UdpSocket>,
    outbound: Arc<dyn Outbound>,
    mut client_addr: Option<SocketAddr>,
    allowed_ports: Vec<u16>,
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
        if !allowed_ports.contains(&target.port) {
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
                Err(e) => debug!("udp dns query to {target} failed: {e}"),
            }
        });
    }
}
