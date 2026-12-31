use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Mutex as AsyncMutex};
use v2rayn_core::outbound::Outbound;
use v2rayn_core::TargetAddr;

#[cfg(target_os = "android")]
pub mod android;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod win;

/// One TUN device abstraction: reads/writes raw IP packets.
#[async_trait]
pub trait TunDevice: Send + Sync {
    async fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    async fn write_packet(&self, data: &[u8]) -> std::io::Result<()>;
}

/// Handle to a running TUN stack; stopping it signals the packet pumps to exit, aborts the
/// remaining tasks and runs the platform cleanup (route / DNS / adapter teardown).
pub struct TunStack {
    stop_tx: watch::Sender<bool>,
    on_stop: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for TunStack {
    fn drop(&mut self) {
        self.stop();
    }
}

impl TunStack {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
        if let Some(hook) = self.on_stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            hook();
        }
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in tasks {
            task.abort();
        }
    }
}

async fn relay_tcp(
    stream: netstack_smoltcp::TcpStream,
    target: SocketAddr,
    outbound: Arc<dyn Outbound>,
) -> Result<(), String> {
    let addr = TargetAddr::from_host_port(&target.ip().to_string(), target.port());
    let transport = outbound
        .connect_tcp(&addr)
        .await
        .map_err(|e| format!("建立隧道失败: {e}"))?;
    let (mut reader, mut writer) = transport.split();
    let (mut tcp_r, mut tcp_w) = tokio::io::split(stream);
    let up = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writer.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.close().await;
    };
    let down = async {
        loop {
            match reader.recv().await {
                Ok(Some(chunk)) => {
                    if tcp_w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = tcp_w.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

/// Starts the user-space TCP/IP stack on top of `device`: every TCP connection arriving on the
/// TUN device is relayed through `outbound` to its original destination, and every UDP DNS (port
/// 53) query is answered through `outbound.dns_query`. Other UDP traffic is dropped.
pub async fn start_tun_stack(
    device: Arc<dyn TunDevice>,
    outbound: Arc<dyn Outbound>,
    mtu: usize,
    on_stop: Option<Box<dyn FnOnce() + Send>>,
) -> Result<TunStack, String> {
    let (stack, runner, udp_socket, tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .stack_buffer_size(1024)
        .tcp_buffer_size(1024)
        .udp_buffer_size(512)
        .mtu(mtu)
        .build()
        .map_err(|e| format!("初始化用户态 TCP/IP 栈失败: {e}"))?;
    let (mut stack_sink, mut stack_stream) = stack.split();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    if let Some(runner) = runner {
        tasks.push(tokio::spawn(async move {
            if let Err(e) = runner.await {
                tracing::debug!("TUN 协议栈 runner 结束: {e}");
            }
        }));
    }

    // TUN -> stack
    {
        let device = device.clone();
        let mut stop = stop_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    res = device.read_packet(&mut buf) => match res {
                        Ok(0) => continue,
                        Ok(n) => {
                            if let Err(e) = stack_sink.send(buf[..n].to_vec()).await {
                                tracing::debug!("TUN 写入协议栈失败: {e}");
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::debug!("TUN 读取数据包结束: {e}");
                            break;
                        }
                    }
                }
            }
        }));
    }

    // stack -> TUN
    {
        let device = device.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(pkt) = stack_stream.next().await {
                match pkt {
                    Ok(pkt) => {
                        if let Err(e) = device.write_packet(&pkt).await {
                            tracing::debug!("TUN 写入设备失败: {e}");
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::debug!("TUN 从协议栈读取失败: {e}");
                        break;
                    }
                }
            }
        }));
    }

    // TCP connections -> outbound
    if let Some(mut tcp_listener) = tcp_listener {
        let outbound = outbound.clone();
        let mut stop = stop_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    next = tcp_listener.next() => match next {
                        Some((stream, _local, remote)) => {
                            let outbound = outbound.clone();
                            conns.spawn(async move {
                                if let Err(e) = relay_tcp(stream, remote, outbound).await {
                                    tracing::debug!("TUN TCP {remote}: {e}");
                                }
                            });
                        }
                        None => break,
                    },
                }
                while conns.try_join_next().is_some() {}
            }
            conns.abort_all();
        }));
    }

    // UDP DNS (port 53) -> outbound.dns_query
    if let Some(udp_socket) = udp_socket {
        let (mut udp_read, udp_write) = udp_socket.split();
        let udp_write = Arc::new(AsyncMutex::new(udp_write));
        let outbound = outbound.clone();
        let mut stop = stop_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut pending = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    next = udp_read.next() => match next {
                        Some((payload, src, dst)) => {
                            if dst.port() != 53 {
                                tracing::debug!("TUN UDP {src} → {dst} 已忽略（仅转发 DNS 53）");
                                continue;
                            }
                            let outbound = outbound.clone();
                            let udp_write = udp_write.clone();
                            pending.spawn(async move {
                                let target = TargetAddr::from_host_port(&dst.ip().to_string(), dst.port());
                                match outbound.dns_query(&target, &payload).await {
                                    Ok(resp) => {
                                        let mut writer = udp_write.lock().await;
                                        if let Err(e) = writer.send((resp.to_vec(), dst, src)).await {
                                            tracing::debug!("TUN DNS 回写 {src} 失败: {e}");
                                        }
                                    }
                                    Err(e) => tracing::debug!("TUN DNS 查询 {dst} 失败: {e}"),
                                }
                            });
                        }
                        None => break,
                    },
                }
                while pending.try_join_next().is_some() {}
            }
            pending.abort_all();
        }));
    }

    Ok(TunStack {
        stop_tx,
        on_stop: std::sync::Mutex::new(on_stop),
        tasks: std::sync::Mutex::new(tasks),
    })
}

/// Starts TUN mode for the current platform: Windows (Wintun) and Android (VpnService). iOS
/// NetworkExtension needs a signed app extension and is not wired into the unsigned pipeline.
pub async fn start_platform_tun(
    outbound: Arc<dyn Outbound>,
    exclude_hosts: Vec<String>,
    dll_dir: Option<std::path::PathBuf>,
) -> Result<TunStack, String> {
    #[cfg(target_os = "windows")]
    {
        win::start_win_tun(outbound, exclude_hosts, dll_dir).await
    }
    #[cfg(target_os = "android")]
    {
        let _ = (exclude_hosts, dll_dir);
        android::start_android_tun(outbound).await
    }
    #[cfg(target_os = "linux")]
    {
        let _ = dll_dir;
        linux::start_linux_tun(outbound, exclude_hosts).await
    }
    #[cfg(not(any(target_os = "windows", target_os = "android", target_os = "linux")))]
    {
        let _ = (outbound, exclude_hosts, dll_dir);
        Err(
            "当前平台 TUN 模式尚未接入（Windows 使用 Wintun、Android 使用 VpnService、Linux 使用 /dev/net/tun 已支持；iOS 需 NetworkExtension 签名扩展）"
                .to_string(),
        )
    }
}
