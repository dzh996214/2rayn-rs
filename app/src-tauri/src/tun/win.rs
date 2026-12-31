use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;
use v2rayn_core::outbound::Outbound;

use super::{start_tun_stack, TunDevice, TunStack};

pub const ADAPTER_NAME: &str = "v2rayN Rust";
const TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const TUN_DNS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TUN_MTU: usize = 1500;

pub struct WinTunDevice {
    session: Arc<wintun::Session>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

#[async_trait]
impl TunDevice for WinTunDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "wintun session closed",
            )),
        }
    }

    async fn write_packet(&self, data: &[u8]) -> std::io::Result<()> {
        if data.is_empty() || data.len() > u16::MAX as usize {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid packet size",
            ));
        }
        let mut packet = self
            .session
            .allocate_send_packet(data.len() as u16)
            .map_err(|e| std::io::Error::other(format!("wintun allocate: {e}")))?;
        packet.bytes_mut().copy_from_slice(data);
        self.session.send_packet(packet);
        Ok(())
    }
}

fn find_wintun_dll(dll_dir: Option<&Path>) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(env_path) = std::env::var("V2RAYN_WINTUN_DLL") {
        if !env_path.trim().is_empty() {
            candidates.push(PathBuf::from(env_path));
        }
    }
    if let Some(dir) = dll_dir {
        candidates.push(dir.join("wintun.dll"));
        candidates.push(dir.join("resources").join("wintun.dll"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
            candidates.push(dir.join("resources").join("wintun.dll"));
        }
    }
    candidates.push(PathBuf::from("wintun.dll"));
    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }
    Err(format!(
        "未找到 wintun.dll（已查找：{}）。TUN 模式需要 wintun.dll 与程序同目录，或设置环境变量 V2RAYN_WINTUN_DLL",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("、")
    ))
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 {program} 失败: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "{program} {} 失败: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn set_adapter_enabled(enabled: bool) -> Result<(), String> {
    run_cmd(
        "netsh",
        &[
            "interface",
            "set",
            "interface",
            &format!("name={ADAPTER_NAME}"),
            &format!("admin={}", if enabled { "enable" } else { "disable" }),
        ],
    )
    .map(|_| ())
}

async fn resolve_host_ips(host: &str, port: u16) -> Vec<IpAddr> {
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return vec![ip];
    }
    let host = host.to_string();
    let resolved = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await;
    match resolved {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
        _ => Vec::new(),
    }
}

/// Starts Windows TUN mode: creates (or reuses) a Wintun adapter, assigns 198.18.0.1/24 + DNS
/// 198.18.0.2, routes 0.0.0.0/0 into it with metric 1, and adds host routes through the original
/// gateway for the node server / chain proxy so their traffic does not loop into the tunnel.
/// Requires Administrator rights and wintun.dll.
pub async fn start_win_tun(
    outbound: Arc<dyn Outbound>,
    exclude_hosts: Vec<String>,
    dll_dir: Option<PathBuf>,
) -> Result<TunStack, String> {
    let dll_path = find_wintun_dll(dll_dir.as_deref())?;
    tracing::info!("加载 Wintun 驱动: {}", dll_path.display());
    let wintun = unsafe { wintun::load_from_path(&dll_path) }
        .map_err(|e| format!("加载 wintun.dll 失败: {e}"))?;

    let mut exclude_ips: Vec<IpAddr> = Vec::new();
    for host in &exclude_hosts {
        for ip in resolve_host_ips(host, 443).await {
            if !exclude_ips.contains(&ip) {
                exclude_ips.push(ip);
            }
        }
    }
    let gateways: Vec<Ipv4Addr> = wintun::get_active_network_interface_gateways()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .collect();
    let default_gateway = gateways.first().copied();
    tracing::info!(
        "TUN 排除地址: {:?}，原默认网关: {:?}",
        exclude_ips,
        default_gateway
    );

    let adapter = match wintun::Adapter::open(&wintun, ADAPTER_NAME) {
        Ok(adapter) => {
            let _ = set_adapter_enabled(true);
            adapter
        }
        Err(_) => wintun::Adapter::create(&wintun, ADAPTER_NAME, "v2rayN Rust", None)
            .map_err(|e| format!("创建 Wintun 适配器失败（TUN 模式需要以管理员身份运行）: {e}"))?,
    };
    adapter
        .set_mtu(TUN_MTU)
        .map_err(|e| format!("设置 TUN MTU 失败: {e}"))?;
    adapter
        .set_network_addresses_tuple(TUN_ADDRESS.into(), TUN_NETMASK.into(), None)
        .map_err(|e| format!("设置 TUN 地址失败: {e}"))?;
    adapter
        .set_dns_servers(&[IpAddr::V4(TUN_DNS)])
        .map_err(|e| format!("设置 TUN DNS 失败: {e}"))?;
    let if_index = adapter
        .get_adapter_index()
        .map_err(|e| format!("获取 TUN 接口索引失败: {e}"))?;

    let mut cleanup_routes: Vec<(String, String, String)> = Vec::new();
    if let Some(gw) = default_gateway {
        for ip in &exclude_ips {
            match run_cmd(
                "route",
                &[
                    "add",
                    &ip.to_string(),
                    "mask",
                    "255.255.255.255",
                    &gw.to_string(),
                    "metric",
                    "1",
                ],
            ) {
                Ok(_) => cleanup_routes.push((
                    ip.to_string(),
                    "255.255.255.255".to_string(),
                    gw.to_string(),
                )),
                Err(e) => tracing::warn!("添加排除路由 {ip} 失败: {e}"),
            }
        }
    } else {
        tracing::warn!("未找到默认网关，无法为节点服务器添加直连排除路由，TUN 模式可能形成回环");
    }
    run_cmd(
        "route",
        &[
            "add",
            "0.0.0.0",
            "mask",
            "0.0.0.0",
            &TUN_ADDRESS.to_string(),
            "metric",
            "1",
            "if",
            &if_index.to_string(),
        ],
    )
    .map_err(|e| format!("添加 TUN 默认路由失败: {e}"))?;
    cleanup_routes.push((
        "0.0.0.0".to_string(),
        "0.0.0.0".to_string(),
        TUN_ADDRESS.to_string(),
    ));

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| format!("启动 Wintun 会话失败: {e}"))?,
    );
    let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
    let reader_session = session.clone();
    std::thread::spawn(move || loop {
        match reader_session.receive_blocking() {
            Ok(packet) => {
                let data = packet.bytes().to_vec();
                if tx.blocking_send(data).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    });
    let device = Arc::new(WinTunDevice {
        session: session.clone(),
        rx: tokio::sync::Mutex::new(rx),
    });

    let cleanup_session = session.clone();
    let cleanup = Box::new(move || {
        let _ = cleanup_session.shutdown();
        for (dest, mask, gw) in &cleanup_routes {
            let _ = run_cmd("route", &["delete", dest, "mask", mask, gw]);
        }
        let _ = set_adapter_enabled(false);
        tracing::info!("TUN 已停止，已清理路由并禁用 Wintun 适配器");
    });

    tracing::info!(
        "Windows TUN 已启动: 适配器「{ADAPTER_NAME}」{TUN_ADDRESS}/24 DNS {TUN_DNS}，默认路由 metric 1，排除 {} 个节点地址",
        exclude_ips.len()
    );
    start_tun_stack(device, outbound, TUN_MTU, Some(cleanup)).await
}
