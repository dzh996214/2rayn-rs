use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use v2rayn_core::outbound::Outbound;

use super::{start_tun_stack, TunDevice, TunStack};

const TUN_NAME: &str = "v2tun0";
const TUN_ADDRESS: &str = "198.18.0.1";
const TUN_DNS: &str = "198.18.0.2";
const TUN_MTU: usize = 1500;

const TUNSETIFF: u64 = 0x4004_54ca;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// Linux TUN device (`/dev/net/tun`, IFF_TUN | IFF_NO_PI).
pub struct LinuxTun {
    file: File,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    pub name: String,
}

impl LinuxTun {
    pub fn open(name: &str) -> std::io::Result<Arc<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let mut ifreq = [0u8; 40];
        let bytes = name.as_bytes();
        let len = bytes.len().min(15);
        ifreq[..len].copy_from_slice(&bytes[..len]);
        let flags: i16 = IFF_TUN | IFF_NO_PI;
        ifreq[16..18].copy_from_slice(&flags.to_ne_bytes());
        let rc = unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, ifreq.as_mut_ptr()) };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut read_file = file.try_clone()?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            loop {
                match read_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        Ok(Arc::new(Self {
            file,
            rx: AsyncMutex::new(rx),
            name: name.to_string(),
        }))
    }
}

#[async_trait]
impl TunDevice for LinuxTun {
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
                "tun closed",
            )),
        }
    }

    async fn write_packet(&self, data: &[u8]) -> std::io::Result<()> {
        let mut file = &self.file;
        file.write_all(data)
    }
}


fn run_ip(args: &[&str]) -> Result<String, String> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("执行 ip 失败: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "ip {} 失败: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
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

/// Original IPv4 default route: `(tokens after "default", gateway, device)`.
fn parse_default_route() -> Option<(Vec<String>, Option<String>, String)> {
    let out = run_ip(&["-4", "route", "show", "default"]).ok()?;
    let line = out.lines().next()?.trim().to_string();
    let tokens: Vec<String> = line.split_whitespace().map(|s| s.to_string()).collect();
    if tokens.first().map(|s| s.as_str()) != Some("default") {
        return None;
    }
    let rest = tokens[1..].to_vec();
    let mut gateway = None;
    let mut dev = None;
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "via" && i + 1 < rest.len() {
            gateway = Some(rest[i + 1].clone());
            i += 2;
            continue;
        }
        if rest[i] == "dev" && i + 1 < rest.len() {
            dev = Some(rest[i + 1].clone());
            i += 2;
            continue;
        }
        i += 1;
    }
    Some((rest, gateway, dev?))
}

#[derive(Default)]
struct RouteCleanup {
    original_default: Option<Vec<String>>,
    exclude: Vec<(IpAddr, Option<String>, String)>,
    dns_backup: Option<String>,
}

impl RouteCleanup {
    fn run(&self) {
        let _ = run_ip(&["route", "del", "default", "dev", TUN_NAME]);
        if let Some(tokens) = &self.original_default {
            let mut args: Vec<&str> = vec!["route", "add", "default"];
            args.extend(tokens.iter().map(|s| s.as_str()));
            if let Err(e) = run_ip(&args) {
                tracing::warn!("恢复默认路由失败: {e}");
            }
        }
        for (ip, gw, dev) in &self.exclude {
            let host = format!("{ip}/32");
            let mut args: Vec<&str> = vec!["route", "del", &host];
            if let Some(gw) = gw {
                args.push("via");
                args.push(gw);
            }
            args.push("dev");
            args.push(dev);
            let _ = run_ip(&args);
        }
        if let Some(content) = &self.dns_backup {
            if let Err(e) = std::fs::write("/etc/resolv.conf", content) {
                tracing::warn!("恢复 /etc/resolv.conf 失败: {e}");
            }
        }
        let _ = run_ip(&["link", "del", TUN_NAME]);
    }
}

/// Starts Linux TUN mode: creates `v2tun0` (198.18.0.1/30, MTU 1500), points `/etc/resolv.conf`
/// at 198.18.0.2 when it is a regular file, adds /32 routes through the original gateway for the
/// node server / chain proxy so their traffic does not loop into the tunnel, then replaces the
/// default route with `v2tun0`. Requires root (CAP_NET_ADMIN) and the `ip` command. All changes
/// are reverted on stop (TunStack::stop / drop).
pub async fn start_linux_tun(
    outbound: Arc<dyn Outbound>,
    exclude_hosts: Vec<String>,
) -> Result<TunStack, String> {
    let _ = run_ip(&["link", "del", TUN_NAME]);
    let device = LinuxTun::open(TUN_NAME).map_err(|e| {
        format!("创建 TUN 设备 {TUN_NAME} 失败（Linux TUN 模式需要 root 权限或 CAP_NET_ADMIN）: {e}")
    })?;
    let (orig_tokens, gateway, dev) = parse_default_route()
        .ok_or_else(|| "未找到 IPv4 默认路由，无法启用 Linux TUN 模式".to_string())?;
    let mut exclude_ips: Vec<IpAddr> = Vec::new();
    for host in &exclude_hosts {
        for ip in resolve_host_ips(host, 443).await {
            if ip.is_ipv4() && !exclude_ips.contains(&ip) {
                exclude_ips.push(ip);
            }
        }
    }
    tracing::info!(
        "Linux TUN 排除地址: {:?}，原默认路由: default {}（网关 {:?}，网卡 {dev}）",
        exclude_ips,
        orig_tokens.join(" "),
        gateway
    );
    let mut cleanup = RouteCleanup {
        original_default: Some(orig_tokens),
        exclude: Vec::new(),
        dns_backup: None,
    };
    let setup = (|| -> Result<(), String> {
        run_ip(&["addr", "add", &format!("{TUN_ADDRESS}/30"), "dev", TUN_NAME])?;
        run_ip(&["link", "set", "dev", TUN_NAME, "mtu", &TUN_MTU.to_string(), "up"])?;
        for ip in &exclude_ips {
            let host = format!("{ip}/32");
            let mut args: Vec<&str> = vec!["route", "add", &host];
            if let Some(gw) = &gateway {
                args.push("via");
                args.push(gw);
            }
            args.push("dev");
            args.push(&dev);
            match run_ip(&args) {
                Ok(_) => cleanup.exclude.push((*ip, gateway.clone(), dev.clone())),
                Err(e) => tracing::warn!("添加排除路由 {ip} 失败: {e}"),
            }
        }
        match std::fs::symlink_metadata("/etc/resolv.conf") {
            Ok(meta) if meta.file_type().is_file() => {
                if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
                    if std::fs::write("/etc/resolv.conf", format!("nameserver {TUN_DNS}\n")).is_ok() {
                        cleanup.dns_backup = Some(content);
                    }
                }
            }
            _ => tracing::warn!(
                "未自动修改 /etc/resolv.conf（非普通文件或不可读），DNS 请手动指向 {TUN_DNS}"
            ),
        }
        run_ip(&["route", "replace", "default", "dev", TUN_NAME])?;
        Ok(())
    })();
    if let Err(e) = setup {
        cleanup.run();
        return Err(e);
    }
    let cleanup = Arc::new(cleanup);
    let for_stop = cleanup.clone();
    let on_stop: Box<dyn FnOnce() + Send> = Box::new(move || for_stop.run());
    match start_tun_stack(device, outbound, TUN_MTU, Some(on_stop)).await {
        Ok(stack) => Ok(stack),
        Err(e) => {
            cleanup.run();
            Err(e)
        }
    }
}
