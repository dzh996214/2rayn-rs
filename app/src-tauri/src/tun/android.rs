#![cfg(target_os = "android")]

use std::ffi::{c_int, c_ulong, c_void};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use v2rayn_core::outbound::Outbound;

use super::{start_tun_stack, TunDevice, TunStack};

const TUN_MTU: usize = 1500;
const FD_TIMEOUT: Duration = Duration::from_secs(120);

static PLUGIN: OnceLock<tauri::plugin::PluginHandle<tauri::Wry>> = OnceLock::new();
static FD_WAITER: Mutex<Option<oneshot::Sender<i32>>> = Mutex::new(None);

extern "C" {
    fn close(fd: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

pub fn set_plugin_handle(handle: tauri::plugin::PluginHandle<tauri::Wry>) {
    let _ = PLUGIN.set(handle);
}

/// JNI entry point called from Kotlin `VpnBridge.nativeStartTun(fd)` once the VpnService has
/// established the tunnel (negative fd = error code). Returns true when the fd was accepted.
#[no_mangle]
pub extern "system" fn Java_com_v2rayn_rs_VpnBridge_nativeStartTun(
    _env: *mut c_void,
    _class: *mut c_void,
    fd: c_int,
) -> u8 {
    let waiter = FD_WAITER.lock().unwrap_or_else(|e| e.into_inner()).take();
    let accepted = match waiter {
        Some(tx) => tx.send(fd).is_ok(),
        None => false,
    };
    if accepted {
        1
    } else {
        if fd >= 0 {
            unsafe { close(fd) };
        }
        0
    }
}

struct AndroidTunDevice {
    file: Arc<File>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

#[async_trait]
impl TunDevice for AndroidTunDevice {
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
                "android vpn tun closed",
            )),
        }
    }

    async fn write_packet(&self, data: &[u8]) -> std::io::Result<()> {
        let mut file = &*self.file;
        file.write_all(data)
    }
}

/// Starts Android TUN mode: asks the Kotlin `VpnPlugin` to request VPN consent and start
/// `V2rayVpnService`, waits for the tun fd delivered through `VpnBridge.nativeStartTun`, and
/// runs the shared user-space TCP/IP stack on top of it.
pub async fn start_android_tun(outbound: Arc<dyn Outbound>) -> Result<TunStack, String> {
    let handle = PLUGIN
        .get()
        .ok_or_else(|| "Android VPN 插件未初始化".to_string())?
        .clone();
    let (tx, rx) = oneshot::channel::<i32>();
    *FD_WAITER.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    let start_handle = handle.clone();
    let started = tokio::task::spawn_blocking(move || {
        start_handle.run_mobile_plugin::<serde_json::Value>("start", serde_json::json!({}))
    })
    .await
    .map_err(|e| format!("调用 Android VPN 插件失败: {e}"))?;
    if let Err(e) = started {
        FD_WAITER.lock().unwrap_or_else(|e| e.into_inner()).take();
        return Err(format!("启动 Android VPN 服务失败: {e}"));
    }
    let fd = match tokio::time::timeout(FD_TIMEOUT, rx).await {
        Ok(Ok(fd)) => fd,
        Ok(Err(_)) => return Err("Android VPN 服务未返回 tun fd".to_string()),
        Err(_) => {
            FD_WAITER.lock().unwrap_or_else(|e| e.into_inner()).take();
            return Err("等待 Android VPN 建立隧道超时".to_string());
        }
    };
    if fd < 0 {
        return Err(match fd {
            -1 => "用户拒绝 VPN 授权".to_string(),
            -2 => "VpnService.establish() 返回空（缺少 VPN 授权或系统限制）".to_string(),
            other => format!("Android VPN 建立隧道失败（错误码 {other}）"),
        });
    }
    let file = Arc::new(unsafe { File::from_raw_fd(fd) });
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(512);
    let stop = Arc::new(AtomicBool::new(false));
    let read_file = file.clone();
    let read_stop = stop.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        loop {
            if read_stop.load(Ordering::SeqCst) {
                break;
            }
            let mut pfd = PollFd {
                fd: read_file.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            let rc = unsafe { poll(&mut pfd, 1, 200) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                tracing::debug!("Android TUN poll 失败: {err}");
                break;
            }
            if rc == 0 {
                continue;
            }
            if pfd.revents & POLLIN != 0 {
                let mut reader = &*read_file;
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if pkt_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        tracing::debug!("Android TUN 读取结束: {e}");
                        break;
                    }
                }
            } else if pfd.revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                break;
            }
        }
        tracing::debug!("Android TUN 读取线程退出");
    });
    let device = Arc::new(AndroidTunDevice {
        file,
        rx: AsyncMutex::new(pkt_rx),
    });
    let cleanup_stop = stop.clone();
    let cleanup = Box::new(move || {
        cleanup_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = PLUGIN.get() {
            let handle = handle.clone();
            let _ = handle.run_mobile_plugin::<serde_json::Value>("stop", serde_json::json!({}));
        }
        tracing::info!("Android VPN 已停止");
    });
    tracing::info!("Android TUN 已启动（VpnService fd={fd}）");
    start_tun_stack(device, outbound, TUN_MTU, Some(cleanup)).await
}
