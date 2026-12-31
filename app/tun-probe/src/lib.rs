use std::sync::Arc;

use async_trait::async_trait;
use v2rayn_core::outbound::Outbound;

#[async_trait]
pub trait TunDevice: Send + Sync {
    async fn read_packet(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    async fn write_packet(&self, data: &[u8]) -> std::io::Result<()>;
}

pub struct TunStack;

pub async fn start_tun_stack(
    _device: Arc<dyn TunDevice>,
    _outbound: Arc<dyn Outbound>,
    _mtu: usize,
    _on_stop: Option<Box<dyn FnOnce() + Send>>,
) -> Result<TunStack, String> {
    Ok(TunStack)
}

#[cfg(target_os = "windows")]
#[path = "../../src-tauri/src/tun/win.rs"]
pub mod win;
