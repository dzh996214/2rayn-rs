use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use super::TunDevice;

const TUNSETIFF: u64 = 0x4004_54ca;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// Linux TUN device (used for local end-to-end verification of the TUN stack; the shipping
/// targets for TUN mode are Windows / Android / iOS).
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
