use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use super::{AsyncStream, Transport, TransportRead, TransportWrite};
use crate::error::{Error, Result};

pub struct StreamTransport {
    read: StreamReader,
    write: StreamWriter,
}

struct StreamReader(ReadHalf<Box<dyn AsyncStream>>);
struct StreamWriter(WriteHalf<Box<dyn AsyncStream>>);

impl StreamTransport {
    pub fn new<S: AsyncStream + 'static>(stream: S) -> Self {
        let boxed: Box<dyn AsyncStream> = Box::new(stream);
        let (read, write) = tokio::io::split(boxed);
        Self { read: StreamReader(read), write: StreamWriter(write) }
    }
}

#[async_trait]
impl TransportRead for StreamReader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        let mut buf = vec![0u8; 32 * 1024];
        let n = self.0.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(Bytes::from(buf)))
    }
}

#[async_trait]
impl TransportWrite for StreamWriter {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.0.write_all(&data).await?;
        self.0.flush().await?;
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.0.shutdown().await;
        Ok(())
    }
}

impl Transport for StreamTransport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        (Box::new(self.read), Box::new(self.write))
    }
}

pub async fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| Error::Timeout)??;
    let addrs: Vec<_> = lookup.collect();
    if addrs.is_empty() {
        return Err(Error::Dns(format!("no addresses found for {host}")));
    }
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tcp connect timeout",
                ))
            }
        }
    }
    Err(Error::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::Other, "tcp connect failed")
    })))
}
