use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};

use super::{Transport, TransportRead, TransportWrite};
use crate::error::{Error, Result};

const MAX_GRPC_FRAME: usize = 16 * 1024 * 1024;

/// Encodes one chunk as a Worker gRPC frame:
/// `[0][u32 BE protobuf_len][0x0a][varint chunk_len][chunk]`.
pub fn encode_grpc_frame(chunk: &[u8]) -> Bytes {
    let mut varint = Vec::with_capacity(10);
    let mut n = chunk.len() as u64;
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        varint.push(b);
        if n == 0 {
            break;
        }
    }
    let protobuf_len = 1 + varint.len() + chunk.len();
    let mut out = Vec::with_capacity(5 + protobuf_len);
    out.push(0);
    out.extend_from_slice(&(protobuf_len as u32).to_be_bytes());
    out.push(0x0a);
    out.extend_from_slice(&varint);
    out.extend_from_slice(chunk);
    Bytes::from(out)
}

pub struct GrpcReader<R> {
    inner: R,
    buf: BytesMut,
    pending: std::collections::VecDeque<Bytes>,
}

impl<R: TransportRead> GrpcReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::new(),
            pending: std::collections::VecDeque::new(),
        }
    }

    fn drain_frames(&mut self) -> Result<()> {
        loop {
            if self.buf.len() < 5 {
                break;
            }
            let grpc_len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]])
                as usize;
            if grpc_len > MAX_GRPC_FRAME {
                return Err(Error::Protocol("grpc frame too large".into()));
            }
            let frame_size = 5 + grpc_len;
            if self.buf.len() < frame_size {
                break;
            }
            self.buf.advance(5);
            let mut payload = self.buf.split_to(grpc_len);
            if payload.len() >= 2 && payload[0] == 0x0a {
                let mut shift = 0usize;
                let mut offset = 1usize;
                let mut valid = false;
                while offset < payload.len() {
                    let current = payload[offset];
                    offset += 1;
                    if current & 0x80 == 0 {
                        valid = true;
                        break;
                    }
                    shift += 7;
                    if shift > 35 {
                        break;
                    }
                }
                if valid {
                    payload.advance(offset);
                }
            }
            if !payload.is_empty() {
                self.pending.push_back(payload.freeze());
            }
        }
        Ok(())
    }
}

#[async_trait]
impl<R: TransportRead> TransportRead for GrpcReader<R> {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            self.drain_frames()?;
            if let Some(payload) = self.pending.pop_front() {
                return Ok(Some(payload));
            }
            match self.inner.recv().await? {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => {
                    self.drain_frames()?;
                    if let Some(payload) = self.pending.pop_front() {
                        return Ok(Some(payload));
                    }
                    return Ok(None);
                }
            }
        }
    }
}

pub struct GrpcWriter<W> {
    inner: W,
}

impl<W: TransportWrite> GrpcWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl<W: TransportWrite> TransportWrite for GrpcWriter<W> {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut out = Vec::with_capacity(data.len() + 32);
        for chunk in data.chunks(32 * 1024) {
            out.extend_from_slice(&encode_grpc_frame(chunk));
        }
        self.inner.send(Bytes::from(out)).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

pub struct GrpcTransport {
    read: GrpcReader<Box<dyn TransportRead>>,
    write: GrpcWriter<Box<dyn TransportWrite>>,
}

impl GrpcTransport {
    pub fn new(inner: Box<dyn super::Transport>) -> Self {
        let (reader, writer) = inner.split();
        Self {
            read: GrpcReader::new(reader),
            write: GrpcWriter::new(writer),
        }
    }
}

impl Transport for GrpcTransport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        (Box::new(self.read), Box::new(self.write))
    }
}
