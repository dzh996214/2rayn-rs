use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, oneshot};

use super::{TransportRead, TransportWrite};
use crate::error::{Error, Result};
use crate::protocol::trojan::sha224_hex;
use crate::protocol::vless::Uuid;

pub const EARLY_DATA_MAX_BYTES: usize = 8 * 1024;
pub const EARLY_DATA_MAX_HEADER_LEN: usize = (EARLY_DATA_MAX_BYTES * 4).div_ceil(3) + 4;

const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const SEND_CHUNK: usize = 32 * 1024;

pub(crate) const OP_CONT: u8 = 0x0;
pub(crate) const OP_TEXT: u8 = 0x1;
pub(crate) const OP_BINARY: u8 = 0x2;
pub(crate) const OP_CLOSE: u8 = 0x8;
pub(crate) const OP_PING: u8 = 0x9;
pub(crate) const OP_PONG: u8 = 0xa;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Bytes,
}

async fn ensure_len<R: AsyncRead + Unpin>(read: &mut R, buf: &mut BytesMut, need: usize) -> Result<()> {
    while buf.len() < need {
        let n = read.read_buf(buf).await?;
        if n == 0 {
            return Err(Error::Closed);
        }
    }
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    read: &mut R,
    buf: &mut BytesMut,
) -> Result<Option<WsFrame>> {
    while buf.len() < 2 {
        let n = read.read_buf(buf).await?;
        if n == 0 {
            return Ok(None);
        }
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0f;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7f) as usize;
    let mut header_len = 2usize;
    let payload_len: usize = match len7 {
        126 => {
            header_len += 2;
            ensure_len(read, buf, header_len).await?;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        }
        127 => {
            header_len += 8;
            ensure_len(read, buf, header_len).await?;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&buf[2..10]);
            let len = u64::from_be_bytes(raw);
            if len > MAX_FRAME_LEN as u64 {
                return Err(Error::WebSocket("frame too large".into()));
            }
            len as usize
        }
        n => n,
    };
    if payload_len > MAX_FRAME_LEN {
        return Err(Error::WebSocket("frame too large".into()));
    }
    let mask_key = if masked {
        ensure_len(read, buf, header_len + 4).await?;
        let key = [buf[header_len], buf[header_len + 1], buf[header_len + 2], buf[header_len + 3]];
        header_len += 4;
        Some(key)
    } else {
        None
    };
    ensure_len(read, buf, header_len + payload_len).await?;
    buf.advance(header_len);
    let mut payload = buf.split_to(payload_len);
    if let Some(key) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    Ok(Some(WsFrame { fin, opcode, payload: payload.freeze() }))
}

pub(crate) fn encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= 0xffff {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(payload);
        for (i, b) in out[start..].iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

pub(crate) fn ws_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

pub(crate) fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn encode_early_data_header(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Port of the Worker's `是有效WS早期数据`.
pub fn valid_early_data(bytes: &[u8], uuid: &str, trojan_password: &str) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() >= 18 {
        if let Ok(parsed) = Uuid::parse(uuid) {
            if &bytes[1..17] == parsed.as_bytes() {
                return true;
            }
        }
    }
    if bytes.len() < 58 || bytes[56] != 0x0d || bytes[57] != 0x0a {
        return false;
    }
    let expected = sha224_hex(trojan_password);
    bytes[..56] == *expected.as_bytes()
}

/// Port of the Worker's `解码WS早期数据`.
/// Returns Ok(None) when the header is not valid early data (same as JS `null`).
pub fn decode_early_data(
    header: &str,
    uuid: &str,
    trojan_password: &str,
) -> std::result::Result<Option<Vec<u8>>, String> {
    if header.is_empty() {
        return Ok(None);
    }
    if header.len() > EARLY_DATA_MAX_HEADER_LEN {
        return Err("early data is too large".into());
    }
    let mut normalized: String = header
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let rem = normalized.len() % 4;
    if rem != 0 {
        normalized.push_str(&"=".repeat(4 - rem));
    }
    let bytes = match base64::engine::general_purpose::STANDARD.decode(normalized.as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if bytes.len() > EARLY_DATA_MAX_BYTES {
        return Err("early data is too large".into());
    }
    if valid_early_data(&bytes, uuid, trojan_password) {
        Ok(Some(bytes))
    } else {
        Ok(None)
    }
}

enum WriteCmd {
    Data(Bytes),
    Pong(Bytes),
    Close(Option<oneshot::Sender<()>>),
}

async fn writer_task<W: AsyncWrite + Unpin>(mut write: W, mut rx: mpsc::UnboundedReceiver<WriteCmd>) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            WriteCmd::Data(data) => {
                if data.is_empty() {
                    continue;
                }
                let mut ok = true;
                for chunk in data.chunks(SEND_CHUNK) {
                    let frame = encode_frame(OP_BINARY, chunk, true);
                    if write.write_all(&frame).await.is_err() {
                        ok = false;
                        break;
                    }
                }
                if !ok || write.flush().await.is_err() {
                    break;
                }
            }
            WriteCmd::Pong(data) => {
                let frame = encode_frame(OP_PONG, &data, true);
                if write.write_all(&frame).await.is_err() {
                    break;
                }
                let _ = write.flush().await;
            }
            WriteCmd::Close(ack) => {
                let frame = encode_frame(OP_CLOSE, &1000u16.to_be_bytes(), true);
                let _ = write.write_all(&frame).await;
                let _ = write.flush().await;
                let _ = write.shutdown().await;
                if let Some(ack) = ack {
                    let _ = ack.send(());
                }
                break;
            }
        }
    }
}

pub struct WsWriter {
    tx: mpsc::UnboundedSender<WriteCmd>,
    closed: bool,
}

impl WsWriter {
    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        if self.closed {
            return Err(Error::Closed);
        }
        if data.is_empty() {
            return Ok(());
        }
        self.tx.send(WriteCmd::Data(data)).map_err(|_| Error::Closed)
    }

    pub async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(WriteCmd::Close(Some(ack_tx))).is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), ack_rx).await;
        }
        Ok(())
    }
}

#[async_trait]
impl TransportWrite for WsWriter {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        WsWriter::send(self, data).await
    }

    async fn close(&mut self) -> Result<()> {
        WsWriter::close(self).await
    }
}

pub struct WsReader<R> {
    read: R,
    buf: BytesMut,
    ctrl: mpsc::UnboundedSender<WriteCmd>,
    fragment: Option<BytesMut>,
    closed: bool,
}

impl<R: AsyncRead + Unpin + Send> WsReader<R> {
    async fn recv_impl(&mut self) -> Result<Option<Bytes>> {
        loop {
            let frame = match read_frame(&mut self.read, &mut self.buf).await? {
                Some(frame) => frame,
                None => return Ok(None),
            };
            match frame.opcode {
                OP_CLOSE => {
                    if !self.closed {
                        self.closed = true;
                        let _ = self.ctrl.send(WriteCmd::Close(None));
                    }
                    return Ok(None);
                }
                OP_PING => {
                    let _ = self.ctrl.send(WriteCmd::Pong(frame.payload));
                }
                OP_PONG => {}
                OP_TEXT | OP_BINARY => {
                    if frame.fin {
                        if let Some(mut frag) = self.fragment.take() {
                            frag.extend_from_slice(&frame.payload);
                            return Ok(Some(frag.freeze()));
                        }
                        return Ok(Some(frame.payload));
                    }
                    let mut frag = self.fragment.take().unwrap_or_default();
                    frag.extend_from_slice(&frame.payload);
                    self.fragment = Some(frag);
                }
                OP_CONT => {
                    let mut frag = self.fragment.take().unwrap_or_default();
                    frag.extend_from_slice(&frame.payload);
                    if frame.fin {
                        return Ok(Some(frag.freeze()));
                    }
                    self.fragment = Some(frag);
                }
                _ => {}
            }
        }
    }
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send> TransportRead for WsReader<R> {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.recv_impl().await
    }
}

pub struct WsConnectOptions {
    pub host_header: String,
    pub path: String,
    pub early_data: Option<Vec<u8>>,
    pub user_agent: Option<String>,
}

pub struct WsConnection<S> {
    pub reader: WsReader<ReadHalf<S>>,
    pub writer: WsWriter,
}

pub async fn ws_connect<S>(stream: S, opts: &WsConnectOptions) -> Result<WsConnection<S>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut stream = stream;
    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

    let mut req = String::new();
    req.push_str(&format!("GET {} HTTP/1.1\r\n", opts.path));
    req.push_str(&format!("Host: {}\r\n", opts.host_header));
    req.push_str("Upgrade: websocket\r\n");
    req.push_str("Connection: Upgrade\r\n");
    req.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    req.push_str("Sec-WebSocket-Version: 13\r\n");
    if let Some(early) = &opts.early_data {
        if !early.is_empty() {
            req.push_str(&format!(
                "Sec-WebSocket-Protocol: {}\r\n",
                encode_early_data_header(early)
            ));
        }
    }
    let ua = opts.user_agent.as_deref().unwrap_or(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    );
    req.push_str(&format!("User-Agent: {ua}\r\n\r\n"));
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = BytesMut::with_capacity(2048);
    let head_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(Error::WebSocket("handshake response too large".into()));
        }
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(Error::WebSocket("connection closed during handshake".into()));
        }
    };
    let head = buf.split_to(head_end);
    let head_str = std::str::from_utf8(&head)
        .map_err(|_| Error::WebSocket("non-utf8 handshake response".into()))?;
    let mut lines = head_str.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !(status.starts_with("HTTP/1.1 101") || status.starts_with("HTTP/1.0 101")) {
        return Err(Error::WebSocket(format!("unexpected handshake status: {status}")));
    }
    let mut accept = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(value.trim().to_string());
            }
        }
    }
    let expected = ws_accept(&key);
    if let Some(accept) = accept {
        if accept != expected {
            return Err(Error::WebSocket("invalid Sec-WebSocket-Accept".into()));
        }
    }

    let (read_half, write_half) = tokio::io::split(stream);
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(writer_task(write_half, rx));
    let writer = WsWriter { tx: tx.clone(), closed: false };
    let reader = WsReader { read: read_half, buf, ctrl: tx, fragment: None, closed: false };
    Ok(WsConnection { reader, writer })
}

impl<R: AsyncRead + Unpin + Send + 'static> WsReader<R> {
    pub fn into_boxed(self) -> Box<dyn TransportRead> {
        Box::new(self)
    }
}
