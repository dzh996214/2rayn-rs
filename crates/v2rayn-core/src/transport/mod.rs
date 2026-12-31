mod stream;
mod tls;
pub mod ws;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::Result;

pub use stream::{connect_tcp, StreamTransport};
pub use tls::{build_client_tls_config, connect_tls, ensure_crypto_provider};
pub use ws::{
    decode_early_data, encode_early_data_header, valid_early_data, ws_connect, WsConnectOptions,
    WsConnection, WsReader, WsWriter, EARLY_DATA_MAX_BYTES, EARLY_DATA_MAX_HEADER_LEN,
};

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

#[async_trait]
pub trait TransportRead: Send + Unpin {
    async fn recv(&mut self) -> Result<Option<Bytes>>;
}

#[async_trait]
pub trait TransportWrite: Send + Unpin {
    async fn send(&mut self, data: Bytes) -> Result<()>;
    async fn close(&mut self) -> Result<()>;
}

pub trait Transport: Send {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>);
}

pub type BoxedTransport = Box<dyn Transport>;
