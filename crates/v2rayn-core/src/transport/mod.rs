mod grpc;
mod h2;
mod hpke;
pub mod ss;
mod stream;
mod tls;
pub mod ws;
pub mod xhttp;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::Result;

pub use grpc::{encode_grpc_frame, GrpcReader, GrpcTransport, GrpcWriter};
pub use h2::{h2_handshake, h2_open_post, h2_unary_request, H2RequestOptions, H2Transport};
pub use ss::{
    derive_master_key, derive_session_subkey, evp_bytes_to_key_md5, SsMethod, SsReader, SsTransport,
    SsWriter, SS_MAX_CHUNK, SS_NONCE_LEN, SS_TAG_LEN,
};
pub use stream::{connect_tcp, StreamTransport};
pub use tls::{
    build_client_tls_config, build_client_tls_config_options, build_client_tls_config_with_ech,
    connect_tls, ensure_crypto_provider, tls_over_transport, transport_into_stream,
};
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

#[async_trait]
impl TransportRead for Box<dyn TransportRead> {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        (**self).recv().await
    }
}

#[async_trait]
impl TransportWrite for Box<dyn TransportWrite> {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        (**self).send(data).await
    }

    async fn close(&mut self) -> Result<()> {
        (**self).close().await
    }
}

pub trait Transport: Send {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>);
}

pub type BoxedTransport = Box<dyn Transport>;
