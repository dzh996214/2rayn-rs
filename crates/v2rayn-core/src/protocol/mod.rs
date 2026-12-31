pub mod shadowsocks;
pub mod trojan;
pub mod vless;

use bytes::{Bytes, BytesMut};

use crate::addr::TargetAddr;
use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Tcp,
    Udp,
}

/// A proxy protocol that carries a target request plus payload over a stream transport.
pub trait ProxyProtocol: Send + Sync {
    fn name(&self) -> &'static str;

    /// Builds the request header and appends the initial payload.
    fn encode_request(
        &self,
        target: &TargetAddr,
        command: Command,
        payload: &[u8],
    ) -> Result<Bytes>;

    /// Number of bytes the server prepends to the first response payload.
    fn response_header_len(&self) -> usize;

    /// Validates the response header returned by the server.
    fn validate_response_header(&self, header: &[u8]) -> Result<()>;

    /// Minimum number of request bytes required to validate WebSocket early data.
    fn early_data_min_len(&self) -> usize;

    /// Encodes a UDP datagram into the protocol's stream framing.
    fn encode_udp(&self, target: &TargetAddr, payload: &[u8]) -> Result<Bytes>;

    /// Decodes complete UDP datagrams from `data`, leaving any incomplete trailing frame.
    fn decode_udp(
        &self,
        default_target: &TargetAddr,
        data: &mut BytesMut,
    ) -> Result<Vec<(TargetAddr, Bytes)>>;
}
