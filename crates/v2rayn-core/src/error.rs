use std::net::AddrParseError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("websocket: {0}")]
    WebSocket(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("socks5: {0}")]
    Socks5(String),
    #[error("config: {0}")]
    Config(String),
    #[error("address: {0}")]
    Address(String),
    #[error("timeout")]
    Timeout,
    #[error("dns: {0}")]
    Dns(String),
    #[error("ruleset: {0}")]
    Ruleset(String),
    #[error("connection closed")]
    Closed,
}

impl From<AddrParseError> for Error {
    fn from(e: AddrParseError) -> Self {
        Error::Address(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
