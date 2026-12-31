use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;

use super::{Transport, TransportRead, TransportWrite};
use crate::error::{Error, Result};

pub struct H2Transport {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    conn: Option<JoinHandle<()>>,
}

pub async fn h2_handshake<S>(stream: S) -> Result<(h2::client::SendRequest<Bytes>, JoinHandle<()>)>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (send, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| Error::Protocol(format!("h2 handshake failed: {e}")))?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((send, task))
}

async fn send_body(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        if send.capacity() == 0 {
            send.reserve_capacity(data.len());
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(Error::Protocol(format!("h2 capacity: {e}"))),
                None => return Err(Error::Protocol("h2 send stream closed".into())),
            }
        }
        let take = send.capacity().min(data.len());
        if take == 0 {
            return Err(Error::Protocol("h2 zero send capacity".into()));
        }
        let chunk = data.split_to(take);
        send.send_data(chunk, false)
            .map_err(|e| Error::Protocol(format!("h2 send_data: {e}")))?;
    }
    Ok(())
}

pub struct H2RequestOptions {
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub initial_body: Bytes,
}

/// Opens an HTTP/2 POST stream, sends the initial body, then waits for a 200 response.
pub async fn h2_open_post<S>(stream: S, opts: H2RequestOptions) -> Result<H2Transport>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut send_req, conn) = h2_handshake(stream).await?;
    let uri: Uri = format!("{}://{}{}", opts.scheme, opts.authority, opts.path)
        .parse()
        .map_err(|e| Error::Protocol(format!("invalid h2 uri: {e}")))?;
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    for (name, value) in &opts.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| Error::Protocol(format!("h2 request build: {e}")))?;
    let (resp_fut, mut send_stream) = send_req
        .send_request(request, false)
        .map_err(|e| Error::Protocol(format!("h2 send_request: {e}")))?;
    if !opts.initial_body.is_empty() {
        send_body(&mut send_stream, opts.initial_body).await?;
    }
    let response = resp_fut
        .await
        .map_err(|e| Error::Protocol(format!("h2 response: {e}")))?;
    let status = response.status();
    if status != StatusCode::OK {
        return Err(Error::Protocol(format!("h2 unexpected status: {status}")));
    }
    let recv = response.into_body();
    Ok(H2Transport {
        recv,
        send: send_stream,
        conn: Some(conn),
    })
}

/// Performs a unary HTTP/2 request and collects the full response body (used for DoH).
pub async fn h2_unary_request<S>(
    stream: S,
    method: Method,
    scheme: &str,
    authority: &str,
    path: &str,
    headers: Vec<(String, String)>,
    body: Bytes,
) -> Result<(StatusCode, HeaderMap, Bytes)>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut send_req, conn) = h2_handshake(stream).await?;
    let uri: Uri = format!("{scheme}://{authority}{path}")
        .parse()
        .map_err(|e| Error::Protocol(format!("invalid h2 uri: {e}")))?;
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| Error::Protocol(format!("h2 request build: {e}")))?;
    let (resp_fut, mut send_stream) = send_req
        .send_request(request, body.is_empty())
        .map_err(|e| Error::Protocol(format!("h2 send_request: {e}")))?;
    if !body.is_empty() {
        send_body(&mut send_stream, body).await?;
        send_stream
            .send_data(Bytes::new(), true)
            .map_err(|e| Error::Protocol(format!("h2 end stream: {e}")))?;
    }
    let response = resp_fut
        .await
        .map_err(|e| Error::Protocol(format!("h2 response: {e}")))?;
    let status = response.status();
    let headers = response.headers().clone();
    let mut recv = response.into_body();
    let mut out = BytesMut::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|e| Error::Protocol(format!("h2 recv: {e}")))?;
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        out.extend_from_slice(&chunk);
        if out.len() > 4 * 1024 * 1024 {
            return Err(Error::Protocol("h2 response too large".into()));
        }
    }
    conn.abort();
    Ok((status, headers, out.freeze()))
}

struct H2Reader {
    recv: h2::RecvStream,
    conn: Option<JoinHandle<()>>,
}

impl Drop for H2Reader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.abort();
        }
    }
}

#[async_trait]
impl TransportRead for H2Reader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let len = chunk.len();
                    let _ = self.recv.flow_control().release_capacity(len);
                    return Ok(Some(chunk));
                }
                Some(Err(e)) => return Err(Error::Protocol(format!("h2 recv: {e}"))),
                None => return Ok(None),
            }
        }
    }
}

struct H2Writer {
    send: h2::SendStream<Bytes>,
    closed: bool,
}

#[async_trait]
impl TransportWrite for H2Writer {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        if self.closed {
            return Err(Error::Closed);
        }
        if data.is_empty() {
            return Ok(());
        }
        send_body(&mut self.send, data).await
    }

    async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let _ = self.send.send_data(Bytes::new(), true);
        Ok(())
    }
}

impl Transport for H2Transport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        let H2Transport { recv, send, conn } = *self;
        (
            Box::new(H2Reader { recv, conn }),
            Box::new(H2Writer { send, closed: false }),
        )
    }
}
