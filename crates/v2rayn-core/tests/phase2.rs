use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};

use v2rayn_core::addr::TargetAddr;
use v2rayn_core::dns::{
    build_query, fetch_ech_config_list, parse_response, DohResolver, DEFAULT_DOH_SERVERS,
    TYPE_A, TYPE_HTTPS, TYPE_TXT,
};
use v2rayn_core::error::{Error, Result};
use v2rayn_core::mock_worker::build_server_tls_config;
use v2rayn_core::outbound::{
    parse_preferred_ip_list, HttpConnectOutbound, ProxyIpOutbound, RawTrojanOutbound, Socks5Outbound,
    TrojanFallbackOutbound,
};
use v2rayn_core::protocol::shadowsocks;
use v2rayn_core::protocol::vless;
use v2rayn_core::proxy::{EchConfigLink, TransportKind};
use v2rayn_core::subscription::{
    parse_subscription, parse_subscription_lenient, SubscriptionFormat,
};
use v2rayn_core::transport::ss::{
    derive_master_key, derive_session_subkey, SsMethod, SsReader, SsWriter, SS_MAX_CHUNK,
    SS_TAG_LEN,
};
use v2rayn_core::transport::ws::{
    encode_frame, read_frame, ws_accept, OP_BINARY, OP_CLOSE, OP_CONT, OP_PING, OP_PONG, OP_TEXT,
};
use v2rayn_core::transport::xhttp::{
    build_xhttp_padding_header, generate_xhttp_padding, validate_xhttp_header, xhttp_identifiers,
};
use v2rayn_core::transport::{
    encode_grpc_frame, BoxedTransport, GrpcReader, TransportRead, TransportWrite,
};
use v2rayn_core::{Outbound, ProtocolConfig, ProxyConfig, ProxyOutbound};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct MemReader {
    chunks: Vec<Bytes>,
}

#[async_trait]
impl TransportRead for MemReader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        if self.chunks.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.chunks.remove(0)))
        }
    }
}

struct MemSink {
    sent: Arc<Mutex<Vec<u8>>>,
}

#[async_trait]
impl TransportWrite for MemSink {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        self.sent.lock().unwrap().extend_from_slice(&data);
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[tokio::test]
async fn phase2_parity_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("parity/phase2_vectors.json")).unwrap();
    let uuid = vectors["uuid"].as_str().unwrap();
    let (header_name, key) = xhttp_identifiers(uuid);
    assert_eq!(header_name, vectors["xhttp"]["headerName"].as_str().unwrap());
    assert_eq!(key, vectors["xhttp"]["key"].as_str().unwrap());

    let padding = vectors["xhttp"]["paddingVectors"].as_array().unwrap();
    assert!(padding.len() >= 20);
    for case in padding {
        let name = case["name"].as_str().unwrap();
        let header = case["headerValue"].as_str();
        let query = case["queryValue"].as_str();
        let expected = case["expectedValid"].as_bool().unwrap();
        assert_eq!(
            validate_xhttp_header(header, query, &key),
            expected,
            "xhttp padding case {name}"
        );
    }

    let ss_vectors = vectors["shadowsocks"].as_array().unwrap();
    assert_eq!(ss_vectors.len(), 2);
    for case in ss_vectors {
        let method = SsMethod::parse(case["method"].as_str().unwrap()).unwrap();
        let password = case["password"].as_str().unwrap();
        let master = derive_master_key(password, method);
        assert_eq!(
            hex::encode(&master),
            case["masterKeyHex"].as_str().unwrap(),
            "master key for {}",
            method.name()
        );
        let salt = hex::decode(case["saltHex"].as_str().unwrap()).unwrap();
        assert_eq!(salt.len(), method.salt_len());
        let subkey = derive_session_subkey(&master, &salt, method.key_len());
        assert_eq!(
            hex::encode(&subkey),
            case["subkeyHex"].as_str().unwrap(),
            "subkey for {}",
            method.name()
        );
        let frame = hex::decode(case["frameHex"].as_str().unwrap()).unwrap();
        let mut reader = SsReader::new(
            MemReader {
                chunks: vec![Bytes::from(frame)],
            },
            method,
            master,
        );
        let plaintext = reader.recv().await.unwrap().expect("ss plaintext");
        assert_eq!(
            hex::encode(&plaintext),
            case["payloadPlainHex"].as_str().unwrap(),
            "reference frame decrypt for {}",
            method.name()
        );
        assert!(reader.recv().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn ss_writer_roundtrip_and_framing() {
    for method in [SsMethod::Aes128Gcm, SsMethod::Aes256Gcm] {
        let master = derive_master_key(UUID, method);
        let data: Vec<u8> = (0..(SS_MAX_CHUNK * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut writer = SsWriter::new(
            MemSink {
                sent: sent.clone(),
            },
            method,
            master.clone(),
        );
        writer.send(Bytes::from(data.clone())).await.unwrap();
        let raw = sent.lock().unwrap().clone();
        let chunks = data.len().div_ceil(SS_MAX_CHUNK);
        let expected_len = method.salt_len() + chunks * (2 + SS_TAG_LEN + SS_TAG_LEN) + data.len();
        assert_eq!(raw.len(), expected_len, "framed size for {}", method.name());

        // Split the raw stream into awkward boundaries to exercise reassembly.
        let pieces: Vec<Bytes> = raw
            .chunks(7)
            .map(|c| Bytes::copy_from_slice(c))
            .collect();
        let mut reader = SsReader::new(
            MemReader { chunks: pieces },
            method,
            master,
        );
        let mut out = Vec::new();
        while let Some(chunk) = reader.recv().await.unwrap() {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, data, "roundtrip for {}", method.name());
    }
}

#[test]
fn xhttp_padding_generation_valid() {
    let (_, key) = xhttp_identifiers(UUID);
    for _ in 0..64 {
        let header = build_xhttp_padding_header(&key);
        assert!(header.starts_with("https://x.invalid/?"));
        assert!(validate_xhttp_header(Some(&header), None, &key));
    }
    for _ in 0..64 {
        let len = 160 + rand::random::<usize>() % 841;
        let fill = generate_xhttp_padding(len);
        assert_eq!(fill.len(), len);
        assert!(fill.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(validate_xhttp_header(Some(&fill), None, &key));
    }
    assert!(!validate_xhttp_header(Some("abc"), None, &key));
}

// ---------------- h2 mock server ----------------

struct H2Recv {
    recv: h2::RecvStream,
}

#[async_trait]
impl TransportRead for H2Recv {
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

async fn start_h2_server<F, Fut>(handler: F) -> u16
where
    F: Fn(http::Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut conn = match h2::server::handshake(stream).await {
                    Ok(conn) => conn,
                    Err(_) => return,
                };
                while let Some(result) = conn.accept().await {
                    let Ok((request, respond)) = result else {
                        break;
                    };
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        handler(request, respond).await;
                    });
                }
            });
        }
    });
    port
}

async fn h2_send_all(send: &mut h2::SendStream<Bytes>, mut data: Bytes) {
    while !data.is_empty() {
        if send.capacity() == 0 {
            send.reserve_capacity(data.len());
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                _ => return,
            }
        }
        let take = send.capacity().min(data.len());
        if take == 0 {
            return;
        }
        let chunk = data.split_to(take);
        if send.send_data(chunk, false).is_err() {
            return;
        }
    }
}

async fn read_h2_body(mut recv: h2::RecvStream) -> Bytes {
    let mut out = BytesMut::new();
    while let Some(chunk) = recv.data().await {
        let Ok(chunk) = chunk else { break };
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        out.extend_from_slice(&chunk);
    }
    out.freeze()
}

async fn handle_xhttp(request: http::Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    assert_eq!(request.method(), http::Method::POST);
    let (header_name, key) = xhttp_identifiers(UUID);
    let headers = request.headers();
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    let hv = headers
        .get(header_name.as_str())
        .and_then(|v| v.to_str().ok());
    assert!(
        validate_xhttp_header(hv, None, &key),
        "invalid xhttp padding header: {hv:?}"
    );
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/octet-stream")
        .header(
            header_name.as_str(),
            format!("https://x.invalid/?{key}={}", generate_xhttp_padding(160)),
        )
        .body(())
        .unwrap();
    let mut send = respond.send_response(response, false).unwrap();
    let mut recv = request.into_body();
    let mut acc = BytesMut::new();
    let mut parsed = false;
    loop {
        match recv.data().await {
            Some(Ok(chunk)) => {
                let len = chunk.len();
                let _ = recv.flow_control().release_capacity(len);
                if !parsed {
                    acc.extend_from_slice(&chunk);
                    if let Ok(parsed_req) = vless::parse_request(&acc, UUID) {
                        parsed = true;
                        h2_send_all(&mut send, Bytes::from(vec![parsed_req.version, 0])).await;
                        let payload = acc.split_off(parsed_req.raw_index);
                        if !payload.is_empty() {
                            h2_send_all(&mut send, payload.freeze()).await;
                        }
                    }
                } else if !chunk.is_empty() {
                    h2_send_all(&mut send, chunk).await;
                }
            }
            _ => break,
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn handle_grpc(request: http::Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), "/svc");
    assert_eq!(
        request.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut send = respond.send_response(response, false).unwrap();
    let mut grpc = GrpcReader::new(H2Recv {
        recv: request.into_body(),
    });
    let first = grpc.recv().await.unwrap().expect("first grpc frame");
    let parsed = vless::parse_request(&first, UUID).expect("parse vless first frame");
    h2_send_all(&mut send, encode_grpc_frame(&[parsed.version, 0])).await;
    if !first[parsed.raw_index..].is_empty() {
        h2_send_all(&mut send, encode_grpc_frame(&first[parsed.raw_index..])).await;
    }
    while let Ok(Some(chunk)) = grpc.recv().await {
        if !chunk.is_empty() {
            h2_send_all(&mut send, encode_grpc_frame(&chunk)).await;
        }
    }
    let _ = send.send_data(Bytes::new(), true);
}

async fn roundtrip_transport(outbound: &ProxyOutbound, target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let transport = outbound.connect_tcp(target).await.expect("connect outbound");
    let (mut reader, mut writer) = transport.split();
    writer.send(Bytes::copy_from_slice(payload)).await.unwrap();
    let mut got = Vec::new();
    while got.len() < payload.len() {
        match tokio::time::timeout(Duration::from_secs(5), reader.recv())
            .await
            .expect("recv timeout")
            .unwrap()
        {
            Some(chunk) => got.extend_from_slice(&chunk),
            None => break,
        }
    }
    let _ = writer.close().await;
    got
}

#[tokio::test]
async fn xhttp_stream_one_roundtrip() {
    let port = start_h2_server(handle_xhttp).await;
    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        port,
    );
    config.transport = TransportKind::Xhttp;
    config.tls = false;
    config.ws_path = "/xhttp".to_string();
    config.early_data = Some(0);
    config.connect_timeout = Duration::from_secs(5);
    let outbound = ProxyOutbound::new(config).unwrap();
    let target = TargetAddr::domain("echo.test", 80);
    let got = roundtrip_transport(&outbound, &target, b"hello xhttp stream one").await;
    assert_eq!(&got[..], b"hello xhttp stream one");
}

#[tokio::test]
async fn grpc_custom_framing_roundtrip() {
    let port = start_h2_server(handle_grpc).await;
    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        port,
    );
    config.transport = TransportKind::Grpc;
    config.tls = false;
    config.ws_path = "/svc".to_string();
    config.early_data = Some(0);
    config.connect_timeout = Duration::from_secs(5);
    let outbound = ProxyOutbound::new(config).unwrap();
    let target = TargetAddr::domain("echo.test", 443);
    let got = roundtrip_transport(&outbound, &target, b"hello grpc frames").await;
    assert_eq!(&got[..], b"hello grpc frames");
}

// ---------------- DoH ----------------

fn test_ech_config_list() -> Vec<u8> {
    let mut contents = Vec::new();
    contents.push(1u8);
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x11u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.push(0u8);
    let name = b"public.example.com";
    contents.push(name.len() as u8);
    contents.extend_from_slice(name);
    contents.extend_from_slice(&0u16.to_be_bytes());
    let mut ech_config = Vec::new();
    ech_config.extend_from_slice(&0xfe0du16.to_be_bytes());
    ech_config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    ech_config.extend_from_slice(&contents);
    let mut list = Vec::new();
    list.extend_from_slice(&(ech_config.len() as u16).to_be_bytes());
    list.extend_from_slice(&ech_config);
    list
}

fn dns_response(query: &[u8]) -> Vec<u8> {
    let mut p = 12usize;
    while query[p] != 0 {
        p += 1 + query[p] as usize;
    }
    p += 1;
    let qtype = u16::from_be_bytes([query[p], query[p + 1]]);
    let question_end = p + 4;
    let question = &query[12..question_end];
    let mut out = Vec::new();
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    match qtype {
        1 => {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[93, 184, 216, 34]);
        }
        28 => {
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&[
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]);
        }
        16 => {
            let txt = b"1.2.3.4,5.6.7.8";
            let mut rdata = vec![txt.len() as u8];
            rdata.extend_from_slice(txt);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        65 => {
            let ech = test_ech_config_list();
            let mut rdata = vec![0, 1, 0];
            rdata.extend_from_slice(&5u16.to_be_bytes());
            rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
            rdata.extend_from_slice(&ech);
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        _ => {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
        }
    }
    out
}

#[test]
fn dns_wire_query_and_parse() {
    assert_eq!(DEFAULT_DOH_SERVERS.len(), 3);
    assert!(DEFAULT_DOH_SERVERS[0].contains("223.5.5.5"));
    assert!(DEFAULT_DOH_SERVERS[1].contains("1.1.1.1"));
    assert!(DEFAULT_DOH_SERVERS[2].contains("alidns"));
    let query = build_query("example.com", TYPE_A, 0x1234).unwrap();
    assert_eq!(&query[0..2], &[0x12, 0x34]);
    let response = dns_response(&query);
    let answers = parse_response(&response).unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].rtype, TYPE_A);
    assert_eq!(answers[0].text.as_deref(), Some("93.184.216.34"));
    assert_eq!(answers[0].ttl, 60);
}

#[tokio::test]
async fn doh_query_cache_and_ech() {
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = counter.clone();
    let port = start_h2_server(move |request, mut respond| {
        let counter = counter_clone.clone();
        async move {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/dns-query");
            assert_eq!(
                request.headers().get("content-type").and_then(|v| v.to_str().ok()),
                Some("application/dns-message")
            );
            counter.fetch_add(1, Ordering::SeqCst);
            let body = read_h2_body(request.into_body()).await;
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from(dns_response(&body)), true);
        }
    })
    .await;
    let url = format!("http://127.0.0.1:{port}/dns-query");
    let resolver = DohResolver::new(vec![url.clone()]);
    let answers = resolver.query("example.com", TYPE_A).await.unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].text.as_deref(), Some("93.184.216.34"));
    let again = resolver.query("EXAMPLE.COM.", TYPE_A).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(counter.load(Ordering::SeqCst), 1, "second query should be cached");
    let txt = resolver.query_text("txt.example.com", TYPE_TXT).await.unwrap();
    assert_eq!(txt, vec!["1.2.3.4,5.6.7.8".to_string()]);
    let ips = resolver.resolve("example.com").await.unwrap();
    assert_eq!(ips.len(), 1);
    assert_eq!(ips[0].to_string(), "93.184.216.34");

    let ech = fetch_ech_config_list(&EchConfigLink {
        sni: Some("example.com".to_string()),
        doh: url.clone(),
    })
    .await
    .unwrap();
    assert_eq!(ech, test_ech_config_list());

    // First server fails fast (connection refused), second one answers.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let fallback = DohResolver::new(vec![
        format!("http://127.0.0.1:{dead_port}/dns-query"),
        url,
    ]);
    let answers = fallback.query("fallback.example", TYPE_HTTPS).await.unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].rtype, TYPE_HTTPS);
}

// ---------------- Outbound chains ----------------

async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn echo_roundtrip(transport: BoxedTransport, payload: &[u8]) -> Vec<u8> {
    let (mut reader, mut writer) = transport.split();
    writer.send(Bytes::copy_from_slice(payload)).await.unwrap();
    let mut got = Vec::new();
    while got.len() < payload.len() {
        match tokio::time::timeout(Duration::from_secs(5), reader.recv())
            .await
            .expect("recv timeout")
            .unwrap()
        {
            Some(chunk) => got.extend_from_slice(&chunk),
            None => break,
        }
    }
    let _ = writer.close().await;
    got
}

async fn start_mock_socks5(auth: Option<(&'static str, &'static str)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if let Some((user, pass)) = auth {
                    let _ = stream.write_all(&[5, 2]).await;
                    let mut ver = [0u8; 2];
                    if stream.read_exact(&mut ver).await.is_err() {
                        return;
                    }
                    let mut u = vec![0u8; ver[1] as usize];
                    let _ = stream.read_exact(&mut u).await;
                    let mut plen = [0u8; 1];
                    let _ = stream.read_exact(&mut plen).await;
                    let mut p = vec![0u8; plen[0] as usize];
                    let _ = stream.read_exact(&mut p).await;
                    if u != user.as_bytes() || p != pass.as_bytes() {
                        let _ = stream.write_all(&[1, 1]).await;
                        return;
                    }
                    let _ = stream.write_all(&[1, 0]).await;
                } else {
                    let _ = stream.write_all(&[5, 0]).await;
                }
                let mut req = [0u8; 4];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        let _ = stream.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        let _ = stream.read_exact(&mut l).await;
                        let mut d = vec![0u8; l[0] as usize];
                        let _ = stream.read_exact(&mut d).await;
                        String::from_utf8_lossy(&d).into_owned()
                    }
                    4 => {
                        let mut ip = [0u8; 16];
                        let _ = stream.read_exact(&mut ip).await;
                        std::net::Ipv6Addr::from(ip).to_string()
                    }
                    _ => return,
                };
                let mut p = [0u8; 2];
                let _ = stream.read_exact(&mut p).await;
                let target_port = u16::from_be_bytes(p);
                let Ok(mut upstream) = TcpStream::connect((host.as_str(), target_port)).await else {
                    let _ = stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn socks5_outbound_with_auth_roundtrip() {
    let echo = start_echo_server().await;
    let socks_port = start_mock_socks5(Some(("alice", "s3cret"))).await;
    let outbound = Socks5Outbound::new("127.0.0.1", socks_port).with_auth("alice", "s3cret");
    let target = TargetAddr::ip(echo.ip(), echo.port());
    let transport = outbound.connect_tcp(&target).await.unwrap();
    assert_eq!(&echo_roundtrip(transport, b"via socks5 outbound").await[..], b"via socks5 outbound");

    let bad = Socks5Outbound::new("127.0.0.1", socks_port).with_auth("alice", "wrong");
    assert!(bad.connect_tcp(&target).await.is_err());
}

async fn start_mock_http_proxy(require_auth: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = BytesMut::new();
                let head_end = loop {
                    if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let mut tmp = [0u8; 1024];
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = buf.split_to(head_end);
                let text = String::from_utf8_lossy(&head);
                let first = text.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                assert_eq!(parts.next(), Some("CONNECT"));
                let authority = parts.next().unwrap_or("").to_string();
                let expected = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode("bob:pw123")
                );
                let mut auth_ok = !require_auth;
                let mut host = String::new();
                let mut port_num = 0u16;
                if let Some((h, p)) = authority.rsplit_once(':') {
                    host = h.trim_matches(|c| c == '[' || c == ']').to_string();
                    port_num = p.parse().unwrap_or(0);
                }
                for line in text.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("proxy-authorization")
                            && v.trim() == expected
                        {
                            auth_ok = true;
                        }
                    }
                }
                if !auth_ok {
                    let _ = stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect((host.as_str(), port_num)).await else {
                    let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn http_connect_outbound_roundtrip() {
    let echo = start_echo_server().await;
    let proxy_port = start_mock_http_proxy(true).await;
    let outbound =
        HttpConnectOutbound::new("127.0.0.1", proxy_port, false).with_auth("bob", "pw123");
    let target = TargetAddr::ip(echo.ip(), echo.port());
    let transport = outbound.connect_tcp(&target).await.unwrap();
    assert_eq!(
        &echo_roundtrip(transport, b"via http connect").await[..],
        b"via http connect"
    );

    let bad = HttpConnectOutbound::new("127.0.0.1", proxy_port, false);
    assert!(bad.connect_tcp(&target).await.is_err());
}

#[tokio::test]
async fn http_connect_over_tls_roundtrip() {
    let echo = start_echo_server().await;
    let proxy_port = start_mock_http_proxy(false).await;
    // Wrap the same HTTP proxy with TLS by spawning a small TLS-terminating proxy.
    let (ca_pem, cert_der, key_der) = generate_tls();
    let server_tls =
        build_server_tls_config(cert_der, key_der, Some(vec![b"http/1.1".to_vec()])).unwrap();
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = tls_listener.accept().await {
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls.clone());
            let mut tls = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(_) => continue,
            };
            tokio::spawn(async move {
                let mut buf = BytesMut::new();
                let head_end = loop {
                    if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let mut tmp = [0u8; 1024];
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = buf.split_to(head_end);
                let text = String::from_utf8_lossy(&head);
                let first = text.lines().next().unwrap_or("");
                let authority = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let (host, port_num) = authority.rsplit_once(':').unwrap();
                let port_num: u16 = port_num.parse().unwrap();
                let Ok(mut upstream) = TcpStream::connect((host, port_num)).await else {
                    return;
                };
                let _ = tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                let _ = tls.flush().await;
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });
    let mut outbound = HttpConnectOutbound::new("127.0.0.1", tls_port, true);
    outbound.sni = Some("localhost".to_string());
    outbound.ca_pem = Some(ca_pem);
    let target = TargetAddr::ip(echo.ip(), echo.port());
    let transport = outbound.connect_tcp(&target).await.unwrap();
    assert_eq!(
        &echo_roundtrip(transport, b"via https connect").await[..],
        b"via https connect"
    );
    let _ = proxy_port;
}

#[tokio::test]
async fn proxy_ip_fallback_roundtrip() {
    let echo = start_echo_server().await;
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let outbound = ProxyIpOutbound::new(vec![format!("127.0.0.1:{}", echo.port())]);
    let target = TargetAddr::ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), dead_port);
    let transport = outbound.connect_tcp(&target).await.unwrap();
    assert_eq!(
        &echo_roundtrip(transport, b"via proxyip fallback").await[..],
        b"via proxyip fallback"
    );
}

#[test]
fn preferred_ip_list_parsing() {
    let text = "1.2.3.4#node-one\n5.6.7.8:8443#node-two$socks5://user:pass@proxy.example.com:1080,9.9.9.9:443#node-three\n[2001:db8::1]:443#v6\n10.0.0.1:2053#chain$http://u%40x:p%3Ass@h.example:8080,10.0.0.2\n10.0.0.3\n";
    let entries = parse_preferred_ip_list(text);
    assert_eq!(entries.len(), 7, "entries: {entries:?}");
    assert_eq!(entries[0].address, "1.2.3.4");
    assert_eq!(entries[0].port, 443);
    assert_eq!(entries[0].name, "node-one");
    assert!(entries[0].chain.is_none());
    assert_eq!(entries[1].address, "5.6.7.8");
    assert_eq!(entries[1].port, 8443);
    assert_eq!(entries[1].name, "node-two");
    let chain = entries[1].chain.as_ref().expect("chain");
    assert_eq!(chain.kind, "socks5");
    assert_eq!(chain.username.as_deref(), Some("user"));
    assert_eq!(chain.password.as_deref(), Some("pass"));
    assert_eq!(chain.hostname, "proxy.example.com");
    assert_eq!(chain.port, 1080);
    assert_eq!(entries[2].address, "9.9.9.9");
    assert_eq!(entries[2].port, 443);
    assert_eq!(entries[3].address, "2001:db8::1");
    assert_eq!(entries[3].port, 443);
    let chain = entries[4].chain.as_ref().expect("chain 2");
    assert_eq!(chain.kind, "http");
    assert_eq!(chain.username.as_deref(), Some("u@x"));
    assert_eq!(chain.password.as_deref(), Some("p:ss"));
    assert_eq!(chain.hostname, "h.example");
    assert_eq!(chain.port, 8080);
    assert_eq!(entries[5].address, "10.0.0.2");
    assert_eq!(entries[5].port, 443);
    assert_eq!(entries[5].name, "自定义优选-10.0.0.2:443");
    assert_eq!(entries[6].address, "10.0.0.3");
    assert_eq!(entries[6].port, 443);
    assert_eq!(entries[6].name, "自定义优选-10.0.0.3:443");
}

async fn start_raw_trojan_server(password: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = BytesMut::new();
                let parsed = loop {
                    let mut tmp = [0u8; 4096];
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Ok(p) = v2rayn_core::protocol::trojan::parse_request(&buf, password) {
                        break p;
                    }
                };
                let rest = buf.split_off(parsed.raw_index);
                if !rest.is_empty() {
                    let _ = stream.write_all(&rest).await;
                    let _ = stream.flush().await;
                }
                let mut tmp = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&tmp[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    port
}

struct FailingOutbound;

#[async_trait]
impl Outbound for FailingOutbound {
    async fn connect_tcp(&self, _target: &TargetAddr) -> Result<BoxedTransport> {
        Err(Error::Protocol("primary failed".into()))
    }

    async fn dns_query(&self, _server: &TargetAddr, _query: &[u8]) -> Result<Bytes> {
        Err(Error::Protocol("primary failed".into()))
    }
}

#[tokio::test]
async fn trojan_fallback_roundtrip() {
    let trojan_port = start_raw_trojan_server(UUID).await;
    let fallback = RawTrojanOutbound::new(
        TargetAddr::ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), trojan_port),
        UUID,
    );
    let outbound = TrojanFallbackOutbound::new(Arc::new(FailingOutbound), fallback);
    let target = TargetAddr::domain("fallback.test", 443);
    let transport = outbound.connect_tcp(&target).await.unwrap();
    assert_eq!(
        &echo_roundtrip(transport, b"via trojan fallback").await[..],
        b"via trojan fallback"
    );
}

// ---------------- Shadowsocks over WS ----------------

struct WsSrvReader {
    read: ReadHalf<TcpStream>,
    buf: BytesMut,
}

#[async_trait]
impl TransportRead for WsSrvReader {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            let frame = match read_frame(&mut self.read, &mut self.buf).await? {
                Some(frame) => frame,
                None => return Ok(None),
            };
            match frame.opcode {
                OP_CLOSE => return Ok(None),
                OP_PING | OP_PONG => continue,
                OP_BINARY | OP_TEXT | OP_CONT => return Ok(Some(frame.payload)),
                _ => continue,
            }
        }
    }
}

struct WsSrvWriter {
    write: WriteHalf<TcpStream>,
}

#[async_trait]
impl TransportWrite for WsSrvWriter {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        for chunk in data.chunks(32 * 1024) {
            let frame = encode_frame(OP_BINARY, chunk, false);
            self.write.write_all(&frame).await?;
            self.write.flush().await?;
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.write.shutdown().await;
        Ok(())
    }
}

async fn start_ss_ws_server(password: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = BytesMut::new();
                let head_end = loop {
                    if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let mut tmp = [0u8; 1024];
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = buf.split_to(head_end);
                let text = String::from_utf8_lossy(&head);
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                assert!(target.contains("enc=aes-"), "path missing enc: {target}");
                let method = if target.contains("enc=aes-256-gcm") {
                    SsMethod::Aes256Gcm
                } else {
                    SsMethod::Aes128Gcm
                };
                let mut key = None;
                for line in text.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                            key = Some(v.trim().to_string());
                        }
                    }
                }
                let Some(key) = key else { return };
                let accept = ws_accept(&key);
                let response = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
                let (read_half, write_half) = tokio::io::split(stream);
                let ws_reader = WsSrvReader {
                    read: read_half,
                    buf,
                };
                let ws_writer = WsSrvWriter { write: write_half };
                let master = derive_master_key(password, method);
                let mut ss_reader = SsReader::new(ws_reader, method, master.clone());
                let mut ss_writer = SsWriter::new(ws_writer, method, master);
                let mut acc = BytesMut::new();
                let mut parsed = false;
                loop {
                    match ss_reader.recv().await {
                        Ok(Some(chunk)) => {
                            if !parsed {
                                acc.extend_from_slice(&chunk);
                                if let Ok(req) = shadowsocks::parse_request(&acc) {
                                    parsed = true;
                                    let payload = acc.split_off(req.raw_index);
                                    if !payload.is_empty() {
                                        if ss_writer.send(payload.freeze()).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            } else if !chunk.is_empty() && ss_writer.send(chunk).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            eprintln!("ss mock server error: {e}");
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn shadowsocks_over_ws_roundtrip() {
    let port = start_ss_ws_server(UUID).await;
    for method in [SsMethod::Aes128Gcm, SsMethod::Aes256Gcm] {
        let mut config = ProxyConfig::new(
            ProtocolConfig::Shadowsocks {
                password: UUID.to_string(),
                method,
            },
            "127.0.0.1",
            port,
        );
        config.transport = TransportKind::Ws;
        config.tls = false;
        config.ws_path = format!("/?enc={}", method.name());
        config.early_data = Some(0);
        config.connect_timeout = Duration::from_secs(5);
        let outbound = ProxyOutbound::new(config).unwrap();
        let target = TargetAddr::domain("echo.test", 80);
        let got = roundtrip_transport(&outbound, &target, b"hello shadowsocks ws").await;
        assert_eq!(&got[..], b"hello shadowsocks ws", "{}", method.name());
    }
}

// ---------------- Share links and subscriptions ----------------

#[test]
fn phase2_share_links() {
    let xhttp = format!(
        "vless://{UUID}@example.com:443?security=tls&type=xhttp&path=%2Fx&sni=example.com#x"
    );
    let cfg = v2rayn_core::parse_share_link(&xhttp).unwrap();
    assert_eq!(cfg.transport, TransportKind::Xhttp);
    assert_eq!(cfg.ws_path, "/x");
    assert_eq!(cfg.early_data, Some(0));

    let grpc = format!(
        "vless://{UUID}@example.com:443?security=tls&type=grpc&serviceName=svc&sni=example.com#g"
    );
    let cfg = v2rayn_core::parse_share_link(&grpc).unwrap();
    assert_eq!(cfg.transport, TransportKind::Grpc);
    assert_eq!(cfg.grpc_path(), "/svc");

    let enc = format!(
        "vless://{UUID}@example.com:443?security=tls&type=ws&path=%2Fws&sni=example.com&enc=aes-128-gcm#ss"
    );
    let cfg = v2rayn_core::parse_share_link(&enc).unwrap();
    match cfg.protocol {
        ProtocolConfig::Shadowsocks { method, password } => {
            assert_eq!(method, SsMethod::Aes128Gcm);
            assert_eq!(password, UUID);
        }
        other => panic!("unexpected protocol: {other:?}"),
    }
    assert!(cfg.ws_path.contains("enc=aes-128-gcm"));

    let ss = "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws&sni=cdn.example.com#ssnode";
    let cfg = v2rayn_core::parse_share_link(ss).unwrap();
    assert_eq!(cfg.transport, TransportKind::Ws);
    assert!(cfg.tls);
    assert_eq!(cfg.ws_host.as_deref(), Some("cdn.example.com"));
    assert_eq!(cfg.ws_path, "/ws?enc=aes-256-gcm");
    assert_eq!(cfg.sni.as_deref(), Some("cdn.example.com"));

    let plain_ss = "ss://aes-128-gcm:pass%40word@example.com:8443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bpath%3D%2Fws#p";
    let cfg = v2rayn_core::parse_share_link(plain_ss).unwrap();
    match &cfg.protocol {
        ProtocolConfig::Shadowsocks { method, password } => {
            assert_eq!(*method, SsMethod::Aes128Gcm);
            assert_eq!(password, "pass@word");
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(cfg.ws_path, "/ws?enc=aes-128-gcm");

    let legacy_body = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:pw@example.net:443");
    let legacy = format!("ss://{legacy_body}?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bpath%3D%2Flegacy#old");
    let cfg = v2rayn_core::parse_share_link(&legacy).unwrap();
    assert_eq!(cfg.server, "example.net");
    assert_eq!(cfg.port, 443);
    assert_eq!(cfg.ws_path, "/legacy?enc=aes-256-gcm");
    assert!(cfg.tls);
    match &cfg.protocol {
        ProtocolConfig::Shadowsocks { method, password } => {
            assert_eq!(*method, SsMethod::Aes256Gcm);
            assert_eq!(password, "pw");
        }
        other => panic!("unexpected: {other:?}"),
    }

    let ech = format!(
        "vless://{UUID}@example.com:443?security=tls&type=ws&path=%2F&ech=example.com%2Bhttps%3A%2F%2F223.5.5.5%2Fdns-query#e"
    );
    let cfg = v2rayn_core::parse_share_link(&ech).unwrap();
    let ech = cfg.ech.expect("ech link");
    assert_eq!(ech.sni.as_deref(), Some("example.com"));
    assert_eq!(ech.doh, "https://223.5.5.5/dns-query");
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

#[test]
fn subscription_uri_list_base64_and_plain() {
    let link1 = format!(
        "vless://{UUID}@a.example:443?security=tls&type=ws&path=%2Fws%3Fed%3D2560&sni=a.example#a"
    );
    let link2 = "ss://YWVzLTEyOC1nY206cGFzcw==@b.example:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bpath%3D%2Fss#b";
    let plain = format!("{link1}\n{link2}\n");
    let configs = parse_subscription(&plain).unwrap();
    assert_eq!(configs.len(), 2);
    assert_eq!(configs[0].server, "a.example");
    assert_eq!(configs[0].early_data, Some(2560));
    match &configs[1].protocol {
        ProtocolConfig::Shadowsocks { method, .. } => assert_eq!(*method, SsMethod::Aes128Gcm),
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(configs[1].ws_path, "/ss?enc=aes-128-gcm");

    let encoded = b64(plain.as_bytes());
    let configs = parse_subscription(&encoded).unwrap();
    assert_eq!(configs.len(), 2);
    let lenient = parse_subscription_lenient(&encoded, SubscriptionFormat::Shadowrocket);
    assert_eq!(lenient.configs.len(), 2);
    assert!(lenient.errors.is_empty());

    let mixed = format!("{link1}\nnot-a-link\n{link2}\n");
    let parsed = parse_subscription_lenient(&mixed, SubscriptionFormat::Plain);
    assert_eq!(parsed.configs.len(), 2);
}

#[test]
fn subscription_clash_surge_singbox() {
    let clash = format!(
        r#"
proxies:
  - name: "vless-ws"
    type: vless
    server: c.example
    port: 443
    uuid: {UUID}
    tls: true
    servername: c.example
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example
      max-early-data: 2048
  - name: "trojan-grpc"
    type: trojan
    server: d.example
    port: 443
    password: secret
    sni: d.example
    network: grpc
    grpc-opts:
      grpc-service-name: svc
  - name: "ss-ws"
    type: ss
    server: e.example
    port: 443
    cipher: aes-256-gcm
    password: pass
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: e.example
      path: /ss
  - name: "bad-reality"
    type: vless
    server: f.example
    port: 443
    uuid: {UUID}
    reality-opts:
      public-key: abc
"#
    );
    let parsed = parse_subscription_lenient(&clash, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 3, "errors: {:?}", parsed.errors);
    assert_eq!(parsed.errors.len(), 1);
    let c0 = &parsed.configs[0];
    assert_eq!(c0.transport, TransportKind::Ws);
    assert_eq!(c0.ws_host.as_deref(), Some("cdn.example"));
    assert_eq!(c0.early_data, Some(2048));
    let c1 = &parsed.configs[1];
    assert_eq!(c1.transport, TransportKind::Grpc);
    assert_eq!(c1.grpc_path(), "/svc");
    let c2 = &parsed.configs[2];
    assert_eq!(c2.ws_path, "/ss?enc=aes-256-gcm");
    assert!(c2.tls);

    let surge = format!(
        r#"
[General]
loglevel = notify

[Proxy]
vless-ws = vless, s.example, 443, username={UUID}, tls=true, ws=true, ws-path=/ws, ws-headers=Host:sni.example, sni=s.example
trojan-ws = trojan, t.example, 443, password=pw, tls=true, ws=true, ws-path=/tj, sni=t.example
ss-ws = ss, u.example, 443, encrypt-method=aes-128-gcm, password=pw, plugin=v2ray-plugin, plugin-opts=mode=websocket;tls;host=u.example;path=/ss
"#
    );
    let parsed = parse_subscription_lenient(&surge, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 3, "errors: {:?}", parsed.errors);
    assert_eq!(parsed.configs[0].server, "s.example");
    assert_eq!(parsed.configs[0].ws_host.as_deref(), Some("sni.example"));
    assert_eq!(parsed.configs[1].ws_path, "/tj");
    assert_eq!(parsed.configs[2].ws_path, "/ss?enc=aes-128-gcm");

    let singbox = format!(
        r#"{{
  "outbounds": [
    {{"type": "direct", "tag": "direct"}},
    {{"type": "vless", "tag": "v1", "server": "j.example", "server_port": 443, "uuid": "{UUID}",
      "tls": {{"enabled": true, "server_name": "j.example", "alpn": ["h2", "http/1.1"]}},
      "transport": {{"type": "ws", "path": "/ws", "headers": {{"Host": "cdn.example"}}, "max_early_data": 2560}}}},
    {{"type": "trojan", "tag": "t1", "server": "k.example", "server_port": 443, "password": "pw",
      "tls": {{"enabled": true, "server_name": "k.example"}},
      "transport": {{"type": "grpc", "service_name": "svc"}}}},
    {{"type": "vless", "tag": "x1", "server": "l.example", "server_port": 443, "uuid": "{UUID}",
      "tls": {{"enabled": true, "server_name": "l.example"}},
      "transport": {{"type": "http", "path": "/xh", "host": "l.example"}}}},
    {{"type": "shadowsocks", "tag": "s1", "server": "m.example", "server_port": 443,
      "method": "aes-256-gcm", "password": "pw", "plugin": "v2ray-plugin",
      "plugin_opts": "mode=websocket;tls;host=m.example;path=/ss"}}
  ]
}}"#
    );
    let parsed = parse_subscription_lenient(&singbox, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 4, "errors: {:?}", parsed.errors);
    assert_eq!(parsed.configs[0].alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
    assert_eq!(parsed.configs[0].early_data, Some(2560));
    assert_eq!(parsed.configs[1].transport, TransportKind::Grpc);
    assert_eq!(parsed.configs[1].grpc_path(), "/svc");
    assert_eq!(parsed.configs[2].transport, TransportKind::Xhttp);
    assert_eq!(parsed.configs[2].ws_path, "/xh");
    assert_eq!(parsed.configs[3].ws_path, "/ss?enc=aes-256-gcm");
}

#[test]
fn ech_client_hello_uses_outer_sni_and_extension() {
    let list = test_ech_config_list();
    let alpn = vec!["http/1.1".to_string()];
    let tls = v2rayn_core::transport::build_client_tls_config_with_ech(&alpn, None, Some(&list))
        .expect("build TLS config with ECH");
    let server_name = rustls::pki_types::ServerName::try_from("inner.example.com").unwrap();
    let mut conn = rustls::ClientConnection::new(tls, server_name).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    assert!(out.len() > 100, "expected ClientHello bytes");
    let contains = |needle: &[u8]| out.windows(needle.len()).any(|w| w == needle);
    assert!(contains(b"public.example.com"), "outer SNI must be public_name");
    assert!(
        !contains(b"inner.example.com"),
        "inner SNI must be encrypted inside ECH"
    );
    assert!(
        out.windows(2).any(|w| w == [0xfe, 0x0d]),
        "encrypted_client_hello extension (0xfe0d) must be present"
    );
}

#[tokio::test]
async fn ech_prepare_uses_doh_https_record() {
    let port = start_h2_server(move |request, mut respond| async move {
        let body = read_h2_body(request.into_body()).await;
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/dns-message")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        let _ = send.send_data(Bytes::from(dns_response(&body)), true);
    })
    .await;
    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        443,
    );
    config.ech = Some(EchConfigLink {
        sni: Some("example.com".to_string()),
        doh: format!("http://127.0.0.1:{port}/dns-query"),
    });
    let mut outbound = ProxyOutbound::new(config).unwrap();
    let list = outbound.prepare_ech().await.unwrap().expect("ech list");
    assert_eq!(list, test_ech_config_list());
    assert_eq!(outbound.config().ech_config_list.as_deref(), Some(&list[..]));
    let alpn = vec!["http/1.1".to_string()];
    let tls = v2rayn_core::transport::build_client_tls_config_with_ech(&alpn, None, Some(&list))
        .expect("build TLS config with ECH");
    assert_eq!(tls.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[test]
fn share_link_format_roundtrip_preserves_fields() {
    let ech_b64 = base64::engine::general_purpose::STANDARD.encode(test_ech_config_list());
    let cases = vec![
        format!(
            "vless://{UUID}@a.example:443?security=tls&type=ws&path=%2Fws%3Fed%3D2560&host=cdn.example&sni=a.example&alpn=http%2F1.1&allowInsecure=1&ech_config={ech_b64}#vless"
        ),
        format!(
            "vless://{UUID}@b.example:8443?security=tls&type=xhttp&path=%2Fxh&host=b.example&sni=b.example#xhttp"
        ),
        format!(
            "trojan://p%40ss@c.example:443?security=tls&type=grpc&servicename=svc&authority=c.example&sni=c.example#trojan"
        ),
        format!(
            "ss://{}@d.example:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dd.example%3Bpath%3D%2Fss&sni=d.example&allowInsecure=1&ech_config={ech_b64}#ss",
            base64::engine::general_purpose::STANDARD.encode(format!("aes-256-gcm:{UUID}"))
        ),
    ];
    for (i, link) in cases.iter().enumerate() {
        let cfg = v2rayn_core::parse_share_link(link).expect("parse original");
        let formatted = v2rayn_core::format_share_link(&cfg, Some("节点名"));
        let again = v2rayn_core::parse_share_link(&formatted).expect("parse formatted");
        assert_eq!(again.server, cfg.server, "case {i}");
        assert_eq!(again.port, cfg.port, "case {i}");
        assert_eq!(again.tls, cfg.tls, "case {i}");
        assert_eq!(again.transport, cfg.transport, "case {i}");
        assert_eq!(again.sni, cfg.sni, "case {i}");
        assert_eq!(again.alpn, cfg.alpn, "case {i}");
        assert_eq!(again.ws_path, cfg.ws_path, "case {i}");
        assert_eq!(again.ws_host, cfg.ws_host, "case {i}");
        assert_eq!(again.early_data, cfg.early_data, "case {i}");
        assert_eq!(again.allow_insecure, cfg.allow_insecure, "case {i}");
        assert_eq!(again.ech_config_list, cfg.ech_config_list, "case {i}");
        assert_eq!(again.protocol, cfg.protocol, "case {i}");
    }
}

#[test]
fn ech_config_list_parsed_from_clash_and_singbox() {
    let ech_b64 = base64::engine::general_purpose::STANDARD.encode(test_ech_config_list());
    let clash = format!(
        r#"
proxies:
  - name: "ech-node"
    type: vless
    server: e.example
    port: 443
    uuid: {UUID}
    tls: true
    servername: e.example
    network: ws
    ws-opts:
      path: /ws
    ech-opts:
      enable: true
      config: "{ech_b64}"
"#
    );
    let parsed = parse_subscription_lenient(&clash, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 1, "errors: {:?}", parsed.errors);
    assert_eq!(
        parsed.configs[0].ech_config_list.as_deref(),
        Some(&test_ech_config_list()[..])
    );
    assert!(ProxyOutbound::new(parsed.configs[0].clone()).is_ok());

    let singbox = format!(
        r#"{{
  "outbounds": [
    {{"type": "vless", "tag": "ech", "server": "e.example", "server_port": 443, "uuid": "{UUID}",
      "tls": {{"enabled": true, "server_name": "e.example",
        "ech": {{"enabled": true, "config": "{ech_b64}"}}}},
      "transport": {{"type": "ws", "path": "/ws"}}}}
  ]
}}"#
    );
    let parsed = parse_subscription_lenient(&singbox, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 1, "errors: {:?}", parsed.errors);
    assert_eq!(
        parsed.configs[0].ech_config_list.as_deref(),
        Some(&test_ech_config_list()[..])
    );
    assert!(ProxyOutbound::new(parsed.configs[0].clone()).is_ok());
}

#[test]
fn allow_insecure_parsed_from_links_and_subscriptions() {
    let link = format!(
        "vless://{UUID}@example.com:443?security=tls&type=ws&path=%2F&allowInsecure=1#insecure"
    );
    let cfg = v2rayn_core::parse_share_link(&link).unwrap();
    assert!(cfg.allow_insecure);

    let clash = format!(
        r#"
proxies:
  - name: "self-signed"
    type: vless
    server: s.example
    port: 443
    uuid: {UUID}
    tls: true
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /ws
"#
    );
    let parsed = parse_subscription_lenient(&clash, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 1, "errors: {:?}", parsed.errors);
    assert!(parsed.configs[0].allow_insecure);

    let surge = format!(
        "insecure = vless, s.example, 443, username={UUID}, tls=true, ws=true, ws-path=/ws, skip-cert-verify=true
"
    );
    let parsed = parse_subscription_lenient(&surge, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 1, "errors: {:?}", parsed.errors);
    assert!(parsed.configs[0].allow_insecure);

    let singbox = format!(
        r#"{{
  "outbounds": [
    {{"type": "trojan", "tag": "t1", "server": "k.example", "server_port": 443, "password": "pw",
      "tls": {{"enabled": true, "server_name": "k.example", "insecure": true}},
      "transport": {{"type": "ws", "path": "/ws"}}}}
  ]
}}"#
    );
    let parsed = parse_subscription_lenient(&singbox, SubscriptionFormat::Auto);
    assert_eq!(parsed.configs.len(), 1, "errors: {:?}", parsed.errors);
    assert!(parsed.configs[0].allow_insecure);

    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        443,
    );
    config.allow_insecure = true;
    assert!(ProxyOutbound::new(config).is_ok());
}

#[tokio::test]
async fn allow_insecure_tls_handshake_with_untrusted_certificate() {
    let (ca_pem, cert_der, key_der) = generate_tls();
    let server_tls =
        build_server_tls_config(cert_der, key_der, Some(vec![b"http/1.1".to_vec()])).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 64];
                if let Ok(n) = tls.read(&mut buf).await {
                    if n > 0 {
                        let _ = tls.write_all(&buf[..n]).await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });
    let alpn = vec!["http/1.1".to_string()];
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let strict = v2rayn_core::transport::build_client_tls_config_options(&alpn, None, None, false)
        .unwrap();
    assert!(
        v2rayn_core::transport::connect_tls(tcp, "localhost", strict)
            .await
            .is_err(),
        "self-signed certificate must be rejected without allow_insecure"
    );

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let insecure =
        v2rayn_core::transport::build_client_tls_config_options(&alpn, None, None, true).unwrap();
    let mut tls = v2rayn_core::transport::connect_tls(tcp, "localhost", insecure)
        .await
        .expect("allow_insecure handshake");
    tls.write_all(b"insecure tls ok").await.unwrap();
    tls.flush().await.unwrap();
    let mut got = [0u8; 15];
    tls.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"insecure tls ok");
    let _ = ca_pem;
}

fn generate_tls() -> (String, Vec<u8>, Vec<u8>) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "v2rayn-test-ca");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("leaf cert");
    (
        ca_cert.pem(),
        leaf_cert.der().to_vec(),
        leaf_key.serialize_der(),
    )
}
