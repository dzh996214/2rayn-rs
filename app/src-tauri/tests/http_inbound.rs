use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use v2rayn_app_lib::http_inbound::HttpProxyServer;
use v2rayn_core::mock_worker::{build_server_tls_config, MockWorker, MockWorkerConfig};
use v2rayn_core::{Outbound, ProtocolConfig, ProxyConfig, ProxyOutbound};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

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

async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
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

async fn start_http_origin(observed: tokio::sync::oneshot::Sender<String>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        let mut observed = Some(observed);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            if let Some(tx) = observed.take() {
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await;
            let _ = stream.shutdown().await;
        }
    });
    addr
}

async fn start_worker() -> (SocketAddr, String) {
    let (ca_pem, cert_der, key_der) = generate_tls();
    let server_tls =
        build_server_tls_config(cert_der, key_der, Some(vec![b"http/1.1".to_vec()])).unwrap();
    let mut worker_config = MockWorkerConfig::new(UUID);
    worker_config.tls = Some(server_tls);
    worker_config.require_alpn_http11 = true;
    let worker = MockWorker::bind("127.0.0.1:0", worker_config)
        .await
        .expect("bind mock worker");
    let addr = worker.local_addr();
    worker.spawn();
    (addr, ca_pem)
}

async fn start_http_proxy(worker_addr: SocketAddr, ca_pem: String) -> SocketAddr {
    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        worker_addr.port(),
    );
    config.tls = true;
    config.sni = Some("localhost".to_string());
    config.ca_pem = Some(ca_pem);
    config.ws_path = "/video/test?ed=2560".to_string();
    config.connect_timeout = Duration::from_secs(5);
    let outbound: Arc<dyn Outbound> = Arc::new(ProxyOutbound::new(config).unwrap());
    let server = HttpProxyServer::bind("127.0.0.1:0", outbound)
        .await
        .expect("bind http proxy");
    let addr = server.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        server
            .run_with_shutdown(std::future::pending::<()>())
            .await;
    });
    addr
}

#[tokio::test]
async fn http_connect_tunnel_roundtrip_via_vless_worker() {
    let echo_addr = start_echo_server().await;
    let (worker_addr, ca_pem) = start_worker().await;
    let proxy_addr = start_http_proxy(worker_addr, ca_pem).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut head = vec![0u8; 0];
    let mut tmp = [0u8; 512];
    loop {
        let n = client.read(&mut tmp).await.unwrap();
        assert!(n > 0, "proxy closed before CONNECT response");
        head.extend_from_slice(&tmp[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    assert!(
        head_text.starts_with("HTTP/1.1 200"),
        "unexpected response: {head_text}"
    );

    let payload = b"hello-http-connect";
    client.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .expect("echo read");
    assert_eq!(&echoed, payload);
}

#[tokio::test]
async fn http_plain_proxy_request_is_rewritten() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let origin_addr = start_http_origin(tx).await;
    let (worker_addr, ca_pem) = start_worker().await;
    let proxy_addr = start_http_proxy(worker_addr, ca_pem).await;

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{}/hello?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: keep-alive\r\nUser-Agent: test\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .expect("response timeout")
        .expect("response read");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "response: {text}");
    assert!(text.ends_with("ok"), "response: {text}");

    let observed = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("origin request timeout")
        .expect("origin observed");
    assert!(
        observed.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
        "origin saw: {observed}"
    );
    assert!(!observed.to_ascii_lowercase().contains("proxy-connection"));
    assert!(observed.to_ascii_lowercase().contains("connection: close"));
}
