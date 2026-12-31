use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use v2rayn_core::addr::encode_socks5_address;
use v2rayn_core::mock_worker::{build_server_tls_config, MockWorker, MockWorkerConfig};
use v2rayn_core::{
    Command, DirectOutbound, Outbound, ProtocolConfig, ProxyConfig, ProxyOutbound, Socks5Auth,
    Socks5Server, TargetAddr,
};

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

async fn start_mock_dns() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dns");
    let addr = listener.local_addr().expect("dns addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut query = vec![0u8; len];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                let mut response = Vec::with_capacity(query.len() + 4);
                response.extend_from_slice(b"RSP:");
                response.extend_from_slice(&query);
                let mut out = Vec::with_capacity(2 + response.len());
                out.extend_from_slice(&(response.len() as u16).to_be_bytes());
                out.extend_from_slice(&response);
                let _ = stream.write_all(&out).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn start_mock_worker(
    config: MockWorkerConfig,
) -> (
    SocketAddr,
    Arc<std::sync::Mutex<Vec<v2rayn_core::mock_worker::WorkerRecord>>>,
    tokio::task::JoinHandle<()>,
) {
    let worker = MockWorker::bind("127.0.0.1:0", config)
        .await
        .expect("bind mock worker");
    let addr = worker.local_addr();
    let records = worker.records.clone();
    let handle = worker.spawn();
    (addr, records, handle)
}

async fn socks5_greeting(stream: &mut TcpStream, auth: Option<(&str, &str)>) {
    let methods: Vec<u8> = if auth.is_some() {
        vec![5, 1, 2]
    } else {
        vec![5, 1, 0]
    };
    stream.write_all(&methods).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    if let Some((user, pass)) = auth {
        assert_eq!(resp, [5, 2]);
        let mut buf = vec![1, user.len() as u8];
        buf.extend_from_slice(user.as_bytes());
        buf.push(pass.len() as u8);
        buf.extend_from_slice(pass.as_bytes());
        stream.write_all(&buf).await.unwrap();
        let mut ar = [0u8; 2];
        stream.read_exact(&mut ar).await.unwrap();
        assert_eq!(ar[1], 0, "auth should succeed");
    } else {
        assert_eq!(resp, [5, 0]);
    }
}

async fn socks5_request(stream: &mut TcpStream, cmd: u8, target: &TargetAddr) -> u8 {
    let mut req = vec![5, cmd, 0];
    encode_socks5_address(&target.address, &mut req).unwrap();
    req.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 5);
    let mut rest = Vec::new();
    match head[3] {
        1 => rest.resize(4 + 2, 0),
        4 => rest.resize(16 + 2, 0),
        3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.unwrap();
            rest.resize(l[0] as usize + 2, 0);
        }
        other => panic!("unexpected atyp {other}"),
    }
    stream.read_exact(&mut rest).await.unwrap();
    head[1]
}

async fn socks5_udp_associate_addr(stream: &mut TcpStream) -> SocketAddr {
    let target = TargetAddr::ip("0.0.0.0".parse::<std::net::IpAddr>().unwrap(), 0);
    let mut req = vec![5, 3, 0];
    encode_socks5_address(&target.address, &mut req).unwrap();
    req.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head, [5, 0, 0, 1]);
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
    SocketAddr::from(([rest[0], rest[1], rest[2], rest[3]], u16::from_be_bytes([rest[4], rest[5]])))
}

fn vless_config(worker_addr: SocketAddr, ca_pem: Option<String>, tls: bool, path: &str, early: Option<usize>) -> ProxyConfig {
    let mut config = ProxyConfig::new(
        ProtocolConfig::Vless {
            uuid: UUID.to_string(),
        },
        "127.0.0.1",
        worker_addr.port(),
    );
    config.tls = tls;
    config.sni = Some("localhost".to_string());
    config.ca_pem = ca_pem;
    config.ws_path = path.to_string();
    config.early_data = early;
    config.connect_timeout = Duration::from_secs(5);
    config
}

fn trojan_config(worker_addr: SocketAddr, ca_pem: Option<String>, tls: bool, path: &str, early: Option<usize>) -> ProxyConfig {
    let mut config = ProxyConfig::new(
        ProtocolConfig::Trojan {
            password: UUID.to_string(),
        },
        "127.0.0.1",
        worker_addr.port(),
    );
    config.tls = tls;
    config.sni = Some("localhost".to_string());
    config.ca_pem = ca_pem;
    config.ws_path = path.to_string();
    config.early_data = early;
    config.connect_timeout = Duration::from_secs(5);
    config
}

async fn start_socks5(outbound: Arc<dyn Outbound>, auth: Option<Socks5Auth>) -> SocketAddr {
    let server = Socks5Server::bind("127.0.0.1:0", auth, outbound)
        .await
        .expect("bind socks5");
    let addr = server.local_addr().expect("socks5 addr");
    tokio::spawn(async move {
        let _ = server.run().await;
    });
    addr
}

#[tokio::test]
async fn vless_tls_ws_early_data_roundtrip() {
    let echo_addr = start_echo_server().await;
    let (ca_pem, cert_der, key_der) = generate_tls();
    let server_tls =
        build_server_tls_config(cert_der, key_der, Some(vec![b"http/1.1".to_vec()])).unwrap();
    let mut worker_config = MockWorkerConfig::new(UUID);
    worker_config.tls = Some(server_tls);
    worker_config.require_alpn_http11 = true;
    let (worker_addr, records, _worker) = start_mock_worker(worker_config).await;

    let outbound = Arc::new(
        ProxyOutbound::new(vless_config(
            worker_addr,
            Some(ca_pem),
            true,
            "/video/test?ed=2560",
            None,
        ))
        .unwrap(),
    );
    let socks_addr = start_socks5(outbound, None).await;
    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    socks5_greeting(&mut stream, None).await;
    let target = TargetAddr::ip(echo_addr.ip(), echo_addr.port());
    assert_eq!(socks5_request(&mut stream, 1, &target).await, 0);

    let payload = b"hello early data";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(&echoed, payload);

    let large: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = stream.into_split();
    let expected = large.clone();
    let write_task = tokio::spawn(async move {
        writer.write_all(&expected).await.unwrap();
        let _ = writer.shutdown().await;
    });
    let mut got = vec![0u8; large.len()];
    tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut got))
        .await
        .expect("large echo timeout")
        .unwrap();
    assert_eq!(got, large);
    let _ = write_task.await;

    let recs = records.lock().unwrap().clone();
    assert!(!recs.is_empty());
    let rec = &recs[0];
    assert_eq!(rec.protocol, "vless");
    assert_eq!(rec.hostname, "127.0.0.1");
    assert_eq!(rec.port, echo_addr.port());
    assert_eq!(rec.command, Command::Tcp);
    assert!(rec.early_data, "VLESS early data should be used");
    assert_eq!(rec.path, "/video/test?ed=2560");
    assert_eq!(rec.host_header, format!("127.0.0.1:{}", worker_addr.port()));
}

#[tokio::test]
async fn trojan_tls_ws_early_data_roundtrip_domain_target() {
    let echo_addr = start_echo_server().await;
    let (ca_pem, cert_der, key_der) = generate_tls();
    let server_tls =
        build_server_tls_config(cert_der, key_der, Some(vec![b"http/1.1".to_vec()])).unwrap();
    let mut worker_config = MockWorkerConfig::new(UUID);
    worker_config.tls = Some(server_tls);
    worker_config.require_alpn_http11 = true;
    let (worker_addr, records, _worker) = start_mock_worker(worker_config).await;

    let outbound = Arc::new(
        ProxyOutbound::new(trojan_config(
            worker_addr,
            Some(ca_pem),
            true,
            "/trojan?ed=2560",
            None,
        ))
        .unwrap(),
    );
    let socks_addr = start_socks5(outbound, None).await;
    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    socks5_greeting(&mut stream, None).await;
    let target = TargetAddr::domain("localhost", echo_addr.port());
    assert_eq!(socks5_request(&mut stream, 1, &target).await, 0);

    let payload = b"trojan early data payload";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(&echoed, payload);

    let recs = records.lock().unwrap().clone();
    assert!(!recs.is_empty());
    let rec = &recs[0];
    assert_eq!(rec.protocol, "trojan");
    assert_eq!(rec.hostname, "localhost");
    assert_eq!(rec.port, echo_addr.port());
    assert!(rec.early_data, "Trojan early data should be used");
}

#[tokio::test]
async fn vless_plain_ws_without_early_data() {
    let echo_addr = start_echo_server().await;
    let worker_config = MockWorkerConfig::new(UUID);
    let (worker_addr, records, _worker) = start_mock_worker(worker_config).await;

    let outbound = Arc::new(
        ProxyOutbound::new(vless_config(worker_addr, None, false, "/video/plain", Some(0)))
            .unwrap(),
    );
    let socks_addr = start_socks5(outbound, None).await;
    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    socks5_greeting(&mut stream, None).await;
    let target = TargetAddr::ip(echo_addr.ip(), echo_addr.port());
    assert_eq!(socks5_request(&mut stream, 1, &target).await, 0);

    let payload = b"plain ws payload";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo timeout")
        .unwrap();
    assert_eq!(&echoed, payload);

    let recs = records.lock().unwrap().clone();
    assert_eq!(recs[0].protocol, "vless");
    assert!(!recs[0].early_data);
    assert_eq!(recs[0].path, "/video/plain");
}

#[tokio::test]
async fn socks5_username_password_auth_direct() {
    let echo_addr = start_echo_server().await;
    let outbound = Arc::new(DirectOutbound::default());
    let socks_addr = start_socks5(
        outbound,
        Some(Socks5Auth {
            username: "user".to_string(),
            password: "secret".to_string(),
        }),
    )
    .await;

    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    socks5_greeting(&mut stream, Some(("user", "secret"))).await;
    let target = TargetAddr::ip(echo_addr.ip(), echo_addr.port());
    assert_eq!(socks5_request(&mut stream, 1, &target).await, 0);
    stream.write_all(b"direct echo").await.unwrap();
    let mut echoed = [0u8; 11];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"direct echo");

    let mut bad = TcpStream::connect(socks_addr).await.unwrap();
    bad.write_all(&[5, 1, 2]).await.unwrap();
    let mut resp = [0u8; 2];
    bad.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 2]);
    bad.write_all(&[1, 4, b'u', b's', b'e', b'r', 3, b'b', b'a', b'd'])
        .await
        .unwrap();
    bad.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 1);
}

async fn run_udp_dns_test(config: ProxyConfig, dns_addr: SocketAddr, expected_protocol: &str) {
    let (worker_addr, records, _worker) = {
        let mut worker_config = MockWorkerConfig::new(UUID);
        worker_config.dns_upstream = Some(dns_addr);
        let worker = MockWorker::bind("127.0.0.1:0", worker_config).await.unwrap();
        let addr = worker.local_addr();
        let records = worker.records.clone();
        let handle = worker.spawn();
        (addr, records, handle)
    };
    let mut config = config;
    config.server = "127.0.0.1".to_string();
    config.port = worker_addr.port();
    let outbound = Arc::new(ProxyOutbound::new(config).unwrap());
    let socks_addr = start_socks5(outbound, None).await;

    let mut control = TcpStream::connect(socks_addr).await.unwrap();
    socks5_greeting(&mut control, None).await;
    let relay_addr = socks5_udp_associate_addr(&mut control).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1, 0, 53];
    datagram.extend_from_slice(query);
    udp.send_to(&datagram, relay_addr).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("udp dns timeout")
        .unwrap();
    let reply = &buf[..n];
    assert_eq!(&reply[..3], &[0, 0, 0]);
    assert_eq!(&reply[3..10], &[1, 127, 0, 0, 1, 0, 53]);
    let mut expected = b"RSP:".to_vec();
    expected.extend_from_slice(query);
    assert_eq!(&reply[10..], expected.as_slice());

    // Non-53 UDP target must be dropped.
    let mut dropped = vec![0, 0, 0, 1, 127, 0, 0, 1, 0x27, 0x0f];
    dropped.extend_from_slice(query);
    udp.send_to(&dropped, relay_addr).await.unwrap();
    let mut buf2 = vec![0u8; 64];
    assert!(tokio::time::timeout(Duration::from_millis(300), udp.recv_from(&mut buf2))
        .await
        .is_err());

    let recs = records.lock().unwrap().clone();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].protocol, expected_protocol);
    assert_eq!(recs[0].command, Command::Udp);
    assert_eq!(recs[0].port, 53);
    drop(control);
}

#[tokio::test]
async fn socks5_udp_dns_over_vless_ws() {
    let dns_addr = start_mock_dns().await;
    let config = vless_config(
        SocketAddr::from(([127, 0, 0, 1], 1)),
        None,
        false,
        "/video/udp?ed=2560",
        None,
    );
    run_udp_dns_test(config, dns_addr, "vless").await;
}

#[tokio::test]
async fn socks5_udp_dns_over_trojan_ws() {
    let dns_addr = start_mock_dns().await;
    let config = trojan_config(
        SocketAddr::from(([127, 0, 0, 1], 1)),
        None,
        false,
        "/trojan-udp?ed=2560",
        None,
    );
    run_udp_dns_test(config, dns_addr, "trojan").await;
}
