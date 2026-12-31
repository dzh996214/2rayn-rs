#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use v2rayn_app_lib::tun::{linux::LinuxTun, start_tun_stack};
use v2rayn_core::mock_worker::{build_server_tls_config, MockWorker, MockWorkerConfig};
use v2rayn_core::transport::BoxedTransport;
use v2rayn_core::{Outbound, ProtocolConfig, ProxyConfig, ProxyOutbound, TargetAddr};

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

/// Rewrites every TCP destination to the echo server and answers DNS with a canned reply, so the
/// test can exercise the TUN stack without depending on external hosts.
struct RewriteOutbound {
    inner: Arc<dyn Outbound>,
    echo: SocketAddr,
    dns_reply: Vec<u8>,
}

#[async_trait::async_trait]
impl Outbound for RewriteOutbound {
    async fn connect_tcp(&self, _target: &TargetAddr) -> v2rayn_core::Result<BoxedTransport> {
        self.inner
            .connect_tcp(&TargetAddr::from_host_port("127.0.0.1", self.echo.port()))
            .await
    }

    async fn dns_query(
        &self,
        _server: &TargetAddr,
        _query: &[u8],
    ) -> v2rayn_core::Result<bytes::Bytes> {
        Ok(bytes::Bytes::from(self.dns_reply.clone()))
    }
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ip {} 失败: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[tokio::test]
async fn tun_stack_relays_tcp_and_dns_through_outbound() {
    let echo_addr = start_echo_server().await;
    let (worker_addr, ca_pem) = start_worker().await;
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
    let inner: Arc<dyn Outbound> = Arc::new(ProxyOutbound::new(config).unwrap());
    let dns_reply = b"tun-dns-reply".to_vec();
    let outbound: Arc<dyn Outbound> = Arc::new(RewriteOutbound {
        inner,
        echo: echo_addr,
        dns_reply: dns_reply.clone(),
    });

    let tun_name = "v2tun0";
    let _ = run_ip(&["link", "del", tun_name]);
    let device = match LinuxTun::open(tun_name) {
        Ok(device) => device,
        Err(e) => {
            eprintln!("跳过 TUN 集成测试（无法创建 {tun_name}，需要 root / CAP_NET_ADMIN）: {e}");
            return;
        }
    };
    run_ip(&["addr", "add", "198.18.0.1/30", "dev", tun_name]).expect("addr add");
    run_ip(&["link", "set", tun_name, "up"]).expect("link up");
    run_ip(&["route", "add", "10.99.0.0/24", "dev", tun_name]).expect("route test subnet");
    run_ip(&["route", "add", "198.18.0.2/32", "dev", tun_name]).expect("route dns");

    let stack = start_tun_stack(device, outbound, 1500, None)
        .await
        .expect("start tun stack");

    // TCP: host client -> 10.99.0.1:8080 (routed into the TUN) -> netstack -> outbound -> echo.
    let mut client = TcpStream::connect("10.99.0.1:8080")
        .await
        .expect("connect through tun");
    client.write_all(b"hello-tun-tcp").await.unwrap();
    let mut echoed = vec![0u8; b"hello-tun-tcp".len()];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut echoed))
        .await
        .expect("tun tcp timeout")
        .expect("tun tcp read");
    assert_eq!(&echoed, b"hello-tun-tcp");
    drop(client);

    // UDP DNS: host query to 198.18.0.2:53 -> netstack -> outbound.dns_query -> canned reply.
    let sock = UdpSocket::bind("198.18.0.1:0").await.expect("bind dns client");
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    sock.send_to(query, "198.18.0.2:53").await.unwrap();
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf))
        .await
        .expect("tun dns timeout")
        .expect("tun dns recv");
    assert_eq!(&buf[..n], &dns_reply[..]);
    assert_eq!(from.to_string(), "198.18.0.2:53");

    stack.stop();
    let _ = run_ip(&["link", "del", tun_name]);
}
