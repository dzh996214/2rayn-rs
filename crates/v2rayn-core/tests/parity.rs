use bytes::BytesMut;
use serde::Deserialize;
use v2rayn_core::protocol::trojan::{self, TrojanProtocol};
use v2rayn_core::protocol::vless::{self, VlessProtocol};
use v2rayn_core::protocol::{Command, ProxyProtocol};
use v2rayn_core::transport::decode_early_data;
use v2rayn_core::{Address, TargetAddr};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    uuid: String,
    password: String,
    sha224: Vec<ShaVector>,
    vless_parse: Vec<VlessVector>,
    trojan_parse: Vec<TrojanVector>,
    early_data: Vec<EarlyVector>,
}

#[derive(Deserialize)]
struct ShaVector {
    input: String,
    hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessVector {
    name: String,
    uuid: String,
    data_hex: String,
    expected: VlessExpected,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrojanVector {
    name: String,
    password: String,
    data_hex: String,
    expected: TrojanExpected,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessExpected {
    has_error: bool,
    message: Option<String>,
    address_type: Option<u8>,
    port: Option<u16>,
    hostname: Option<String>,
    #[serde(rename = "isUDP")]
    is_udp: Option<bool>,
    raw_index: Option<usize>,
    version: Option<u8>,
    raw_client_data_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrojanExpected {
    has_error: bool,
    message: Option<String>,
    address_type: Option<u8>,
    port: Option<u16>,
    hostname: Option<String>,
    #[serde(rename = "isUDP")]
    is_udp: Option<bool>,
    raw_index: Option<usize>,
    raw_client_data_hex: Option<String>,
}

#[derive(Deserialize)]
struct EarlyVector {
    name: String,
    header: String,
    uuid: String,
    password: String,
    expected: EarlyExpected,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EarlyExpected {
    error: Option<String>,
    bytes_hex: Option<String>,
}

fn load_vectors() -> Vectors {
    let raw = include_str!("parity/protocol_vectors.json");
    serde_json::from_str(raw).expect("parse protocol_vectors.json")
}

#[test]
fn sha224_matches_worker_reference() {
    let vectors = load_vectors();
    for case in &vectors.sha224 {
        assert_eq!(trojan::sha224_hex(&case.input), case.hex, "input {:?}", case.input);
    }
}

#[test]
fn vless_parse_matches_worker_reference() {
    let vectors = load_vectors();
    for case in &vectors.vless_parse {
        let data = hex::decode(&case.data_hex).expect("hex");
        match vless::parse_request(&data, &case.uuid) {
            Ok(parsed) => {
                assert!(!case.expected.has_error, "{}: expected error, got {:?}", case.name, parsed);
                assert_eq!(Some(parsed.address_type), case.expected.address_type, "{}", case.name);
                assert_eq!(Some(parsed.port), case.expected.port, "{}", case.name);
                assert_eq!(Some(parsed.hostname.clone()), case.expected.hostname, "{}", case.name);
                assert_eq!(Some(parsed.is_udp), case.expected.is_udp, "{}", case.name);
                assert_eq!(Some(parsed.raw_index), case.expected.raw_index, "{}", case.name);
                assert_eq!(Some(parsed.version), case.expected.version, "{}", case.name);
                let raw = hex::encode(&data[parsed.raw_index..]);
                assert_eq!(Some(raw), case.expected.raw_client_data_hex, "{}", case.name);
            }
            Err(message) => {
                assert!(case.expected.has_error, "{}: expected ok, got error {message}", case.name);
                assert_eq!(Some(message), case.expected.message, "{}", case.name);
            }
        }
    }
}

#[test]
fn trojan_parse_matches_worker_reference() {
    let vectors = load_vectors();
    for case in &vectors.trojan_parse {
        let data = hex::decode(&case.data_hex).expect("hex");
        match trojan::parse_request(&data, &case.password) {
            Ok(parsed) => {
                assert!(!case.expected.has_error, "{}: expected error, got {:?}", case.name, parsed);
                assert_eq!(Some(parsed.address_type), case.expected.address_type, "{}", case.name);
                assert_eq!(Some(parsed.port), case.expected.port, "{}", case.name);
                assert_eq!(Some(parsed.hostname.clone()), case.expected.hostname, "{}", case.name);
                assert_eq!(Some(parsed.is_udp), case.expected.is_udp, "{}", case.name);
                assert_eq!(Some(parsed.raw_index), case.expected.raw_index, "{}", case.name);
                let raw = hex::encode(&data[parsed.raw_index..]);
                assert_eq!(Some(raw), case.expected.raw_client_data_hex, "{}", case.name);
            }
            Err(message) => {
                assert!(case.expected.has_error, "{}: expected ok, got error {message}", case.name);
                assert_eq!(Some(message), case.expected.message, "{}", case.name);
            }
        }
    }
}

#[test]
fn early_data_matches_worker_reference() {
    let vectors = load_vectors();
    for case in &vectors.early_data {
        let result = decode_early_data(&case.header, &case.uuid, &case.password);
        match result {
            Ok(Some(bytes)) => {
                assert!(case.expected.error.is_none(), "{}: expected error {:?}", case.name, case.expected.error);
                assert_eq!(Some(hex::encode(&bytes)), case.expected.bytes_hex, "{}", case.name);
            }
            Ok(None) => {
                assert!(case.expected.error.is_none(), "{}: expected error {:?}", case.name, case.expected.error);
                assert_eq!(None, case.expected.bytes_hex, "{}", case.name);
            }
            Err(err) => {
                assert_eq!(Some(err), case.expected.error, "{}", case.name);
                assert_eq!(None, case.expected.bytes_hex, "{}", case.name);
            }
        }
    }
}

#[test]
fn vless_encoder_golden_bytes_and_roundtrip() {
    let vectors = load_vectors();
    let uuid = &vectors.uuid;
    let proto = VlessProtocol::from_str(uuid).expect("uuid");
    let target = TargetAddr::ip("1.2.3.4".parse::<std::net::IpAddr>().unwrap(), 80);
    let encoded = proto
        .encode_request(&target, Command::Tcp, b"hello")
        .expect("encode");
    let expected = hex::decode("00b831381d63244d53ad4f8cda48b3081100010050010102030468656c6c6f").unwrap();
    assert_eq!(encoded.as_ref(), expected.as_slice());

    let parsed = vless::parse_request(&encoded, uuid).expect("parse own request");
    assert_eq!(parsed.hostname, "1.2.3.4");
    assert_eq!(parsed.port, 80);
    assert!(!parsed.is_udp);
    assert_eq!(&encoded[parsed.raw_index..], b"hello");

    let domain = TargetAddr::domain("example.com", 443);
    let encoded = proto.encode_request(&domain, Command::Tcp, b"").expect("encode");
    let parsed = vless::parse_request(&encoded, uuid).expect("parse domain");
    assert_eq!(parsed.address_type, 2);
    assert_eq!(parsed.hostname, "example.com");
    assert_eq!(parsed.port, 443);

    let ipv6 = TargetAddr::ip("2001:db8::1".parse::<std::net::IpAddr>().unwrap(), 8443);
    let encoded = proto.encode_request(&ipv6, Command::Udp, b"x").expect("encode");
    let parsed = vless::parse_request(&encoded, uuid).expect("parse ipv6");
    assert_eq!(parsed.address_type, 3);
    assert_eq!(parsed.hostname, "2001:db8:0:0:0:0:0:1");
    assert!(parsed.is_udp);
    assert_eq!(&encoded[parsed.raw_index..], b"x");
}

#[test]
fn trojan_encoder_golden_bytes_and_roundtrip() {
    let vectors = load_vectors();
    let password = &vectors.password;
    let proto = TrojanProtocol::new(password.clone());
    let target = TargetAddr::ip("1.2.3.4".parse::<std::net::IpAddr>().unwrap(), 80);
    let encoded = proto
        .encode_request(&target, Command::Tcp, b"hello")
        .expect("encode");
    let hash = trojan::sha224_hex(password);
    let mut expected = Vec::new();
    expected.extend_from_slice(hash.as_bytes());
    expected.extend_from_slice(b"\r\n\x01\x01\x01\x02\x03\x04\x00\x50\r\nhello");
    assert_eq!(encoded.as_ref(), expected.as_slice());

    let parsed = trojan::parse_request(&encoded, password).expect("parse own request");
    assert_eq!(parsed.hostname, "1.2.3.4");
    assert_eq!(parsed.port, 80);
    assert!(!parsed.is_udp);
    assert_eq!(&encoded[parsed.raw_index..], b"hello");

    let domain = TargetAddr::domain("example.com", 443);
    let encoded = proto.encode_request(&domain, Command::Udp, b"q").expect("encode");
    let parsed = trojan::parse_request(&encoded, password).expect("parse domain");
    assert_eq!(parsed.address_type, 3);
    assert_eq!(parsed.hostname, "example.com");
    assert!(parsed.is_udp);
    assert_eq!(&encoded[parsed.raw_index..], b"q");
}

#[test]
fn udp_framing_roundtrip() {
    let vectors = load_vectors();
    let vless = VlessProtocol::from_str(&vectors.uuid).unwrap();
    let target = TargetAddr::ip("8.8.8.8".parse::<std::net::IpAddr>().unwrap(), 53);
    let mut frame = vless.encode_udp(&target, b"query").unwrap();
    let mut buf = BytesMut::from(&frame[..]);
    let out = vless.decode_udp(&target, &mut buf).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, target);
    assert_eq!(out[0].1.as_ref(), b"query");
    assert!(buf.is_empty());
    frame.clear();

    let trojan = TrojanProtocol::new(vectors.password.clone());
    let frame = trojan.encode_udp(&target, b"query").unwrap();
    let mut buf = BytesMut::from(&frame[..]);
    let out = trojan.decode_udp(&target, &mut buf).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, target);
    assert_eq!(out[0].1.as_ref(), b"query");
    assert!(buf.is_empty());
}

#[test]
fn share_link_parsing() {
    let link = format!(
        "vless://{}@example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2Fvideo%2Ftoken%3Fed%3D2560#node",
        load_vectors().uuid
    );
    let config = v2rayn_core::parse_share_link(&link).expect("parse vless link");
    assert_eq!(config.server, "example.com");
    assert_eq!(config.port, 443);
    assert!(config.tls);
    assert_eq!(config.sni.as_deref(), Some("cdn.example.com"));
    assert_eq!(config.ws_host.as_deref(), Some("cdn.example.com"));
    assert_eq!(config.ws_path, "/video/token?ed=2560");
    assert_eq!(config.early_data, Some(2560));
    let (path, limit) = config.ws_request_path();
    assert_eq!(path, "/video/token?ed=2560");
    assert_eq!(limit, Some(2560));

    let trojan = "trojan://p%40ss@example.com:8443?security=tls&type=ws&path=%2Fws&sni=example.com&alpn=http%2F1.1#t";
    let config = v2rayn_core::parse_share_link(trojan).expect("parse trojan link");
    assert_eq!(config.port, 8443);
    assert_eq!(config.ws_path, "/ws");
    assert_eq!(config.alpn, vec!["http/1.1".to_string()]);
    assert_eq!(config.early_data, None);
    match config.protocol {
        v2rayn_core::ProtocolConfig::Trojan { password } => assert_eq!(password, "p@ss"),
        other => panic!("unexpected protocol: {other:?}"),
    }

    let plain = format!("vless://{}@127.0.0.1:8080?security=none&type=ws&path=%2F&ed=2048", load_vectors().uuid);
    let config = v2rayn_core::parse_share_link(&plain).expect("parse plain link");
    assert!(!config.tls);
    assert_eq!(config.early_data, Some(2048));
    let (path, limit) = config.ws_request_path();
    assert_eq!(path, "/?ed=2048");
    assert_eq!(limit, Some(2048));

    let unsupported = format!("vless://{}@example.com:443?security=reality&type=ws&path=%2F", load_vectors().uuid);
    assert!(v2rayn_core::parse_share_link(&unsupported).is_err());
    let xhttp = format!("vless://{}@example.com:443?security=tls&type=xhttp&path=%2F", load_vectors().uuid);
    let config = v2rayn_core::parse_share_link(&xhttp).expect("parse xhttp link");
    assert_eq!(config.transport, v2rayn_core::proxy::TransportKind::Xhttp);
    let _ = Address::Domain("x".into());
}
