use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use url::Url;
use v2rayn_core::proxy::{ProtocolConfig, TransportKind};
use v2rayn_core::parse_share_link;

use crate::Node;

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in bytes {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn export_index_id(id: &str) -> String {
    let hash = fnv1a(id.as_bytes());
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash.to_be_bytes())
}

fn link_query_value(link: &str, keys: &[&str]) -> Option<String> {
    let url = Url::parse(link).ok()?;
    for (k, v) in url.query_pairs() {
        if keys.iter().any(|key| k.eq_ignore_ascii_case(key)) {
            let value = v.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn remove_empty(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(child) = map.get_mut(&key) {
                    remove_empty(child);
                    if is_empty(child) {
                        map.remove(&key);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                remove_empty(item);
            }
            items.retain(|item| !is_empty(item));
        }
        _ => {}
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Object(map) => map.is_empty(),
        Value::Array(items) => items.is_empty(),
        _ => false,
    }
}

fn config_type_lower(protocol: &ProtocolConfig) -> (&'static str, u32) {
    match protocol {
        ProtocolConfig::Vless { .. } => ("vless", 5),
        ProtocolConfig::Trojan { .. } => ("trojan", 6),
        ProtocolConfig::Shadowsocks { .. } => ("shadowsocks", 3),
    }
}

/// Builds a v2rayN internal share link: `v2rayn://<type>/<base64url(json)>`
/// (same layout as v2rayN's InnerFmt.ToUriSingle).
pub fn node_to_inner_link(node: &Node) -> Result<String, String> {
    let cfg = parse_share_link(&node.link).map_err(|e| format!("解析节点失败: {e}"))?;
    let (type_name, config_type) = config_type_lower(&cfg.protocol);
    let mut root = Map::new();
    root.insert("IndexId".into(), json!(export_index_id(&node.id)));
    root.insert("ConfigType".into(), json!(config_type));
    root.insert("CoreType".into(), json!(2));
    root.insert("ConfigVersion".into(), json!(4));
    root.insert("DisplayLog".into(), json!(true));
    root.insert("Remarks".into(), json!(node.name));
    root.insert("Address".into(), json!(cfg.server));
    root.insert("Port".into(), json!(cfg.port));
    root.insert(
        "AllowInsecure".into(),
        json!(if cfg.allow_insecure { "true" } else { "false" }),
    );

    let mut proto_extra = Map::new();
    match &cfg.protocol {
        ProtocolConfig::Vless { uuid } => {
            root.insert("Password".into(), json!(uuid));
            proto_extra.insert("VlessEncryption".into(), json!("none"));
        }
        ProtocolConfig::Trojan { password } => {
            root.insert("Password".into(), json!(password));
        }
        ProtocolConfig::Shadowsocks { password, method } => {
            root.insert("Password".into(), json!(password));
            proto_extra.insert("SsMethod".into(), json!(method.name()));
        }
    }

    let network = match cfg.transport {
        TransportKind::Ws => "ws",
        TransportKind::Grpc => "grpc",
        TransportKind::Xhttp => "xhttp",
    };
    root.insert("Network".into(), json!(network));
    if cfg.tls {
        root.insert("StreamSecurity".into(), json!("tls"));
    }
    if let Some(sni) = cfg.sni.clone().filter(|s| !s.is_empty()) {
        root.insert("Sni".into(), json!(sni));
    }
    if !cfg.alpn.is_empty() {
        root.insert("Alpn".into(), json!(cfg.alpn.join(",")));
    }
    if let Some(fp) = link_query_value(&node.link, &["fp", "fingerprint"]) {
        root.insert("Fingerprint".into(), json!(fp));
    }
    if let Some(list) = &cfg.ech_config_list {
        if !list.is_empty() {
            root.insert(
                "EchConfigList".into(),
                json!(base64::engine::general_purpose::STANDARD.encode(list)),
            );
        }
    }

    let mut transport_extra = Map::new();
    match cfg.transport {
        TransportKind::Ws => {
            if let Some(host) = cfg.ws_host.clone().filter(|s| !s.is_empty()) {
                transport_extra.insert("Host".into(), json!(host));
            }
            if !cfg.ws_path.is_empty() {
                transport_extra.insert("Path".into(), json!(cfg.ws_path));
            }
        }
        TransportKind::Grpc => {
            let service = cfg.ws_path.trim_start_matches('/').to_string();
            if !service.is_empty() {
                transport_extra.insert("GrpcServiceName".into(), json!(service));
            }
            if let Some(authority) = cfg.ws_host.clone().filter(|s| !s.is_empty()) {
                transport_extra.insert("GrpcAuthority".into(), json!(authority));
            }
        }
        TransportKind::Xhttp => {
            if let Some(host) = cfg.ws_host.clone().filter(|s| !s.is_empty()) {
                transport_extra.insert("Host".into(), json!(host));
            }
            if !cfg.ws_path.is_empty() {
                transport_extra.insert("Path".into(), json!(cfg.ws_path));
            }
            transport_extra.insert("XhttpMode".into(), json!("stream-one"));
        }
    }
    if !proto_extra.is_empty() {
        root.insert("ProtoExtraObj".into(), Value::Object(proto_extra));
    }
    if !transport_extra.is_empty() {
        root.insert("TransportExtraObj".into(), Value::Object(transport_extra));
    }

    let mut value = Value::Object(root);
    remove_empty(&mut value);
    let text = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    let encoded = URL_SAFE_NO_PAD.encode(text.as_bytes());
    Ok(format!("v2rayn://{type_name}/{encoded}"))
}

pub fn export_inner_links(nodes: &[Node]) -> Result<String, String> {
    let mut lines = Vec::new();
    let mut errors = Vec::new();
    for node in nodes {
        if !node.supported {
            continue;
        }
        match node_to_inner_link(node) {
            Ok(link) => lines.push(link),
            Err(e) => errors.push(format!("{}: {e}", node.name)),
        }
    }
    if lines.is_empty() {
        return Err(if errors.is_empty() {
            "没有可导出的节点".to_string()
        } else {
            format!("导出失败: {}", errors.join("; "))
        });
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_from_link;

    const VLESS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&fp=chrome&type=ws&host=example.com&path=%2Fws%3Fed%3D2048#Tokyo-01";
    const TROJAN: &str = "trojan://secret-pass@trojan.example.com:443?security=tls&type=ws&path=%2Ftr#Trojan-01";
    const SS: &str = "ss://YWVzLTEyOC1nY206cGFzcw==@ss.example.com:443#SS-01";
    const XHTTP: &str = "vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?encryption=none&security=tls&sni=xhttp.example.com&type=xhttp&host=xhttp.example.com&path=%2Fxhttp%3Fmode%3Dstream-one#XHTTP-01";
    const GRPC: &str = "trojan://secret-pass@grpc.example.com:443?security=tls&type=grpc&servicename=mysvc&authority=grpc.example.com#gRPC-01";

    fn decode(link: &str) -> (String, Value) {
        let rest = link.strip_prefix("v2rayn://").expect("scheme");
        let (kind, payload) = rest.split_once('/').expect("slash");
        let bytes = URL_SAFE_NO_PAD.decode(payload.as_bytes()).expect("base64url");
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        (kind.to_string(), value)
    }

    #[test]
    fn exports_v2rayn_internal_links() {
        let node = node_from_link(VLESS, None);
        let link = node_to_inner_link(&node).unwrap();
        let (kind, v) = decode(&link);
        assert_eq!(kind, "vless");
        assert_eq!(v["ConfigType"], 5);
        assert_eq!(v["ConfigVersion"], 4);
        assert_eq!(v["Remarks"], "Tokyo-01");
        assert_eq!(v["Address"], "example.com");
        assert_eq!(v["Port"], 443);
        assert_eq!(v["Password"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(v["Network"], "ws");
        assert_eq!(v["StreamSecurity"], "tls");
        assert_eq!(v["Sni"], "example.com");
        assert_eq!(v["AllowInsecure"], "false");
        assert_eq!(v["Fingerprint"], "chrome");
        assert_eq!(v["ProtoExtraObj"]["VlessEncryption"], "none");
        assert_eq!(v["TransportExtraObj"]["Host"], "example.com");
        assert!(v["TransportExtraObj"]["Path"].as_str().unwrap().starts_with("/ws"));
        assert!(v.get("Username").is_none(), "empty fields removed");
        assert_eq!(v["IndexId"].as_str().unwrap().len(), 6);

        let trojan = node_from_link(TROJAN, None);
        let link = node_to_inner_link(&trojan).unwrap();
        let (kind, v) = decode(&link);
        assert_eq!(kind, "trojan");
        assert_eq!(v["ConfigType"], 6);
        assert_eq!(v["Password"], "secret-pass");
        assert_eq!(v["TransportExtraObj"]["Path"], "/tr");

        let ss = node_from_link(SS, None);
        let link = node_to_inner_link(&ss).unwrap();
        let (kind, v) = decode(&link);
        assert_eq!(kind, "shadowsocks");
        assert_eq!(v["ConfigType"], 3);
        assert_eq!(v["ProtoExtraObj"]["SsMethod"], "aes-128-gcm");
        assert_eq!(v["Password"], "pass");

        let xhttp = node_from_link(XHTTP, None);
        let (_, v) = decode(&node_to_inner_link(&xhttp).unwrap());
        assert_eq!(v["Network"], "xhttp");
        assert_eq!(v["TransportExtraObj"]["XhttpMode"], "stream-one");

        let grpc = node_from_link(GRPC, None);
        let (_, v) = decode(&node_to_inner_link(&grpc).unwrap());
        assert_eq!(v["Network"], "grpc");
        assert_eq!(v["TransportExtraObj"]["GrpcServiceName"], "mysvc");
        assert_eq!(v["TransportExtraObj"]["GrpcAuthority"], "grpc.example.com");
    }

    #[test]
    fn exports_multiple_lines_and_skips_unsupported() {
        let good = node_from_link(VLESS, None);
        let mut bad = node_from_link(VLESS, None);
        bad.supported = false;
        let text = export_inner_links(&[good.clone(), bad]).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.starts_with("v2rayn://vless/"));
        assert!(export_inner_links(&[]).is_err());
    }
}
