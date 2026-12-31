use std::collections::HashMap;

use base64::Engine;
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;

use crate::error::{Error, Result};
use crate::link::{normalize_ws_path, parse_ed_from_path, parse_ss_plugin, set_path_query};
use crate::protocol::vless::Uuid;
use crate::proxy::{ProtocolConfig, ProxyConfig, TransportKind};
use crate::transport::ss::SsMethod;

pub use crate::outbound::proxy_ip::{parse_preferred_ip_list, ChainProxy, PreferredIpEntry};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionFormat {
    Auto,
    Base64,
    Plain,
    Clash,
    Surge,
    SingBox,
    Shadowrocket,
}

#[derive(Debug, Default)]
pub struct SubscriptionParse {
    pub configs: Vec<ProxyConfig>,
    pub errors: Vec<String>,
}

fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut padded = cleaned.replace('-', "+").replace('_', "/");
    let rem = padded.len() % 4;
    if rem == 1 {
        return None;
    }
    if rem != 0 {
        padded.push_str(&"=".repeat(4 - rem));
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .ok()
}

fn decode_base64_any(input: &str) -> Option<String> {
    String::from_utf8(decode_base64_bytes(input)?).ok()
}

fn detect_format(content: &str) -> SubscriptionFormat {
    let text = content.trim_start_matches('\u{feff}').trim();
    if text.starts_with('{') {
        return SubscriptionFormat::SingBox;
    }
    if text
        .lines()
        .any(|line| line.trim().starts_with("proxies:"))
    {
        return SubscriptionFormat::Clash;
    }
    if text.lines().any(|line| line.trim() == "[Proxy]")
        || text.lines().any(|line| surge_line_type(line).is_some())
    {
        return SubscriptionFormat::Surge;
    }
    if text.contains("://") {
        return SubscriptionFormat::Plain;
    }
    if decode_base64_any(text).is_some() {
        return SubscriptionFormat::Base64;
    }
    SubscriptionFormat::Auto
}

/// Parses a subscription payload with automatic format detection.
pub fn parse_subscription(content: &str) -> Result<Vec<ProxyConfig>> {
    let parsed = parse_subscription_lenient(content, SubscriptionFormat::Auto);
    if parsed.configs.is_empty() && !parsed.errors.is_empty() {
        return Err(Error::Config(format!(
            "no valid proxies in subscription: {}",
            parsed.errors.join("; ")
        )));
    }
    if parsed.configs.is_empty() {
        return Err(Error::Config("subscription contains no proxies".into()));
    }
    Ok(parsed.configs)
}

/// Parses a subscription payload, collecting per-entry errors instead of failing the whole list.
pub fn parse_subscription_lenient(content: &str, format: SubscriptionFormat) -> SubscriptionParse {
    let mut parsed = SubscriptionParse::default();
    let format = if format == SubscriptionFormat::Auto {
        detect_format(content)
    } else {
        format
    };
    match format {
        SubscriptionFormat::Auto => {
            parsed.errors.push("unrecognized subscription format".into());
        }
        SubscriptionFormat::Base64 => {
            match decode_base64_any(content) {
                Some(decoded) => {
                    let inner = detect_format(&decoded);
                    match inner {
                        SubscriptionFormat::Clash => parse_clash(&decoded, &mut parsed),
                        SubscriptionFormat::Surge => parse_surge(&decoded, &mut parsed),
                        SubscriptionFormat::SingBox => parse_singbox(&decoded, &mut parsed),
                        _ => parse_uri_list(&decoded, &mut parsed),
                    }
                }
                None => parsed.errors.push("invalid base64 subscription body".into()),
            }
        }
        SubscriptionFormat::Plain | SubscriptionFormat::Shadowrocket => {
            if content.contains("://") {
                parse_uri_list(content, &mut parsed);
            } else if let Some(decoded) = decode_base64_any(content) {
                parse_uri_list(&decoded, &mut parsed);
            } else {
                parse_uri_list(content, &mut parsed);
            }
        }
        SubscriptionFormat::Clash => parse_clash(content, &mut parsed),
        SubscriptionFormat::Surge => parse_surge(content, &mut parsed),
        SubscriptionFormat::SingBox => parse_singbox(content, &mut parsed),
    }
    parsed
}

fn parse_uri_list(text: &str, out: &mut SubscriptionParse) {
    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains("://") {
            match crate::link::parse_share_link(line) {
                Ok(cfg) => out.configs.push(cfg),
                Err(e) => out.errors.push(format!("line: {e}")),
            }
        } else {
            for token in line.split_whitespace() {
                if token.contains("://") {
                    match crate::link::parse_share_link(token) {
                        Ok(cfg) => out.configs.push(cfg),
                        Err(e) => out.errors.push(format!("line: {e}")),
                    }
                }
            }
        }
    }
}

fn parse_bool_str(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn yaml_str(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_bool(v: &YamlValue) -> Option<bool> {
    match v {
        YamlValue::Bool(b) => Some(*b),
        YamlValue::String(s) => parse_bool_str(s),
        YamlValue::Number(n) => n.as_i64().map(|x| x != 0),
        _ => None,
    }
}

fn yaml_host_header(headers: &YamlValue) -> Option<String> {
    let map = headers.as_mapping()?;
    for (k, v) in map {
        let key = yaml_str(k)?;
        if key.eq_ignore_ascii_case("host") {
            return yaml_str(v).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        }
    }
    None
}

fn yaml_alpn(v: &YamlValue) -> Vec<String> {
    match v {
        YamlValue::Sequence(seq) => seq
            .iter()
            .filter_map(yaml_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        YamlValue::String(s) => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn json_str(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn json_bool(v: &JsonValue) -> Option<bool> {
    match v {
        JsonValue::Bool(b) => Some(*b),
        JsonValue::String(s) => parse_bool_str(s),
        JsonValue::Number(n) => n.as_i64().map(|x| x != 0),
        _ => None,
    }
}

fn json_u64(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::Number(n) => n.as_u64(),
        JsonValue::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_host_header(headers: &JsonValue) -> Option<String> {
    let map = headers.as_object()?;
    for (k, v) in map {
        if k.eq_ignore_ascii_case("host") {
            return json_str(v)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }
    None
}

fn json_alpn(v: &JsonValue) -> Vec<String> {
    match v {
        JsonValue::Array(arr) => arr
            .iter()
            .filter_map(json_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        JsonValue::String(s) => s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn ss_method(name: &str) -> Result<SsMethod> {
    SsMethod::parse(name.trim())
        .ok_or_else(|| Error::Config(format!("unsupported shadowsocks method: {name}")))
}

fn vless_uuid(raw: &str) -> Result<String> {
    Ok(Uuid::parse(raw.trim())?.to_hyphenated_lower())
}

fn finish_config(mut cfg: ProxyConfig) -> Result<ProxyConfig> {
    cfg.server = cfg.server.trim().to_string();
    if cfg.server.is_empty() {
        return Err(Error::Config("proxy is missing a server".into()));
    }
    if cfg.port == 0 {
        return Err(Error::Config("proxy port must be non-zero".into()));
    }
    cfg.ws_path = normalize_ws_path(cfg.ws_path);
    if let ProtocolConfig::Shadowsocks { method, .. } = &cfg.protocol {
        if cfg.transport != TransportKind::Ws {
            return Err(Error::Config(
                "shadowsocks is only supported over WebSocket".into(),
            ));
        }
        cfg.ws_path = set_path_query(&cfg.ws_path, "enc", method.name());
        cfg.early_data = Some(0);
    } else if cfg.transport != TransportKind::Ws {
        cfg.early_data = Some(0);
    } else if cfg.early_data.is_none() {
        cfg.early_data = parse_ed_from_path(&cfg.ws_path);
    }
    Ok(cfg)
}

fn build_ss(
    server: &str,
    port: u16,
    method: &str,
    password: &str,
    tls: bool,
    host: Option<String>,
    path: String,
    sni: Option<String>,
    alpn: Vec<String>,
) -> Result<ProxyConfig> {
    if password.is_empty() {
        return Err(Error::Config("shadowsocks password is empty".into()));
    }
    let method = ss_method(method)?;
    let mut cfg = ProxyConfig::new(
        ProtocolConfig::Shadowsocks {
            password: password.to_string(),
            method,
        },
        server,
        port,
    );
    cfg.transport = TransportKind::Ws;
    cfg.tls = tls;
    cfg.sni = sni.filter(|s| !s.is_empty());
    cfg.alpn = alpn;
    cfg.ws_path = path;
    cfg.ws_host = host.filter(|s| !s.is_empty());
    cfg.early_data = Some(0);
    finish_config(cfg)
}

fn parse_clash(content: &str, out: &mut SubscriptionParse) {
    let root: YamlValue = match serde_yaml::from_str(content) {
        Ok(v) => v,
        Err(e) => {
            out.errors.push(format!("clash yaml: {e}"));
            return;
        }
    };
    let Some(proxies) = root.get("proxies").and_then(|v| v.as_sequence()) else {
        out.errors.push("clash config has no proxies list".into());
        return;
    };
    for item in proxies {
        let name = item
            .get("name")
            .and_then(yaml_str)
            .unwrap_or_else(|| "clash-proxy".to_string());
        match parse_clash_proxy(item) {
            Ok(cfg) => out.configs.push(cfg),
            Err(e) => out.errors.push(format!("{name}: {e}")),
        }
    }
}

fn parse_clash_proxy(item: &YamlValue) -> Result<ProxyConfig> {
    let kind = item
        .get("type")
        .and_then(yaml_str)
        .ok_or_else(|| Error::Config("missing type".into()))?
        .trim()
        .to_ascii_lowercase();
    let server = item
        .get("server")
        .and_then(yaml_str)
        .ok_or_else(|| Error::Config("missing server".into()))?;
    let port = item
        .get("port")
        .and_then(yaml_str)
        .and_then(|s| s.trim().parse::<u16>().ok())
        .ok_or_else(|| Error::Config("invalid port".into()))?;
    let allow_insecure = item
        .get("skip-cert-verify")
        .and_then(yaml_bool)
        .unwrap_or(false);
    if item.get("reality-opts").is_some() {
        return Err(Error::Config("reality is not supported".into()));
    }
    let sni = item
        .get("servername")
        .or_else(|| item.get("sni"))
        .or_else(|| item.get("peer"))
        .and_then(yaml_str)
        .filter(|s| !s.is_empty());
    let alpn = item.get("alpn").map(yaml_alpn).unwrap_or_default();
    let ech_config_list = item
        .get("ech-opts")
        .filter(|opts| opts.get("enable").and_then(yaml_bool) != Some(false))
        .and_then(|opts| opts.get("config"))
        .and_then(yaml_str)
        .and_then(|encoded| decode_base64_bytes(&encoded));
    match kind.as_str() {
        "vless" | "trojan" => {
            let flow = item.get("flow").and_then(yaml_str).unwrap_or_default();
            if !flow.trim().is_empty() {
                return Err(Error::Config(format!("unsupported flow: {flow}")));
            }
            if let Some(enc) = item.get("encryption").and_then(yaml_str) {
                if kind == "vless" && !enc.is_empty() && enc != "none" {
                    return Err(Error::Config(format!(
                        "unsupported vless encryption: {enc}"
                    )));
                }
            }
            let protocol = if kind == "vless" {
                let raw_uuid = item
                    .get("uuid")
                    .and_then(yaml_str)
                    .ok_or_else(|| Error::Config("missing uuid".into()))?;
                ProtocolConfig::Vless {
                    uuid: vless_uuid(&raw_uuid)?,
                }
            } else {
                let password = item
                    .get("password")
                    .and_then(yaml_str)
                    .ok_or_else(|| Error::Config("missing password".into()))?;
                if password.is_empty() {
                    return Err(Error::Config("empty trojan password".into()));
                }
                ProtocolConfig::Trojan { password }
            };
            let network = item
                .get("network")
                .and_then(yaml_str)
                .unwrap_or_else(|| "ws".to_string())
                .trim()
                .to_ascii_lowercase();
            let (transport, ws_path, ws_host, early_data) = match network.as_str() {
                "ws" | "websocket" => {
                    let opts = item.get("ws-opts");
                    let path = opts
                        .and_then(|o| o.get("path"))
                        .and_then(yaml_str)
                        .unwrap_or_else(|| "/".to_string());
                    let host = opts
                        .and_then(|o| o.get("headers"))
                        .and_then(yaml_host_header);
                    let early = opts
                        .and_then(|o| o.get("max-early-data"))
                        .and_then(yaml_str)
                        .and_then(|s| s.trim().parse::<usize>().ok())
                        .map(|n| if n == 0 { 0 } else { n });
                    (TransportKind::Ws, path, host, early)
                }
                "grpc" => {
                    let path = item
                        .get("grpc-opts")
                        .and_then(|o| o.get("grpc-service-name"))
                        .and_then(yaml_str)
                        .unwrap_or_else(|| "/".to_string());
                    (TransportKind::Grpc, path, None, Some(0))
                }
                "xhttp" | "http" => {
                    let opts = item.get("xhttp-opts").or_else(|| item.get("ws-opts"));
                    let path = opts
                        .and_then(|o| o.get("path"))
                        .and_then(yaml_str)
                        .unwrap_or_else(|| "/".to_string());
                    let host = opts
                        .and_then(|o| o.get("headers"))
                        .and_then(yaml_host_header)
                        .or_else(|| {
                            item.get("xhttp-opts")
                                .and_then(|o| o.get("host"))
                                .and_then(yaml_str)
                        });
                    (TransportKind::Xhttp, path, host, Some(0))
                }
                other => {
                    return Err(Error::Config(format!(
                        "unsupported clash network: {other}"
                    )))
                }
            };
            let tls = item
                .get("tls")
                .and_then(yaml_bool)
                .unwrap_or(kind == "trojan");
            let mut cfg = ProxyConfig::new(protocol, server, port);
            cfg.transport = transport;
            cfg.tls = tls;
            cfg.sni = sni;
            cfg.alpn = alpn;
            cfg.ws_path = ws_path;
            cfg.ws_host = ws_host;
            cfg.allow_insecure = allow_insecure;
            cfg.ech_config_list = ech_config_list;
            cfg.early_data = early_data;
            finish_config(cfg)
        }
        "ss" | "shadowsocks" => {
            let method = item
                .get("cipher")
                .or_else(|| item.get("method"))
                .and_then(yaml_str)
                .ok_or_else(|| Error::Config("missing cipher".into()))?;
            let password = item
                .get("password")
                .and_then(yaml_str)
                .ok_or_else(|| Error::Config("missing password".into()))?;
            let plugin = item
                .get("plugin")
                .and_then(yaml_str)
                .ok_or_else(|| Error::Config("ss proxy requires v2ray-plugin".into()))?;
            if plugin.trim().to_ascii_lowercase() != "v2ray-plugin" {
                return Err(Error::Config(format!(
                    "unsupported ss plugin: {}",
                    plugin.trim()
                )));
            }
            let mut tls = false;
            let mut host = None;
            let mut path = "/".to_string();
            if let Some(opts) = item.get("plugin-opts") {
                match opts {
                    YamlValue::String(s) => {
                        let (t, h, p) = parse_ss_plugin(&format!("v2ray-plugin;{s}"))?;
                        tls = t;
                        host = h;
                        path = p;
                    }
                    _ => {
                        if let Some(v) = opts.get("tls").and_then(yaml_bool) {
                            tls = v;
                        }
                        if let Some(v) = opts.get("host").and_then(yaml_str) {
                            host = Some(v);
                        }
                        if let Some(v) = opts.get("path").and_then(yaml_str) {
                            path = v;
                        }
                        if let Some(mode) = opts.get("mode").and_then(yaml_str) {
                            if !mode.trim().eq_ignore_ascii_case("websocket") {
                                return Err(Error::Config(format!(
                                    "unsupported ss plugin mode: {mode}"
                                )));
                            }
                        }
                    }
                }
            }
            let mut cfg = build_ss(
                &server, port, &method, &password, tls, host, path, sni, alpn,
            )?;
            cfg.allow_insecure = allow_insecure;
            Ok(cfg)
        }
        other => Err(Error::Config(format!(
            "unsupported clash proxy type: {other}"
        ))),
    }
}

fn surge_line_type(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('[') || line.starts_with('-') {
        return None;
    }
    let (_, rhs) = line.split_once('=')?;
    let first = rhs.split(',').next()?.trim().trim_matches('"').to_ascii_lowercase();
    match first.as_str() {
        "vless" | "trojan" | "ss" | "shadowsocks" => Some(first),
        _ => None,
    }
}

fn parse_surge(content: &str, out: &mut SubscriptionParse) {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.iter().position(|l| l.trim() == "[Proxy]");
    let selected: Vec<&str> = match start {
        Some(idx) => {
            let mut v = Vec::new();
            for line in lines.iter().skip(idx + 1) {
                let t = line.trim();
                if t.starts_with('[') {
                    break;
                }
                v.push(*line);
            }
            v
        }
        None => lines.clone(),
    };
    for line in selected {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if surge_line_type(t).is_none() {
            continue;
        }
        let name = t.split_once('=').map(|(n, _)| n.trim().trim_matches('"')).unwrap_or("surge-proxy");
        match parse_surge_line(t) {
            Ok(cfg) => out.configs.push(cfg),
            Err(e) => out.errors.push(format!("{name}: {e}")),
        }
    }
}

fn parse_surge_line(line: &str) -> Result<ProxyConfig> {
    let (_, rhs) = line
        .split_once('=')
        .ok_or_else(|| Error::Config("invalid surge line".into()))?;
    let tokens: Vec<String> = rhs
        .split(',')
        .map(|t| t.trim().trim_matches('"').to_string())
        .collect();
    if tokens.len() < 3 {
        return Err(Error::Config("surge line needs type, host and port".into()));
    }
    let kind = tokens[0].trim().to_ascii_lowercase();
    let server = tokens[1].trim().to_string();
    let port = tokens[2]
        .trim()
        .parse::<u16>()
        .map_err(|_| Error::Config(format!("invalid port: {}", tokens[2])))?;
    let mut params: HashMap<String, String> = HashMap::new();
    for token in tokens.iter().skip(3) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        match token.split_once('=') {
            Some((k, v)) => {
                params.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
            None => {
                params.insert(token.to_ascii_lowercase(), "true".to_string());
            }
        }
    }
    let allow_insecure = params
        .get("skip-cert-verify")
        .and_then(|v| parse_bool_str(v))
        .unwrap_or(false);
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .filter(|s| !s.is_empty());
    let ws_path = params
        .get("ws-path")
        .cloned()
        .unwrap_or_else(|| "/".to_string());
    let ws_host = params
        .get("ws-headers")
        .and_then(|v| host_from_ws_headers(v))
        .or_else(|| params.get("ws-host").cloned());
    match kind.as_str() {
        "vless" | "trojan" => {
            let ws = params
                .get("ws")
                .and_then(|v| parse_bool_str(v))
                .unwrap_or(false);
            if !ws {
                return Err(Error::Config(
                    "surge vless/trojan requires ws=true (only WebSocket transport is supported)".into(),
                ));
            }
            let tls = params
                .get("tls")
                .and_then(|v| parse_bool_str(v))
                .unwrap_or(kind == "trojan");
            let protocol = if kind == "vless" {
                let raw = params
                    .get("username")
                    .or_else(|| params.get("uuid"))
                    .ok_or_else(|| Error::Config("missing username (uuid)".into()))?;
                ProtocolConfig::Vless {
                    uuid: vless_uuid(raw)?,
                }
            } else {
                let password = params
                    .get("password")
                    .cloned()
                    .ok_or_else(|| Error::Config("missing password".into()))?;
                if password.is_empty() {
                    return Err(Error::Config("empty trojan password".into()));
                }
                ProtocolConfig::Trojan { password }
            };
            let mut cfg = ProxyConfig::new(protocol, server, port);
            cfg.transport = TransportKind::Ws;
            cfg.tls = tls;
            cfg.sni = sni;
            cfg.ws_path = ws_path;
            cfg.ws_host = ws_host;
            cfg.allow_insecure = allow_insecure;
            finish_config(cfg)
        }
        "ss" | "shadowsocks" => {
            let method = params
                .get("encrypt-method")
                .or_else(|| params.get("method"))
                .cloned()
                .ok_or_else(|| Error::Config("missing encrypt-method".into()))?;
            let password = params
                .get("password")
                .cloned()
                .ok_or_else(|| Error::Config("missing password".into()))?;
            let plugin = params
                .get("plugin")
                .cloned()
                .unwrap_or_else(|| "v2ray-plugin".to_string());
            let opts = params.get("plugin-opts").cloned().unwrap_or_default();
            let (tls, host, path) = parse_ss_plugin(&format!("{plugin};{opts}"))?;
            let tls = tls
                || params
                    .get("tls")
                    .and_then(|v| parse_bool_str(v))
                    .unwrap_or(false);
            let host = host.or(ws_host);
            let path = if path == "/" {
                ws_path
            } else {
                path
            };
            let mut cfg = build_ss(
                &server, port, &method, &password, tls, host, path, sni, Vec::new(),
            )?;
            cfg.allow_insecure = allow_insecure;
            Ok(cfg)
        }
        other => Err(Error::Config(format!(
            "unsupported surge proxy type: {other}"
        ))),
    }
}

fn host_from_ws_headers(value: &str) -> Option<String> {
    for part in value.split(['|', ';']) {
        if let Some((k, v)) = part.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn parse_singbox(content: &str, out: &mut SubscriptionParse) {
    let root: JsonValue = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(e) => {
            out.errors.push(format!("sing-box json: {e}"));
            return;
        }
    };
    let Some(outbounds) = root.get("outbounds").and_then(|v| v.as_array()) else {
        out.errors.push("sing-box config has no outbounds array".into());
        return;
    };
    for item in outbounds {
        let kind = item
            .get("type")
            .and_then(json_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !matches!(kind.as_str(), "vless" | "trojan" | "shadowsocks" | "ss") {
            continue;
        }
        let tag = item
            .get("tag")
            .and_then(json_str)
            .unwrap_or_else(|| "sing-box-outbound".to_string());
        match parse_singbox_outbound(item, &kind) {
            Ok(cfg) => out.configs.push(cfg),
            Err(e) => out.errors.push(format!("{tag}: {e}")),
        }
    }
}

fn parse_singbox_outbound(item: &JsonValue, kind: &str) -> Result<ProxyConfig> {
    let server = item
        .get("server")
        .and_then(json_str)
        .ok_or_else(|| Error::Config("missing server".into()))?;
    let port = item
        .get("server_port")
        .or_else(|| item.get("port"))
        .and_then(json_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| Error::Config("invalid server_port".into()))?;
    if kind == "shadowsocks" || kind == "ss" {
        let method = item
            .get("method")
            .and_then(json_str)
            .ok_or_else(|| Error::Config("missing method".into()))?;
        let password = item
            .get("password")
            .and_then(json_str)
            .ok_or_else(|| Error::Config("missing password".into()))?;
        let plugin = item
            .get("plugin")
            .and_then(json_str)
            .ok_or_else(|| Error::Config("shadowsocks requires v2ray-plugin".into()))?;
        if plugin.trim().to_ascii_lowercase() != "v2ray-plugin" {
            return Err(Error::Config(format!(
                "unsupported ss plugin: {}",
                plugin.trim()
            )));
        }
        let opts = item
            .get("plugin_opts")
            .and_then(json_str)
            .unwrap_or_default();
        let (tls, host, path) = parse_ss_plugin(&format!("v2ray-plugin;{opts}"))?;
        return build_ss(
            &server, port, &method, &password, tls, host, path, None, Vec::new(),
        );
    }
    let tls_obj = item.get("tls");
    let tls = tls_obj
        .and_then(|t| t.get("enabled"))
        .and_then(json_bool)
        .unwrap_or(false);
    let allow_insecure = tls_obj
        .and_then(|t| t.get("insecure"))
        .and_then(json_bool)
        .unwrap_or(false);
    if let Some(t) = tls_obj {
        if t.get("reality").is_some() {
            return Err(Error::Config("reality is not supported".into()));
        }
    }
    let ech_config_list = tls_obj
        .and_then(|t| t.get("ech"))
        .filter(|ech| ech.get("enabled").and_then(json_bool) != Some(false))
        .and_then(|ech| ech.get("config"))
        .and_then(json_str)
        .and_then(|encoded| decode_base64_bytes(&encoded));
    let sni = tls_obj
        .and_then(|t| t.get("server_name"))
        .and_then(json_str)
        .filter(|s| !s.is_empty());
    let alpn = tls_obj
        .and_then(|t| t.get("alpn"))
        .map(json_alpn)
        .unwrap_or_default();
    let flow = item.get("flow").and_then(json_str).unwrap_or_default();
    if !flow.trim().is_empty() {
        return Err(Error::Config(format!("unsupported flow: {flow}")));
    }
    let protocol = if kind == "vless" {
        let raw = item
            .get("uuid")
            .and_then(json_str)
            .ok_or_else(|| Error::Config("missing uuid".into()))?;
        ProtocolConfig::Vless {
            uuid: vless_uuid(&raw)?,
        }
    } else {
        let password = item
            .get("password")
            .and_then(json_str)
            .ok_or_else(|| Error::Config("missing password".into()))?;
        if password.is_empty() {
            return Err(Error::Config("empty trojan password".into()));
        }
        ProtocolConfig::Trojan { password }
    };
    let transport_obj = item
        .get("transport")
        .ok_or_else(|| Error::Config("missing transport (ws/grpc/http only)".into()))?;
    let transport_type = transport_obj
        .get("type")
        .and_then(json_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let (transport, ws_path, ws_host, early_data) = match transport_type.as_str() {
        "ws" => {
            let path = transport_obj
                .get("path")
                .and_then(json_str)
                .unwrap_or_else(|| "/".to_string());
            let host = transport_obj
                .get("headers")
                .and_then(json_host_header)
                .or_else(|| transport_obj.get("host").and_then(json_str));
            let early = transport_obj
                .get("max_early_data")
                .and_then(json_u64)
                .map(|n| if n == 0 { 0 } else { n as usize });
            (TransportKind::Ws, path, host, early)
        }
        "grpc" => {
            let path = transport_obj
                .get("service_name")
                .and_then(json_str)
                .unwrap_or_else(|| "/".to_string());
            let host = transport_obj.get("authority").and_then(json_str);
            (TransportKind::Grpc, path, host, Some(0))
        }
        "http" | "xhttp" => {
            let path = transport_obj
                .get("path")
                .and_then(json_str)
                .unwrap_or_else(|| "/".to_string());
            let host = transport_obj
                .get("headers")
                .and_then(json_host_header)
                .or_else(|| {
                    transport_obj.get("host").and_then(|v| match v {
                        JsonValue::String(s) => Some(s.clone()),
                        JsonValue::Array(arr) => arr.first().and_then(json_str),
                        _ => None,
                    })
                });
            (TransportKind::Xhttp, path, host, Some(0))
        }
        other => {
            return Err(Error::Config(format!(
                "unsupported sing-box transport: {other}"
            )))
        }
    };
    let mut cfg = ProxyConfig::new(protocol, server, port);
    cfg.transport = transport;
    cfg.tls = tls;
    cfg.sni = sni;
    cfg.alpn = alpn;
    cfg.ws_path = ws_path;
    cfg.ws_host = ws_host;
    cfg.allow_insecure = allow_insecure;
    cfg.ech_config_list = ech_config_list;
    cfg.early_data = early_data;
    finish_config(cfg)
}
