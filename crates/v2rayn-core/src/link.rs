use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use percent_encoding::percent_decode_str;
use url::Url;

use crate::error::{Error, Result};
use crate::protocol::vless::Uuid;
use crate::proxy::{EchConfigLink, ProtocolConfig, ProxyConfig, TransportKind};
use crate::transport::ss::SsMethod;

pub(crate) fn parse_ed_from_path(path: &str) -> Option<usize> {
    let (_, query) = path.split_once('?')?;
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == "ed" {
                return Some(v.parse::<usize>().ok().filter(|n| *n > 0).unwrap_or(2560));
            }
        } else if part == "ed" {
            return Some(2560);
        }
    }
    None
}

fn parse_query_value_from_path(path: &str, key: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub(crate) fn set_path_query(path: &str, key: &str, value: &str) -> String {
    let (base, query) = match path.split_once('?') {
        Some((base, query)) => (base.to_string(), query.to_string()),
        None => (path.to_string(), String::new()),
    };
    let mut params: Vec<(String, String)> = Vec::new();
    let mut found = false;
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        match part.split_once('=') {
            Some((k, v)) => {
                if k == key {
                    params.push((k.to_string(), value.to_string()));
                    found = true;
                } else {
                    params.push((k.to_string(), v.to_string()));
                }
            }
            None => {
                if part == key {
                    params.push((part.to_string(), value.to_string()));
                    found = true;
                } else {
                    params.push((part.to_string(), String::new()));
                }
            }
        }
    }
    if !found {
        params.push((key.to_string(), value.to_string()));
    }
    let mut q = String::new();
    for (i, (k, v)) in params.iter().enumerate() {
        if i > 0 {
            q.push('&');
        }
        q.push_str(k);
        if !v.is_empty() {
            q.push('=');
            q.push_str(v);
        }
    }
    if q.is_empty() {
        base
    } else {
        format!("{base}?{q}")
    }
}

pub(crate) fn normalize_ws_path(mut path: String) -> String {
    if path.trim().is_empty() {
        path = "/".to_string();
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    path
}

fn parse_alpn(params: &HashMap<String, String>) -> Vec<String> {
    params
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn parse_ss_userinfo(raw: &str) -> Result<(SsMethod, String)> {
    let decoded = if raw.contains(':') {
        raw.to_string()
    } else {
        let mut padded = raw.replace('-', "+").replace('_', "/");
        let rem = padded.len() % 4;
        if rem != 0 {
            padded.push_str(&"=".repeat(4 - rem));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(padded.as_bytes())
            .map_err(|e| Error::Config(format!("invalid ss userinfo base64: {e}")))?;
        String::from_utf8(bytes).map_err(|_| Error::Config("ss userinfo is not utf-8".into()))?
    };
    let (method_str, password) = decoded
        .split_once(':')
        .ok_or_else(|| Error::Config("ss userinfo must be method:password".into()))?;
    let method = SsMethod::parse(method_str)
        .ok_or_else(|| Error::Config(format!("unsupported shadowsocks method: {method_str}")))?;
    if password.is_empty() {
        return Err(Error::Config("ss password is empty".into()));
    }
    Ok((method, password.to_string()))
}

/// Parses a Shadowsocks plugin value. Only v2ray-plugin with WebSocket mode is supported.
/// Returns (tls, host, path).
pub(crate) fn parse_ss_plugin(plugin: &str) -> Result<(bool, Option<String>, String)> {
    let parts: Vec<&str> = plugin.split(';').collect();
    let plugin_name = parts
        .first()
        .map(|p| p.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if plugin_name != "v2ray-plugin" {
        return Err(Error::Config(format!(
            "unsupported ss plugin: {plugin_name}"
        )));
    }
    let mut tls = false;
    let mut ws_host = None;
    let mut ws_path = "/".to_string();
    for part in parts.iter().skip(1) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("tls") {
            tls = true;
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "mode" => {
                    if !v.trim().eq_ignore_ascii_case("websocket") {
                        return Err(Error::Config(format!(
                            "unsupported ss plugin mode: {v}"
                        )));
                    }
                }
                "host" => ws_host = Some(v.trim().to_string()),
                "path" => ws_path = v.trim().to_string(),
                _ => {}
            }
        }
    }
    Ok((tls, ws_host, ws_path))
}

fn parse_ss_link(url: &Url) -> Result<ProxyConfig> {
    let username = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
    let raw_user = match url.password() {
        Some(password) => format!(
            "{username}:{}",
            percent_decode_str(password).decode_utf8_lossy()
        ),
        None => username,
    };
    let (method, password) = parse_ss_userinfo(&raw_user)?;
    let server = url
        .host_str()
        .ok_or_else(|| Error::Config("ss link is missing a host".into()))?
        .to_string();
    let port = url.port().unwrap_or(443);
    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    build_ss_config(method, password, server, port, params)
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

/// Supports legacy Shadowrocket links: ss://base64(method:password@host:port)?plugin=...
fn parse_ss_legacy(link: &str) -> Result<Option<ProxyConfig>> {
    let rest = link.trim().strip_prefix("ss://").unwrap_or("");
    let authority_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains('@') {
        return Ok(None);
    }
    let Some(decoded) = decode_base64_bytes(authority) else {
        return Ok(None);
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let Some((cred, hostport)) = decoded.rsplit_once('@') else {
        return Ok(None);
    };
    let Some((method_str, password)) = cred.split_once(':') else {
        return Ok(None);
    };
    let method = SsMethod::parse(method_str)
        .ok_or_else(|| Error::Config(format!("unsupported shadowsocks method: {method_str}")))?;
    if password.is_empty() {
        return Err(Error::Config("ss password is empty".into()));
    }
    let (server, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::Config("invalid ss ipv6 host".into()))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        (host.to_string(), port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::Config(format!("invalid ss port: {port}")))?;
        (host.to_string(), port)
    } else {
        (hostport.to_string(), 443)
    };
    if server.is_empty() {
        return Err(Error::Config("ss link is missing a host".into()));
    }
    let query = rest[authority_end..]
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(""))
        .unwrap_or("");
    let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    build_ss_config(method, password.to_string(), server, port, params).map(Some)
}

fn build_ss_config(
    method: SsMethod,
    password: String,
    server: String,
    port: u16,
    params: HashMap<String, String>,
) -> Result<ProxyConfig> {
    let mut tls = false;
    let mut ws_host = None;
    let mut ws_path = "/".to_string();
    let allow_insecure = params
        .get("allowinsecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ech_config_list = match params.get("ech_config").filter(|v| !v.is_empty()) {
        Some(encoded) => Some(
            decode_base64_bytes(encoded)
                .ok_or_else(|| Error::Config("invalid ech_config base64".into()))?,
        ),
        None => None,
    };
    let mut sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .filter(|s| !s.is_empty());
    if let Some(plugin) = params.get("plugin") {
        let (plugin_tls, plugin_host, plugin_path) = parse_ss_plugin(plugin)?;
        tls = plugin_tls;
        ws_host = plugin_host;
        ws_path = plugin_path;
    } else {
        if let Some(t) = params.get("type") {
            if !t.eq_ignore_ascii_case("ws") {
                return Err(Error::Config(format!("unsupported ss transport: {t}")));
            }
        }
        if let Some(security) = params.get("security") {
            tls = security.eq_ignore_ascii_case("tls");
        }
        if let Some(v) = params.get("tls") {
            tls = tls || v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Some(host) = params.get("host") {
            ws_host = Some(host.clone());
        }
        if let Some(path) = params.get("path") {
            ws_path = path.clone();
        }
    }
    ws_path = normalize_ws_path(ws_path);
    ws_path = set_path_query(&ws_path, "enc", method.name());
    if sni.is_none() {
        sni = params.get("sni").cloned().filter(|s| !s.is_empty());
    }
    let mut config = ProxyConfig::new(
        ProtocolConfig::Shadowsocks { password, method },
        server,
        port,
    );
    config.transport = TransportKind::Ws;
    config.tls = tls;
    config.sni = sni;
    config.alpn = parse_alpn(&params);
    config.ws_path = ws_path;
    config.ws_host = ws_host;
    config.allow_insecure = allow_insecure;
    config.ech_config_list = ech_config_list;
    config.early_data = Some(0);
    if let Some(ech) = params.get("ech") {
        config.ech = Some(EchConfigLink::parse(ech));
    }
    Ok(config)
}

/// Parses `vless://`, `trojan://` and `ss://` share links.
pub fn parse_share_link(link: &str) -> Result<ProxyConfig> {
    let link = link.trim();
    if link.to_ascii_lowercase().starts_with("ss://") {
        if let Some(config) = parse_ss_legacy(link)? {
            return Ok(config);
        }
    }
    let url = Url::parse(link).map_err(|e| Error::Config(format!("invalid share link: {e}")))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme == "ss" {
        return parse_ss_link(&url);
    }
    let mut protocol = match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
            let uuid = Uuid::parse(&uuid)?.to_hyphenated_lower();
            ProtocolConfig::Vless { uuid }
        }
        "trojan" => {
            let password = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
            if password.is_empty() {
                return Err(Error::Config("trojan link is missing a password".into()));
            }
            ProtocolConfig::Trojan { password }
        }
        other => {
            return Err(Error::Config(format!(
                "unsupported share link scheme: {other}"
            )))
        }
    };
    let server = url
        .host_str()
        .ok_or_else(|| Error::Config("share link is missing a host".into()))?
        .to_string();
    let port = url.port().unwrap_or(443);
    let params: HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let tls = match params.get("security").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("tls") => true,
        Some("none") | None => false,
        Some(other) => {
            return Err(Error::Config(format!(
                "unsupported security mode: {other}"
            )))
        }
    };
    if scheme == "vless" {
        if let Some(enc) = params.get("encryption") {
            if !enc.is_empty() && enc != "none" {
                return Err(Error::Config(format!(
                    "unsupported vless encryption: {enc}"
                )));
            }
        }
    }
    let allow_insecure = params
        .get("allowinsecure")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ech_config_list = match params.get("ech_config").filter(|v| !v.is_empty()) {
        Some(encoded) => Some(
            decode_base64_bytes(encoded)
                .ok_or_else(|| Error::Config("invalid ech_config base64".into()))?,
        ),
        None => None,
    };

    let transport = match params.get("type").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("ws") | None => TransportKind::Ws,
        Some("xhttp") => TransportKind::Xhttp,
        Some("grpc") => TransportKind::Grpc,
        Some(other) => {
            return Err(Error::Config(format!(
                "unsupported transport type: {other}"
            )))
        }
    };

    let mut ws_path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
    if transport == TransportKind::Grpc {
        if let Some(service) = params.get("servicename") {
            ws_path = service.clone();
        }
    }
    ws_path = normalize_ws_path(ws_path);
    let mut ws_host = params.get("host").cloned().filter(|s| !s.is_empty());
    if transport == TransportKind::Grpc {
        if let Some(authority) = params.get("authority").filter(|s| !s.is_empty()) {
            ws_host = Some(authority.clone());
        }
    }
    let alpn = parse_alpn(&params);
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .filter(|s| !s.is_empty());

    let mut early_data = None;
    if transport == TransportKind::Ws {
        early_data = parse_ed_from_path(&ws_path);
        if let Some(ed) = params.get("ed") {
            let limit = ed.parse::<usize>().ok().filter(|n| *n > 0).unwrap_or(2560);
            early_data = Some(limit);
            if parse_ed_from_path(&ws_path).is_none() {
                ws_path = set_path_query(&ws_path, "ed", &limit.to_string());
            }
        }
    }

    // Shadowsocks AEAD over WebSocket is selected by `enc=` (in the link query or path query).
    let enc_value = params
        .get("enc")
        .cloned()
        .or_else(|| parse_query_value_from_path(&ws_path, "enc"));
    if let Some(enc_value) = enc_value {
        let method = SsMethod::parse(&enc_value).ok_or_else(|| {
            Error::Config(format!("unsupported shadowsocks cipher: {enc_value}"))
        })?;
        if transport != TransportKind::Ws {
            return Err(Error::Config(
                "shadowsocks over enc= is only supported over WebSocket".into(),
            ));
        }
        let password = match &protocol {
            ProtocolConfig::Vless { uuid } => uuid.clone(),
            ProtocolConfig::Trojan { password } => password.clone(),
            ProtocolConfig::Shadowsocks { password, .. } => password.clone(),
        };
        protocol = ProtocolConfig::Shadowsocks { password, method };
        ws_path = set_path_query(&ws_path, "enc", method.name());
        early_data = Some(0);
    }

    let mut config = ProxyConfig::new(protocol, server, port);
    config.transport = transport;
    config.tls = tls;
    config.sni = sni;
    config.alpn = alpn;
    config.ws_path = ws_path;
    config.ws_host = ws_host;
    config.allow_insecure = allow_insecure;
    config.ech_config_list = ech_config_list;
    config.early_data = if transport == TransportKind::Ws {
        early_data
    } else {
        Some(0)
    };
    config.connect_timeout = Duration::from_secs(10);
    if let Some(ech) = params.get("ech") {
        config.ech = Some(EchConfigLink::parse(ech));
    }
    Ok(config)
}

/// Serializes a ProxyConfig back into a share link (vless/trojan/ss), preserving
/// allowInsecure, ECH settings and raw ECHConfigList (via the ech_config parameter).
pub fn format_share_link(config: &ProxyConfig, name: Option<&str>) -> String {
    fn encode(value: &str) -> String {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    }
    let host = if config.server.contains(':') && !config.server.starts_with('[') {
        format!("[{}]", config.server)
    } else {
        config.server.clone()
    };
    let mut params: Vec<(String, String)> = Vec::new();
    let is_ss = matches!(config.protocol, ProtocolConfig::Shadowsocks { .. });
    if is_ss {
        let (password, method) = match &config.protocol {
            ProtocolConfig::Shadowsocks { password, method } => (password.clone(), *method),
            _ => unreachable!(),
        };
        let mut plugin = String::from("v2ray-plugin;mode=websocket");
        if config.tls {
            plugin.push_str(";tls");
        }
        if let Some(ws_host) = &config.ws_host {
            plugin.push_str(&format!(";host={ws_host}"));
        }
        let path = if config.ws_path.is_empty() {
            "/".to_string()
        } else {
            config.ws_path.clone()
        };
        plugin.push_str(&format!(";path={path}"));
        params.push(("plugin".to_string(), plugin));
        if let Some(sni) = &config.sni {
            params.push(("sni".to_string(), sni.clone()));
        }
        if !config.alpn.is_empty() {
            params.push(("alpn".to_string(), config.alpn.join(",")));
        }
        if config.allow_insecure {
            params.push(("allowInsecure".to_string(), "1".to_string()));
        }
        if let Some(ech) = &config.ech {
            let value = match &ech.sni {
                Some(sni) => format!("{sni}+{}", ech.doh),
                None => ech.doh.clone(),
            };
            params.push(("ech".to_string(), value));
        } else if let Some(list) = &config.ech_config_list {
            params.push((
                "ech_config".to_string(),
                base64::engine::general_purpose::STANDARD.encode(list),
            ));
        }
        let query = params
            .iter()
            .map(|(k, v)| format!("{k}={}", encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let fragment = name
            .filter(|n| !n.trim().is_empty())
            .map(|n| format!("#{}", encode(n)))
            .unwrap_or_default();
        let userinfo = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{password}", method.name()));
        return format!("ss://{userinfo}@{host}:{}?{query}{fragment}", config.port);
    }
    match &config.protocol {
        ProtocolConfig::Vless { .. } => params.push(("encryption".to_string(), "none".to_string())),
        ProtocolConfig::Trojan { .. } => {}
        ProtocolConfig::Shadowsocks { .. } => unreachable!(),
    }
    params.push((
        "security".to_string(),
        if config.tls { "tls" } else { "none" }.to_string(),
    ));
    params.push((
        "type".to_string(),
        match config.transport {
            TransportKind::Ws => "ws",
            TransportKind::Xhttp => "xhttp",
            TransportKind::Grpc => "grpc",
        }
        .to_string(),
    ));
    match config.transport {
        TransportKind::Ws => {
            let (path, _) = config.ws_request_path();
            params.push(("path".to_string(), path));
            if let Some(ws_host) = &config.ws_host {
                params.push(("host".to_string(), ws_host.clone()));
            }
        }
        TransportKind::Xhttp => {
            params.push(("path".to_string(), config.normalized_path()));
            if let Some(ws_host) = &config.ws_host {
                params.push(("host".to_string(), ws_host.clone()));
            }
        }
        TransportKind::Grpc => {
            params.push(("servicename".to_string(), config.grpc_path()));
            if let Some(authority) = &config.ws_host {
                params.push(("authority".to_string(), authority.clone()));
            }
        }
    }
    if let Some(sni) = &config.sni {
        params.push(("sni".to_string(), sni.clone()));
    }
    if !config.alpn.is_empty() {
        params.push(("alpn".to_string(), config.alpn.join(",")));
    }
    if config.allow_insecure {
        params.push(("allowInsecure".to_string(), "1".to_string()));
    }
    if let Some(ech) = &config.ech {
        let value = match &ech.sni {
            Some(sni) => format!("{sni}+{}", ech.doh),
            None => ech.doh.clone(),
        };
        params.push(("ech".to_string(), value));
    } else if let Some(list) = &config.ech_config_list {
        params.push((
            "ech_config".to_string(),
            base64::engine::general_purpose::STANDARD.encode(list),
        ));
    }
    let query = params
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let fragment = name
        .filter(|n| !n.trim().is_empty())
        .map(|n| format!("#{}", encode(n)))
        .unwrap_or_default();
    match &config.protocol {
        ProtocolConfig::Vless { uuid } => {
            format!("vless://{uuid}@{host}:{}?{query}{fragment}", config.port)
        }
        ProtocolConfig::Trojan { password } => format!(
            "trojan://{}@{host}:{}?{query}{fragment}",
            encode(password),
            config.port
        ),
        ProtocolConfig::Shadowsocks { .. } => unreachable!(),
    }
}
