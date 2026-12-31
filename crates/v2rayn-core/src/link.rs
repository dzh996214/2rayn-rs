use std::collections::HashMap;
use std::time::Duration;

use percent_encoding::percent_decode_str;
use url::Url;

use crate::error::{Error, Result};
use crate::protocol::vless::Uuid;
use crate::proxy::{ProtocolConfig, ProxyConfig};

fn parse_ed_from_path(path: &str) -> Option<usize> {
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

/// Parses `vless://` and `trojan://` share links into a WebSocket proxy config.
pub fn parse_share_link(link: &str) -> Result<ProxyConfig> {
    let link = link.trim();
    let url = Url::parse(link).map_err(|e| Error::Config(format!("invalid share link: {e}")))?;
    let scheme = url.scheme().to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode_str(url.username()).decode_utf8_lossy().into_owned();
            Uuid::parse(&uuid)?;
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
    match params.get("type").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("ws") | None => {}
        Some(other) => {
            return Err(Error::Config(format!(
                "unsupported transport type: {other} (only ws is implemented in this phase)"
            )))
        }
    }
    if let Some(insecure) = params.get("allowinsecure") {
        if insecure == "1" || insecure.eq_ignore_ascii_case("true") {
            return Err(Error::Config(
                "allowInsecure is not supported; configure a trusted CA instead".into(),
            ));
        }
    }

    let mut ws_path = params.get("path").cloned().unwrap_or_else(|| "/".to_string());
    if ws_path.is_empty() {
        ws_path.push('/');
    }
    if !ws_path.starts_with('/') {
        ws_path.insert(0, '/');
    }
    let mut early_data = parse_ed_from_path(&ws_path);
    if let Some(ed) = params.get("ed") {
        let limit = ed.parse::<usize>().ok().filter(|n| *n > 0).unwrap_or(2560);
        early_data = Some(limit);
        if parse_ed_from_path(&ws_path).is_none() {
            let sep = if ws_path.contains('?') { '&' } else { '?' };
            ws_path.push(sep);
            ws_path.push_str("ed=");
            ws_path.push_str(&limit.to_string());
        }
    }
    let alpn = params
        .get("alpn")
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let sni = params.get("sni").cloned().filter(|s| !s.is_empty());
    let ws_host = params.get("host").cloned().filter(|s| !s.is_empty());
    Ok(ProxyConfig {
        protocol,
        server,
        port,
        tls,
        sni,
        alpn,
        ws_path,
        ws_host,
        early_data,
        ca_pem: None,
        connect_timeout: Duration::from_secs(10),
        user_agent: None,
    })
}
