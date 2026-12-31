use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::error::{Error, Result};
use crate::geodata::{GeoIpDatabase, GeoSiteDatabase};
use crate::transport::{build_client_tls_config, connect_tcp, connect_tls, AsyncStream};

pub const DEFAULT_GEOIP_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geoip.dat",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
];

pub const DEFAULT_GEOSITE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/geosite.dat",
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
];

pub const DEFAULT_MAX_RULESET_BYTES: usize = 64 * 1024 * 1024;

fn ruleset_err(message: impl Into<String>) -> Error {
    Error::Ruleset(message.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesetSource {
    Cache,
    Download,
}

#[derive(Debug, Clone)]
pub struct RulesetLoad<T> {
    pub data: T,
    pub source: RulesetSource,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RulesetCache {
    pub cache_dir: PathBuf,
    pub geoip_urls: Vec<String>,
    pub geosite_urls: Vec<String>,
    pub timeout: Duration,
    pub max_bytes: usize,
    pub geoip_file: String,
    pub geosite_file: String,
}

impl RulesetCache {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            geoip_urls: DEFAULT_GEOIP_URLS.iter().map(|s| s.to_string()).collect(),
            geosite_urls: DEFAULT_GEOSITE_URLS.iter().map(|s| s.to_string()).collect(),
            timeout: Duration::from_secs(30),
            max_bytes: DEFAULT_MAX_RULESET_BYTES,
            geoip_file: "geoip.dat".to_string(),
            geosite_file: "geosite.dat".to_string(),
        }
    }

    pub fn with_geoip_urls(mut self, urls: Vec<String>) -> Self {
        self.geoip_urls = urls;
        self
    }

    pub fn with_geosite_urls(mut self, urls: Vec<String>) -> Self {
        self.geosite_urls = urls;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn geoip_cache_path(&self) -> PathBuf {
        self.cache_dir.join(&self.geoip_file)
    }

    pub fn geosite_cache_path(&self) -> PathBuf {
        self.cache_dir.join(&self.geosite_file)
    }

    pub fn geoip_cache_exists(&self) -> bool {
        self.geoip_cache_path().is_file()
    }

    pub fn geosite_cache_exists(&self) -> bool {
        self.geosite_cache_path().is_file()
    }

    pub fn clear_cache(&self) -> Result<()> {
        for path in [self.geoip_cache_path(), self.geosite_cache_path()] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ruleset_err(format!(
                        "remove cache {}: {e}",
                        path.display()
                    )))
                }
            }
        }
        Ok(())
    }

    async fn download_first(&self, urls: &[String]) -> Result<Vec<u8>> {
        if urls.is_empty() {
            return Err(ruleset_err("no ruleset download URLs configured"));
        }
        let mut errors = Vec::new();
        for url in urls {
            match http_get(url, self.timeout, self.max_bytes).await {
                Ok(bytes) if !bytes.is_empty() => return Ok(bytes),
                Ok(_) => errors.push(format!("{url}: empty response")),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(ruleset_err(format!(
            "all ruleset download URLs failed: {}",
            errors.join("; ")
        )))
    }

    async fn download_and_store(
        &self,
        urls: &[String],
        path: &Path,
        validate: fn(&[u8], &str) -> Result<()>,
        text_code: &str,
    ) -> Result<Vec<u8>> {
        let bytes = self.download_first(urls).await?;
        validate(&bytes, text_code)
            .map_err(|e| ruleset_err(format!("downloaded ruleset is invalid: {e}")))?;
        write_cache(path, &bytes)?;
        Ok(bytes)
    }

    /// Downloads geoip from the first working URL, validates it and updates the cache file.
    pub async fn update_geoip(&self) -> Result<Vec<u8>> {
        self.download_and_store(
            &self.geoip_urls,
            &self.geoip_cache_path(),
            validate_geoip_bytes,
            "geoip",
        )
        .await
    }

    /// Downloads geosite from the first working URL, validates it and updates the cache file.
    pub async fn update_geosite(&self) -> Result<Vec<u8>> {
        self.download_and_store(
            &self.geosite_urls,
            &self.geosite_cache_path(),
            validate_geosite_bytes,
            "geosite",
        )
        .await
    }

    pub async fn update_all(&self) -> Result<()> {
        self.update_geoip().await?;
        self.update_geosite().await?;
        Ok(())
    }

    pub fn load_geoip_from_cache(&self) -> Result<GeoIpDatabase> {
        let path = self.geoip_cache_path();
        let bytes = std::fs::read(&path)
            .map_err(|e| ruleset_err(format!("read cache {}: {e}", path.display())))?;
        GeoIpDatabase::parse_auto(&bytes, "geoip")
            .map_err(|e| ruleset_err(format!("parse cache {}: {e}", path.display())))
    }

    pub fn load_geosite_from_cache(&self) -> Result<GeoSiteDatabase> {
        let path = self.geosite_cache_path();
        let bytes = std::fs::read(&path)
            .map_err(|e| ruleset_err(format!("read cache {}: {e}", path.display())))?;
        GeoSiteDatabase::parse_auto(&bytes, "geosite")
            .map_err(|e| ruleset_err(format!("parse cache {}: {e}", path.display())))
    }

    /// Cache-first load: uses the local cache when valid, otherwise downloads and stores it.
    /// A download failure reports both the download errors and the cache state.
    pub async fn load_geoip(&self) -> Result<RulesetLoad<GeoIpDatabase>> {
        let path = self.geoip_cache_path();
        let cache_error = if path.is_file() {
            match self.load_geoip_from_cache() {
                Ok(data) => {
                    return Ok(RulesetLoad {
                        data,
                        source: RulesetSource::Cache,
                        warning: None,
                    })
                }
                Err(e) => Some(e.to_string()),
            }
        } else {
            None
        };
        match self.update_geoip().await {
            Ok(bytes) => {
                let data = GeoIpDatabase::parse_auto(&bytes, "geoip")?;
                Ok(RulesetLoad {
                    data,
                    source: RulesetSource::Download,
                    warning: None,
                })
            }
            Err(download_error) => {
                let cache_state = match cache_error {
                    Some(e) => format!("local cache invalid: {e}"),
                    None => format!("no local cache at {}", path.display()),
                };
                Err(ruleset_err(format!(
                    "{download_error}; {cache_state}"
                )))
            }
        }
    }

    pub async fn load_geosite(&self) -> Result<RulesetLoad<GeoSiteDatabase>> {
        let path = self.geosite_cache_path();
        let cache_error = if path.is_file() {
            match self.load_geosite_from_cache() {
                Ok(data) => {
                    return Ok(RulesetLoad {
                        data,
                        source: RulesetSource::Cache,
                        warning: None,
                    })
                }
                Err(e) => Some(e.to_string()),
            }
        } else {
            None
        };
        match self.update_geosite().await {
            Ok(bytes) => {
                let data = GeoSiteDatabase::parse_auto(&bytes, "geosite")?;
                Ok(RulesetLoad {
                    data,
                    source: RulesetSource::Download,
                    warning: None,
                })
            }
            Err(download_error) => {
                let cache_state = match cache_error {
                    Some(e) => format!("local cache invalid: {e}"),
                    None => format!("no local cache at {}", path.display()),
                };
                Err(ruleset_err(format!(
                    "{download_error}; {cache_state}"
                )))
            }
        }
    }

    /// Download-first refresh: falls back to a valid local cache with a warning when the
    /// network is unavailable.
    pub async fn refresh_geoip(&self) -> Result<RulesetLoad<GeoIpDatabase>> {
        match self.update_geoip().await {
            Ok(bytes) => {
                let data = GeoIpDatabase::parse_auto(&bytes, "geoip")?;
                Ok(RulesetLoad {
                    data,
                    source: RulesetSource::Download,
                    warning: None,
                })
            }
            Err(download_error) => {
                let path = self.geoip_cache_path();
                match self.load_geoip_from_cache() {
                    Ok(data) => {
                        let warning = format!(
                            "geoip download failed, using cached {}: {download_error}",
                            path.display()
                        );
                        tracing::warn!("{warning}");
                        Ok(RulesetLoad {
                            data,
                            source: RulesetSource::Cache,
                            warning: Some(warning),
                        })
                    }
                    Err(cache_error) => Err(ruleset_err(format!(
                        "{download_error}; cache fallback failed: {cache_error}"
                    ))),
                }
            }
        }
    }

    pub async fn refresh_geosite(&self) -> Result<RulesetLoad<GeoSiteDatabase>> {
        match self.update_geosite().await {
            Ok(bytes) => {
                let data = GeoSiteDatabase::parse_auto(&bytes, "geosite")?;
                Ok(RulesetLoad {
                    data,
                    source: RulesetSource::Download,
                    warning: None,
                })
            }
            Err(download_error) => {
                let path = self.geosite_cache_path();
                match self.load_geosite_from_cache() {
                    Ok(data) => {
                        let warning = format!(
                            "geosite download failed, using cached {}: {download_error}",
                            path.display()
                        );
                        tracing::warn!("{warning}");
                        Ok(RulesetLoad {
                            data,
                            source: RulesetSource::Cache,
                            warning: Some(warning),
                        })
                    }
                    Err(cache_error) => Err(ruleset_err(format!(
                        "{download_error}; cache fallback failed: {cache_error}"
                    ))),
                }
            }
        }
    }
}

fn validate_geoip_bytes(bytes: &[u8], text_code: &str) -> Result<()> {
    GeoIpDatabase::parse_auto(bytes, text_code).map(|_| ())
}

fn validate_geosite_bytes(bytes: &[u8], text_code: &str) -> Result<()> {
    GeoSiteDatabase::parse_auto(bytes, text_code).map(|_| ())
}

fn write_cache(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ruleset_err(format!("create cache dir {}: {e}", parent.display())))?;
        }
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)
        .map_err(|e| ruleset_err(format!("write cache {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| ruleset_err(format!("replace cache {}: {e}", path.display())))?;
    Ok(())
}

// ---------------- Minimal HTTP/1.1 GET client ----------------

enum HttpOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn http_get(url: &str, timeout: Duration, max_bytes: usize) -> Result<Vec<u8>> {
    let fut = async {
        let mut current = Url::parse(url).map_err(|e| ruleset_err(format!("invalid URL {url}: {e}")))?;
        for _ in 0..=5 {
            match http_get_once(&current, max_bytes).await? {
                HttpOutcome::Body(bytes) => return Ok(bytes),
                HttpOutcome::Redirect(location) => {
                    current = current
                        .join(&location)
                        .map_err(|e| ruleset_err(format!("invalid redirect {location}: {e}")))?;
                }
            }
        }
        Err(ruleset_err(format!("too many redirects for {url}")))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ruleset_err(format!("request timed out: {url}")))?
}

async fn http_get_once(url: &Url, max_bytes: usize) -> Result<HttpOutcome> {
    let scheme = url.scheme().to_ascii_lowercase();
    let https = match scheme.as_str() {
        "https" => true,
        "http" => false,
        other => return Err(ruleset_err(format!("unsupported URL scheme: {other}"))),
    };
    let host = url
        .host_str()
        .ok_or_else(|| ruleset_err(format!("URL missing host: {url}")))?
        .to_string();
    let port = url.port().unwrap_or(if https { 443 } else { 80 });
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let host_for_header = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if url.port().is_some() {
        format!("{host_for_header}:{port}")
    } else {
        host_for_header
    };
    let tcp = connect_tcp(&host, port, Duration::from_secs(15)).await?;
    let mut stream: Box<dyn AsyncStream> = if https {
        let tls_config = build_client_tls_config(&["http/1.1".to_string()], None)?;
        Box::new(connect_tls(tcp, &host, tls_config).await?)
    } else {
        Box::new(tcp)
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: v2rayn-rs\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut buf = BytesMut::with_capacity(8192);
    let head_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(ruleset_err("HTTP response header too large"));
        }
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(ruleset_err("connection closed before HTTP response headers"));
        }
    };
    let head = buf.split_to(head_end);
    let head_text = String::from_utf8_lossy(&head);
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ruleset_err(format!("invalid HTTP status line: {status_line}")))?;
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        let location = headers
            .get("location")
            .ok_or_else(|| ruleset_err(format!("HTTP {status} redirect without Location header")))?;
        return Ok(HttpOutcome::Redirect(location.clone()));
    }
    if status != 200 {
        return Err(ruleset_err(format!("HTTP {status} from {url}")));
    }
    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    if let Some(len) = content_length {
        if len > max_bytes {
            return Err(ruleset_err(format!(
                "response too large: {len} bytes exceeds limit {max_bytes}"
            )));
        }
    }
    let body = if chunked {
        read_chunked(&mut stream, &mut buf, max_bytes).await?
    } else if let Some(len) = content_length {
        read_exact_len(&mut stream, &mut buf, len, max_bytes).await?
    } else {
        read_until_eof(&mut stream, &mut buf, max_bytes).await?
    };
    Ok(HttpOutcome::Body(body))
}

async fn fill_to(
    stream: &mut Box<dyn AsyncStream>,
    buf: &mut BytesMut,
    need: usize,
    max_bytes: usize,
) -> Result<()> {
    if need > max_bytes {
        return Err(ruleset_err(format!(
            "response too large: {need} bytes exceeds limit {max_bytes}"
        )));
    }
    while buf.len() < need {
        let n = stream.read_buf(buf).await?;
        if n == 0 {
            return Err(ruleset_err("connection closed before full HTTP body"));
        }
    }
    Ok(())
}

async fn read_exact_len(
    stream: &mut Box<dyn AsyncStream>,
    buf: &mut BytesMut,
    len: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    fill_to(stream, buf, len, max_bytes).await?;
    Ok(buf.split_to(len).to_vec())
}

async fn read_until_eof(
    stream: &mut Box<dyn AsyncStream>,
    buf: &mut BytesMut,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    loop {
        if buf.len() > max_bytes {
            return Err(ruleset_err(format!(
                "response exceeds limit {max_bytes} bytes"
            )));
        }
        let n = stream.read_buf(buf).await?;
        if n == 0 {
            break;
        }
    }
    if buf.len() > max_bytes {
        return Err(ruleset_err(format!(
            "response exceeds limit {max_bytes} bytes"
        )));
    }
    Ok(buf.split().to_vec())
}

async fn read_line(
    stream: &mut Box<dyn AsyncStream>,
    buf: &mut BytesMut,
) -> Result<String> {
    loop {
        if let Some(pos) = find_subsequence(&buf[..], b"\r\n") {
            let line = buf.split_to(pos + 2);
            let text = String::from_utf8_lossy(&line[..pos]).into_owned();
            return Ok(text);
        }
        if buf.len() > 16 * 1024 {
            return Err(ruleset_err("HTTP chunk line too long"));
        }
        let n = stream.read_buf(buf).await?;
        if n == 0 {
            return Err(ruleset_err("connection closed in chunked HTTP body"));
        }
    }
}

async fn read_chunked(
    stream: &mut Box<dyn AsyncStream>,
    buf: &mut BytesMut,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = read_line(stream, buf).await?;
        let size_part = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| ruleset_err(format!("invalid HTTP chunk size: {line}")))?;
        if size == 0 {
            loop {
                let trailer = read_line(stream, buf).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len() + size > max_bytes {
            return Err(ruleset_err(format!(
                "response exceeds limit {max_bytes} bytes"
            )));
        }
        fill_to(stream, buf, size + 2, max_bytes + 2).await?;
        let chunk = buf.split_to(size);
        out.extend_from_slice(&chunk);
        let crlf = buf.split_to(2);
        if &crlf[..] != b"\r\n" {
            return Err(ruleset_err("invalid HTTP chunk terminator"));
        }
    }
    Ok(out)
}
