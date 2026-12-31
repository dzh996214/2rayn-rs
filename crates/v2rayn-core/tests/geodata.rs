use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use v2rayn_core::geodata::{
    DomainRuleKind, GeoIpDatabase, GeoSiteDatabase, IpSet,
};
use v2rayn_core::ruleset::{RulesetCache, RulesetSource};

fn pb_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn pb_tag(field: u32, wire: u8, out: &mut Vec<u8>) {
    pb_varint(((field as u64) << 3) | wire as u64, out);
}

fn pb_bytes_field(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
    pb_tag(field, 2, out);
    pb_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn pb_varint_field(field: u32, value: u64, out: &mut Vec<u8>) {
    pb_tag(field, 0, out);
    pb_varint(value, out);
}

fn pb_string_field(field: u32, value: &str, out: &mut Vec<u8>) {
    pb_bytes_field(field, value.as_bytes(), out);
}

fn cidr_msg(ip: &[u8], prefix: u32) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes_field(1, ip, &mut out);
    if prefix != 0 {
        pb_varint_field(2, prefix as u64, &mut out);
    }
    out
}

fn geoip_entry(code: &str, cidrs: &[(&[u8], u32)], inverse: bool) -> Vec<u8> {
    let mut out = Vec::new();
    pb_string_field(1, code, &mut out);
    for (ip, prefix) in cidrs {
        pb_bytes_field(2, &cidr_msg(ip, *prefix), &mut out);
    }
    if inverse {
        pb_varint_field(3, 1, &mut out);
    }
    out
}

fn geoip_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        pb_bytes_field(1, entry, &mut out);
    }
    out
}

fn domain_msg(kind: u32, value: &str, with_attr: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if kind != 0 {
        pb_varint_field(1, kind as u64, &mut out);
    }
    pb_string_field(2, value, &mut out);
    if with_attr {
        let mut attr = Vec::new();
        pb_string_field(1, "cn", &mut attr);
        pb_varint_field(2, 1, &mut attr);
        pb_bytes_field(3, &attr, &mut out);
    }
    out
}

fn geosite_entry(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    pb_string_field(1, code, &mut out);
    for domain in domains {
        pb_bytes_field(2, domain, &mut out);
    }
    out
}

fn geosite_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        pb_bytes_field(1, entry, &mut out);
    }
    out
}

fn sample_geoip() -> Vec<u8> {
    geoip_list(&[
        geoip_entry(
            "CN",
            &[
                (&[1, 2, 3, 0], 24),
                (&[10, 0, 0, 0], 8),
                (
                    &[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    32,
                ),
            ],
            false,
        ),
        geoip_entry("PRIVATE", &[(&[192, 168, 0, 0], 16)], false),
        geoip_entry("NOT", &[(&[8, 8, 8, 0], 24)], true),
    ])
}

fn sample_geosite() -> Vec<u8> {
    geosite_list(&[
        geosite_entry(
            "CN",
            &[
                domain_msg(0, "baidu", true),
                domain_msg(2, "example.cn", false),
                domain_msg(3, "full.example.com", true),
                domain_msg(1, ".*\\.regex$", false),
            ],
        ),
        geosite_entry(
            "ADS",
            &[
                domain_msg(2, "ads.example", false),
                domain_msg(3, "tracker.test", false),
            ],
        ),
    ])
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn geoip_v2ray_dat_parse_and_match() {
    let bytes = sample_geoip();
    let db = GeoIpDatabase::parse_v2ray(&bytes).expect("parse geoip");
    assert_eq!(db.codes(), vec!["CN", "NOT", "PRIVATE"]);
    assert!(db.match_ip("cn", ip("1.2.3.4")));
    assert!(db.match_ip("CN", ip("1.2.3.255")));
    assert!(!db.match_ip("CN", ip("1.2.4.1")));
    assert!(db.match_ip("CN", ip("10.255.1.2")));
    assert!(db.match_ip("CN", ip("2001:db8::1")));
    assert!(!db.match_ip("CN", ip("2001:db9::1")));
    assert!(db.match_ip("PRIVATE", ip("192.168.1.1")));
    assert!(!db.match_ip("PRIVATE", ip("192.169.1.1")));
    assert_eq!(db.longest_prefix("CN", ip("1.2.3.4")), Some(24));
    assert_eq!(db.longest_prefix("CN", ip("10.1.2.3")), Some(8));
    assert_eq!(db.longest_prefix("CN", ip("2001:db8::1")), Some(32));
    assert_eq!(db.longest_prefix("CN", ip("11.0.0.1")), None);
    assert!(db.match_ip("NOT", ip("1.1.1.1")));
    assert!(!db.match_ip("NOT", ip("8.8.8.8")));
    assert!(!db.match_ip("UNKNOWN", ip("1.2.3.4")));

    let auto = GeoIpDatabase::parse_auto(&bytes, "geoip").unwrap();
    assert!(auto.match_ip("CN", ip("1.2.3.4")));
    assert!(GeoIpDatabase::parse_v2ray(b"garbage").is_err());
    assert!(GeoIpDatabase::parse_v2ray(&[]).is_err());
}

#[test]
fn geosite_v2ray_dat_parse_and_match() {
    let bytes = sample_geosite();
    let db = GeoSiteDatabase::parse_v2ray(&bytes).expect("parse geosite");
    assert_eq!(db.codes(), vec!["ADS", "CN"]);
    assert!(db.match_domain("CN", "baidu.com"));
    assert!(db.match_domain("CN", "www.baidu.com"));
    assert!(db.match_domain("CN", "BAIDU.COM"));
    assert!(db.match_domain("CN", "example.cn"));
    assert!(db.match_domain("CN", "a.b.example.cn"));
    assert!(!db.match_domain("CN", "notexample.cn"));
    assert!(db.match_domain("CN", "full.example.com"));
    assert!(!db.match_domain("CN", "sub.full.example.com"));
    assert!(!db.match_domain("CN", "foo.regex"));
    assert_eq!(
        db.find_match("CN", "full.example.com").unwrap().kind,
        DomainRuleKind::Full
    );
    let suffix = db.find_match("CN", "a.b.example.cn").unwrap();
    assert_eq!(suffix.kind, DomainRuleKind::Suffix);
    assert_eq!(suffix.value, "example.cn");
    let keyword = db.find_match("CN", "www.baidu.com").unwrap();
    assert_eq!(keyword.kind, DomainRuleKind::Keyword);
    assert_eq!(keyword.value, "baidu");
    assert!(db.match_domain("ADS", "ads.example"));
    assert!(db.match_domain("ADS", "tracker.test"));
    assert!(!db.match_domain("ADS", "sub.tracker.test"));
    assert!(!db.match_domain("ADS", "example.com"));
    assert!(!db.match_domain("MISSING", "baidu.com"));

    let auto = GeoSiteDatabase::parse_auto(&bytes, "geosite").unwrap();
    assert!(auto.match_domain("CN", "example.cn"));
    assert!(GeoSiteDatabase::parse_v2ray(b"garbage").is_err());
}

#[test]
fn text_rule_lists() {
    let geoip_text = "# comment\n1.2.3.0/24\n10.0.0.0/8 # inline\n203.0.113.7\n2001:db8::/32\n";
    let db = GeoIpDatabase::parse_text(geoip_text, "custom").unwrap();
    assert!(db.match_ip("CUSTOM", ip("1.2.3.4")));
    assert!(db.match_ip("CUSTOM", ip("10.1.1.1")));
    assert!(db.match_ip("CUSTOM", ip("203.0.113.7")));
    assert!(db.match_ip("CUSTOM", ip("2001:db8::5")));
    assert!(!db.match_ip("CUSTOM", ip("203.0.113.8")));
    assert_eq!(db.longest_prefix("custom", ip("203.0.113.7")), Some(32));
    let auto_text = GeoIpDatabase::parse_auto(geoip_text.as_bytes(), "auto").unwrap();
    assert!(auto_text.match_ip("AUTO", ip("1.2.3.4")));
    let err = GeoIpDatabase::parse_text("1.2.3.0/33\n", "bad").unwrap_err();
    assert!(err.to_string().contains("line 1"), "error: {err}");
    let mut set = IpSet::new();
    set.insert_cidr(ip("1.2.3.4"), 32).unwrap();
    set.insert_cidr(ip("1.2.0.0"), 16).unwrap();
    assert_eq!(set.longest_prefix(ip("1.2.3.4")), Some(32));
    assert_eq!(set.longest_prefix(ip("1.2.9.9")), Some(16));
    assert!(set.insert_cidr(ip("1.2.3.4"), 33).is_err());

    let geosite_text = "# comment\nexample.com\nfull:exact.test\nkeyword:track\ndomain:sub.test\nsuffix:.dot.test\nregexp:.*\n";
    let sites = GeoSiteDatabase::parse_text(geosite_text, "custom").unwrap();
    assert!(sites.match_domain("CUSTOM", "example.com"));
    assert!(sites.match_domain("CUSTOM", "a.example.com"));
    assert!(sites.match_domain("CUSTOM", "exact.test"));
    assert!(!sites.match_domain("CUSTOM", "x.exact.test"));
    assert!(sites.match_domain("CUSTOM", "my-tracker.example"));
    assert!(sites.match_domain("CUSTOM", "sub.test"));
    assert!(sites.match_domain("CUSTOM", "dot.test"));
    assert_eq!(
        sites.find_match("CUSTOM", "x.dot.test").unwrap().kind,
        DomainRuleKind::Suffix
    );
    let auto_site = GeoSiteDatabase::parse_auto(geosite_text.as_bytes(), "auto").unwrap();
    assert!(auto_site.match_domain("AUTO", "a.example.com"));
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn start_test_http_server(geoip: Vec<u8>, geosite: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let geoip = Arc::new(geoip);
    let geosite = Arc::new(geosite);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let geoip = geoip.clone();
            let geosite = geosite.clone();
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
                let path = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/geoip.dat" => {
                        let mut out = Vec::new();
                        out.extend_from_slice(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        );
                        for chunk in geoip.chunks(37) {
                            out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                            out.extend_from_slice(chunk);
                            out.extend_from_slice(b"\r\n");
                        }
                        out.extend_from_slice(b"0\r\n\r\n");
                        let _ = stream.write_all(&out).await;
                    }
                    "/geosite.txt" => {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            geosite.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&geosite).await;
                    }
                    "/redirect" => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: /geoip.dat\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                    }
                    "/bad" => {
                        let body = b"not a cidr";
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "v2rayn-ruleset-{tag}-{}-{n}",
        std::process::id()
    ))
}

async fn dead_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[tokio::test]
async fn ruleset_cache_download_redirect_and_fallback() {
    let port = start_test_http_server(sample_geoip(), b"example.com\nfull:exact.test\n".to_vec()).await;
    let dir = temp_dir("cache");
    let cache = RulesetCache::new(&dir)
        .with_geoip_urls(vec![format!("http://127.0.0.1:{port}/redirect")])
        .with_geosite_urls(vec![format!("http://127.0.0.1:{port}/geosite.txt")])
        .with_timeout(Duration::from_secs(5));
    assert!(!cache.geoip_cache_exists());
    assert!(!cache.geosite_cache_exists());

    let loaded = cache.load_geoip().await.expect("download geoip");
    assert_eq!(loaded.source, RulesetSource::Download);
    assert!(loaded.warning.is_none());
    assert!(loaded.data.match_ip("CN", ip("1.2.3.4")));
    assert!(cache.geoip_cache_exists());
    assert!(cache.geoip_cache_path().is_file());

    let loaded_site = cache.load_geosite().await.expect("download geosite");
    assert_eq!(loaded_site.source, RulesetSource::Download);
    assert!(loaded_site.data.match_domain("GEOSITE", "a.example.com"));
    assert!(loaded_site.data.match_domain("GEOSITE", "exact.test"));
    assert!(!loaded_site.data.match_domain("GEOSITE", "x.exact.test"));
    assert!(cache.geosite_cache_exists());

    // Cache-first load must not touch the network, even when the URLs are unreachable.
    let dead = dead_port().await;
    let offline = cache
        .clone()
        .with_geoip_urls(vec![format!("http://127.0.0.1:{dead}/geoip.dat")])
        .with_geosite_urls(vec![format!("http://127.0.0.1:{dead}/geosite.dat")]);
    let cached = offline.load_geoip().await.expect("cache load");
    assert_eq!(cached.source, RulesetSource::Cache);
    assert!(cached.warning.is_none());
    assert!(cached.data.match_ip("CN", ip("10.0.0.1")));

    // Refresh falls back to the cache with a warning.
    let refreshed = offline.refresh_geoip().await.expect("refresh fallback");
    assert_eq!(refreshed.source, RulesetSource::Cache);
    assert!(refreshed
        .warning
        .as_deref()
        .unwrap_or("")
        .contains("download failed"));
    assert!(refreshed.data.match_ip("CN", ip("1.2.3.4")));
    let refreshed_site = offline
        .refresh_geosite()
        .await
        .expect("geosite refresh fallback");
    assert_eq!(refreshed_site.source, RulesetSource::Cache);
    assert!(refreshed_site.warning.is_some());

    // Explicit update with unreachable URLs must fail clearly.
    let err = offline.update_geoip().await.unwrap_err();
    assert!(err.to_string().contains("download"), "error: {err}");

    // Missing cache + unreachable URLs reports both download and cache state.
    let empty_dir = temp_dir("empty");
    let missing = RulesetCache::new(&empty_dir)
        .with_geoip_urls(vec![format!("http://127.0.0.1:{dead}/geoip.dat")])
        .with_timeout(Duration::from_secs(2));
    let err = missing.load_geoip().await.unwrap_err().to_string();
    assert!(err.contains("download"), "error: {err}");
    assert!(err.contains("no local cache"), "error: {err}");

    // HTTP 404 and invalid payload errors are clear and do not create a cache file.
    let bad_dir = temp_dir("bad");
    let bad = RulesetCache::new(&bad_dir)
        .with_geoip_urls(vec![format!("http://127.0.0.1:{port}/missing")])
        .with_timeout(Duration::from_secs(5));
    let err = bad.update_geoip().await.unwrap_err().to_string();
    assert!(err.contains("404"), "error: {err}");
    let invalid = RulesetCache::new(&bad_dir)
        .with_geoip_urls(vec![format!("http://127.0.0.1:{port}/bad")])
        .with_timeout(Duration::from_secs(5));
    let err = invalid.update_geoip().await.unwrap_err().to_string();
    assert!(err.contains("invalid"), "error: {err}");
    assert!(!invalid.geoip_cache_exists());

    cache.clear_cache().unwrap();
    assert!(!cache.geoip_cache_exists());
    assert!(!cache.geosite_cache_exists());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_dir_all(&bad_dir);
}

#[tokio::test]
#[ignore]
async fn real_loyalsoldier_download_and_match() {
    let dir = temp_dir("real");
    let cache = RulesetCache::new(&dir).with_timeout(Duration::from_secs(120));
    let geoip = cache.load_geoip().await.expect("real geoip download");
    println!(
        "geoip source={:?} codes={} bytes={}",
        geoip.source,
        geoip.data.len(),
        std::fs::metadata(cache.geoip_cache_path()).unwrap().len()
    );
    assert!(geoip.data.match_ip("CN", ip("223.5.5.5")));
    assert!(geoip.data.match_ip("PRIVATE", ip("192.168.1.1")));
    assert!(!geoip.data.match_ip("CN", ip("1.1.1.1")));

    let geosite = cache.load_geosite().await.expect("real geosite download");
    println!(
        "geosite source={:?} codes={} bytes={}",
        geosite.source,
        geosite.data.len(),
        std::fs::metadata(cache.geosite_cache_path()).unwrap().len()
    );
    assert!(geosite.data.match_domain("CN", "www.baidu.com"));
    assert!(geosite.data.match_domain("CN", "qq.com"));
    assert!(geosite.data.match_domain("CATEGORY-ADS-ALL", "doubleclick.net"));
    cache.clear_cache().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
