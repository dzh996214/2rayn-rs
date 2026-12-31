use rand::Rng;

use crate::protocol::vless::Uuid;

pub(crate) const XHTTP_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Returns `(header_name, query_key)` derived from the UUID string, matching `获取本机标识`.
pub fn xhttp_identifiers(uuid: &str) -> (String, String) {
    let canonical = Uuid::parse(uuid)
        .map(|u| u.to_hyphenated_lower())
        .unwrap_or_else(|_| uuid.to_ascii_lowercase());
    let header = canonical.get(1..7).unwrap_or("").to_string();
    let key = format!("_{}", canonical.get(25..31).unwrap_or(""));
    (header, key)
}

/// Port of the Worker's `校验埃克斯HTTP填充` length calculation.
pub fn xhttp_padding_len(value: &str) -> usize {
    let bytes = value.as_bytes();
    let mut bits = 0usize;
    for byte in bytes {
        bits += XHTTP_BITS[*byte as usize] as usize;
    }
    bits.div_ceil(8)
}

pub fn validate_xhttp_padding(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let len = xhttp_padding_len(value);
    (98..=1002).contains(&len)
}

/// Validates a header value (a URL carrying the key as a query parameter) or raw query value.
pub fn validate_xhttp_header(header_value: Option<&str>, query_value: Option<&str>, key: &str) -> bool {
    let fill = if let Some(header) = header_value {
        if header.is_empty() {
            return true;
        }
        let mut extracted: Option<String> = None;
        let parsed = url::Url::parse(header).or_else(|_| {
            url::Url::parse("https://x.invalid").and_then(|base| base.join(header))
        });
        if let Ok(url) = parsed {
            for (k, v) in url.query_pairs() {
                if k == key && !v.is_empty() {
                    extracted = Some(v.into_owned());
                    break;
                }
            }
        }
        extracted.unwrap_or_else(|| header.to_string())
    } else {
        query_value.unwrap_or("").to_string()
    };
    validate_xhttp_padding(&fill)
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn generate_xhttp_padding(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| BASE62[rng.gen_range(0..BASE62.len())] as char)
        .collect()
}

/// Builds the request header value: `https://x.invalid/?{key}={padding}`.
/// 160 base62 chars always decode to 100..120 bytes, inside the 98..1002 window.
pub fn build_xhttp_padding_header(key: &str) -> String {
    let fill = generate_xhttp_padding(160);
    format!("https://x.invalid/?{key}={fill}")
}
