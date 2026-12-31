use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use crate::error::{Error, Result};

fn ruleset_err(message: impl Into<String>) -> Error {
    Error::Ruleset(message.into())
}

fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    let printable = sample
        .iter()
        .filter(|b| matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e))
        .count();
    printable * 10 >= sample.len() * 9
}

// ---------------- Minimal protobuf reader ----------------

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err(ruleset_err("truncated protobuf varint"));
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err(ruleset_err("protobuf varint too long"));
            }
        }
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u8)>> {
        if self.eof() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        let wire = (key & 0x07) as u8;
        let field = (key >> 3) as u32;
        if field == 0 {
            return Err(ruleset_err("invalid protobuf field number 0"));
        }
        Ok(Some((field, wire)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ruleset_err("protobuf length overflow"))?;
        if end > self.buf.len() {
            return Err(ruleset_err("truncated protobuf length-delimited field"));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| ruleset_err("invalid utf-8 in protobuf string"))
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => {
                self.read_varint()?;
            }
            1 => {
                if self.pos + 8 > self.buf.len() {
                    return Err(ruleset_err("truncated protobuf fixed64 field"));
                }
                self.pos += 8;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                if self.pos + 4 > self.buf.len() {
                    return Err(ruleset_err("truncated protobuf fixed32 field"));
                }
                self.pos += 4;
            }
            other => {
                return Err(ruleset_err(format!(
                    "unsupported protobuf wire type: {other}"
                )))
            }
        }
        Ok(())
    }
}

// ---------------- IP set (binary trie, longest prefix match) ----------------

#[derive(Debug, Clone, Default)]
struct TrieNode {
    children: [Option<usize>; 2],
    prefix: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct IpSet {
    v4: Vec<TrieNode>,
    v6: Vec<TrieNode>,
    v4_count: usize,
    v6_count: usize,
}

impl Default for IpSet {
    fn default() -> Self {
        Self::new()
    }
}

impl IpSet {
    pub fn new() -> Self {
        Self {
            v4: vec![TrieNode::default()],
            v6: vec![TrieNode::default()],
            v4_count: 0,
            v6_count: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4_count == 0 && self.v6_count == 0
    }

    pub fn len(&self) -> usize {
        self.v4_count + self.v6_count
    }

    pub fn insert_cidr(&mut self, ip: IpAddr, prefix: u8) -> Result<()> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ruleset_err(format!(
                        "invalid IPv4 prefix length: /{prefix}"
                    )));
                }
                self.insert_v4(u32::from(v4), prefix);
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ruleset_err(format!(
                        "invalid IPv6 prefix length: /{prefix}"
                    )));
                }
                self.insert_v6(u128::from(v6), prefix);
            }
        }
        Ok(())
    }

    fn insert_v4(&mut self, addr: u32, prefix: u8) {
        self.v4_count += 1;
        if prefix == 0 {
            self.v4[0].prefix = Some(0);
            return;
        }
        let mut node = 0usize;
        for i in 0..prefix {
            let bit = ((addr >> (31 - i)) & 1) as usize;
            let next = match self.v4[node].children[bit] {
                Some(next) => next,
                None => {
                    let idx = self.v4.len();
                    self.v4.push(TrieNode::default());
                    self.v4[node].children[bit] = Some(idx);
                    idx
                }
            };
            node = next;
        }
        self.v4[node].prefix = Some(prefix);
    }

    fn insert_v6(&mut self, addr: u128, prefix: u8) {
        self.v6_count += 1;
        if prefix == 0 {
            self.v6[0].prefix = Some(0);
            return;
        }
        let mut node = 0usize;
        for i in 0..prefix {
            let bit = ((addr >> (127 - i)) & 1) as usize;
            let next = match self.v6[node].children[bit] {
                Some(next) => next,
                None => {
                    let idx = self.v6.len();
                    self.v6.push(TrieNode::default());
                    self.v6[node].children[bit] = Some(idx);
                    idx
                }
            };
            node = next;
        }
        self.v6[node].prefix = Some(prefix);
    }

    fn lookup_v4(&self, addr: u32) -> Option<u8> {
        let mut node = 0usize;
        let mut best = self.v4[0].prefix;
        for i in 0..32u8 {
            let bit = ((addr >> (31 - i)) & 1) as usize;
            let Some(next) = self.v4[node].children[bit] else {
                break;
            };
            node = next;
            if let Some(prefix) = self.v4[node].prefix {
                best = Some(best.map_or(prefix, |b| b.max(prefix)));
            }
        }
        best
    }

    fn lookup_v6(&self, addr: u128) -> Option<u8> {
        let mut node = 0usize;
        let mut best = self.v6[0].prefix;
        for i in 0..128u8 {
            let bit = ((addr >> (127 - i)) & 1) as usize;
            let Some(next) = self.v6[node].children[bit] else {
                break;
            };
            node = next;
            if let Some(prefix) = self.v6[node].prefix {
                best = Some(best.map_or(prefix, |b| b.max(prefix)));
            }
        }
        best
    }

    /// Returns the longest matching prefix length, if any.
    pub fn longest_prefix(&self, ip: IpAddr) -> Option<u8> {
        match ip {
            IpAddr::V4(v4) => self.lookup_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.lookup_v6(u128::from(v6)),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.longest_prefix(ip).is_some()
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let mut set = Self::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            for token in line.split(|c: char| c.is_whitespace() || c == ',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                let (ip, prefix) = parse_cidr_token(token)
                    .map_err(|e| ruleset_err(format!("line {}: {e}", idx + 1)))?;
                set.insert_cidr(ip, prefix)?;
            }
        }
        if set.is_empty() {
            return Err(ruleset_err("no CIDR entries found in text ruleset"));
        }
        Ok(set)
    }
}

fn parse_cidr_token(token: &str) -> std::result::Result<(IpAddr, u8), String> {
    let (ip_part, prefix_part) = match token.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (token, None),
    };
    let ip: IpAddr = ip_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid IP address: {token}"))?;
    let max = match ip {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_part {
        Some(prefix) => prefix
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("invalid prefix length: {token}"))?,
        None => max,
    };
    if prefix > max {
        return Err(format!("prefix length out of range: {token}"));
    }
    Ok((ip, prefix))
}

// ---------------- GeoIP ----------------

#[derive(Debug, Clone, Default)]
pub struct GeoIpSet {
    pub cidrs: IpSet,
    pub inverse_match: bool,
}

impl GeoIpSet {
    pub fn matches(&self, ip: IpAddr) -> bool {
        let matched = self.cidrs.contains(ip);
        if self.inverse_match {
            !matched
        } else {
            matched
        }
    }

    pub fn longest_prefix(&self, ip: IpAddr) -> Option<u8> {
        self.cidrs.longest_prefix(ip)
    }
}

#[derive(Debug, Clone, Default)]
pub struct GeoIpDatabase {
    sets: HashMap<String, GeoIpSet>,
}

impl GeoIpDatabase {
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn codes(&self) -> Vec<&str> {
        let mut codes: Vec<&str> = self.sets.keys().map(|k| k.as_str()).collect();
        codes.sort_unstable();
        codes
    }

    pub fn get(&self, code: &str) -> Option<&GeoIpSet> {
        self.sets.get(&code.trim().to_ascii_uppercase())
    }

    pub fn insert(&mut self, code: &str, set: GeoIpSet) {
        self.sets.insert(code.trim().to_ascii_uppercase(), set);
    }

    pub fn match_ip(&self, code: &str, ip: IpAddr) -> bool {
        self.get(code).map(|set| set.matches(ip)).unwrap_or(false)
    }

    pub fn longest_prefix(&self, code: &str, ip: IpAddr) -> Option<u8> {
        self.get(code).and_then(|set| set.longest_prefix(ip))
    }

    /// Parses v2ray geoip.dat (GeoIPList protobuf).
    pub fn parse_v2ray(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ruleset_err("empty geoip ruleset data"));
        }
        let mut reader = ProtoReader::new(bytes);
        let mut db = Self::default();
        while let Some((field, wire)) = reader.read_tag()? {
            if field == 1 && wire == 2 {
                let entry = reader.read_bytes()?;
                let (code, set) = parse_geoip_entry(entry)?;
                if !code.is_empty() {
                    db.insert(&code, set);
                }
            } else {
                reader.skip(wire)?;
            }
        }
        if db.is_empty() {
            return Err(ruleset_err("geoip ruleset contains no entries"));
        }
        Ok(db)
    }

    /// Parses plain text CIDR lines into a single set identified by code.
    pub fn parse_text(text: &str, code: &str) -> Result<Self> {
        let set = IpSet::from_text(text)?;
        let mut db = Self::default();
        db.insert(
            code,
            GeoIpSet {
                cidrs: set,
                inverse_match: false,
            },
        );
        Ok(db)
    }

    /// Auto-detects v2ray protobuf vs plain text CIDR list.
    pub fn parse_auto(bytes: &[u8], text_code: &str) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ruleset_err("empty geoip ruleset data"));
        }
        if bytes.first() == Some(&0x0a) {
            match Self::parse_v2ray(bytes) {
                Ok(db) if !db.is_empty() => return Ok(db),
                Ok(_) => {}
                Err(proto_err) => {
                    if looks_like_text(bytes) {
                        let text = String::from_utf8_lossy(bytes);
                        if let Ok(db) = Self::parse_text(&text, text_code) {
                            if !db.is_empty() {
                                return Ok(db);
                            }
                        }
                    }
                    return Err(proto_err);
                }
            }
        }
        if looks_like_text(bytes) {
            let text = String::from_utf8_lossy(bytes);
            match Self::parse_text(&text, text_code) {
                Ok(db) if !db.is_empty() => return Ok(db),
                Err(text_err) => {
                    if let Ok(db) = Self::parse_v2ray(bytes) {
                        if !db.is_empty() {
                            return Ok(db);
                        }
                    }
                    return Err(text_err);
                }
                Ok(_) => {}
            }
        }
        Self::parse_v2ray(bytes)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|e| ruleset_err(format!("read {}: {e}", path.display())))?;
        let code = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("geoip");
        Self::parse_auto(&bytes, code)
            .map_err(|e| ruleset_err(format!("parse {}: {e}", path.display())))
    }
}

fn parse_geoip_entry(bytes: &[u8]) -> Result<(String, GeoIpSet)> {
    let mut reader = ProtoReader::new(bytes);
    let mut country_code = String::new();
    let mut code = String::new();
    let mut set = GeoIpSet::default();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 2) => country_code = reader.read_string()?,
            (2, 2) => {
                let cidr = reader.read_bytes()?;
                parse_cidr_message(cidr, &mut set.cidrs)?;
            }
            (3, 0) => set.inverse_match = reader.read_varint()? != 0,
            (5, 2) => code = reader.read_string()?,
            _ => reader.skip(wire)?,
        }
    }
    let code = if country_code.trim().is_empty() {
        code
    } else {
        country_code
    };
    Ok((code.trim().to_string(), set))
}

fn parse_cidr_message(bytes: &[u8], set: &mut IpSet) -> Result<()> {
    let mut reader = ProtoReader::new(bytes);
    let mut ip: Option<&[u8]> = None;
    let mut prefix: u32 = 0;
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 2) => ip = Some(reader.read_bytes()?),
            (2, 0) => prefix = reader.read_varint()? as u32,
            _ => reader.skip(wire)?,
        }
    }
    let Some(ip_bytes) = ip else {
        return Err(ruleset_err("CIDR entry is missing ip bytes"));
    };
    match ip_bytes.len() {
        4 => {
            let addr = std::net::Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            if prefix > 32 {
                return Err(ruleset_err(format!(
                    "invalid IPv4 CIDR prefix: {prefix}"
                )));
            }
            set.insert_cidr(IpAddr::V4(addr), prefix as u8)?;
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            if prefix > 128 {
                return Err(ruleset_err(format!(
                    "invalid IPv6 CIDR prefix: {prefix}"
                )));
            }
            set.insert_cidr(IpAddr::V6(std::net::Ipv6Addr::from(octets)), prefix as u8)?;
        }
        other => {
            return Err(ruleset_err(format!(
                "invalid CIDR ip byte length: {other}"
            )))
        }
    }
    Ok(())
}

// ---------------- GeoSite ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainRuleKind {
    Full,
    Suffix,
    Keyword,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainMatch {
    pub kind: DomainRuleKind,
    pub value: String,
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_rule_value(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    full: HashSet<String>,
    suffix: HashSet<String>,
    keywords: Vec<String>,
}

impl DomainSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty() && self.suffix.is_empty() && self.keywords.is_empty()
    }

    pub fn len(&self) -> usize {
        self.full.len() + self.suffix.len() + self.keywords.len()
    }

    pub fn insert(&mut self, kind: DomainRuleKind, value: &str) {
        match kind {
            DomainRuleKind::Keyword => {
                let v = value.trim().to_ascii_lowercase();
                if !v.is_empty() && !self.keywords.contains(&v) {
                    self.keywords.push(v);
                }
            }
            DomainRuleKind::Full => {
                let v = normalize_rule_value(value);
                if !v.is_empty() {
                    self.full.insert(v);
                }
            }
            DomainRuleKind::Suffix => {
                let v = normalize_rule_value(value);
                if !v.is_empty() {
                    self.suffix.insert(v);
                }
            }
        }
    }

    pub fn insert_full(&mut self, value: &str) {
        self.insert(DomainRuleKind::Full, value);
    }

    pub fn insert_suffix(&mut self, value: &str) {
        self.insert(DomainRuleKind::Suffix, value);
    }

    pub fn insert_keyword(&mut self, value: &str) {
        self.insert(DomainRuleKind::Keyword, value);
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.find_match(domain).is_some()
    }

    /// Returns the most specific matching rule (full, then longest suffix, then keyword).
    pub fn find_match(&self, domain: &str) -> Option<DomainMatch> {
        let d = normalize_domain(domain);
        if d.is_empty() {
            return None;
        }
        if self.full.contains(&d) {
            return Some(DomainMatch {
                kind: DomainRuleKind::Full,
                value: d,
            });
        }
        let mut candidate = d.as_str();
        loop {
            if self.suffix.contains(candidate) {
                return Some(DomainMatch {
                    kind: DomainRuleKind::Suffix,
                    value: candidate.to_string(),
                });
            }
            match candidate.find('.') {
                Some(pos) if pos + 1 < candidate.len() => candidate = &candidate[pos + 1..],
                _ => break,
            }
        }
        for keyword in &self.keywords {
            if !keyword.is_empty() && d.contains(keyword.as_str()) {
                return Some(DomainMatch {
                    kind: DomainRuleKind::Keyword,
                    value: keyword.clone(),
                });
            }
        }
        None
    }

    /// Parses plain text domain rules. Supported prefixes: full:, domain:/suffix:,
    /// keyword:/substr:/plain:. Lines without a prefix are suffix rules. regexp:/regex:
    /// lines are skipped.
    pub fn from_text(text: &str) -> Result<Self> {
        let mut set = Self::new();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("regexp:") || lower.starts_with("regex:") {
                continue;
            }
            if let Some(value) = lower.strip_prefix("full:") {
                set.insert(DomainRuleKind::Full, value);
            } else if let Some(value) = lower
                .strip_prefix("domain:")
                .or_else(|| lower.strip_prefix("suffix:"))
            {
                set.insert(DomainRuleKind::Suffix, value);
            } else if let Some(value) = lower
                .strip_prefix("keyword:")
                .or_else(|| lower.strip_prefix("substr:"))
                .or_else(|| lower.strip_prefix("plain:"))
            {
                set.insert(DomainRuleKind::Keyword, value);
            } else {
                set.insert(DomainRuleKind::Suffix, &lower);
            }
        }
        if set.is_empty() {
            return Err(ruleset_err("no domain rules found in text ruleset"));
        }
        Ok(set)
    }
}

#[derive(Debug, Clone, Default)]
pub struct GeoSiteDatabase {
    sets: HashMap<String, DomainSet>,
}

impl GeoSiteDatabase {
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn codes(&self) -> Vec<&str> {
        let mut codes: Vec<&str> = self.sets.keys().map(|k| k.as_str()).collect();
        codes.sort_unstable();
        codes
    }

    pub fn get(&self, code: &str) -> Option<&DomainSet> {
        self.sets.get(&code.trim().to_ascii_uppercase())
    }

    pub fn insert(&mut self, code: &str, set: DomainSet) {
        self.sets.insert(code.trim().to_ascii_uppercase(), set);
    }

    pub fn match_domain(&self, code: &str, domain: &str) -> bool {
        self.get(code).map(|set| set.matches(domain)).unwrap_or(false)
    }

    pub fn find_match(&self, code: &str, domain: &str) -> Option<DomainMatch> {
        self.get(code).and_then(|set| set.find_match(domain))
    }

    /// Parses v2ray geosite.dat (GeoSiteList protobuf). Regex domain entries are skipped.
    pub fn parse_v2ray(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ruleset_err("empty geosite ruleset data"));
        }
        let mut reader = ProtoReader::new(bytes);
        let mut db = Self::default();
        while let Some((field, wire)) = reader.read_tag()? {
            if field == 1 && wire == 2 {
                let entry = reader.read_bytes()?;
                let (code, set) = parse_geosite_entry(entry)?;
                if !code.is_empty() {
                    db.insert(&code, set);
                }
            } else {
                reader.skip(wire)?;
            }
        }
        if db.is_empty() {
            return Err(ruleset_err("geosite ruleset contains no entries"));
        }
        Ok(db)
    }

    pub fn parse_text(text: &str, code: &str) -> Result<Self> {
        let set = DomainSet::from_text(text)?;
        let mut db = Self::default();
        db.insert(code, set);
        Ok(db)
    }

    pub fn parse_auto(bytes: &[u8], text_code: &str) -> Result<Self> {
        if bytes.is_empty() {
            return Err(ruleset_err("empty geosite ruleset data"));
        }
        if bytes.first() == Some(&0x0a) {
            match Self::parse_v2ray(bytes) {
                Ok(db) if !db.is_empty() => return Ok(db),
                Ok(_) => {}
                Err(proto_err) => {
                    if looks_like_text(bytes) {
                        let text = String::from_utf8_lossy(bytes);
                        if let Ok(db) = Self::parse_text(&text, text_code) {
                            if !db.is_empty() {
                                return Ok(db);
                            }
                        }
                    }
                    return Err(proto_err);
                }
            }
        }
        if looks_like_text(bytes) {
            let text = String::from_utf8_lossy(bytes);
            match Self::parse_text(&text, text_code) {
                Ok(db) if !db.is_empty() => return Ok(db),
                Err(text_err) => {
                    if let Ok(db) = Self::parse_v2ray(bytes) {
                        if !db.is_empty() {
                            return Ok(db);
                        }
                    }
                    return Err(text_err);
                }
                Ok(_) => {}
            }
        }
        Self::parse_v2ray(bytes)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|e| ruleset_err(format!("read {}: {e}", path.display())))?;
        let code = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("geosite");
        Self::parse_auto(&bytes, code)
            .map_err(|e| ruleset_err(format!("parse {}: {e}", path.display())))
    }
}

fn parse_geosite_entry(bytes: &[u8]) -> Result<(String, DomainSet)> {
    let mut reader = ProtoReader::new(bytes);
    let mut country_code = String::new();
    let mut code = String::new();
    let mut set = DomainSet::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 2) => country_code = reader.read_string()?,
            (2, 2) => {
                let domain = reader.read_bytes()?;
                parse_domain_message(domain, &mut set)?;
            }
            (4, 2) => code = reader.read_string()?,
            _ => reader.skip(wire)?,
        }
    }
    let code = if country_code.trim().is_empty() {
        code
    } else {
        country_code
    };
    Ok((code.trim().to_string(), set))
}

fn parse_domain_message(bytes: &[u8], set: &mut DomainSet) -> Result<()> {
    let mut reader = ProtoReader::new(bytes);
    let mut domain_type: u64 = 0;
    let mut value = String::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 0) => domain_type = reader.read_varint()?,
            (2, 2) => value = reader.read_string()?,
            (3, 2) => {
                // Attribute submessage; parsed for compatibility but not used for filtering.
                let _ = reader.read_bytes()?;
            }
            _ => reader.skip(wire)?,
        }
    }
    if value.trim().is_empty() {
        return Ok(());
    }
    let kind = match domain_type {
        0 => DomainRuleKind::Keyword,
        1 => return Ok(()),
        2 => DomainRuleKind::Suffix,
        3 => DomainRuleKind::Full,
        _ => return Ok(()),
    };
    set.insert(kind, &value);
    Ok(())
}
