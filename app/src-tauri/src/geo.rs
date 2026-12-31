use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use v2rayn_core::geodata::{
    DomainRuleKind, DomainSet, GeoIpDatabase, GeoIpSet, GeoSiteDatabase, IpSet,
};

/// Codes present in a ruleset source file plus the total entry count, kept for status reporting
/// when only a subset of codes is actually parsed.
#[derive(Debug, Clone, Default)]
pub struct DbMeta {
    pub total_codes: usize,
    pub codes: HashSet<String>,
}

impl DbMeta {
    pub fn from_codes<'a>(codes: impl IntoIterator<Item = &'a str>, total_codes: usize) -> Self {
        Self {
            total_codes,
            codes: codes
                .into_iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .collect(),
        }
    }

    pub fn has(&self, code: &str) -> bool {
        self.codes.contains(&code.trim().to_ascii_uppercase())
    }
}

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

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err("truncated protobuf varint".to_string());
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err("protobuf varint too long".to_string());
            }
        }
    }

    fn read_tag(&mut self) -> Result<Option<(u32, u8)>, String> {
        if self.eof() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        let wire = (key & 0x07) as u8;
        let field = (key >> 3) as u32;
        if field == 0 {
            return Err("invalid protobuf field number 0".to_string());
        }
        Ok(Some((field, wire)))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "protobuf length overflow".to_string())?;
        if end > self.buf.len() {
            return Err("truncated protobuf length-delimited field".to_string());
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| "invalid utf-8 in protobuf string".to_string())
    }

    fn skip(&mut self, wire: u8) -> Result<(), String> {
        match wire {
            0 => {
                self.read_varint()?;
            }
            1 => {
                if self.pos + 8 > self.buf.len() {
                    return Err("truncated protobuf fixed64 field".to_string());
                }
                self.pos += 8;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                if self.pos + 4 > self.buf.len() {
                    return Err("truncated protobuf fixed32 field".to_string());
                }
                self.pos += 4;
            }
            other => return Err(format!("unsupported protobuf wire type: {other}")),
        }
        Ok(())
    }
}

/// Parses v2ray geoip.dat (GeoIPList protobuf) keeping only the `needed` country codes.
/// Text CIDR lists fall back to the core parser (single code, small).
pub fn load_geoip_selective(
    bytes: &[u8],
    needed: &HashSet<String>,
) -> Result<(GeoIpDatabase, DbMeta), String> {
    if bytes.is_empty() {
        return Err("empty geoip ruleset data".to_string());
    }
    if bytes.first() != Some(&0x0a) {
        let db = GeoIpDatabase::parse_auto(bytes, "geoip").map_err(|e| e.to_string())?;
        let meta = DbMeta::from_codes(db.codes(), db.len());
        return Ok((db, meta));
    }
    let mut reader = ProtoReader::new(bytes);
    let mut db = GeoIpDatabase::default();
    let mut meta = DbMeta::default();
    while let Some((field, wire)) = reader.read_tag()? {
        if field == 1 && wire == 2 {
            let entry = reader.read_bytes()?;
            let code = geoip_entry_code(entry)?;
            if code.is_empty() {
                continue;
            }
            let code = code.trim().to_ascii_uppercase();
            meta.total_codes += 1;
            if needed.contains(&code) {
                let set = parse_geoip_entry(entry)?;
                db.insert(&code, set);
            }
            meta.codes.insert(code);
        } else {
            reader.skip(wire)?;
        }
    }
    if meta.total_codes == 0 {
        return Err("geoip ruleset contains no entries".to_string());
    }
    Ok((db, meta))
}

/// Parses v2ray geosite.dat (GeoSiteList protobuf) keeping only the `needed` codes.
/// Text domain lists fall back to the core parser (single code, small).
pub fn load_geosite_selective(
    bytes: &[u8],
    needed: &HashSet<String>,
) -> Result<(GeoSiteDatabase, DbMeta), String> {
    if bytes.is_empty() {
        return Err("empty geosite ruleset data".to_string());
    }
    if bytes.first() != Some(&0x0a) {
        let db = GeoSiteDatabase::parse_auto(bytes, "geosite").map_err(|e| e.to_string())?;
        let meta = DbMeta::from_codes(db.codes(), db.len());
        return Ok((db, meta));
    }
    let mut reader = ProtoReader::new(bytes);
    let mut db = GeoSiteDatabase::default();
    let mut meta = DbMeta::default();
    while let Some((field, wire)) = reader.read_tag()? {
        if field == 1 && wire == 2 {
            let entry = reader.read_bytes()?;
            let code = geosite_entry_code(entry)?;
            if code.is_empty() {
                continue;
            }
            let code = code.trim().to_ascii_uppercase();
            meta.total_codes += 1;
            if needed.contains(&code) {
                let set = parse_geosite_entry(entry)?;
                db.insert(&code, set);
            }
            meta.codes.insert(code);
        } else {
            reader.skip(wire)?;
        }
    }
    if meta.total_codes == 0 {
        return Err("geosite ruleset contains no entries".to_string());
    }
    Ok((db, meta))
}

fn geoip_entry_code(entry: &[u8]) -> Result<String, String> {
    let mut reader = ProtoReader::new(entry);
    let mut country_code = String::new();
    let mut code = String::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 2) => country_code = reader.read_string()?,
            (5, 2) => code = reader.read_string()?,
            _ => reader.skip(wire)?,
        }
    }
    Ok(if country_code.trim().is_empty() {
        code
    } else {
        country_code
    })
}

fn parse_geoip_entry(bytes: &[u8]) -> Result<GeoIpSet, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut set = GeoIpSet::default();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (2, 2) => {
                let cidr = reader.read_bytes()?;
                parse_cidr_message(cidr, &mut set.cidrs)?;
            }
            (3, 0) => set.inverse_match = reader.read_varint()? != 0,
            _ => reader.skip(wire)?,
        }
    }
    Ok(set)
}

fn parse_cidr_message(bytes: &[u8], set: &mut IpSet) -> Result<(), String> {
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
        return Err("CIDR entry is missing ip bytes".to_string());
    };
    match ip_bytes.len() {
        4 => {
            let addr = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR prefix: {prefix}"));
            }
            set.insert_cidr(IpAddr::V4(addr), prefix as u8)
                .map_err(|e| e.to_string())?;
        }
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR prefix: {prefix}"));
            }
            set.insert_cidr(IpAddr::V6(Ipv6Addr::from(octets)), prefix as u8)
                .map_err(|e| e.to_string())?;
        }
        other => return Err(format!("invalid CIDR ip byte length: {other}")),
    }
    Ok(())
}

fn geosite_entry_code(entry: &[u8]) -> Result<String, String> {
    let mut reader = ProtoReader::new(entry);
    let mut country_code = String::new();
    let mut code = String::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 2) => country_code = reader.read_string()?,
            (4, 2) => code = reader.read_string()?,
            _ => reader.skip(wire)?,
        }
    }
    Ok(if country_code.trim().is_empty() {
        code
    } else {
        country_code
    })
}

fn parse_geosite_entry(bytes: &[u8]) -> Result<DomainSet, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut set = DomainSet::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (2, 2) => {
                let domain = reader.read_bytes()?;
                parse_domain_message(domain, &mut set)?;
            }
            _ => reader.skip(wire)?,
        }
    }
    Ok(set)
}

fn parse_domain_message(bytes: &[u8], set: &mut DomainSet) -> Result<(), String> {
    let mut reader = ProtoReader::new(bytes);
    let mut domain_type: u64 = 0;
    let mut value = String::new();
    while let Some((field, wire)) = reader.read_tag()? {
        match (field, wire) {
            (1, 0) => domain_type = reader.read_varint()?,
            (2, 2) => value = reader.read_string()?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return out;
            }
        }
    }

    fn bytes_field(field: u32, data: &[u8]) -> Vec<u8> {
        let mut out = varint(((field as u64) << 3) | 2);
        out.extend(varint(data.len() as u64));
        out.extend_from_slice(data);
        out
    }

    fn varint_field(field: u32, value: u64) -> Vec<u8> {
        let mut out = varint((field as u64) << 3);
        out.extend(varint(value));
        out
    }

    fn geoip_entry(code: &str, ip: [u8; 4], prefix: u64) -> Vec<u8> {
        let mut cidr = bytes_field(1, &ip);
        cidr.extend(varint_field(2, prefix));
        let mut entry = bytes_field(1, code.as_bytes());
        entry.extend(bytes_field(2, &cidr));
        entry
    }

    fn domain_entry(domain_type: u64, value: &str) -> Vec<u8> {
        let mut d = varint_field(1, domain_type);
        d.extend(bytes_field(2, value.as_bytes()));
        d
    }

    fn geosite_entry(code: &str, domains: &[(u64, &str)]) -> Vec<u8> {
        let mut entry = bytes_field(1, code.as_bytes());
        for (kind, value) in domains {
            entry.extend(bytes_field(2, &domain_entry(*kind, value)));
        }
        entry
    }

    fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend(bytes_field(1, entry));
        }
        out
    }

    #[test]
    fn selective_geoip_parses_only_needed_codes() {
        let data = list(&[
            geoip_entry("cn", [1, 0, 1, 0], 24),
            geoip_entry("us", [8, 8, 8, 0], 24),
        ]);
        let needed: HashSet<String> = ["CN".to_string()].into_iter().collect();
        let (db, meta) = load_geoip_selective(&data, &needed).unwrap();
        assert_eq!(meta.total_codes, 2);
        assert!(meta.has("cn"));
        assert!(meta.has("US"));
        assert_eq!(db.len(), 1);
        assert!(db.match_ip("cn", "1.0.1.9".parse().unwrap()));
        assert!(!db.match_ip("cn", "8.8.8.8".parse().unwrap()));
        assert!(db.get("us").is_none());

        let (full, full_meta) = load_geoip_selective(&data, &HashSet::new()).unwrap();
        assert!(full.is_empty());
        assert_eq!(full_meta.total_codes, 2);
    }

    #[test]
    fn selective_geosite_parses_only_needed_codes() {
        let data = list(&[
            geosite_entry(
                "cn",
                &[
                    (2, "baidu.com"),
                    (3, "exact.example.com"),
                    (0, "keyword"),
                    (1, "^regex$"),
                ],
            ),
            geosite_entry("gfw", &[(2, "google.com")]),
        ]);
        let needed: HashSet<String> = ["CN".to_string()].into_iter().collect();
        let (db, meta) = load_geosite_selective(&data, &needed).unwrap();
        assert_eq!(meta.total_codes, 2);
        assert!(meta.has("cn"));
        assert!(meta.has("gfw"));
        assert_eq!(db.len(), 1);
        assert!(db.match_domain("cn", "www.baidu.com"));
        assert!(db.match_domain("cn", "exact.example.com"));
        assert!(!db.match_domain("cn", "sub.exact.example.com"));
        assert!(db.match_domain("cn", "my-keyword-site.net"));
        assert!(!db.match_domain("cn", "www.google.com"));
        assert!(db.get("gfw").is_none());
    }
}
