use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{migrate_store, Settings, Store};

pub const BACKUP_FORMAT: &str = "v2rayn-rs-backup";
pub const BACKUP_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub created_ms: u64,
    #[serde(default)]
    pub nodes: usize,
    #[serde(default)]
    pub subscriptions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupFileView {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupImportView {
    pub mode: String,
    pub added_nodes: usize,
    pub skipped_nodes: usize,
    pub added_subs: usize,
    pub skipped_subs: usize,
    pub settings_restored: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreStats {
    pub added_nodes: usize,
    pub skipped_nodes: usize,
    pub added_subs: usize,
    pub skipped_subs: usize,
    pub settings_restored: bool,
}

fn crc_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u32; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        table
    })
}

fn crc32(data: &[u8]) -> u32 {
    let table = crc_table();
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc = table[((crc ^ *byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Builds a ZIP archive with the store method (no compression) so no extra dependency is needed.
pub fn write_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name_bytes = name.as_bytes();
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0x0800);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0);
        push_u32(&mut out, crc);
        push_u32(&mut out, data.len() as u32);
        push_u32(&mut out, data.len() as u32);
        push_u16(&mut out, name_bytes.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0x0800);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, crc);
        push_u32(&mut central, data.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name_bytes.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, central_size);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    out
}

fn read_u16(data: &[u8], pos: usize) -> Option<u16> {
    let slice = data.get(pos..pos + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], pos: usize) -> Option<u32> {
    let slice = data.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a ZIP archive (store method only), returning (name, data) pairs.
pub fn read_zip(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if data.len() < 22 {
        return Err("备份文件不是有效的 zip（文件过小）".into());
    }
    let search_start = data.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    for pos in (search_start..=data.len() - 22).rev() {
        if data[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(pos);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "备份文件不是有效的 zip（缺少目录结尾）".to_string())?;
    let total_entries = read_u16(data, eocd + 10).ok_or("zip 目录损坏")? as usize;
    let central_size = read_u32(data, eocd + 12).ok_or("zip 目录损坏")? as usize;
    let central_offset = read_u32(data, eocd + 16).ok_or("zip 目录损坏")? as usize;
    if central_offset.checked_add(central_size).map(|end| end > data.len()).unwrap_or(true) {
        return Err("zip 中央目录超出文件范围".into());
    }
    let mut pos = central_offset;
    let mut entries = Vec::with_capacity(total_entries);
    for _ in 0..total_entries {
        if data.get(pos..pos + 4) != Some(&[0x50, 0x4b, 0x01, 0x02][..]) {
            return Err("zip 中央目录条目损坏".into());
        }
        let method = read_u16(data, pos + 10).ok_or("zip 目录损坏")?;
        let expected_crc = read_u32(data, pos + 16).ok_or("zip 目录损坏")?;
        let comp_size = read_u32(data, pos + 20).ok_or("zip 目录损坏")? as usize;
        let uncomp_size = read_u32(data, pos + 24).ok_or("zip 目录损坏")? as usize;
        let name_len = read_u16(data, pos + 28).ok_or("zip 目录损坏")? as usize;
        let extra_len = read_u16(data, pos + 30).ok_or("zip 目录损坏")? as usize;
        let comment_len = read_u16(data, pos + 32).ok_or("zip 目录损坏")? as usize;
        let local_offset = read_u32(data, pos + 42).ok_or("zip 目录损坏")? as usize;
        let name_start = pos + 46;
        let name_bytes = data
            .get(name_start..name_start + name_len)
            .ok_or("zip 条目名称损坏")?;
        let name = String::from_utf8_lossy(name_bytes).to_string();
        pos = name_start + name_len + extra_len + comment_len;

        if method != 0 {
            return Err(format!(
                "备份文件条目 {name} 使用了压缩（method={method}），当前仅支持未压缩的 zip 备份"
            ));
        }
        if data.get(local_offset..local_offset + 4) != Some(&[0x50, 0x4b, 0x03, 0x04][..]) {
            return Err(format!("zip 条目 {name} 本地头损坏"));
        }
        let local_name_len = read_u16(data, local_offset + 26).ok_or("zip 本地头损坏")? as usize;
        let local_extra_len = read_u16(data, local_offset + 28).ok_or("zip 本地头损坏")? as usize;
        let data_start = local_offset + 30 + local_name_len + local_extra_len;
        let body = data
            .get(data_start..data_start + comp_size)
            .ok_or_else(|| format!("zip 条目 {name} 数据不完整"))?;
        if body.len() != uncomp_size {
            return Err(format!("zip 条目 {name} 大小不一致"));
        }
        if crc32(body) != expected_crc {
            return Err(format!("zip 条目 {name} CRC 校验失败"));
        }
        entries.push((name, body.to_vec()));
    }
    Ok(entries)
}

fn format_stamp(ts_ms: u64) -> String {
    let secs = ts_ms / 1000;
    let h = (secs % 86_400) / 3600;
    let mi = (secs % 3600) / 60;
    let s = secs % 60;
    let date = crate::traffic::date_string(ts_ms).replace('-', "");
    format!("{date}-{h:02}{mi:02}{s:02}")
}

/// Builds the backup archive bytes from the current store.
pub fn build_backup_zip(store: &Store, app_version: &str, now_ms: u64) -> Result<Vec<u8>, String> {
    let manifest = BackupManifest {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        app_version: app_version.to_string(),
        created_ms: now_ms,
        nodes: store.nodes.len(),
        subscriptions: store.subscriptions.len(),
    };
    let manifest_text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    let store_text = serde_json::to_string_pretty(store).map_err(|e| e.to_string())?;
    let nodes_text = serde_json::to_string_pretty(&store.nodes).map_err(|e| e.to_string())?;
    let subs_text =
        serde_json::to_string_pretty(&store.subscriptions).map_err(|e| e.to_string())?;
    let settings_text = serde_json::to_string_pretty(&store.settings).map_err(|e| e.to_string())?;
    let routing_text = serde_json::to_string_pretty(&json!({
        "routing_enabled": store.settings.routing_enabled,
        "routing_mode": store.settings.routing_mode,
        "routing_rules": store.settings.routing_rules,
        "geoip_urls": store.settings.geoip_urls,
        "geosite_urls": store.settings.geosite_urls,
    }))
    .map_err(|e| e.to_string())?;
    let dns_text = serde_json::to_string_pretty(&json!({
        "use_doh": store.settings.use_doh,
        "doh_servers": store.settings.doh_servers,
    }))
    .map_err(|e| e.to_string())?;
    let entries = vec![
        ("manifest.json".to_string(), manifest_text.into_bytes()),
        ("store.json".to_string(), store_text.into_bytes()),
        ("nodes.json".to_string(), nodes_text.into_bytes()),
        ("subscriptions.json".to_string(), subs_text.into_bytes()),
        ("settings.json".to_string(), settings_text.into_bytes()),
        ("routing.json".to_string(), routing_text.into_bytes()),
        ("dns.json".to_string(), dns_text.into_bytes()),
    ];
    Ok(write_zip(&entries))
}

fn validate_store(mut store: Store) -> Result<Store, String> {
    let mut seen_ids = std::collections::HashSet::new();
    for node in store.nodes.iter_mut() {
        if node.id.trim().is_empty() {
            return Err("备份中的节点缺少 id".into());
        }
        if !seen_ids.insert(node.id.clone()) {
            return Err(format!("备份中存在重复的节点 id: {}", node.id));
        }
        if node.name.trim().is_empty() {
            return Err(format!("备份中的节点 {} 缺少别名", node.id));
        }
        if node.link.trim().is_empty() {
            return Err(format!("备份中的节点 {} 缺少链接", node.name));
        }
        if node.server.trim().is_empty() || node.port == 0 {
            return Err(format!("备份中的节点「{}」地址或端口无效", node.name));
        }
        if node.supported && v2rayn_core::parse_share_link(&node.link).is_err() {
            return Err(format!("备份中的节点「{}」链接无法解析", node.name));
        }
    }
    let mut seen_subs = std::collections::HashSet::new();
    for sub in store.subscriptions.iter_mut() {
        if sub.id.trim().is_empty() {
            return Err("备份中的订阅分组缺少 id".into());
        }
        if !seen_subs.insert(sub.id.clone()) {
            return Err(format!("备份中存在重复的订阅分组 id: {}", sub.id));
        }
        sub.url = sub.url.trim().to_string();
        if !sub.url.is_empty() && !sub.url.starts_with("http://") && !sub.url.starts_with("https://") {
            return Err(format!("备份中的订阅分组「{}」地址无效", sub.remarks));
        }
        if !sub.headers.trim().is_empty() {
            crate::parse_sub_headers(&sub.headers)
                .map_err(|e| format!("备份中的订阅分组「{}」请求头无效: {e}", sub.remarks))?;
        }
    }
    if store.settings.listen_port == 0 {
        store.settings.listen_port = crate::DEFAULT_LISTEN_PORT;
    }
    if store.settings.test_url.trim().is_empty() {
        store.settings.test_url = crate::default_test_url();
    }
    if store.settings.test_timeout_secs == 0 {
        store.settings.test_timeout_secs = crate::default_test_timeout();
    }
    if store.settings.speed_test_url.trim().is_empty() {
        store.settings.speed_test_url = crate::default_speed_test_url();
    }
    if store.settings.speed_test_concurrency == 0 {
        store.settings.speed_test_concurrency = crate::default_speed_test_concurrency();
    }
    if store.settings.udp_test_target.trim().is_empty() {
        store.settings.udp_test_target = crate::default_udp_test_target();
    }
    Ok(store)
}

/// Parses a backup archive, validating the manifest and every node/subscription/setting.
pub fn parse_backup_zip(data: &[u8]) -> Result<(BackupManifest, Store), String> {
    let entries = read_zip(data)?;
    let find = |name: &str| -> Option<&[u8]> {
        entries
            .iter()
            .find(|(entry_name, _)| entry_name == name)
            .map(|(_, body)| body.as_slice())
    };
    let manifest_bytes = find("manifest.json").ok_or("备份文件缺少 manifest.json")?;
    let manifest: BackupManifest =
        serde_json::from_slice(manifest_bytes).map_err(|e| format!("备份清单无效: {e}"))?;
    if manifest.format != BACKUP_FORMAT {
        return Err(format!("不是 v2rayN Rust 备份文件（format={}）", manifest.format));
    }
    if manifest.version == 0 || manifest.version > BACKUP_VERSION {
        return Err(format!(
            "不支持的备份版本 {}（当前支持 {}）",
            manifest.version, BACKUP_VERSION
        ));
    }
    let store_bytes = find("store.json").ok_or("备份文件缺少 store.json")?;
    let store: Store =
        serde_json::from_slice(store_bytes).map_err(|e| format!("备份中的 store.json 无效: {e}"))?;
    let store = validate_store(store)?;
    Ok((manifest, store))
}

fn unique_id(prefix: &str, seed: &str, taken: &std::collections::HashSet<String>) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut candidate = format!("{prefix}-{:08x}", hash as u32);
    let mut counter = 1u32;
    while taken.contains(&candidate) {
        candidate = format!("{prefix}-{:08x}-{counter}", hash as u32);
        counter += 1;
    }
    candidate
}

/// Restores an incoming store over the current one. `mode` is `overwrite` or `merge`.
pub fn restore_store(current: &Store, incoming: Store, mode: &str) -> Result<(Store, RestoreStats), String> {
    let mode = mode.trim().to_ascii_lowercase();
    let mut stats = RestoreStats::default();
    let mut result = match mode.as_str() {
        "overwrite" | "replace" => {
            stats.added_nodes = incoming.nodes.len();
            stats.added_subs = incoming.subscriptions.len();
            stats.settings_restored = true;
            incoming
        }
        "merge" => {
            let mut merged = current.clone();
            let mut links: std::collections::HashSet<String> =
                merged.nodes.iter().map(|n| n.link.clone()).collect();
            let mut node_ids: std::collections::HashSet<String> =
                merged.nodes.iter().map(|n| n.id.clone()).collect();
            for mut node in incoming.nodes {
                if !links.insert(node.link.clone()) {
                    stats.skipped_nodes += 1;
                    continue;
                }
                if !node_ids.insert(node.id.clone()) {
                    node.id = unique_id("node", &node.link, &node_ids);
                    node_ids.insert(node.id.clone());
                }
                merged.nodes.push(node);
                stats.added_nodes += 1;
            }
            let mut sub_ids: std::collections::HashSet<String> =
                merged.subscriptions.iter().map(|s| s.id.clone()).collect();
            let mut sub_urls: std::collections::HashSet<String> = merged
                .subscriptions
                .iter()
                .filter(|s| !s.url.trim().is_empty())
                .map(|s| s.url.trim().to_string())
                .collect();
            for mut sub in incoming.subscriptions {
                let url = sub.url.trim().to_string();
                let dup_id = sub_ids.contains(&sub.id);
                let dup_url = !url.is_empty() && sub_urls.contains(&url);
                if dup_url || (dup_id && merged.subscriptions.iter().any(|s| s.id == sub.id && s.url.trim() == url)) {
                    stats.skipped_subs += 1;
                    continue;
                }
                if dup_id {
                    sub.id = unique_id("sub", &format!("{url}-{}", sub.remarks), &sub_ids);
                }
                sub_ids.insert(sub.id.clone());
                if !url.is_empty() {
                    sub_urls.insert(url);
                }
                merged.subscriptions.push(sub);
                stats.added_subs += 1;
            }
            merged
        }
        other => return Err(format!("未知的恢复模式: {other}（支持 overwrite / merge）")),
    };
    migrate_store(&mut result);
    let selected_ok = result
        .selected_id
        .as_ref()
        .map(|id| result.nodes.iter().any(|n| &n.id == id))
        .unwrap_or(false);
    if !selected_ok {
        result.selected_id = result
            .nodes
            .iter()
            .find(|n| n.supported)
            .or_else(|| result.nodes.first())
            .map(|n| n.id.clone());
    }
    Ok((result, stats))
}

pub fn backups_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups")
}

pub fn write_backup_file(
    data_dir: &Path,
    store: &Store,
    app_version: &str,
    now_ms: u64,
) -> Result<PathBuf, String> {
    let dir = backups_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建备份目录失败: {e}"))?;
    let bytes = build_backup_zip(store, app_version, now_ms)?;
    let base = format!("v2rayn-backup-{}", format_stamp(now_ms));
    let mut path = dir.join(format!("{base}.zip"));
    let mut suffix = 1u32;
    while path.exists() {
        path = dir.join(format!("{base}-{suffix}.zip"));
        suffix += 1;
    }
    let tmp = path.with_extension("zip.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("写入备份文件失败: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("保存备份文件失败: {e}"))?;
    Ok(path)
}

pub fn list_backup_files(data_dir: &Path) -> Vec<BackupFileView> {
    let dir = backups_dir(data_dir);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        out.push(BackupFileView {
            name: path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            path: path.to_string_lossy().to_string(),
            size: meta.len(),
            modified_ms,
        });
    }
    out.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms));
    out
}

pub fn resolve_backup_path(data_dir: &Path, path: &str) -> PathBuf {
    let trimmed = path.trim();
    let candidate = PathBuf::from(trimmed);
    if candidate.is_absolute() || candidate.exists() {
        return candidate;
    }
    let in_dir = backups_dir(data_dir).join(trimmed);
    if in_dir.exists() {
        return in_dir;
    }
    candidate
}

pub fn default_store_json(nodes: Value) -> Store {
    serde_json::from_value(json!({
        "nodes": nodes,
        "settings": Settings::default(),
        "subscriptions": [],
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::date_string;
    use crate::{Node, Subscription};

    fn sample_store() -> Store {
        let node_a: Node = serde_json::from_value(json!({
            "id": "node-a",
            "name": "Tokyo-01",
            "link": "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&host=example.com&path=%2Fws#Tokyo-01",
            "protocol": "vless",
            "server": "example.com",
            "port": 443,
            "tls": true,
            "sni": "example.com",
            "ws_path": "/ws",
            "ws_host": "example.com",
            "supported": true,
            "source": "sub-1"
        }))
        .unwrap();
        let node_b: Node = serde_json::from_value(json!({
            "id": "node-b",
            "name": "Trojan-01",
            "link": "trojan://secret-pass@trojan.example.com:443?security=tls&type=ws&path=%2Ftr#Trojan-01",
            "protocol": "trojan",
            "server": "trojan.example.com",
            "port": 443,
            "tls": true,
            "sni": null,
            "ws_path": "/tr",
            "ws_host": null,
            "supported": true,
            "source": null
        }))
        .unwrap();
        let sub = Subscription {
            id: "sub-1".into(),
            remarks: "订阅 example".into(),
            url: "https://example.com/sub".into(),
            enabled: true,
            auto_update_interval: 60,
            alias_filter: "".into(),
            user_agent: "clash-verge".into(),
            pre_resolve: true,
            headers: r#"{"X-hwid":"device-1"}"#.into(),
            memo: "memo".into(),
            sub_type: "Clash".into(),
            last_update: 123,
        };
        let mut settings = Settings::default();
        settings.listen_port = 10810;
        settings.routing_rules = "domain:example.com,direct".into();
        settings.use_doh = true;
        settings.doh_servers = "https://223.5.5.5/dns-query".into();
        Store {
            nodes: vec![node_a, node_b],
            selected_id: Some("node-a".into()),
            settings,
            subscriptions: vec![sub],
            schema_version: 2,
            ruleset_last_update: 0,
        }
    }

    #[test]
    fn zip_roundtrip_and_backup_entries() {
        let store = sample_store();
        let bytes = build_backup_zip(&store, "0.14.0", 1_767_225_600_000).unwrap();
        let entries = read_zip(&bytes).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        for expected in [
            "manifest.json",
            "store.json",
            "nodes.json",
            "subscriptions.json",
            "settings.json",
            "routing.json",
            "dns.json",
        ] {
            assert!(names.contains(&expected), "missing {expected}: {names:?}");
        }
        let (manifest, parsed) = parse_backup_zip(&bytes).unwrap();
        assert_eq!(manifest.format, BACKUP_FORMAT);
        assert_eq!(manifest.version, BACKUP_VERSION);
        assert_eq!(manifest.nodes, 2);
        assert_eq!(manifest.subscriptions, 1);
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.subscriptions[0].headers, r#"{"X-hwid":"device-1"}"#);
        assert_eq!(parsed.subscriptions[0].pre_resolve, true);
        assert_eq!(parsed.settings.listen_port, 10810);
        assert_eq!(parsed.settings.doh_servers, "https://223.5.5.5/dns-query");
        assert_eq!(parsed.settings.routing_rules, "domain:example.com,direct");

        let routing: Value = serde_json::from_slice(
            &entries.iter().find(|(n, _)| n == "routing.json").unwrap().1,
        )
        .unwrap();
        assert_eq!(routing["routing_rules"], "domain:example.com,direct");
        let dns: Value = serde_json::from_slice(
            &entries.iter().find(|(n, _)| n == "dns.json").unwrap().1,
        )
        .unwrap();
        assert_eq!(dns["use_doh"], true);
    }

    #[test]
    fn rejects_invalid_archives() {
        assert!(parse_backup_zip(b"not a zip").is_err());
        assert!(read_zip(&[0u8; 30]).is_err());

        let bad_manifest = write_zip(&[(
            "manifest.json".into(),
            br#"{"format":"other","version":1}"#.to_vec(),
        )]);
        assert!(parse_backup_zip(&bad_manifest).is_err());

        let missing_store = write_zip(&[(
            "manifest.json".into(),
            serde_json::to_vec(&json!({"format": BACKUP_FORMAT, "version": 1})).unwrap(),
        )]);
        assert!(parse_backup_zip(&missing_store).is_err());

        let mut store = sample_store();
        store.nodes[0].port = 0;
        let bytes = build_backup_zip(&store, "0.14.0", 1).unwrap();
        assert!(parse_backup_zip(&bytes).is_err());

        let mut store = sample_store();
        store.subscriptions[0].headers = "not json".into();
        let bytes = build_backup_zip(&store, "0.14.0", 1).unwrap();
        assert!(parse_backup_zip(&bytes).is_err());
    }

    #[test]
    fn restore_overwrite_and_merge() {
        let incoming = sample_store();
        let mut current = Store::default();
        current.nodes.push({
            let mut n = incoming.nodes[0].clone();
            n.id = "existing".into();
            n
        });
        current.nodes[0].link = "vless://11111111-2222-3333-4444-555555555555@other.example.com:443?encryption=none&security=tls&type=ws&path=%2Fws#Other".into();
        current.settings.listen_port = 10888;
        current.subscriptions.push(Subscription {
            id: "sub-1".into(),
            remarks: "existing".into(),
            url: "https://existing.example.com/sub".into(),
            enabled: true,
            auto_update_interval: 0,
            alias_filter: "".into(),
            user_agent: "".into(),
            pre_resolve: false,
            headers: "".into(),
            memo: "".into(),
            sub_type: "".into(),
            last_update: 0,
        });

        let (merged, stats) = restore_store(&current, incoming.clone(), "merge").unwrap();
        assert_eq!(stats.added_nodes, 2);
        assert_eq!(stats.added_subs, 1);
        assert!(!stats.settings_restored);
        assert_eq!(merged.nodes.len(), 3);
        assert_eq!(merged.settings.listen_port, 10888, "merge keeps current settings");
        assert_eq!(merged.subscriptions.len(), 2);
        assert!(merged.selected_id.is_some());

        let (merged_again, stats2) = restore_store(&merged, incoming.clone(), "merge").unwrap();
        assert_eq!(stats2.added_nodes, 0);
        assert_eq!(stats2.skipped_nodes, 2);
        assert_eq!(stats2.skipped_subs, 1);
        assert_eq!(merged_again.nodes.len(), 3);

        let (replaced, stats3) = restore_store(&current, incoming.clone(), "overwrite").unwrap();
        assert_eq!(stats3.added_nodes, 2);
        assert!(stats3.settings_restored);
        assert_eq!(replaced.nodes.len(), 2);
        assert_eq!(replaced.settings.listen_port, 10810);
        assert_eq!(replaced.selected_id.as_deref(), Some("node-a"));
        assert!(restore_store(&current, incoming, "bogus").is_err());
    }

    #[test]
    fn writes_lists_and_resolves_backup_files() {
        let dir = std::env::temp_dir().join(format!(
            "v2rayn-backup-test-{}-{}",
            date_string(crate::now_ms()),
            crate::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = sample_store();
        let path = write_backup_file(&dir, &store, "0.14.0", 1_767_225_600_000).unwrap();
        assert!(path.exists());
        let list = list_backup_files(&dir);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].path, path.to_string_lossy());
        assert!(list[0].size > 100);
        let resolved = resolve_backup_path(&dir, &list[0].name);
        assert_eq!(resolved, path);
        let bytes = std::fs::read(&path).unwrap();
        let (_, parsed) = parse_backup_zip(&bytes).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
