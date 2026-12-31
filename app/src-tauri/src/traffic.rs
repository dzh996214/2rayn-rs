use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use v2rayn_core::addr::TargetAddr;
use v2rayn_core::outbound::Outbound;
use v2rayn_core::transport::{BoxedTransport, Transport, TransportRead, TransportWrite};
use v2rayn_core::Result as CoreResult;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// `YYYY-MM-DD` in UTC for the given epoch milliseconds.
pub fn date_string(ts_ms: u64) -> String {
    let days = (ts_ms / 86_400_000) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DD HH:MM:SS.mmm` in UTC for the given epoch milliseconds.
pub fn datetime_string(ts_ms: u64) -> String {
    let secs = ts_ms / 1000;
    let ms = ts_ms % 1000;
    let h = (secs % 86_400) / 3600;
    let mi = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{} {h:02}:{mi:02}:{s:02}.{ms:03}", date_string(ts_ms))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

/// Adds `delta` days to a `YYYY-MM-DD` date string.
pub fn add_days(date: &str, delta: i64) -> String {
    let mut parts = date.split('-');
    let y: i64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1970);
    let m: u32 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    let d: u32 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    let days = days_from_civil(y, m, d) + delta;
    let (ny, nm, nd) = civil_from_days(days);
    format!("{ny:04}-{nm:02}-{nd:02}")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DayTraffic {
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub proxy_up: u64,
    #[serde(default)]
    pub proxy_down: u64,
    #[serde(default)]
    pub direct_up: u64,
    #[serde(default)]
    pub direct_down: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DayTrafficView {
    pub date: String,
    pub proxy_up: u64,
    pub proxy_down: u64,
    pub direct_up: u64,
    pub direct_down: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeTraffic {
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub today_up: u64,
    #[serde(default)]
    pub today_down: u64,
    #[serde(default)]
    pub up_total: u64,
    #[serde(default)]
    pub down_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TrafficFile {
    #[serde(default)]
    date: String,
    #[serde(default)]
    today_up: u64,
    #[serde(default)]
    today_down: u64,
    #[serde(default)]
    up_total: u64,
    #[serde(default)]
    down_total: u64,
    #[serde(default)]
    nodes: HashMap<String, NodeTraffic>,
    #[serde(default)]
    days: HashMap<String, DayTraffic>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrafficView {
    pub today_up: u64,
    pub today_down: u64,
    pub total_up: u64,
    pub total_down: u64,
    pub proxy_up: u64,
    pub proxy_down: u64,
    pub direct_up: u64,
    pub direct_down: u64,
    pub proxy_speed_up: u64,
    pub proxy_speed_down: u64,
    pub direct_speed_up: u64,
    pub direct_speed_down: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeTrafficView {
    pub today_up: u64,
    pub today_down: u64,
    pub up_total: u64,
    pub down_total: u64,
}

struct SpeedSample {
    at: Instant,
    proxy_up: u64,
    proxy_down: u64,
    direct_up: u64,
    direct_down: u64,
    proxy_speed_up: u64,
    proxy_speed_down: u64,
    direct_speed_up: u64,
    direct_speed_down: u64,
}

pub struct TrafficStats {
    path: PathBuf,
    file: Mutex<TrafficFile>,
    proxy_up: AtomicU64,
    proxy_down: AtomicU64,
    direct_up: AtomicU64,
    direct_down: AtomicU64,
    sample: Mutex<SpeedSample>,
}

impl TrafficStats {
    pub fn load(path: PathBuf) -> Self {
        let mut file: TrafficFile = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let today = date_string(now_ms());
        if file.date != today {
            file.date = today.clone();
            file.today_up = 0;
            file.today_down = 0;
            for node in file.nodes.values_mut() {
                node.date = today.clone();
                node.today_up = 0;
                node.today_down = 0;
            }
        }
        if !file.days.contains_key(&today) && (file.today_up > 0 || file.today_down > 0) {
            file.days.insert(
                today.clone(),
                DayTraffic {
                    date: today.clone(),
                    proxy_up: file.today_up,
                    proxy_down: file.today_down,
                    direct_up: 0,
                    direct_down: 0,
                },
            );
        }
        Self {
            path,
            file: Mutex::new(file),
            proxy_up: AtomicU64::new(0),
            proxy_down: AtomicU64::new(0),
            direct_up: AtomicU64::new(0),
            direct_down: AtomicU64::new(0),
            sample: Mutex::new(SpeedSample {
                at: Instant::now(),
                proxy_up: 0,
                proxy_down: 0,
                direct_up: 0,
                direct_down: 0,
                proxy_speed_up: 0,
                proxy_speed_down: 0,
                direct_speed_up: 0,
                direct_speed_down: 0,
            }),
        }
    }

    pub fn add(&self, node: Option<&str>, direct: bool, up: u64, down: u64) {
        if up == 0 && down == 0 {
            return;
        }
        if direct {
            self.direct_up.fetch_add(up, Ordering::Relaxed);
            self.direct_down.fetch_add(down, Ordering::Relaxed);
        } else {
            self.proxy_up.fetch_add(up, Ordering::Relaxed);
            self.proxy_down.fetch_add(down, Ordering::Relaxed);
        }
        let today = date_string(now_ms());
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if file.date != today {
            file.date = today.clone();
            file.today_up = 0;
            file.today_down = 0;
            for entry in file.nodes.values_mut() {
                entry.date = today.clone();
                entry.today_up = 0;
                entry.today_down = 0;
            }
        }
        file.today_up += up;
        file.today_down += down;
        file.up_total += up;
        file.down_total += down;
        {
            let day = file
                .days
                .entry(today.clone())
                .or_insert_with(|| DayTraffic {
                    date: today.clone(),
                    ..DayTraffic::default()
                });
            if direct {
                day.direct_up += up;
                day.direct_down += down;
            } else {
                day.proxy_up += up;
                day.proxy_down += down;
            }
            if file.days.len() > 40 {
                let mut dates: Vec<String> = file.days.keys().cloned().collect();
                dates.sort();
                let cutoff = dates[dates.len() - 40].clone();
                file.days.retain(|date, _| *date >= cutoff);
            }
        }
        if let Some(id) = node {
            let entry = file.nodes.entry(id.to_string()).or_insert_with(|| NodeTraffic {
                date: today.clone(),
                ..NodeTraffic::default()
            });
            if entry.date != today {
                entry.date = today;
                entry.today_up = 0;
                entry.today_down = 0;
            }
            entry.today_up += up;
            entry.today_down += down;
            entry.up_total += up;
            entry.down_total += down;
        }
    }

    pub fn flush(&self) {
        let json = {
            let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
            serde_json::to_string_pretty(&*file)
        };
        if let Ok(json) = json {
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    pub fn view(&self) -> TrafficView {
        let (today_up, today_down, total_up, total_down) = {
            let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
            (file.today_up, file.today_down, file.up_total, file.down_total)
        };
        let proxy_up = self.proxy_up.load(Ordering::Relaxed);
        let proxy_down = self.proxy_down.load(Ordering::Relaxed);
        let direct_up = self.direct_up.load(Ordering::Relaxed);
        let direct_down = self.direct_down.load(Ordering::Relaxed);
        let mut sample = self.sample.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = sample.at.elapsed().as_secs_f64();
        if elapsed >= 0.4 {
            let up_delta = proxy_up.saturating_sub(sample.proxy_up) as f64;
            let down_delta = proxy_down.saturating_sub(sample.proxy_down) as f64;
            let d_up_delta = direct_up.saturating_sub(sample.direct_up) as f64;
            let d_down_delta = direct_down.saturating_sub(sample.direct_down) as f64;
            sample.proxy_speed_up = (up_delta / elapsed) as u64;
            sample.proxy_speed_down = (down_delta / elapsed) as u64;
            sample.direct_speed_up = (d_up_delta / elapsed) as u64;
            sample.direct_speed_down = (d_down_delta / elapsed) as u64;
            sample.at = Instant::now();
            sample.proxy_up = proxy_up;
            sample.proxy_down = proxy_down;
            sample.direct_up = direct_up;
            sample.direct_down = direct_down;
        }
        TrafficView {
            today_up,
            today_down,
            total_up,
            total_down,
            proxy_up,
            proxy_down,
            direct_up,
            direct_down,
            proxy_speed_up: sample.proxy_speed_up,
            proxy_speed_down: sample.proxy_speed_down,
            direct_speed_up: sample.direct_speed_up,
            direct_speed_down: sample.direct_speed_down,
        }
    }

    /// Last 7 days (oldest first, today last) of proxy/direct traffic, zero-filled for missing days.
    pub fn history_views(&self) -> Vec<DayTrafficView> {
        let today = date_string(now_ms());
        let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(7);
        for offset in (0..7).rev() {
            let date = add_days(&today, -offset);
            let day = file.days.get(&date);
            out.push(DayTrafficView {
                date: date.clone(),
                proxy_up: day.map(|d| d.proxy_up).unwrap_or(0),
                proxy_down: day.map(|d| d.proxy_down).unwrap_or(0),
                direct_up: day.map(|d| d.direct_up).unwrap_or(0),
                direct_down: day.map(|d| d.direct_down).unwrap_or(0),
            });
        }
        out
    }

    pub fn node_views(&self) -> HashMap<String, NodeTrafficView> {
        let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        file.nodes
            .iter()
            .map(|(id, t)| {
                (
                    id.clone(),
                    NodeTrafficView {
                        today_up: t.today_up,
                        today_down: t.today_down,
                        up_total: t.up_total,
                        down_total: t.down_total,
                    },
                )
            })
            .collect()
    }
}

/// Wraps an outbound and counts every byte relayed through it (upload = client → target).
pub struct CountingOutbound {
    inner: Arc<dyn Outbound>,
    stats: Arc<TrafficStats>,
    node: Option<String>,
    direct: bool,
}

impl CountingOutbound {
    pub fn new(
        inner: Arc<dyn Outbound>,
        stats: Arc<TrafficStats>,
        node: Option<String>,
        direct: bool,
    ) -> Self {
        Self {
            inner,
            stats,
            node,
            direct,
        }
    }
}

struct CountingTransport {
    inner: BoxedTransport,
    stats: Arc<TrafficStats>,
    node: Option<String>,
    direct: bool,
}

struct CountingRead {
    inner: Box<dyn TransportRead>,
    stats: Arc<TrafficStats>,
    node: Option<String>,
    direct: bool,
}

struct CountingWrite {
    inner: Box<dyn TransportWrite>,
    stats: Arc<TrafficStats>,
    node: Option<String>,
    direct: bool,
}

#[async_trait]
impl Outbound for CountingOutbound {
    async fn connect_tcp(&self, target: &TargetAddr) -> CoreResult<BoxedTransport> {
        let inner = self.inner.connect_tcp(target).await?;
        Ok(Box::new(CountingTransport {
            inner,
            stats: self.stats.clone(),
            node: self.node.clone(),
            direct: self.direct,
        }))
    }

    async fn dns_query(&self, server: &TargetAddr, query: &[u8]) -> CoreResult<Bytes> {
        self.inner.dns_query(server, query).await
    }
}

impl Transport for CountingTransport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        let CountingTransport {
            inner,
            stats,
            node,
            direct,
        } = *self;
        let (read, write) = inner.split();
        (
            Box::new(CountingRead {
                inner: read,
                stats: stats.clone(),
                node: node.clone(),
                direct,
            }),
            Box::new(CountingWrite {
                inner: write,
                stats,
                node,
                direct,
            }),
        )
    }
}

#[async_trait]
impl TransportRead for CountingRead {
    async fn recv(&mut self) -> CoreResult<Option<Bytes>> {
        let chunk = self.inner.recv().await?;
        if let Some(bytes) = &chunk {
            self.stats
                .add(self.node.as_deref(), self.direct, 0, bytes.len() as u64);
        }
        Ok(chunk)
    }
}

#[async_trait]
impl TransportWrite for CountingWrite {
    async fn send(&mut self, data: Bytes) -> CoreResult<()> {
        let len = data.len() as u64;
        self.inner.send(data).await?;
        self.stats.add(self.node.as_deref(), self.direct, len, 0);
        Ok(())
    }

    async fn close(&mut self) -> CoreResult<()> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates_and_times() {
        assert_eq!(date_string(0), "1970-01-01");
        assert_eq!(date_string(1_767_225_600_000), "2026-01-01");
        assert_eq!(datetime_string(1_767_225_600_123), "2026-01-01 00:00:00.123");
        assert_eq!(date_string(1_798_675_200_000), "2026-12-31");
    }

    #[test]
    fn accumulates_and_rolls_daily_totals() {
        let dir = std::env::temp_dir().join(format!("v2rayn-traffic-test-{}", now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.json");
        let stats = TrafficStats::load(path.clone());
        stats.add(Some("node-1"), false, 100, 200);
        stats.add(Some("node-1"), false, 50, 25);
        stats.add(None, true, 10, 20);
        stats.flush();
        let view = stats.view();
        assert_eq!(view.total_up, 160);
        assert_eq!(view.total_down, 245);
        assert_eq!(view.proxy_up, 150);
        assert_eq!(view.direct_down, 20);
        let nodes = stats.node_views();
        assert_eq!(nodes["node-1"].up_total, 150);
        assert_eq!(nodes["node-1"].down_total, 225);

        let reloaded = TrafficStats::load(path.clone());
        assert_eq!(reloaded.view().total_up, 160);
        assert_eq!(reloaded.node_views()["node-1"].down_total, 225);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_daily_proxy_direct_history() {
        assert_eq!(add_days("2026-12-31", 1), "2027-01-01");
        assert_eq!(add_days("2026-03-01", -1), "2026-02-28");
        assert_eq!(add_days("2024-03-01", -1), "2024-02-29");

        let dir = std::env::temp_dir().join(format!("v2rayn-traffic-history-{}", now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.json");
        let stats = TrafficStats::load(path.clone());
        stats.add(Some("n1"), false, 1000, 2000);
        stats.add(None, true, 300, 400);
        let history = stats.history_views();
        assert_eq!(history.len(), 7);
        let today = history.last().unwrap();
        assert_eq!(today.date, date_string(now_ms()));
        assert_eq!(today.proxy_up, 1000);
        assert_eq!(today.proxy_down, 2000);
        assert_eq!(today.direct_up, 300);
        assert_eq!(today.direct_down, 400);
        assert_eq!(history[0].proxy_down, 0);
        assert_eq!(add_days(&history[0].date, 6), today.date);
        stats.flush();
        let reloaded = TrafficStats::load(path.clone());
        let history2 = reloaded.history_views();
        assert_eq!(history2.last().unwrap().proxy_down, 2000);
        assert_eq!(history2.last().unwrap().direct_down, 400);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
