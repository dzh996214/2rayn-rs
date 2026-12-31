use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use tokio::sync::oneshot;

use crate::now_ms;

pub struct ConnectionEntry {
    pub id: u64,
    pub source: String,
    pub target: String,
    pub node: String,
    pub node_id: String,
    pub protocol: String,
    pub started_ms: u64,
    started: Instant,
    up: AtomicU64,
    down: AtomicU64,
    close_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl ConnectionEntry {
    pub fn add_up(&self, bytes: u64) {
        if bytes > 0 {
            self.up.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_down(&self, bytes: u64) {
        if bytes > 0 {
            self.down.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn close(&self) -> bool {
        if let Some(tx) = self.close_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(());
            true
        } else {
            false
        }
    }

    pub fn view(&self) -> ConnectionView {
        ConnectionView {
            id: self.id,
            source: self.source.clone(),
            target: self.target.clone(),
            node: self.node.clone(),
            node_id: self.node_id.clone(),
            protocol: self.protocol.clone(),
            started_ms: self.started_ms,
            duration_ms: self.started.elapsed().as_millis() as u64,
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionView {
    pub id: u64,
    pub source: String,
    pub target: String,
    pub node: String,
    pub node_id: String,
    pub protocol: String,
    pub started_ms: u64,
    pub duration_ms: u64,
    pub up: u64,
    pub down: u64,
}

#[derive(Default)]
pub struct ConnectionRegistry {
    next_id: AtomicU64,
    entries: Mutex<HashMap<u64, Arc<ConnectionEntry>>>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(
        &self,
        source: impl Into<String>,
        target: impl Into<String>,
        node: &str,
        node_id: &str,
        protocol: &str,
    ) -> (Arc<ConnectionEntry>, oneshot::Receiver<()>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let entry = Arc::new(ConnectionEntry {
            id,
            source: source.into(),
            target: target.into(),
            node: node.to_string(),
            node_id: node_id.to_string(),
            protocol: protocol.to_string(),
            started_ms: now_ms(),
            started: Instant::now(),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            close_tx: Mutex::new(Some(tx)),
        });
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry.clone());
        (entry, rx)
    }

    pub fn remove(&self, id: u64) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }

    pub fn close(&self, id: u64) -> bool {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned();
        match entry {
            Some(entry) => entry.close(),
            None => false,
        }
    }

    pub fn close_all(&self) -> usize {
        let entries: Vec<Arc<ConnectionEntry>> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut closed = 0;
        for entry in entries {
            if entry.close() {
                closed += 1;
            }
        }
        closed
    }

    pub fn views(&self) -> Vec<ConnectionView> {
        let mut views: Vec<ConnectionView> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|entry| entry.view())
            .collect();
        views.sort_by(|a, b| b.id.cmp(&a.id));
        views
    }

    pub fn count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

pub struct ConnectionGuard {
    registry: Arc<ConnectionRegistry>,
    id: u64,
}

impl ConnectionGuard {
    pub fn new(registry: Arc<ConnectionRegistry>, id: u64) -> Self {
        Self { registry, id }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.registry.remove(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_and_closes_connections() {
        let registry = ConnectionRegistry::new();
        let (a, mut rx_a) = registry.register("127.0.0.1:1000", "example.com:443", "Tokyo", "n1", "http");
        let (b, mut rx_b) = registry.register("127.0.0.1:1001", "1.1.1.1:53", "Tokyo", "n1", "socks5");
        a.add_up(100);
        a.add_down(200);
        b.add_down(50);
        let views = registry.views();
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].id, b.id, "newest first");
        let va = views.iter().find(|v| v.id == a.id).unwrap();
        assert_eq!(va.source, "127.0.0.1:1000");
        assert_eq!(va.target, "example.com:443");
        assert_eq!(va.node, "Tokyo");
        assert_eq!(va.up, 100);
        assert_eq!(va.down, 200);

        assert!(registry.close(a.id));
        assert!(!registry.close(a.id), "second close is a no-op");
        assert!(rx_a.try_recv().is_ok());
        assert!(rx_b.try_recv().is_err());
        assert_eq!(registry.count(), 2);
        registry.remove(a.id);
        assert_eq!(registry.count(), 1);
        {
            let _guard = ConnectionGuard::new(Arc::new(ConnectionRegistry::new()), 1);
        }
        assert_eq!(registry.close_all(), 1);
        assert!(rx_b.try_recv().is_ok());
    }
}
