#![forbid(unsafe_code)]
//! Lock-free in-memory static asset cache (zero disk I/O & pre-compressed `Bytes` slots)
//! and edge dynamic response micro-cache.

use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, UNIX_EPOCH};
use vinnetou_config::CacheSection;

/// Cached static asset with zero-copy `Bytes` payload and lazy per-encoding compressed slots.
pub struct CachedStaticAsset {
    pub raw_bytes: Bytes,
    pub etag: String,
    pub last_modified: String,
    pub modified_secs: u64,
    pub file_len: u64,
    pub mime: &'static str,
    /// Compressed variants indexed by: 0=Brotli, 1=Zstd, 2=Gzip, 3=Deflate
    pub compressed: RwLock<[Option<(Bytes, &'static str)>; 4]>,
    pub verified_at_ms: AtomicU64,
}

/// Concurrent RAM cache for hot static assets (`< cache.max_file_bytes`), avoiding disk syscalls
/// within `stat_ttl_ms` and caching compressed encodings in `Bytes`.
pub struct StaticAssetCache {
    epoch: Instant,
    entries: DashMap<PathBuf, Arc<CachedStaticAsset>>,
}

impl Default for StaticAssetCache {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticAssetCache {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            entries: DashMap::new(),
        }
    }

    pub fn clear(&self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Looks up a cached asset or loads it from disk if cacheable (`<= cfg.max_file_bytes`).
    pub fn get_or_load<F>(
        &self,
        path: &Path,
        cfg: &CacheSection,
        build_meta: F,
    ) -> Option<Arc<CachedStaticAsset>>
    where
        F: FnOnce(&Path, u64, u64) -> (String, String, &'static str),
    {
        if !cfg.enabled {
            return None;
        }
        let now_ms = self.now_ms();

        if let Some(existing) = self.entries.get(path) {
            let asset = existing.value().clone();
            let last_verified = asset.verified_at_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_verified) <= cfg.stat_ttl_ms {
                return Some(asset);
            }
            if let Ok(meta) = std::fs::metadata(path) {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if meta.is_file() && meta.len() == asset.file_len && mtime == asset.modified_secs {
                    asset.verified_at_ms.store(now_ms, Ordering::Relaxed);
                    return Some(asset);
                }
            } else {
                drop(existing);
                self.entries.remove(path);
                return None;
            }
        }

        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() as usize > cfg.max_file_bytes {
            return None;
        }
        let file_len = meta.len();
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let raw_bytes = Bytes::from(std::fs::read(path).ok()?);
        let (etag, last_modified, mime) = build_meta(path, file_len, modified_secs);

        let asset = Arc::new(CachedStaticAsset {
            raw_bytes,
            etag,
            last_modified,
            modified_secs,
            file_len,
            mime,
            compressed: RwLock::new([None, None, None, None]),
            verified_at_ms: AtomicU64::new(now_ms),
        });

        if self.entries.len() >= cfg.max_entries.max(1) {
            let evict_keys: Vec<PathBuf> = self
                .entries
                .iter()
                .take(64)
                .map(|e| e.key().clone())
                .collect();
            for k in evict_keys {
                self.entries.remove(&k);
            }
        }

        self.entries.insert(path.to_path_buf(), asset.clone());
        Some(asset)
    }
}

/// Cached dynamic HTTP response produced by reverse-proxy or FastCGI micro-caching.
#[derive(Clone)]
pub struct CachedDynamicResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
    pub expires_at_ms: u64,
}

/// Short-TTL edge micro-cache for dynamic GET/HEAD responses (`route.cache_ttl_secs`).
pub struct EdgeMicroCache {
    epoch: Instant,
    entries: DashMap<String, CachedDynamicResponse>,
}

impl Default for EdgeMicroCache {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeMicroCache {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            entries: DashMap::new(),
        }
    }

    pub fn clear(&self) {
        self.entries.clear();
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn get(&self, key: &str, cfg: &CacheSection) -> Option<CachedDynamicResponse> {
        if !cfg.enabled || !cfg.proxy_microcache_enabled {
            return None;
        }
        let now_ms = self.now_ms();
        if let Some(entry) = self.entries.get(key) {
            if now_ms < entry.expires_at_ms {
                return Some(entry.value().clone());
            }
            drop(entry);
            self.entries.remove(key);
        }
        None
    }

    pub fn put(
        &self,
        key: String,
        status: u16,
        headers: BTreeMap<String, String>,
        body: Bytes,
        ttl_secs: u64,
        cfg: &CacheSection,
    ) {
        if !cfg.enabled || !cfg.proxy_microcache_enabled || ttl_secs == 0 {
            return;
        }
        if body.len() > cfg.max_file_bytes {
            return;
        }
        if self.entries.len() >= cfg.max_entries.max(1) {
            let evict_keys: Vec<String> = self
                .entries
                .iter()
                .take(64)
                .map(|e| e.key().clone())
                .collect();
            for k in evict_keys {
                self.entries.remove(&k);
            }
        }
        let expires_at_ms = self.now_ms().saturating_add(ttl_secs.saturating_mul(1000));
        self.entries.insert(
            key,
            CachedDynamicResponse {
                status,
                headers,
                body,
                expires_at_ms,
            },
        );
    }
}
