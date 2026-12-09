#![forbid(unsafe_code)]
//! Lock-free in-memory static asset cache (zero disk I/O & pre-compressed `Bytes` slots),
//! core-local L1 static response cache, and edge dynamic response micro-cache.

use bytes::Bytes;
use dashmap::DashMap;
use http::{header, HeaderMap, HeaderName, HeaderValue};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, UNIX_EPOCH};
use vinnetou_config::CacheSection;

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

/// Pre-compressed or negative-cached encoding slot stored once per `(asset, encoding)`.
#[derive(Clone)]
pub enum CachedEncodingVariant {
    Incompressible,
    TooSmall {
        tested_min_size: usize,
    },
    Ready {
        bytes: Bytes,
        enc_name: &'static str,
        len_hdr: HeaderValue,
    },
}

/// Cached static asset with zero-copy `Bytes` payload, pre-built `HeaderMap`, and lock-free `OnceLock` compressed slots.
pub struct CachedStaticAsset {
    pub raw_bytes: Bytes,
    pub etag: String,
    pub last_modified: String,
    pub modified_secs: u64,
    pub file_len: u64,
    pub mime: &'static str,
    pub is_compressible: bool,
    pub base_headers: HeaderMap,
    pub raw_len_hdr: HeaderValue,
    /// Compressed variants indexed by: 0=Brotli, 1=Zstd, 2=Gzip, 3=Deflate
    pub compressed: [OnceLock<CachedEncodingVariant>; 4],
    pub verified_at_ms: AtomicU64,
}

/// Cached mapping from `(root_dir, request_path)` -> resolved filesystem path & optional RAM asset.
pub struct CachedUrlResolution {
    pub resolved_path: PathBuf,
    pub asset: Option<Arc<CachedStaticAsset>>,
    pub used_try_files: bool,
    pub verified_at_ms: AtomicU64,
}

/// Concurrent RAM cache for hot static assets (`< cache.max_file_bytes`), avoiding disk syscalls
/// within `stat_ttl_ms` and caching URL resolutions and compressed encodings in `Bytes`.
pub struct StaticAssetCache {
    id: u64,
    generation: AtomicU64,
    epoch: Instant,
    entries: DashMap<PathBuf, Arc<CachedStaticAsset>>,
    url_cache: DashMap<PathBuf, DashMap<String, Arc<CachedUrlResolution>>>,
    canon_roots: DashMap<PathBuf, PathBuf>,
}

impl Default for StaticAssetCache {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticAssetCache {
    pub fn new() -> Self {
        Self {
            id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(1),
            epoch: Instant::now(),
            entries: DashMap::new(),
            url_cache: DashMap::new(),
            canon_roots: DashMap::new(),
        }
    }

    #[inline]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.entries.clear();
        self.url_cache.clear();
        self.canon_roots.clear();
    }

    /// Returns cached canonical path for `root_dir`, avoiding repeated `canonicalize` syscalls.
    pub fn canonical_root(&self, root_dir: &Path) -> Option<PathBuf> {
        if let Some(hit) = self.canon_roots.get(root_dir) {
            return Some(hit.value().clone());
        }
        let canon = std::fs::canonicalize(root_dir).ok()?;
        self.canon_roots
            .insert(root_dir.to_path_buf(), canon.clone());
        Some(canon)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Zero-syscall, zero-allocation URL resolution lookup within `cfg.stat_ttl_ms`.
    pub fn lookup_url(
        &self,
        root_dir: &Path,
        request_path: &str,
        used_try_files: bool,
        cfg: &CacheSection,
    ) -> Option<Arc<CachedUrlResolution>> {
        if !cfg.enabled {
            return None;
        }
        let now_ms = self.now_ms();
        let dir_map = self.url_cache.get(root_dir)?;
        let entry = dir_map.get(request_path)?.value().clone();
        if entry.used_try_files != used_try_files {
            return None;
        }
        let last_verified = entry.verified_at_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last_verified) <= cfg.stat_ttl_ms {
            return Some(entry);
        }

        // TTL expired: revalidate underlying resolved path once
        if entry.asset.is_some() {
            if let Some(fresh_asset) = self.entries.get(&entry.resolved_path) {
                let asset = fresh_asset.value().clone();
                if let Ok(meta) = std::fs::metadata(&entry.resolved_path) {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if meta.is_file() && meta.len() == asset.file_len && mtime == asset.modified_secs
                    {
                        asset.verified_at_ms.store(now_ms, Ordering::Relaxed);
                        entry.verified_at_ms.store(now_ms, Ordering::Relaxed);
                        return Some(entry);
                    }
                }
            }
            dir_map.remove(request_path);
            None
        } else {
            // Uncached large file path: re-check file presence
            if std::fs::metadata(&entry.resolved_path).is_ok_and(|m| m.is_file()) {
                entry.verified_at_ms.store(now_ms, Ordering::Relaxed);
                Some(entry)
            } else {
                dir_map.remove(request_path);
                None
            }
        }
    }

    /// Records a resolved `(root_dir, request_path)` mapping in the URL resolution cache.
    pub fn insert_url(
        &self,
        root_dir: &Path,
        request_path: &str,
        used_try_files: bool,
        resolved_path: PathBuf,
        asset: Option<Arc<CachedStaticAsset>>,
        cfg: &CacheSection,
    ) {
        if !cfg.enabled {
            return;
        }
        let dir_map = self
            .url_cache
            .entry(root_dir.to_path_buf())
            .or_insert_with(DashMap::new);
        let max_per_root = cfg.max_entries.max(1);
        if dir_map.len() >= max_per_root {
            let evict: Vec<String> = dir_map
                .iter()
                .take(32)
                .map(|e| e.key().clone())
                .collect();
            for k in evict {
                dir_map.remove(&k);
            }
        }
        dir_map.insert(
            request_path.to_string(),
            Arc::new(CachedUrlResolution {
                resolved_path,
                asset,
                used_try_files,
                verified_at_ms: AtomicU64::new(self.now_ms()),
            }),
        );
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
        let is_compressible = crate::static_files::is_compressible_mime(mime);
        let mut base_headers = HeaderMap::with_capacity(6);
        base_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        if let Ok(v) = HeaderValue::from_str(&etag) {
            base_headers.insert(header::ETAG, v);
        }
        if let Ok(v) = HeaderValue::from_str(&last_modified) {
            base_headers.insert(header::LAST_MODIFIED, v);
        }
        base_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if is_compressible {
            base_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        let raw_len_hdr = HeaderValue::from_str(&file_len.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("0"));

        let asset = Arc::new(CachedStaticAsset {
            raw_bytes,
            etag,
            last_modified,
            modified_secs,
            file_len,
            mime,
            is_compressible,
            base_headers,
            raw_len_hdr,
            compressed: [
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
                OnceLock::new(),
            ],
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

/// Core-local unshared L1 cached static response eliminating cross-core `Arc`/`Bytes` atomic refcount contention.
#[derive(Clone)]
pub struct L1StaticEntry {
    pub cache_id: u64,
    pub generation: u64,
    pub listener_port: u16,
    pub is_tls: bool,
    pub vhost_idx: usize,
    pub request_path: String,
    pub accept_enc: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// Pre-serialized HTTP/1.1 status + headers (without `x-request-id` and final `\r\n`) for raw `io_uring` `writev`.
    pub http1_head_prefix: Bytes,
    pub verified_at_ms: u64,
}

const MAX_L1_ENTRIES: usize = 128;
pub const MAX_L1_BODY_BYTES: usize = 65_536;

thread_local! {
    static L1_CACHE: RefCell<Vec<L1StaticEntry>> = RefCell::new(Vec::with_capacity(16));
}

/// Looks up a fresh thread-local L1 static response, cloning only thread-local `Bytes`/`HeaderMap`.
#[inline]
pub fn l1_lookup(
    cache: &StaticAssetCache,
    cache_cfg: &CacheSection,
    listener_port: u16,
    is_tls: bool,
    vhost_idx: usize,
    request_path: &str,
    accept_enc: &str,
) -> Option<(HeaderMap, Bytes, Bytes)> {
    if !cache_cfg.enabled {
        return None;
    }
    let cache_id = cache.id();
    let gen = cache.generation();
    let now_ms = cache.now_ms();
    L1_CACHE.with(|cell| {
        let list = cell.borrow();
        for entry in list.iter() {
            if entry.cache_id == cache_id
                && entry.generation == gen
                && entry.listener_port == listener_port
                && entry.is_tls == is_tls
                && entry.vhost_idx == vhost_idx
                && entry.request_path == request_path
                && entry.accept_enc == accept_enc
            {
                if now_ms.saturating_sub(entry.verified_at_ms) <= cache_cfg.stat_ttl_ms {
                    return Some((
                        entry.headers.clone(),
                        entry.body.clone(),
                        entry.http1_head_prefix.clone(),
                    ));
                }
                return None;
            }
        }
        None
    })
}

/// Inserts or refreshes a core-local L1 static response with unshared `Bytes` / `HeaderValue` buffers.
#[allow(clippy::too_many_arguments)]
pub fn l1_insert(
    cache: &StaticAssetCache,
    cache_cfg: &CacheSection,
    listener_port: u16,
    is_tls: bool,
    vhost_idx: usize,
    request_path: &str,
    accept_enc: &str,
    src_headers: &HeaderMap,
    src_body: &[u8],
) {
    if !cache_cfg.enabled || src_body.len() > MAX_L1_BODY_BYTES {
        return;
    }
    let cache_id = cache.id();
    let gen = cache.generation();
    let now_ms = cache.now_ms();

    // Clone HeaderMap with unshared HeaderValue buffers so no atomic refcounts are shared across cores.
    let mut local_headers = HeaderMap::with_capacity(src_headers.len() + 4);
    let mut head_buf = Vec::with_capacity(512);
    head_buf.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    for (name, val) in src_headers.iter() {
        let local_name = HeaderName::from_bytes(name.as_str().as_bytes())
            .unwrap_or_else(|_| name.clone());
        let local_val = HeaderValue::from_bytes(val.as_bytes()).unwrap_or_else(|_| val.clone());
        head_buf.extend_from_slice(local_name.as_str().as_bytes());
        head_buf.extend_from_slice(b": ");
        head_buf.extend_from_slice(local_val.as_bytes());
        head_buf.extend_from_slice(b"\r\n");
        local_headers.append(local_name, local_val);
    }

    let entry = L1StaticEntry {
        cache_id,
        generation: gen,
        listener_port,
        is_tls,
        vhost_idx,
        request_path: request_path.to_string(),
        accept_enc: accept_enc.to_string(),
        headers: local_headers,
        body: Bytes::copy_from_slice(src_body),
        http1_head_prefix: Bytes::from(head_buf),
        verified_at_ms: now_ms,
    };

    L1_CACHE.with(|cell| {
        let mut list = cell.borrow_mut();
        list.retain(|e| e.cache_id != cache_id || e.generation == gen);
        if let Some(existing) = list.iter_mut().find(|e| {
            e.cache_id == cache_id
                && e.listener_port == listener_port
                && e.is_tls == is_tls
                && e.vhost_idx == vhost_idx
                && e.request_path == request_path
                && e.accept_enc == accept_enc
        }) {
            *existing = entry;
            return;
        }
        if list.len() >= MAX_L1_ENTRIES {
            list.remove(0);
        }
        list.push(entry);
    });
}

/// Cached dynamic HTTP response produced by reverse-proxy or FastCGI micro-caching.
#[derive(Clone)]
pub struct CachedDynamicResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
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
        set_cookies: Vec<String>,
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
                set_cookies,
                body,
                expires_at_ms,
            },
        );
    }
}
