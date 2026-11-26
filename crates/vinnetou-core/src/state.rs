#![forbid(unsafe_code)]
//! Lock-free `ArcSwap` hot-reload state machine with generation tracking and atomic rollback.

use crate::error::{Result, VinnetouError};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const MAX_RELOAD_HISTORY: usize = 32;

/// Metadata describing one committed runtime configuration/plugin generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeGeneration {
    pub generation_id: u64,
    pub committed_at: DateTime<Utc>,
    pub config_hash: String,
    pub vhost_count: usize,
    pub plugin_count: usize,
    pub reason: String,
}

/// Versioned immutable snapshot held inside `ArcSwap`.
#[derive(Debug)]
pub struct VersionedState<T> {
    pub generation: RuntimeGeneration,
    pub inner: T,
}

/// Lock-free hot-reload engine enabling wait-free reads on the request hot path
/// and atomic swaps + rollback on config/TLS/plugin updates.
pub struct HotReloadEngine<T: Send + Sync + 'static> {
    current: ArcSwap<VersionedState<T>>,
    previous: Mutex<Option<Arc<VersionedState<T>>>>,
    history: Mutex<VecDeque<RuntimeGeneration>>,
    next_gen: AtomicU64,
}

impl<T: Send + Sync + 'static> HotReloadEngine<T> {
    /// Initializes the hot-reload engine with generation 1.
    pub fn new(
        initial: T,
        config_fingerprint: impl AsRef<[u8]>,
        vhost_count: usize,
        plugin_count: usize,
    ) -> Self {
        let gen = RuntimeGeneration {
            generation_id: 1,
            committed_at: Utc::now(),
            config_hash: hash_bytes(config_fingerprint.as_ref()),
            vhost_count,
            plugin_count,
            reason: "initial_boot".to_string(),
        };
        let state = Arc::new(VersionedState {
            generation: gen.clone(),
            inner: initial,
        });
        let mut history = VecDeque::with_capacity(MAX_RELOAD_HISTORY);
        history.push_back(gen);
        Self {
            current: ArcSwap::from(state),
            previous: Mutex::new(None),
            history: Mutex::new(history),
            next_gen: AtomicU64::new(2),
        }
    }

    /// Wait-free snapshot read on the request hot path.
    #[inline]
    pub fn load(&self) -> Arc<VersionedState<T>> {
        self.current.load_full()
    }

    /// Zero-refcount-write guard read on the request hot path.
    #[inline]
    pub fn load_guard(&self) -> arc_swap::Guard<Arc<VersionedState<T>>> {
        self.current.load()
    }

    /// Atomically swaps in a new compiled runtime snapshot and stores the prior one for rollback.
    pub fn hot_swap(
        &self,
        new_state: T,
        config_fingerprint: impl AsRef<[u8]>,
        vhost_count: usize,
        plugin_count: usize,
        reason: impl Into<String>,
    ) -> RuntimeGeneration {
        let gen_id = self.next_gen.fetch_add(1, Ordering::SeqCst);
        let gen = RuntimeGeneration {
            generation_id: gen_id,
            committed_at: Utc::now(),
            config_hash: hash_bytes(config_fingerprint.as_ref()),
            vhost_count,
            plugin_count,
            reason: reason.into(),
        };
        let next_arc = Arc::new(VersionedState {
            generation: gen.clone(),
            inner: new_state,
        });

        let old_arc = self.current.swap(next_arc);
        *self.previous.lock() = Some(old_arc);

        let mut history = self.history.lock();
        if history.len() >= MAX_RELOAD_HISTORY {
            history.pop_front();
        }
        history.push_back(gen.clone());
        gen
    }

    /// Atomically restores the immediately preceding generation if available.
    pub fn rollback(&self) -> Result<RuntimeGeneration> {
        let prev = self
            .previous
            .lock()
            .take()
            .ok_or_else(|| VinnetouError::HotReload("No previous generation available".into()))?;
        let restored_gen = prev.generation.clone();
        let displaced = self.current.swap(prev);
        *self.previous.lock() = Some(displaced);

        let mut history = self.history.lock();
        if history.len() >= MAX_RELOAD_HISTORY {
            history.pop_front();
        }
        history.push_back(RuntimeGeneration {
            reason: format!("rollback_to_gen_{}", restored_gen.generation_id),
            committed_at: Utc::now(),
            ..restored_gen.clone()
        });
        Ok(restored_gen)
    }

    /// Returns the most recent reload history entries.
    pub fn history(&self) -> Vec<RuntimeGeneration> {
        self.history.lock().iter().cloned().collect()
    }
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(&hasher.finalize()[..16])
}
