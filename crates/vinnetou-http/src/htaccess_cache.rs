#![forbid(unsafe_code)]
//! Zero-disk-IO in-memory cache of directory-level `.vinnetou.toml` and `.htaccess` overrides,
//! automatically recompiled on change via `notify`.

use crate::router::{compile_rewrites, CompiledRewrite};
use arc_swap::ArcSwap;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vinnetou_config::{parse_htaccess_overrides, DirectoryOverrideConfig};
use vinnetou_core::Result;

/// Pre-compiled per-directory override rules stored exclusively in RAM.
#[derive(Clone)]
pub struct CompiledDirectoryRules {
    pub config: DirectoryOverrideConfig,
    pub rewrites: Vec<CompiledRewrite>,
}

/// Lock-free cache mapping directory paths to compiled `.vinnetou.toml` / `.htaccess` overrides.
pub struct DirectoryOverrideCache {
    entries: ArcSwap<HashMap<PathBuf, CompiledDirectoryRules>>,
}

impl Default for DirectoryOverrideCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectoryOverrideCache {
    pub fn new() -> Self {
        Self {
            entries: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.load().is_empty()
    }

    /// Walks VHost document roots and pre-loads all `.vinnetou.toml` and `.htaccess` files into RAM.
    pub fn scan_roots(&self, roots: &[PathBuf]) -> Result<usize> {
        let mut map = HashMap::new();
        for root in roots {
            if root.exists() {
                scan_dir_recursive(root, &mut map);
            }
        }
        let count = map.len();
        self.entries.store(Arc::new(map));
        Ok(count)
    }

    /// Reloads a single changed override file into the `ArcSwap` cache.
    pub fn reload_file(&self, file_path: &Path) {
        let Some(dir) = file_path.parent() else {
            return;
        };
        let mut next = (*self.entries.load_full()).clone();
        if let Some(compiled) = load_dir_override(dir) {
            next.insert(normalize_dir(dir), compiled);
        } else {
            next.remove(&normalize_dir(dir));
        }
        self.entries.store(Arc::new(next));
    }

    /// Wait-free in-memory lookup for the nearest matching directory override (`zero disk I/O`).
    pub fn lookup_for_path(&self, dir_path: &Path, root_dir: &Path) -> Option<CompiledDirectoryRules> {
        let guard = self.entries.load();
        if guard.is_empty() {
            return None;
        }
        let mut cursor = normalize_dir(dir_path);
        let root_norm = normalize_dir(root_dir);
        loop {
            if let Some(rules) = guard.get(&cursor) {
                return Some(rules.clone());
            }
            if cursor == root_norm {
                break;
            }
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent.to_path_buf();
        }
        None
    }

    /// Starts an asynchronous `notify` watcher updating the in-memory cache whenever `.vinnetou.toml` or `.htaccess` changes.
    pub fn start_watcher(
        self: &Arc<Self>,
        roots: &[PathBuf],
    ) -> Result<RecommendedWatcher> {
        let cache = Arc::clone(self);
        let mut watcher =
            notify::recommended_watcher(move |res: std::result::Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    for p in event.paths {
                        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if fname == ".vinnetou.toml" || fname == ".htaccess" {
                            cache.reload_file(&p);
                        }
                    }
                }
            })
            .map_err(|e| vinnetou_core::VinnetouError::Config(format!("Watcher init failed: {e}")))?;

        for root in roots {
            if root.exists() {
                let _ = watcher.watch(root, RecursiveMode::Recursive);
            }
        }
        Ok(watcher)
    }
}

fn scan_dir_recursive(dir: &Path, map: &mut HashMap<PathBuf, CompiledDirectoryRules>) {
    if let Some(compiled) = load_dir_override(dir) {
        map.insert(normalize_dir(dir), compiled);
    }
    if let Ok(read_dir) = std::fs::read_dir(dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_dir() {
                scan_dir_recursive(&path, map);
            }
        }
    }
}

fn load_dir_override(dir: &Path) -> Option<CompiledDirectoryRules> {
    let vinnetou_ov = dir.join(".vinnetou.toml");
    let htaccess_ov = dir.join(".htaccess");

    let cfg = if vinnetou_ov.exists() {
        let raw = std::fs::read_to_string(&vinnetou_ov).ok()?;
        toml::from_str::<DirectoryOverrideConfig>(&raw).ok()?
    } else if htaccess_ov.exists() {
        let raw = std::fs::read_to_string(&htaccess_ov).ok()?;
        parse_htaccess_overrides(&raw).ok()?
    } else {
        return None;
    };

    let rewrites = compile_rewrites(&cfg.rewrites).unwrap_or_default();
    Some(CompiledDirectoryRules { config: cfg, rewrites })
}

fn normalize_dir(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}
