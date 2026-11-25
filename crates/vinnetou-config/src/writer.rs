#![forbid(unsafe_code)]
//! Comment-preserving TOML writer using `toml_edit` and atomic disk persistence.

use crate::model::VinnetouConfig;
use std::path::Path;
use toml_edit::{DocumentMut, Item, Table};
use vinnetou_core::{Result, VinnetouError};

/// Updates an existing `vinnetou.toml` string with values from `new_config` while
/// preserving existing user comments, section headers, and whitespace decorations.
pub fn update_toml_preserving_comments(
    existing_toml: &str,
    new_config: &VinnetouConfig,
) -> Result<String> {
    let serialized = new_config.to_toml_string()?;
    if existing_toml.trim().is_empty() {
        return Ok(serialized);
    }

    let mut doc: DocumentMut = existing_toml
        .parse::<DocumentMut>()
        .map_err(|e| VinnetouError::Config(format!("Existing TOML parse error: {e}")))?;

    let fresh_doc: DocumentMut = serialized
        .parse::<DocumentMut>()
        .map_err(|e| VinnetouError::Serialization(format!("Generated TOML parse error: {e}")))?;

    merge_tables(doc.as_table_mut(), fresh_doc.as_table());
    Ok(doc.to_string())
}

fn merge_tables(target: &mut Table, source: &Table) {
    let existing_keys: Vec<String> = target.iter().map(|(k, _)| k.to_string()).collect();
    for key in existing_keys {
        if !source.contains_key(&key) {
            target.remove(&key);
        }
    }

    for (key, src_item) in source.iter() {
        match (target.get_mut(key), src_item) {
            (Some(Item::Table(dst_tbl)), Item::Table(src_tbl)) => {
                merge_tables(dst_tbl, src_tbl);
            }
            (Some(dst_item), src) => {
                // Preserve any inline/leading comment decorations on existing keys/values
                let mut cloned = src.clone();
                if let (Some(dst_val), Some(src_val)) = (dst_item.as_value(), cloned.as_value_mut())
                {
                    *src_val.decor_mut() = dst_val.decor().clone();
                }
                *dst_item = cloned;
            }
            (None, src) => {
                target.insert(key, src.clone());
            }
        }
    }
}

/// Atomically writes an updated configuration back to disk using a temporary sibling file
/// and rename, preserving comments if the target file already exists.
pub fn save_config_atomically(path: impl AsRef<Path>, new_config: &VinnetouConfig) -> Result<String> {
    let path_ref = path.as_ref();
    let existing = if path_ref.exists() {
        std::fs::read_to_string(path_ref)?
    } else {
        String::new()
    };

    let updated = update_toml_preserving_comments(&existing, new_config)?;

    if let Some(parent) = path_ref.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = path_ref.with_extension("toml.tmp");
    std::fs::write(&tmp_path, updated.as_bytes())?;
    if path_ref.exists() {
        let _ = std::fs::remove_file(path_ref);
    }
    std::fs::rename(&tmp_path, path_ref)?;

    Ok(updated)
}
