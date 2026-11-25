#![forbid(unsafe_code)]
//! `schemars` JSON Schema generator for `VinnetouConfig` and dynamic plugin schemas.

use crate::model::VinnetouConfig;
use schemars::schema_for;
use serde_json::{json, Map, Value};

/// Generates the standalone JSON Schema for `VinnetouConfig` as the single source of truth
/// for CLI validation and `vinnetou-ui` dynamic forms.
pub fn generate_config_schema() -> Value {
    let root_schema = schema_for!(VinnetouConfig);
    serde_json::to_value(root_schema).unwrap_or_else(|_| json!({}))
}

/// Generates the master JSON Schema combining `VinnetouConfig` with dynamically injected
/// `schemars` schemas from installed `.vpkg` plugins.
pub fn generate_full_json_schema(plugin_schemas: &[(String, Value)]) -> Value {
    let mut schema = generate_config_schema();

    if plugin_schemas.is_empty() {
        return schema;
    }

    let mut plugin_props = Map::new();
    for (plugin_id, plugin_schema) in plugin_schemas {
        plugin_props.insert(plugin_id.clone(), plugin_schema.clone());
    }

    if let Some(root_obj) = schema.as_object_mut() {
        root_obj.insert(
            "x-vinnetou-plugins".to_string(),
            Value::Object(plugin_props),
        );
    }

    schema
}
