//! Unified portable `.xmod.json` mod package format and transactional pure-Rust Mod Manager
//! for **Terraria** and **Stardew Valley**.
//!
//! Combines the best patterns from SMAPI, TerrariaModder, and `vholume-mod-sdk`:
//! - SemVer `dependencies`, `incompatibilities`, `load_order`, `update_keys`, and `i18n` maps.
//! - Persistent typed `config` options (`bind_const_site` + `{{config.<key>}}`) & `keybinds`.
//! - Safe CIL method patching (`il_patches`) with overlap conflict checks & post-patch decode verification.
//! - Layered Content-Patcher-style `.xnb` merging (`xnb_patches`) from clean vanilla backups.
//! - Exclusive `write.lock`, running-game safety check, multi-file rollback, named profiles,
//!   rotating save backups, game-update auto-porting (`reapply_all` with quarantine), and `doctor`.

use crate::edits::{atomic_write, FileEdits};
use crate::crypto::{decode_base64, encode_hex, find_all, sha1};
use crate::dotnet::{
    apply_il_sites_in_memory, revert_il_sites_in_memory, CompiledIlSite, DotNetAssembly, IlPatchOp,
};
use crate::steam::{ensure_game_closed, redact_path_for_diagnostics, GameId, GameInstall};
use crate::xnb::{wrap_uncompressed_xnb, XnbAssetBody, XnbDocument};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const XMOD_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    XMOD_SCHEMA_VERSION
}

fn default_one() -> usize {
    1
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// Compare two SemVer-like strings (`"1.10.0" > "1.2.0"`, `"1.0.0-beta.1" < "1.0.0"`).
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    fn parse(s: &str) -> ([u64; 3], bool, &str) {
        let trimmed = s.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => (c, p),
            None => (trimmed, ""),
        };
        let mut nums = [0u64; 3];
        for (i, part) in core.split('.').take(3).enumerate() {
            nums[i] = part.parse::<u64>().unwrap_or(0);
        }
        (nums, pre.is_empty(), pre)
    }
    let (an, ar, ap) = parse(a);
    let (bn, br, bp) = parse(b);
    an.cmp(&bn).then_with(|| ar.cmp(&br)).then_with(|| ap.cmp(bp))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModDependency {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigValueKind {
    F64,
    I32,
    Bool,
    String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigOption {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub kind: ConfigValueKind,
    pub default: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_const_site: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeybindDef {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub default: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModUserConfig {
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
    #[serde(default)]
    pub keybinds: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Declarative CIL method patch entry in `.xmod.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IlPatchRecipe {
    pub site_name: String,
    pub type_name: String,
    pub method_name: String,
    #[serde(default)]
    pub method_overload_index: usize,
    pub op: IlPatchOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Utf8Replacement {
    pub find: String,
    pub replace: String,
    #[serde(default = "default_one")]
    pub expected_count: usize,
}

/// Layered Content-Patcher-style patch applied to a `Content/<asset_path>` `.xnb` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XnbPatchRecipe {
    /// Relative path inside `Content/` (e.g. `"Data/Achievements.xnb"` or `"Data/Crops.xnb"`).
    pub asset_path: String,
    /// Entries to insert or update in a `Dictionary<String, String>` or `Dictionary<Int32, String>` XNB.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dict_set: BTreeMap<String, String>,
    /// Keys to remove from a Dictionary XNB.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dict_remove: Vec<String>,
    /// Verified UTF-8 substring replacements on the decompressed XNB payload.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub utf8_replace: Vec<Utf8Replacement>,
}

/// Standalone content file written under `Content/<relative_path>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentFileRecipe {
    pub relative_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64_data: Option<String>,
}

/// Portable single-file `.xmod.json` package for Terraria or Stardew Valley.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmodPackage {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub game: GameId,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_version_hint: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub load_order: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<ModDependency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incompatibilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_keys: Vec<String>,
    /// Built-in localization map (`locale -> key -> translated string`, e.g. `i18n.en.greeting`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub i18n: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<ConfigOption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keybinds: Vec<KeybindDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub il_patches: Vec<IlPatchRecipe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xnb_patches: Vec<XnbPatchRecipe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_files: Vec<ContentFileRecipe>,
}

impl Default for XmodPackage {
    fn default() -> Self {
        Self {
            schema: None,
            schema_version: XMOD_SCHEMA_VERSION,
            id: String::new(),
            name: String::new(),
            version: "1.0.0".into(),
            author: String::new(),
            game: GameId::Stardew,
            description: String::new(),
            game_version_hint: None,
            load_order: 0,
            dependencies: Vec::new(),
            incompatibilities: Vec::new(),
            update_keys: Vec::new(),
            i18n: BTreeMap::new(),
            config: Vec::new(),
            keybinds: Vec::new(),
            il_patches: Vec::new(),
            xnb_patches: Vec::new(),
            content_files: Vec::new(),
        }
    }
}

fn validate_config_value(opt: &ConfigOption, val: &Value) -> Result<(), String> {
    match opt.kind {
        ConfigValueKind::F64 => {
            let n = val
                .as_f64()
                .ok_or_else(|| format!("config '{}' expects f64, got {val}", opt.key))?;
            if !n.is_finite() {
                return Err(format!("config '{}' must be finite", opt.key));
            }
            if let Some(min) = opt.min {
                if n < min {
                    return Err(format!("config '{}' value {n} is below min {min}", opt.key));
                }
            }
            if let Some(max) = opt.max {
                if n > max {
                    return Err(format!("config '{}' value {n} exceeds max {max}", opt.key));
                }
            }
        }
        ConfigValueKind::I32 => {
            let n = val
                .as_i64()
                .ok_or_else(|| format!("config '{}' expects i32, got {val}", opt.key))?;
            if n < i32::MIN as i64 || n > i32::MAX as i64 {
                return Err(format!("config '{}' value {n} out of i32 range", opt.key));
            }
            if let Some(min) = opt.min {
                if (n as f64) < min {
                    return Err(format!("config '{}' value {n} is below min {min}", opt.key));
                }
            }
            if let Some(max) = opt.max {
                if (n as f64) > max {
                    return Err(format!("config '{}' value {n} exceeds max {max}", opt.key));
                }
            }
        }
        ConfigValueKind::Bool => {
            if !val.is_boolean() {
                return Err(format!("config '{}' expects bool, got {val}", opt.key));
            }
        }
        ConfigValueKind::String => {
            if !val.is_string() {
                return Err(format!("config '{}' expects string, got {val}", opt.key));
            }
        }
    }
    Ok(())
}

fn val_to_str(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn interpolate(input: &str, vars: &BTreeMap<String, String>) -> String {
    if vars.is_empty() || !input.contains("{{") {
        return input.to_string();
    }
    let mut out = input.to_string();
    for (k, v) in vars {
        if out.contains(k.as_str()) {
            out = out.replace(k.as_str(), v);
        }
    }
    out
}

fn normalize_rel_path(p: &str) -> Result<String, String> {
    let clean = p.trim().replace('\\', "/");
    let stripped = clean.as_str();
    if stripped.contains(':')
        || stripped.split('/').any(|part| {
            part.is_empty() || part.ends_with(['.', ' ']) || part.contains(char::is_control)
        })
    {
        return Err(format!(
            "Unsafe relative content path '{p}' (must stay inside Content/)"
        ));
    }
    Ok(stripped.to_string())
}

impl XmodPackage {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
        serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("parse .xmod.json: {e}"))
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())? + "\n";
        fs::write(path.as_ref(), text)
            .map_err(|e| format!("write {}: {e}", path.as_ref().display()))
    }

    pub fn validate_metadata(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err(format!(
                "Unsupported .xmod.json schema_version {} (expected 1)",
                self.schema_version
            ));
        }
        if self.id.trim().is_empty()
            || !self.id.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.'
            })
        {
            return Err(format!(
                "Invalid mod id '{}' (use lowercase ASCII letters, digits, '.', '-' or '_')",
                self.id
            ));
        }
        if self.name.trim().is_empty() || self.version.trim().is_empty() {
            return Err(format!("Mod '{}' must define non-empty name and version", self.id));
        }
        if self.il_patches.is_empty() && self.xnb_patches.is_empty() && self.content_files.is_empty() {
            return Err(format!(
                "Mod '{}' must define at least one of il_patches, xnb_patches, or content_files",
                self.id
            ));
        }
        let mut seen_cfg = HashSet::new();
        for opt in &self.config {
            if !seen_cfg.insert(opt.key.clone()) {
                return Err(format!("Duplicate config key '{}'", opt.key));
            }
            validate_config_value(opt, &opt.default)?;
        }
        let mut seen_kb = HashSet::new();
        for kb in &self.keybinds {
            if kb.id.trim().is_empty() || kb.default.trim().is_empty() {
                return Err("Keybind id and default must be non-empty".into());
            }
            if !seen_kb.insert(kb.id.clone()) {
                return Err(format!("Duplicate keybind id '{}'", kb.id));
            }
        }
        for xp in &self.xnb_patches {
            normalize_rel_path(&xp.asset_path)?;
        }
        for cf in &self.content_files {
            normalize_rel_path(&cf.relative_path)?;
            if cf.text_data.is_none() && cf.base64_data.is_none() {
                return Err(format!(
                    "content_file '{}' must specify text_data or base64_data",
                    cf.relative_path
                ));
            }
        }
        Ok(())
    }

    pub fn effective_config(&self, user: Option<&ModUserConfig>) -> Result<ModUserConfig, String> {
        let mut out = ModUserConfig {
            locale: user.and_then(|u| u.locale.clone()),
            ..ModUserConfig::default()
        };
        for opt in &self.config {
            let v = user
                .and_then(|u| u.values.get(&opt.key))
                .unwrap_or(&opt.default);
            validate_config_value(opt, v)?;
            out.values.insert(opt.key.clone(), v.clone());
        }
        for kb in &self.keybinds {
            let v = user
                .and_then(|u| u.keybinds.get(&kb.id))
                .map(String::as_str)
                .unwrap_or(&kb.default)
                .trim();
            if v.is_empty() {
                return Err(format!("Keybind '{}' cannot be empty", kb.id));
            }
            out.keybinds.insert(kb.id.clone(), v.to_string());
        }
        Ok(out)
    }

    /// Apply validated user config overrides, keybinds, and `i18n` locale tokens onto a cloned package.
    pub fn materialize(&self, user: Option<&ModUserConfig>) -> Result<XmodPackage, String> {
        self.validate_metadata()?;
        let eff = self.effective_config(user)?;
        let mut vars = BTreeMap::new();
        for (k, v) in &eff.values {
            vars.insert(format!("{{{{config.{k}}}}}"), val_to_str(v));
        }
        for (k, v) in &eff.keybinds {
            vars.insert(format!("{{{{keybind.{k}}}}}"), v.clone());
        }
        // Populate i18n tokens: default/en fallback overlaid with user's selected locale
        let mut loc_map: BTreeMap<String, String> = BTreeMap::new();
        for fallback in ["default", "en"] {
            if let Some(m) = self.i18n.get(fallback) {
                for (k, v) in m {
                    loc_map.insert(k.clone(), v.clone());
                }
            }
        }
        if let Some(ref loc) = eff.locale {
            if let Some(m) = self.i18n.get(loc) {
                for (k, v) in m {
                    loc_map.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v) in loc_map {
            vars.insert(format!("{{{{i18n.{k}}}}}"), v);
        }

        let mut bound_sites: BTreeMap<String, (&ConfigOption, &Value)> = BTreeMap::new();
        for opt in &self.config {
            if let Some(ref s) = opt.bind_const_site {
                if let Some(v) = eff.values.get(&opt.key) {
                    bound_sites.insert(s.clone(), (opt, v));
                }
            }
        }

        let mut out = self.clone();
        for ip in &mut out.il_patches {
            if let Some((opt, val)) = bound_sites.get(&ip.site_name) {
                match &mut ip.op {
                    IlPatchOp::ConstI32 { new_value, .. } | IlPatchOp::ReturnI32 { value: new_value } => {
                        *new_value = val.as_i64().ok_or_else(|| {
                            format!("config '{}' bound to i32 site '{}' must be i32", opt.key, ip.site_name)
                        })? as i32;
                    }
                    IlPatchOp::ConstF32 { new_value, .. } => {
                        *new_value = val.as_f64().ok_or_else(|| {
                            format!("config '{}' bound to f32 site '{}' must be number", opt.key, ip.site_name)
                        })? as f32;
                    }
                    IlPatchOp::ConstF64 { new_value, .. } => {
                        *new_value = val.as_f64().ok_or_else(|| {
                            format!("config '{}' bound to f64 site '{}' must be number", opt.key, ip.site_name)
                        })?;
                    }
                    IlPatchOp::ConstBool { new_value, .. } | IlPatchOp::ReturnBool { value: new_value } => {
                        *new_value = val.as_bool().ok_or_else(|| {
                            format!("config '{}' bound to bool site '{}' must be bool", opt.key, ip.site_name)
                        })?;
                    }
                    _ => {}
                }
            }
        }

        for xp in &mut out.xnb_patches {
            for val in xp.dict_set.values_mut() {
                *val = interpolate(val, &vars);
            }
            for rep in &mut xp.utf8_replace {
                rep.replace = interpolate(&rep.replace, &vars);
            }
        }

        for cf in &mut out.content_files {
            if let Some(ref txt) = cf.text_data {
                cf.text_data = Some(interpolate(txt, &vars));
            }
        }

        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledXmodRecord {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub load_order: i32,
    #[serde(default)]
    pub dependencies: Vec<ModDependency>,
    #[serde(default)]
    pub incompatibilities: Vec<String>,
    #[serde(default)]
    pub update_keys: Vec<String>,
    #[serde(default)]
    pub compiled_il_sites: Vec<CompiledIlSite>,
    #[serde(default)]
    pub touched_xnb_assets: Vec<String>,
    #[serde(default)]
    pub owned_content_files: Vec<String>,
    pub package: XmodPackage,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct XnaManagerState {
    pub schema_version: u32,
    pub installed: BTreeMap<String, InstalledXmodRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vanilla_assembly_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    /// XNB assets currently composed from 2+ mods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_xnb_assets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XnaModProfile {
    pub name: String,
    pub saved_at_unix: u64,
    pub packages: Vec<XmodPackage>,
    #[serde(default)]
    pub configs: BTreeMap<String, ModUserConfig>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub mod_count: usize,
    pub mod_ids: Vec<String>,
    pub saved_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantinedMod {
    pub id: String,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyXmodReport {
    pub id: String,
    pub name: String,
    pub version: String,
    pub game: GameId,
    pub il_sites: Vec<CompiledIlSite>,
    pub xnb_assets_verified: Vec<String>,
    pub content_files: Vec<String>,
    pub config_count: usize,
    pub keybind_count: usize,
    pub locales: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub id: String,
    pub name: String,
    pub version: String,
    pub il_sites_applied: usize,
    pub xnb_assets_patched: Vec<String>,
    pub merged_xnb_assets: Vec<String>,
    pub content_files_written: Vec<String>,
    pub vanilla_assembly_backed_up: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub id: String,
    pub name: String,
    pub il_sites_reverted: usize,
    pub xnb_assets_restored: Vec<String>,
    pub content_files_removed: Vec<String>,
    pub remaining_mods: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GameUpdateStatus {
    pub vanilla_backup_exists: bool,
    pub live_assembly_exists: bool,
    pub recorded_vanilla_sha1: Option<String>,
    pub current_vanilla_backup_sha1: Option<String>,
    pub live_assembly_sha1: Option<String>,
    pub update_detected: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReapplyReport {
    pub game_update_detected: bool,
    pub reapplied: Vec<String>,
    pub quarantined: Vec<QuarantinedMod>,
    pub merged_xnb_assets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSwitchReport {
    pub profile: String,
    pub installed: Vec<String>,
    pub quarantined: Vec<QuarantinedMod>,
    pub merged_xnb_assets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveBackupReport {
    pub backup_path: String,
    pub files_copied: usize,
    pub total_bytes: u64,
    pub pruned_old_backups: usize,
    pub total_backups_kept: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub sdk_version: String,
    pub game: GameId,
    pub game_root: String,
    pub primary_assembly: String,
    pub assembly_exists: bool,
    pub assembly_sha1: Option<String>,
    pub vanilla_backup_exists: bool,
    pub content_hashes_count: Option<usize>,
    pub active_profile: Option<String>,
    pub installed_count: usize,
    pub merged_xnb_assets: Vec<String>,
    pub game_update: GameUpdateStatus,
    pub save_dir_detected: bool,
    pub save_backups_count: usize,
    pub installed_mods: Vec<serde_json::Value>,
    pub warnings: Vec<String>,
}

/// Unified transactional Mod Manager for a Terraria or Stardew Valley installation.
pub struct XnaModManager {
    pub install: GameInstall,
    pub check_game_running: bool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_slug(name: &str, label: &str) -> Result<String, String> {
    let clean = name.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!(
            "Invalid {label} '{name}' (use only ASCII letters, digits, '.', '-' or '_')"
        ));
    }
    Ok(clean.to_string())
}

fn file_sha1_hex(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(encode_hex(&sha1(&bytes)))
}

fn check_il_site_overlaps(
    new_sites: &[CompiledIlSite],
    existing: &BTreeMap<String, InstalledXmodRecord>,
) -> Vec<String> {
    let mut conflicts = Vec::new();
    for (index, ns) in new_sites.iter().enumerate() {
        let n_len = ns.original_hex.len() / 2;
        let n_start = ns.file_offset;
        let n_end = n_start + n_len;
        for prior in &new_sites[..index] {
            if n_start < prior.file_offset + prior.original_hex.len() / 2 && prior.file_offset < n_end {
                conflicts.push(format!("IL sites '{}' and '{}' overlap", ns.site_name, prior.site_name));
            }
        }
        for rec in existing.values() {
            for es in &rec.compiled_il_sites {
                let e_len = es.original_hex.len() / 2;
                let e_start = es.file_offset;
                let e_end = e_start + e_len;
                if n_start < e_end && e_start < n_end {
                    conflicts.push(format!(
                        "IL site '{}' ({}::{}) overlaps with mod '{}' site '{}' at 0x{:x}",
                        ns.site_name, ns.type_name, ns.method_name, rec.id, es.site_name, n_start
                    ));
                }
            }
        }
    }
    conflicts
}

fn apply_xnb_patch_to_doc(doc: &mut XnbDocument, patch: &XnbPatchRecipe) -> Result<(), String> {
    if !patch.dict_set.is_empty() || !patch.dict_remove.is_empty() {
        match &mut doc.body {
            XnbAssetBody::DictionaryStringString { entries } => {
                for k in &patch.dict_remove {
                    entries.remove(k);
                }
                for (k, v) in &patch.dict_set {
                    entries.insert(k.clone(), v.clone());
                }
            }
            XnbAssetBody::DictionaryInt32String { entries } => {
                for k in &patch.dict_remove {
                    let ki: i32 = k.parse().map_err(|_| {
                        format!(
                            "Asset '{}' is Dictionary<Int32,String>, cannot remove non-integer key '{k}'",
                            patch.asset_path
                        )
                    })?;
                    entries.remove(&ki);
                }
                for (k, v) in &patch.dict_set {
                    let ki: i32 = k.parse().map_err(|_| {
                        format!(
                            "Asset '{}' is Dictionary<Int32,String>, cannot set non-integer key '{k}'",
                            patch.asset_path
                        )
                    })?;
                    entries.insert(ki, v.clone());
                }
            }
            _ => {
                return Err(format!(
                    "Asset '{}' is not a supported Dictionary XNB (cannot apply dict_set/dict_remove)",
                    patch.asset_path
                ));
            }
        }
        // Re-sync decompressed_payload after dict mutation so utf8_replace can also run if present
        let reencoded = doc.encode_uncompressed()?;
        *doc = XnbDocument::parse(&reencoded)?;
    }

    if !patch.utf8_replace.is_empty() {
        let mut payload = doc.decompressed_payload.clone();
        for rep in &patch.utf8_replace {
            let orig = rep.find.as_bytes();
            let repl = rep.replace.as_bytes();
            let hits = find_all(&payload, orig);
            if hits.len() != rep.expected_count {
                return Err(format!(
                    "XNB '{}' utf8_replace '{}' expected {} match(es), found {}",
                    patch.asset_path,
                    rep.find,
                    rep.expected_count,
                    hits.len()
                ));
            }
            for &off in hits.iter().rev() {
                let mut next = Vec::with_capacity(payload.len() - orig.len() + repl.len());
                next.extend_from_slice(&payload[..off]);
                next.extend_from_slice(repl);
                next.extend_from_slice(&payload[off + orig.len()..]);
                payload = next;
            }
        }
        let wrapped = wrap_uncompressed_xnb(doc.header.platform, doc.header.hi_def, &payload);
        *doc = XnbDocument::parse(&wrapped)?;
    }
    Ok(())
}

/// Read-only prediction of an install against the current game and manager state.
#[derive(Debug, Clone, Serialize)]
pub struct InstallPlan {
    pub id: String,
    pub game: GameId,
    pub version: String,
    pub can_install: bool,
    pub existing_version: Option<String>,
    pub blocking_error: Option<String>,
    pub il_sites_planned: usize,
    pub xnb_assets: Vec<String>,
    pub merged_xnb_assets: Vec<String>,
    pub content_files: Vec<String>,
}

struct PreparedInstall {
    content: Vec<(String, Vec<u8>)>,
    sites: Vec<CompiledIlSite>,
    assembly: Option<Vec<u8>>,
    xnbs: BTreeMap<String, Vec<u8>>,
    merged: Vec<String>,
}

// Respect hard dependencies when reinstalling a profile, independently of XNB layer order.
fn installation_order(mut packages: Vec<XmodPackage>) -> Vec<XmodPackage> {
    packages.sort_by(|a, b| (a.load_order, &a.id).cmp(&(b.load_order, &b.id)));
    let mut pending: HashSet<String> = packages.iter().map(|p| p.id.clone()).collect();
    let mut ordered = Vec::with_capacity(packages.len());
    while !packages.is_empty() {
        let ready = packages.iter().position(|p| {
            p.dependencies.iter().all(|d| d.optional || !pending.contains(&d.id))
        });
        let Some(index) = ready else {
            // Cyclic requirements will be reported by the normal dependency check.
            ordered.extend(packages);
            break;
        };
        let next = packages.remove(index);
        pending.remove(&next.id);
        ordered.push(next);
    }
    ordered
}

type ComposedXnbOutputs = (BTreeMap<String, Vec<u8>>, Vec<String>);

impl XnaModManager {
    pub fn new(install: GameInstall) -> Self {
        Self {
            install,
            check_game_running: true,
        }
    }

    pub fn with_game_running_check(mut self, enabled: bool) -> Self {
        self.check_game_running = enabled;
        self
    }

    fn state_file(&self) -> PathBuf {
        self.install.state_dir.join("installed_xmods.json")
    }

    fn configs_dir(&self) -> PathBuf {
        self.install.state_dir.join("configs")
    }

    fn profiles_dir(&self) -> PathBuf {
        self.install.state_dir.join("profiles")
    }

    fn vanilla_xnb_backup_path(&self, rel_asset: &str) -> PathBuf {
        self.install
            .vanilla_backup_dir
            .join("Content")
            .join(rel_asset)
    }

    fn acquire_write_lock(&self) -> Result<fs::File, String> {
        fs::create_dir_all(&self.install.state_dir)
            .map_err(|e| format!("mkdir {}: {e}", self.install.state_dir.display()))?;
        let lock_path = self.install.state_dir.join("write.lock");
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        file.try_lock().map_err(|_| {
            format!(
                "Another xna-mod-api process holds {}. Wait for it to finish.",
                lock_path.display()
            )
        })?;
        Ok(file)
    }

    pub fn load_state(&self) -> Result<XnaManagerState, String> {
        let p = self.state_file();
        if !p.exists() {
            return Ok(XnaManagerState {
                schema_version: XMOD_SCHEMA_VERSION,
                ..XnaManagerState::default()
            });
        }
        let raw = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse state: {e}"))
    }

    fn save_state(&self, st: &XnaManagerState) -> Result<(), String> {
        fs::create_dir_all(&self.install.state_dir)
            .map_err(|e| format!("mkdir {}: {e}", self.install.state_dir.display()))?;
        let text = serde_json::to_string_pretty(st).map_err(|e| e.to_string())? + "\n";
        atomic_write(&self.state_file(), text.as_bytes())
    }

    pub fn load_user_config(&self, mod_id: &str) -> Result<ModUserConfig, String> {
        let slug = sanitize_slug(mod_id, "mod id")?;
        let p = self.configs_dir().join(format!("{slug}.json"));
        if !p.exists() {
            return Ok(ModUserConfig::default());
        }
        let raw = fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse config: {e}"))
    }

    pub fn save_user_config(&self, mod_id: &str, cfg: &ModUserConfig) -> Result<(), String> {
        let slug = sanitize_slug(mod_id, "mod id")?;
        let dir = self.configs_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())? + "\n";
        fs::write(dir.join(format!("{slug}.json")), text)
            .map_err(|e| format!("write config: {e}"))
    }

    /// Dry-run verify a `.xmod.json` package against the clean game assembly and Content files.
    pub fn verify_package(&self, pkg: &XmodPackage) -> Result<VerifyXmodReport, String> {
        if pkg.game != self.install.game {
            return Err(format!(
                "Mod '{}' targets '{}', but this manager is configured for '{}'",
                pkg.id,
                pkg.game.as_str(),
                self.install.game.as_str()
            ));
        }
        let user_cfg = self.load_user_config(&pkg.id)?;
        let mat = pkg.materialize(Some(&user_cfg))?;

        let mut il_sites = Vec::new();
        if !mat.il_patches.is_empty() {
            let asm = DotNetAssembly::open(self.install.preferred_clean_assembly())?;
            for ip in &mat.il_patches {
                il_sites.push(asm.compile_il_patch(
                    &ip.site_name,
                    &ip.type_name,
                    &ip.method_name,
                    ip.method_overload_index,
                    &ip.op,
                )?);
            }
        }

        let mut xnb_verified = Vec::new();
        for xp in &mat.xnb_patches {
            let rel = normalize_rel_path(&xp.asset_path)?;
            let bak = self.vanilla_xnb_backup_path(&rel);
            let src_path = if bak.exists() {
                bak
            } else {
                self.install.content_dir.join(&rel)
            };
            let mut doc = XnbDocument::open(&src_path)?;
            apply_xnb_patch_to_doc(&mut doc, xp)?;
            let _ = doc.encode_uncompressed()?;
            xnb_verified.push(rel);
        }

        let mut content_files = Vec::new();
        for cf in &mat.content_files {
            let rel = normalize_rel_path(&cf.relative_path)?;
            if let Some(ref b64) = cf.base64_data {
                let _ = decode_base64(b64)?;
            }
            content_files.push(rel);
        }

        Ok(VerifyXmodReport {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            game: pkg.game,
            il_sites,
            xnb_assets_verified: xnb_verified,
            content_files,
            config_count: pkg.config.len(),
            keybind_count: pkg.keybinds.len(),
            locales: pkg.i18n.keys().cloned().collect(),
        })
    }

    fn ensure_vanilla_assembly_backup(&self) -> Result<bool, String> {
        let bak = self.install.vanilla_assembly_backup();
        if bak.exists() {
            return Ok(false);
        }
        // Verify it parses cleanly as a valid ECMA-335 .NET assembly before backing up
        let asm = DotNetAssembly::open(&self.install.primary_assembly)?;
        if let Some(parent) = bak.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        atomic_write(&bak, &asm.bytes).map_err(|e| format!("write backup {}: {e}", bak.display()))?;
        Ok(true)
    }

    fn ensure_vanilla_xnb_backup(&self, rel_asset: &str) -> Result<PathBuf, String> {
        let bak = self.vanilla_xnb_backup_path(rel_asset);
        if bak.exists() {
            return Ok(bak);
        }
        let live = self.install.content_dir.join(rel_asset);
        let bytes = fs::read(&live).map_err(|e| format!("read {}: {e}", live.display()))?;
        let _ = XnbDocument::parse(&bytes)?;
        if let Some(parent) = bak.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        atomic_write(&bak, &bytes).map_err(|e| format!("write xnb backup {}: {e}", bak.display()))?;
        Ok(bak)
    }

    fn check_dependencies_and_incompatibilities(
        &self,
        pkg: &XmodPackage,
        state: &XnaManagerState,
    ) -> Result<(), String> {
        for dep in &pkg.dependencies {
            if dep.optional {
                continue;
            }
            let Some(found) = state.installed.get(&dep.id) else {
                return Err(format!(
                    "Cannot install '{}': missing required dependency '{}'",
                    pkg.id, dep.id
                ));
            };
            if let Some(ref min_ver) = dep.min_version {
                if compare_semver(&found.version, min_ver) == Ordering::Less {
                    return Err(format!(
                        "Cannot install '{}': dependency '{}' requires >= {}, found {}",
                        pkg.id, dep.id, min_ver, found.version
                    ));
                }
            }
        }
        for bad in &pkg.incompatibilities {
            if state.installed.contains_key(bad) {
                return Err(format!(
                    "Cannot install '{}': declared incompatible with installed mod '{}'",
                    pkg.id, bad
                ));
            }
        }
        for other in state.installed.values() {
            if other.incompatibilities.iter().any(|x| x == &pkg.id) {
                return Err(format!(
                    "Cannot install '{}': installed mod '{}' declares it incompatible",
                    pkg.id, other.id
                ));
            }
        }
        Ok(())
    }

    /// Compose all XNB patches across `ordered_mods` cleanly from vanilla backups in `(load_order, id)` order.
    fn compose_xnb_outputs(
        &self,
        ordered_mods: &[(String, XmodPackage)],
    ) -> Result<ComposedXnbOutputs, String> {
        let mut asset_patches: BTreeMap<String, Vec<(String, XnbPatchRecipe)>> = BTreeMap::new();
        for (mid, pkg) in ordered_mods {
            for xp in &pkg.xnb_patches {
                let rel = normalize_rel_path(&xp.asset_path)?;
                asset_patches
                    .entry(rel)
                    .or_default()
                    .push((mid.clone(), xp.clone()));
            }
        }

        let mut built_files = BTreeMap::new();
        let mut merged_assets = Vec::new();

        for (rel, layers) in asset_patches {
            let distinct_mods: BTreeSet<&str> = layers.iter().map(|(m, _)| m.as_str()).collect();
            if distinct_mods.len() > 1 {
                merged_assets.push(rel.clone());
            }
            let bak = self.vanilla_xnb_backup_path(&rel);
            let source = if bak.try_exists().map_err(|e| e.to_string())? {
                bak
            } else {
                self.install.content_dir.join(&rel)
            };
            let mut doc = XnbDocument::open(source)?;
            for (mid, patch) in &layers {
                apply_xnb_patch_to_doc(&mut doc, patch).map_err(|e| {
                    format!("XNB layering failed on '{rel}' while applying mod '{mid}': {e}")
                })?;
            }
            built_files.insert(rel, doc.encode_uncompressed()?);
        }

        Ok((built_files, merged_assets))
    }

    /// Install a `.xmod.json` package safely with dependency checks, CIL verification,
    /// layered XNB merging, vanilla backups, and transactional rollback.
    pub fn install(&self, pkg: &XmodPackage) -> Result<InstallReport, String> {
        if self.check_game_running {
            ensure_game_closed(self.install.game)?;
        }
        let _lock = self.acquire_write_lock()?;
        self.install_locked(pkg)
    }

    /// Run the same preparation as install, without locks, backups or any file writes.
    pub fn plan_install(&self, pkg: &XmodPackage) -> Result<InstallPlan, String> {
        let state = self.load_state()?;
        let result = self.prepare_install(pkg, &state);
        let prepared = result.as_ref().ok();
        Ok(InstallPlan {
            id: pkg.id.clone(),
            game: pkg.game,
            version: pkg.version.clone(),
            can_install: result.is_ok(),
            existing_version: state.installed.get(&pkg.id).map(|r| r.version.clone()),
            il_sites_planned: prepared.map_or(0, |p| p.sites.len()),
            xnb_assets: pkg.xnb_patches.iter().map(|a| a.asset_path.clone()).collect(),
            content_files: pkg.content_files.iter().map(|f| f.relative_path.clone()).collect(),
            merged_xnb_assets: prepared.map(|p| p.merged.clone()).unwrap_or_default(),
            blocking_error: result.err(),
        })
    }

    fn prepare_install(&self, pkg: &XmodPackage, state: &XnaManagerState) -> Result<PreparedInstall, String> {
        if pkg.game != self.install.game {
            return Err(format!("Mod '{}' targets '{}', expected '{}'", pkg.id, pkg.game.as_str(), self.install.game.as_str()));
        }
        pkg.validate_metadata()?;
        if state.installed.contains_key(&pkg.id) {
            return Err(format!(
                "Mod '{}' is already installed. Uninstall it first to upgrade or reinstall.",
                pkg.id
            ));
        }
        self.check_dependencies_and_incompatibilities(pkg, state)?;

        let user_cfg = self.load_user_config(&pkg.id)?;
        let mat = pkg.materialize(Some(&user_cfg))?;

        // Standalone files are deleted at uninstall. Never claim existing game files or XNB layers.
        let mut paths = BTreeMap::new();
        for rec in state.installed.values() {
            for path in &rec.touched_xnb_assets {
                paths.insert(path.to_lowercase(), path.clone());
            }
        }
        for xp in &mat.xnb_patches {
            let rel = normalize_rel_path(&xp.asset_path)?;
            if let Some(other) = paths.insert(rel.to_lowercase(), rel.clone()) {
                if other != rel {
                    return Err(format!("XNB path '{rel}' differs only by case from '{other}'"));
                }
            }
            for rec in state.installed.values() {
                if rec.owned_content_files.iter().any(|p| p.eq_ignore_ascii_case(&rel)) {
                    return Err(format!("XNB '{rel}' conflicts with content owned by '{}'", rec.id));
                }
            }
        }
        let mut new_content_files: Vec<(String, Vec<u8>)> = Vec::new();
        for cf in &mat.content_files {
            let rel = normalize_rel_path(&cf.relative_path)?;
            for other in state.installed.values() {
                if other
                    .owned_content_files
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&rel))
                {
                    return Err(format!(
                        "Cannot install '{}': content file '{}' conflicts with mod '{}'",
                        pkg.id, rel, other.id
                    ));
                }
            }
            if paths.insert(rel.to_lowercase(), rel.clone()).is_some() {
                return Err(format!("Duplicate content or XNB output '{rel}'"));
            }
            if self.install.content_dir.join(&rel).try_exists().map_err(|e| format!("inspect '{rel}': {e}"))? {
                return Err(format!("Refusing to overwrite existing content file '{rel}'"));
            }
            let bytes = if let Some(ref b64) = cf.base64_data {
                decode_base64(b64)?
            } else {
                cf.text_data.as_deref().unwrap_or("").as_bytes().to_vec()
            };
            new_content_files.push((rel, bytes));
        }

        for path in paths.keys() {
            for (end, _) in path.match_indices('/') {
                if paths.contains_key(&path[..end]) {
                    return Err(format!("File '{}' cannot be a directory for '{path}'", &path[..end]));
                }
            }
        }

        // Compile & verify IL patches
        let (compiled_il_sites, pending_asm_bytes) = if !mat.il_patches.is_empty() {
            let clean_asm = DotNetAssembly::open(self.install.preferred_clean_assembly())?;
            let mut sites = Vec::with_capacity(mat.il_patches.len());
            for ip in &mat.il_patches {
                sites.push(clean_asm.compile_il_patch(
                    &ip.site_name,
                    &ip.type_name,
                    &ip.method_name,
                    ip.method_overload_index,
                    &ip.op,
                )?);
            }
            let conflicts = check_il_site_overlaps(&sites, &state.installed);
            if !conflicts.is_empty() {
                return Err(format!(
                    "Cannot install '{}': IL conflict(s):\n  - {}",
                    pkg.id,
                    conflicts.join("\n  - ")
                ));
            }
            let live_bytes = fs::read(&self.install.primary_assembly)
                .map_err(|e| format!("read live assembly: {e}"))?;
            let patched = apply_il_sites_in_memory(&live_bytes, &sites)?;
            // Re-parse patched assembly to verify PE/CLR metadata integrity!
            let _ = DotNetAssembly::parse(patched.clone())?;
            (sites, Some(patched))
        } else {
            (Vec::new(), None)
        };

        // Compose layered XNB assets across all installed mods + this mod
        let mut ordered_for_xnb: Vec<(i32, String, XmodPackage)> = Vec::new();
        for rec in state.installed.values() {
            if !rec.package.xnb_patches.is_empty() {
                let c = self.load_user_config(&rec.id)?;
                let m = rec.package.materialize(Some(&c))?;
                ordered_for_xnb.push((m.load_order, rec.id.clone(), m));
            }
        }
        if !mat.xnb_patches.is_empty() {
            ordered_for_xnb.push((mat.load_order, mat.id.clone(), mat.clone()));
        }
        ordered_for_xnb.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let xnb_input: Vec<(String, XmodPackage)> = ordered_for_xnb
            .into_iter()
            .map(|(_, id, p)| (id, p))
            .collect();
        let (composed_xnbs, merged_xnb_assets) = if !mat.xnb_patches.is_empty() {
            self.compose_xnb_outputs(&xnb_input)?
        } else {
            (BTreeMap::new(), state.merged_xnb_assets.clone())
        };

        Ok(PreparedInstall {
            content: new_content_files,
            sites: compiled_il_sites,
            assembly: pending_asm_bytes,
            xnbs: composed_xnbs,
            merged: merged_xnb_assets,
        })
    }

    fn install_locked(&self, pkg: &XmodPackage) -> Result<InstallReport, String> {
        let mut state = self.load_state()?;
        let PreparedInstall {
            content: new_content_files,
            sites: compiled_il_sites,
            assembly: pending_asm_bytes,
            xnbs: composed_xnbs,
            merged: merged_xnb_assets,
        } = self.prepare_install(pkg, &state)?;
        let backup_created = pending_asm_bytes.is_some() && self.ensure_vanilla_assembly_backup()?;
        for rel in composed_xnbs.keys() {
            self.ensure_vanilla_xnb_backup(rel)?;
        }

        if state.vanilla_assembly_sha1.is_none() && self.install.vanilla_assembly_backup().exists() {
            state.vanilla_assembly_sha1 = file_sha1_hex(&self.install.vanilla_assembly_backup());
        }
        let touched_xnb_assets: Vec<String> = pkg
            .xnb_patches
            .iter()
            .filter_map(|x| normalize_rel_path(&x.asset_path).ok())
            .collect();
        let owned_content_files: Vec<String> =
            new_content_files.iter().map(|(r, _)| r.clone()).collect();
        let il_sites_applied = compiled_il_sites.len();

        state.schema_version = XMOD_SCHEMA_VERSION;
        state.merged_xnb_assets = merged_xnb_assets.clone();
        state.installed.insert(
            pkg.id.clone(),
            InstalledXmodRecord {
                id: pkg.id.clone(),
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                author: pkg.author.clone(),
                description: pkg.description.clone(),
                load_order: pkg.load_order,
                dependencies: pkg.dependencies.clone(),
                incompatibilities: pkg.incompatibilities.clone(),
                update_keys: pkg.update_keys.clone(),
                compiled_il_sites,
                touched_xnb_assets: touched_xnb_assets.clone(),
                owned_content_files: owned_content_files.clone(),
                package: pkg.clone(),
            },
        );
        FileEdits::run(|edits| {
            for (rel, bytes) in &new_content_files {
                edits.put(&self.install.content_dir.join(rel), bytes, false)?;
            }
            for (rel, bytes) in &composed_xnbs {
                edits.put(&self.install.content_dir.join(rel), bytes, true)?;
            }
            if let Some(patched) = pending_asm_bytes {
                let _ = fs::copy(&self.install.primary_assembly, self.install.state_dir.join("last_backup.bin"));
                edits.put(&self.install.primary_assembly, &patched, true)?;
            }
            self.save_state(&state)
        })?;

        Ok(InstallReport {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            il_sites_applied,
            xnb_assets_patched: touched_xnb_assets,
            merged_xnb_assets,
            content_files_written: owned_content_files,
            vanilla_assembly_backed_up: backup_created,
        })
    }

    /// Uninstall an installed `.xmod.json` mod, reverting IL sites, removing owned content files,
    /// and restoring/re-layering touched `.xnb` assets cleanly.
    pub fn uninstall(&self, id_or_name: &str) -> Result<UninstallReport, String> {
        if self.check_game_running {
            ensure_game_closed(self.install.game)?;
        }
        let _lock = self.acquire_write_lock()?;
        self.uninstall_locked(id_or_name)
    }

    fn uninstall_locked(&self, id_or_name: &str) -> Result<UninstallReport, String> {
        let mut state = self.load_state()?;
        let key = if state.installed.contains_key(id_or_name) {
            id_or_name.to_string()
        } else {
            state
                .installed
                .iter()
                .find(|(_, r)| r.name.eq_ignore_ascii_case(id_or_name))
                .map(|(k, _)| k.clone())
                .ok_or_else(|| format!("Installed mod '{id_or_name}' not found"))?
        };

        let dependents: Vec<String> = state
            .installed
            .values()
            .filter(|r| {
                r.id != key
                    && r.dependencies
                        .iter()
                        .any(|d| !d.optional && d.id == key)
            })
            .map(|r| r.id.clone())
            .collect();
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot uninstall '{}': required by installed mod(s): {}",
                key,
                dependents.join(", ")
            ));
        }

        let removed = state.installed.remove(&key).unwrap();
        let il_sites_reverted = removed.compiled_il_sites.len();

        let reverted = if !removed.compiled_il_sites.is_empty() {
            let live = fs::read(&self.install.primary_assembly)
                .map_err(|e| format!("read live assembly: {e}"))?;
            let reverted = revert_il_sites_in_memory(&live, &removed.compiled_il_sites)?;
            DotNetAssembly::parse(reverted.clone())?;
            Some(reverted)
        } else {
            None
        };

        // Re-compose remaining XNB layers or restore vanilla XNB backups for untouched assets
        let mut remaining_xnb_mods: Vec<(i32, String, XmodPackage)> = Vec::new();
        for rec in state.installed.values() {
            if !rec.package.xnb_patches.is_empty() {
                let c = self.load_user_config(&rec.id)?;
                let m = rec.package.materialize(Some(&c))?;
                remaining_xnb_mods.push((m.load_order, rec.id.clone(), m));
            }
        }
        remaining_xnb_mods.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let xnb_in: Vec<(String, XmodPackage)> = remaining_xnb_mods
            .into_iter()
            .map(|(_, id, p)| (id, p))
            .collect();
        let (recomposed, merged_assets) = self.compose_xnb_outputs(&xnb_in)?;

        let mut xnb_assets_restored = Vec::new();
        let mut content_files_removed = Vec::new();
        state.merged_xnb_assets = merged_assets;
        FileEdits::run(|edits| {
            for rel in &removed.touched_xnb_assets {
                let target = self.install.content_dir.join(rel);
                if let Some(bytes) = recomposed.get(rel) {
                    edits.put(&target, bytes, true)?;
                } else {
                    let orig = fs::read(self.vanilla_xnb_backup_path(rel))
                        .map_err(|e| format!("read XNB backup '{rel}': {e}"))?;
                    edits.put(&target, &orig, true)?;
                    xnb_assets_restored.push(rel.clone());
                }
            }
            for rel in &removed.owned_content_files {
                if edits.remove(&self.install.content_dir.join(rel))? {
                    content_files_removed.push(rel.clone());
                }
            }
            if let Some(bytes) = reverted {
                let _ = fs::copy(&self.install.primary_assembly, self.install.state_dir.join("last_backup.bin"));
                edits.put(&self.install.primary_assembly, &bytes, true)?;
            }
            self.save_state(&state)
        })?;

        Ok(UninstallReport {
            id: removed.id,
            name: removed.name,
            il_sites_reverted,
            xnb_assets_restored,
            content_files_removed,
            remaining_mods: state.installed.len(),
        })
    }

    pub fn set_mod_config_value(
        &self,
        mod_id: &str,
        key: &str,
        value: Value,
    ) -> Result<ReapplyReport, String> {
        let state = self.load_state()?;
        let rec = state
            .installed
            .get(mod_id)
            .ok_or_else(|| format!("Installed mod '{mod_id}' not found"))?;
        let opt = rec
            .package
            .config
            .iter()
            .find(|c| c.key == key)
            .ok_or_else(|| format!("Mod '{mod_id}' does not declare config key '{key}'"))?;
        validate_config_value(opt, &value)?;

        let mut cfg = self.load_user_config(mod_id)?;
        cfg.values.insert(key.to_string(), value);
        self.save_user_config(mod_id, &cfg)?;
        self.reapply_all()
    }

    pub fn set_mod_keybind(
        &self,
        mod_id: &str,
        keybind_id: &str,
        key_name: &str,
    ) -> Result<ReapplyReport, String> {
        let clean = key_name.trim();
        if clean.is_empty() {
            return Err("Keybind value cannot be empty".into());
        }
        let state = self.load_state()?;
        let rec = state
            .installed
            .get(mod_id)
            .ok_or_else(|| format!("Installed mod '{mod_id}' not found"))?;
        if !rec.package.keybinds.iter().any(|k| k.id == keybind_id) {
            return Err(format!("Mod '{mod_id}' does not declare keybind '{keybind_id}'"));
        }
        let mut cfg = self.load_user_config(mod_id)?;
        cfg.keybinds.insert(keybind_id.to_string(), clean.to_string());
        self.save_user_config(mod_id, &cfg)?;
        self.reapply_all()
    }

    pub fn check_game_update(&self) -> Result<GameUpdateStatus, String> {
        let state = self.load_state()?;
        let bak_path = self.install.vanilla_assembly_backup();
        let bak_exists = bak_path.exists();
        let live_exists = self.install.primary_assembly.exists();
        let bak_sha1 = if bak_exists { file_sha1_hex(&bak_path) } else { None };
        let live_sha1 = if live_exists {
            file_sha1_hex(&self.install.primary_assembly)
        } else {
            None
        };

        let mut update_detected = false;
        let mut note = "Game assembly matches expected state.".to_string();

        if bak_exists && live_exists {
            let live_bytes = fs::read(&self.install.primary_assembly)
                .map_err(|e| format!("read live assembly: {e}"))?;
            let bak_bytes = fs::read(&bak_path).map_err(|e| format!("read backup: {e}"))?;
            let has_il_mods = state
                .installed
                .values()
                .any(|r| !r.compiled_il_sites.is_empty());

            if !has_il_mods {
                if live_bytes != bak_bytes {
                    update_detected = true;
                    note = "Live assembly differs from vanilla backup while no IL mods are installed (game update detected).".into();
                }
            } else {
                let mut expected = bak_bytes;
                let mut ok = true;
                for rec in state.installed.values() {
                    if !rec.compiled_il_sites.is_empty() {
                        if let Ok(next) = apply_il_sites_in_memory(&expected, &rec.compiled_il_sites) {
                            expected = next;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && live_bytes != expected && DotNetAssembly::parse(live_bytes).is_ok() {
                    update_detected = true;
                    note = "Live assembly changed cleanly (Steam game update detected). Run `reapply` to auto-port installed mods.".into();
                }
            }
        } else if !bak_exists {
            note = "No vanilla assembly backup yet (created automatically on first IL mod install).".into();
        }

        Ok(GameUpdateStatus {
            vanilla_backup_exists: bak_exists,
            live_assembly_exists: live_exists,
            recorded_vanilla_sha1: state.vanilla_assembly_sha1,
            current_vanilla_backup_sha1: bak_sha1,
            live_assembly_sha1: live_sha1,
            update_detected,
            note,
        })
    }

    pub fn reapply_all(&self) -> Result<ReapplyReport, String> {
        if self.check_game_running {
            ensure_game_closed(self.install.game)?;
        }
        let _lock = self.acquire_write_lock()?;
        self.reapply_all_locked()
    }

    fn reapply_all_locked(&self) -> Result<ReapplyReport, String> {
        let upd = self.check_game_update()?;
        let old_state = self.load_state()?;

        let ordered = installation_order(old_state.installed.values().map(|r| r.package.clone()).collect());

        if upd.update_detected && self.install.primary_assembly.exists() {
            let new_asm = DotNetAssembly::open(&self.install.primary_assembly)?;
            let bak = self.install.vanilla_assembly_backup();
            if let Some(parent) = bak.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
            }
            atomic_write(&bak, &new_asm.bytes).map_err(|e| format!("refresh vanilla backup: {e}"))?;
        }

        self.restore_vanilla_internal(&old_state)?;

        let mut reapplied = Vec::new();
        let mut quarantined = Vec::new();
        for rec in ordered {
            match self.install_locked(&rec) {
                Ok(_) => reapplied.push(rec.id),
                Err(reason) => quarantined.push(QuarantinedMod {
                    id: rec.id,
                    name: rec.name,
                    reason,
                }),
            }
        }

        let mut st = self.load_state()?;
        st.active_profile = old_state.active_profile;
        if self.install.vanilla_assembly_backup().exists() {
            st.vanilla_assembly_sha1 = file_sha1_hex(&self.install.vanilla_assembly_backup());
        }
        self.save_state(&st)?;

        Ok(ReapplyReport {
            game_update_detected: upd.update_detected,
            reapplied,
            quarantined,
            merged_xnb_assets: st.merged_xnb_assets,
        })
    }

    pub fn save_profile(&self, name: &str) -> Result<ProfileSummary, String> {
        let slug = sanitize_slug(name, "profile name")?;
        if slug.eq_ignore_ascii_case("vanilla") {
            return Err("'vanilla' is a reserved built-in profile name".into());
        }
        let _lock = self.acquire_write_lock()?;
        let mut st = self.load_state()?;
        let mut ordered: Vec<&InstalledXmodRecord> = st.installed.values().collect();
        ordered.sort_by(|a, b| a.load_order.cmp(&b.load_order).then_with(|| a.id.cmp(&b.id)));

        let mut packages = Vec::new();
        let mut configs = BTreeMap::new();
        for rec in ordered {
            let c = self.load_user_config(&rec.id)?;
            // Save defaults as well, so later config edits cannot leak into this profile.
            configs.insert(rec.id.clone(), c);
            packages.push(rec.package.clone());
        }

        let prof = XnaModProfile {
            name: slug.clone(),
            saved_at_unix: unix_now(),
            packages,
            configs,
        };
        let dir = self.profiles_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
        let text = serde_json::to_string_pretty(&prof).map_err(|e| e.to_string())? + "\n";
        atomic_write(&dir.join(format!("{slug}.json")), text.as_bytes())?;

        st.active_profile = Some(slug);
        self.save_state(&st)?;

        Ok(ProfileSummary {
            name: prof.name,
            mod_count: prof.packages.len(),
            mod_ids: prof.packages.iter().map(|p| p.id.clone()).collect(),
            saved_at_unix: prof.saved_at_unix,
        })
    }

    pub fn list_profiles(&self) -> Result<Vec<ProfileSummary>, String> {
        let dir = self.profiles_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| format!("read dir: {e}"))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(prof) = serde_json::from_str::<XnaModProfile>(&raw) {
                    out.push(ProfileSummary {
                        name: prof.name,
                        mod_count: prof.packages.len(),
                        mod_ids: prof.packages.iter().map(|x| x.id.clone()).collect(),
                        saved_at_unix: prof.saved_at_unix,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn delete_profile(&self, name: &str) -> Result<(), String> {
        let slug = sanitize_slug(name, "profile name")?;
        if slug.eq_ignore_ascii_case("vanilla") {
            return Err("Cannot delete reserved 'vanilla' profile".into());
        }
        let p = self.profiles_dir().join(format!("{slug}.json"));
        if !p.exists() {
            return Err(format!("Profile '{slug}' not found"));
        }
        fs::remove_file(&p).map_err(|e| format!("delete profile: {e}"))
    }

    pub fn switch_profile(&self, name: &str) -> Result<ProfileSwitchReport, String> {
        if self.check_game_running {
            ensure_game_closed(self.install.game)?;
        }
        let _lock = self.acquire_write_lock()?;
        let slug = sanitize_slug(name, "profile name")?;
        let old_state = self.load_state()?;

        if slug.eq_ignore_ascii_case("vanilla") {
            self.restore_vanilla_internal(&old_state)?;
            let mut st = self.load_state()?;
            st.active_profile = Some("vanilla".into());
            self.save_state(&st)?;
            return Ok(ProfileSwitchReport {
                profile: "vanilla".into(),
                installed: Vec::new(),
                quarantined: Vec::new(),
                merged_xnb_assets: Vec::new(),
            });
        }

        let p = self.profiles_dir().join(format!("{slug}.json"));
        if !p.exists() {
            return Err(format!("Profile '{slug}' not found"));
        }
        let raw = fs::read_to_string(&p).map_err(|e| format!("read profile: {e}"))?;
        let prof: XnaModProfile =
            serde_json::from_str(&raw).map_err(|e| format!("parse profile: {e}"))?;

        self.restore_vanilla_internal(&old_state)?;
        for (mid, cfg) in &prof.configs {
            self.save_user_config(mid, cfg)?;
        }

        let mut installed = Vec::new();
        let mut quarantined = Vec::new();
        for pkg in &installation_order(prof.packages) {
            match self.install_locked(pkg) {
                Ok(_) => installed.push(pkg.id.clone()),
                Err(reason) => quarantined.push(QuarantinedMod {
                    id: pkg.id.clone(),
                    name: pkg.name.clone(),
                    reason,
                }),
            }
        }

        let mut st = self.load_state()?;
        st.active_profile = Some(slug.clone());
        self.save_state(&st)?;

        Ok(ProfileSwitchReport {
            profile: slug,
            installed,
            quarantined,
            merged_xnb_assets: st.merged_xnb_assets,
        })
    }

    fn restore_vanilla_internal(&self, state: &XnaManagerState) -> Result<(), String> {
        let bak = self.install.vanilla_assembly_backup();
        FileEdits::run(|edits| {
            if bak.try_exists().map_err(|e| e.to_string())? {
                let bytes = fs::read(&bak).map_err(|e| format!("read backup: {e}"))?;
                DotNetAssembly::parse(bytes.clone())?;
                edits.put(&self.install.primary_assembly, &bytes, true)?;
            } else if state.installed.values().any(|r| !r.compiled_il_sites.is_empty()) {
                return Err("Missing vanilla assembly backup".into());
            }

            let mut assets: BTreeSet<&String> = BTreeSet::new();
            for rec in state.installed.values() {
                assets.extend(&rec.touched_xnb_assets);
                for rel in &rec.owned_content_files {
                    edits.remove(&self.install.content_dir.join(rel))?;
                }
            }
            for rel in assets {
                let bytes = fs::read(self.vanilla_xnb_backup_path(rel))
                    .map_err(|e| format!("read XNB backup '{rel}': {e}"))?;
                edits.put(&self.install.content_dir.join(rel), &bytes, true)?;
            }

            self.save_state(&XnaManagerState {
                schema_version: XMOD_SCHEMA_VERSION,
                vanilla_assembly_sha1: file_sha1_hex(&bak),
                ..XnaManagerState::default()
            })
        })
    }

    /// Restore clean vanilla game assembly and all modified `.xnb` / content files.
    pub fn restore_vanilla(&self) -> Result<(), String> {
        if self.check_game_running {
            ensure_game_closed(self.install.game)?;
        }
        let _lock = self.acquire_write_lock()?;
        let state = self.load_state()?;
        self.restore_vanilla_internal(&state)
    }

    /// Produce a redacted, shareable troubleshooting & health report (inspired by `smapi.io/log`).
    pub fn doctor(&self, save_dir: Option<&Path>) -> Result<DoctorReport, String> {
        let state = self.load_state()?;
        let upd = self.check_game_update()?;
        let mut warnings = Vec::new();
        if upd.update_detected {
            warnings.push(upd.note.clone());
        }

        let content_hashes_count = self
            .install
            .content_hashes
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok())
            .map(|m| m.len());

        let save_backups_count = fs::read_dir(&self.install.save_backups_dir)
            .ok()
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        e.path().is_dir()
                            && e.file_name()
                                .to_string_lossy()
                                .starts_with("save_backup_")
                    })
                    .count()
            })
            .unwrap_or(0);

        let installed_mods = state
            .installed
            .values()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "name": r.name,
                    "version": r.version,
                    "author": r.author,
                    "load_order": r.load_order,
                    "il_sites": r.compiled_il_sites.len(),
                    "xnb_assets": r.touched_xnb_assets,
                    "content_files": r.owned_content_files,
                    "update_keys": r.update_keys,
                })
            })
            .collect();

        Ok(DoctorReport {
            sdk_version: env!("CARGO_PKG_VERSION").into(),
            game: self.install.game,
            game_root: redact_path_for_diagnostics(&self.install.root),
            primary_assembly: redact_path_for_diagnostics(&self.install.primary_assembly),
            assembly_exists: self.install.primary_assembly.exists(),
            assembly_sha1: upd.live_assembly_sha1.clone(),
            vanilla_backup_exists: upd.vanilla_backup_exists,
            content_hashes_count,
            active_profile: state.active_profile,
            installed_count: state.installed.len(),
            merged_xnb_assets: state.merged_xnb_assets,
            game_update: upd,
            save_dir_detected: save_dir.is_some_and(Path::exists),
            save_backups_count,
            installed_mods,
            warnings,
        })
    }
}

/// Create a rotating timestamped backup of Terraria or Stardew Valley save files.
pub fn backup_saves(
    save_dir: &Path,
    backup_root: &Path,
    max_keep: usize,
) -> Result<SaveBackupReport, String> {
    if !save_dir.exists() {
        return Err(format!("Save directory not found at {}", save_dir.display()));
    }
    fs::create_dir_all(backup_root)
        .map_err(|e| format!("mkdir {}: {e}", backup_root.display()))?;

    let keep = max_keep.max(1);
    let ts = unix_now();
    let mut dest = backup_root.join(format!("save_backup_{ts}"));
    let mut suffix = 1u32;
    while dest.exists() {
        dest = backup_root.join(format!("save_backup_{ts}_{suffix}"));
        suffix += 1;
    }
    fs::create_dir_all(&dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;

    let mut files_copied = 0usize;
    let mut total_bytes = 0u64;
    copy_dir_recursive(save_dir, &dest, &mut files_copied, &mut total_bytes)?;

    let mut existing: Vec<PathBuf> = fs::read_dir(backup_root)
        .map_err(|e| format!("read {}: {e}", backup_root.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("save_backup_"))
        })
        .collect();
    existing.sort();

    let mut pruned = 0usize;
    while existing.len() > keep {
        let oldest = existing.remove(0);
        if fs::remove_dir_all(&oldest).is_ok() {
            pruned += 1;
        }
    }

    Ok(SaveBackupReport {
        backup_path: dest.display().to_string(),
        files_copied,
        total_bytes,
        pruned_old_backups: pruned,
        total_backups_kept: existing.len(),
    })
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    files_copied: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    for entry in fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            fs::create_dir_all(&dp).map_err(|e| format!("mkdir {}: {e}", dp.display()))?;
            copy_dir_recursive(&sp, &dp, files_copied, total_bytes)?;
        } else if sp.is_file() {
            let n = fs::copy(&sp, &dp)
                .map_err(|e| format!("copy {} -> {}: {e}", sp.display(), dp.display()))?;
            *files_copied += 1;
            *total_bytes += n;
        }
    }
    Ok(())
}
