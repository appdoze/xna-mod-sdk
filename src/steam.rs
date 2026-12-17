//! Cross-platform Steam library auto-discovery for Terraria (AppID `105600`) and
//! Stardew Valley (AppID `413150`), plus save-game folder discovery and path redaction.

use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const TERRARIA_APP_ID: &str = "105600";
pub const STARDEW_APP_ID: &str = "413150";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GameId {
    Terraria,
    Stardew,
}

impl GameId {
    pub fn as_str(self) -> &'static str {
        match self {
            GameId::Terraria => "terraria",
            GameId::Stardew => "stardew",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            GameId::Terraria => "Terraria",
            GameId::Stardew => "Stardew Valley",
        }
    }

    pub fn steam_folder_name(self) -> &'static str {
        match self {
            GameId::Terraria => "Terraria",
            GameId::Stardew => "Stardew Valley",
        }
    }

    pub fn steam_app_id(self) -> &'static str {
        match self {
            GameId::Terraria => TERRARIA_APP_ID,
            GameId::Stardew => STARDEW_APP_ID,
        }
    }

    pub fn process_names(self) -> &'static [&'static str] {
        match self {
            GameId::Terraria => &["Terraria.exe", "TerrariaServer.exe"],
            GameId::Stardew => &["Stardew Valley.exe", "StardewModdingAPI.exe"],
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "terraria" | "ter" => Ok(GameId::Terraria),
            "stardew" | "stardew-valley" | "stardew_valley" | "sdv" => Ok(GameId::Stardew),
            other => Err(format!(
                "Unknown game '{other}' (expected 'terraria' or 'stardew')"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GameInstall {
    pub game: GameId,
    /// Game installation root folder (e.g. `.../steamapps/common/Terraria`).
    pub root: PathBuf,
    /// Primary managed .NET assembly containing game code (`Terraria.exe` or `Stardew Valley.dll`).
    pub primary_assembly: PathBuf,
    /// Optional secondary managed assemblies (e.g. `StardewValley.GameData.dll`).
    pub extra_assemblies: Vec<PathBuf>,
    /// Optional XML documentation file shipped alongside the game (`Stardew Valley.xml`).
    pub xml_docs: Option<PathBuf>,
    /// XNA/MonoGame `Content/` root folder.
    pub content_dir: PathBuf,
    /// Optional `Content/ContentHashes.json` (shipped with Stardew Valley).
    pub content_hashes: Option<PathBuf>,
    /// Managed state directory (`<root>/XnaModSdk/state`).
    pub state_dir: PathBuf,
    /// Clean vanilla backup root (`<root>/XnaModSdk/backups/vanilla`).
    pub vanilla_backup_dir: PathBuf,
    /// Rotating save-game backup directory (`<root>/XnaModSdk/backups/saves`).
    pub save_backups_dir: PathBuf,
}

impl GameInstall {
    pub fn from_root(game: GameId, root: PathBuf) -> Self {
        let content_dir = root.join("Content");
        let state_dir = root.join("XnaModSdk").join("state");
        let vanilla_backup_dir = root.join("XnaModSdk").join("backups").join("vanilla");
        let save_backups_dir = root.join("XnaModSdk").join("backups").join("saves");

        match game {
            GameId::Terraria => {
                let primary_assembly = root.join("Terraria.exe");
                let mut extra_assemblies = Vec::new();
                let srv = root.join("TerrariaServer.exe");
                if srv.exists() {
                    extra_assemblies.push(srv);
                }
                Self {
                    game,
                    root,
                    primary_assembly,
                    extra_assemblies,
                    xml_docs: None,
                    content_dir,
                    content_hashes: None,
                    state_dir,
                    vanilla_backup_dir,
                    save_backups_dir,
                }
            }
            GameId::Stardew => {
                let primary_assembly = root.join("Stardew Valley.dll");
                let mut extra_assemblies = Vec::new();
                let gd = root.join("StardewValley.GameData.dll");
                if gd.exists() {
                    extra_assemblies.push(gd);
                }
                let xml = root.join("Stardew Valley.xml");
                let xml_docs = if xml.exists() { Some(xml) } else { None };
                let hashes = content_dir.join("ContentHashes.json");
                let content_hashes = if hashes.exists() { Some(hashes) } else { None };
                Self {
                    game,
                    root,
                    primary_assembly,
                    extra_assemblies,
                    xml_docs,
                    content_dir,
                    content_hashes,
                    state_dir,
                    vanilla_backup_dir,
                    save_backups_dir,
                }
            }
        }
    }

    pub fn vanilla_assembly_backup(&self) -> PathBuf {
        let name = self
            .primary_assembly
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("game.dll");
        self.vanilla_backup_dir.join(format!("{name}.vanilla.bak"))
    }

    /// Best clean assembly to inspect/compile against: prefers vanilla backup if present.
    pub fn preferred_clean_assembly(&self) -> PathBuf {
        let bak = self.vanilla_assembly_backup();
        if bak.exists() {
            bak
        } else {
            self.primary_assembly.clone()
        }
    }
}

/// Auto-discover a game installation without hardcoded machine paths.
pub fn discover_game(game: GameId) -> Option<GameInstall> {
    let env_key = match game {
        GameId::Terraria => "TERRARIA_DIR",
        GameId::Stardew => "STARDEW_DIR",
    };
    if let Ok(dir) = env::var(env_key) {
        let inst = GameInstall::from_root(game, PathBuf::from(dir));
        if inst.primary_assembly.exists() {
            return Some(inst);
        }
    }

    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors() {
            let inst = GameInstall::from_root(game, anc.to_path_buf());
            if inst.primary_assembly.exists() {
                return Some(inst);
            }
        }
    }

    for lib_root in discover_steam_libraries() {
        let game_root = lib_root
            .join("steamapps")
            .join("common")
            .join(game.steam_folder_name());
        let inst = GameInstall::from_root(game, game_root);
        if inst.primary_assembly.exists() {
            return Some(inst);
        }
    }

    None
}

/// Discover all installed supported games (Terraria and/or Stardew Valley).
pub fn discover_all_games() -> Vec<GameInstall> {
    let mut out = Vec::new();
    for g in [GameId::Terraria, GameId::Stardew] {
        if let Some(inst) = discover_game(g) {
            out.push(inst);
        }
    }
    out
}

/// Auto-detect save-game directory for Terraria or Stardew Valley.
pub fn discover_save_dir(game: GameId) -> Option<PathBuf> {
    let env_key = match game {
        GameId::Terraria => "TERRARIA_SAVE_DIR",
        GameId::Stardew => "STARDEW_SAVE_DIR",
    };
    if let Ok(explicit) = env::var(env_key) {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    #[cfg(windows)]
    {
        match game {
            GameId::Terraria => {
                if let Ok(home) = env::var("USERPROFILE") {
                    let p = PathBuf::from(home)
                        .join("Documents")
                        .join("My Games")
                        .join("Terraria");
                    if p.exists() {
                        return Some(p);
                    }
                }
            }
            GameId::Stardew => {
                if let Ok(appdata) = env::var("APPDATA") {
                    let p = PathBuf::from(appdata).join("StardewValley").join("Saves");
                    if p.exists() {
                        return Some(p);
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            let h = PathBuf::from(home);
            let candidates: Vec<PathBuf> = match game {
                GameId::Terraria => vec![
                    h.join(".local/share/Terraria"),
                    h.join("Library/Application Support/Terraria"),
                ],
                GameId::Stardew => vec![
                    h.join(".config/StardewValley/Saves"),
                    h.join("Library/Application Support/StardewValley/Saves"),
                ],
            };
            for c in candidates {
                if c.exists() {
                    return Some(c);
                }
            }
        }
    }

    None
}

/// Parse Valve's `libraryfolders.vdf` text and extract all library root paths.
pub fn parse_steam_library_vdf(vdf: &str) -> Vec<PathBuf> {
    let mut libs = Vec::new();
    for line in vdf.lines() {
        let tokens = extract_quoted_tokens(line);
        let mut i = 0usize;
        while i + 1 < tokens.len() {
            if tokens[i].eq_ignore_ascii_case("path") {
                let unescaped = tokens[i + 1].replace("\\\\", "\\");
                if !unescaped.is_empty() {
                    let p = PathBuf::from(unescaped);
                    if !libs.contains(&p) {
                        libs.push(p);
                    }
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    libs
}

fn extract_quoted_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    buf.push('"');
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            if i >= start {
                out.push(buf);
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

fn discover_steam_libraries() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut vdf_paths: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        for letter in b'C'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            let dp = Path::new(&drive);
            if !dp.exists() {
                continue;
            }
            let candidates = [
                dp.join("Program Files (x86)").join("Steam"),
                dp.join("Program Files").join("Steam"),
                dp.join("Steam"),
                dp.join("SteamLibrary").join("Steam"),
                dp.join("SteamLibrary"),
                dp.join("Games").join("Steam"),
                dp.join("Games").join("SteamLibrary"),
            ];
            for c in candidates {
                if c.exists() {
                    let vdf = c.join("steamapps").join("libraryfolders.vdf");
                    if vdf.exists() && !vdf_paths.contains(&vdf) {
                        vdf_paths.push(vdf);
                    }
                    if !roots.contains(&c) {
                        roots.push(c);
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            let h = PathBuf::from(home);
            for rel in [
                ".steam/steam",
                ".local/share/Steam",
                ".var/app/com.valvesoftware.Steam/.local/share/Steam",
                "Library/Application Support/Steam",
            ] {
                let c = h.join(rel);
                if c.exists() {
                    let vdf = c.join("steamapps").join("libraryfolders.vdf");
                    if vdf.exists() && !vdf_paths.contains(&vdf) {
                        vdf_paths.push(vdf);
                    }
                    if !roots.contains(&c) {
                        roots.push(c);
                    }
                }
            }
        }
    }

    for vdf in vdf_paths {
        if let Ok(text) = fs::read_to_string(&vdf) {
            for lib in parse_steam_library_vdf(&text) {
                if !roots.contains(&lib) {
                    roots.push(lib);
                }
            }
        }
    }

    roots
}

/// Redact local OS username segments in paths before sharing diagnostic bundles publicly.
pub fn redact_path_for_diagnostics(path: &Path) -> String {
    let mut s = path.display().to_string();
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = env::var(var) {
            if !home.is_empty() && s.starts_with(&home) {
                s = format!("~{}", &s[home.len()..]);
            }
        }
    }
    for var in ["USERNAME", "USER"] {
        if let Ok(user) = env::var(var) {
            if !user.is_empty() {
                s = s.replace(&format!("\\{user}\\"), "\\<USER>\\");
                s = s.replace(&format!("/{user}/"), "/<USER>/");
            }
        }
    }
    s
}

/// Verify the target game is not currently running before mutating assemblies or content files.
pub fn ensure_game_closed(game: GameId) -> Result<(), String> {
    #[cfg(windows)]
    {
        for image in game.process_names() {
            let out = std::process::Command::new("tasklist")
                .args(["/NH", "/FI", &format!("IMAGENAME eq {image}")])
                .output()
                .map_err(|e| format!("check running game via tasklist: {e}"))?;
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if text.contains(&image.to_ascii_lowercase()) {
                return Err(format!(
                    "{} appears to be running ({image}). Close the game before modifying mods.",
                    game.display_name()
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let needle = game.as_str();
        if let Ok(rd) = fs::read_dir("/proc") {
            for entry in rd.flatten() {
                let comm = entry.path().join("comm");
                if let Ok(name) = fs::read_to_string(comm) {
                    if name.trim().to_ascii_lowercase().contains(needle) {
                        return Err(format!(
                            "{} appears to be running. Close the game before modifying mods.",
                            game.display_name()
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
