//! Zero-dependency, CSRF-protected local HTTP/1.1 REST API & embedded Web Manager UI
//! for both Terraria and Stardew Valley.

use crate::dotnet::{diff_assemblies, DotNetAssembly};
use crate::steam::{discover_all_games, discover_save_dir, GameId, GameInstall};
use crate::xmod::{backup_saves, XmodPackage, XnaModManager};
use crate::xnb::XnbDocument;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

pub struct LoadedGame {
    pub install: GameInstall,
    pub assembly: DotNetAssembly,
}

pub struct ServerState {
    pub games: HashMap<GameId, LoadedGame>,
    pub default_game: Option<GameId>,
}

impl ServerState {
    pub fn from_installs(installs: Vec<GameInstall>) -> Result<Self, String> {
        let mut games = HashMap::new();
        let mut default_game = None;
        for inst in installs {
            let mut asm = DotNetAssembly::open(inst.preferred_clean_assembly())?;
            if let Some(ref xml) = inst.xml_docs {
                let _ = asm.load_xml_docs(xml);
            }
            if default_game.is_none() {
                default_game = Some(inst.game);
            }
            games.insert(inst.game, LoadedGame { install: inst, assembly: asm });
        }
        Ok(Self { games, default_game })
    }

    fn resolve_game(&self, q: &HashMap<String, String>) -> Result<&LoadedGame, (u16, String)> {
        let gid = match q.get("game") {
            Some(s) => GameId::parse(s).map_err(|e| (400, e))?,
            None => self
                .default_game
                .ok_or((404, "No Terraria or Stardew Valley installation loaded".into()))?,
        };
        self.games.get(&gid).ok_or_else(|| {
            (
                404,
                format!("{} installation not detected on this machine", gid.display_name()),
            )
        })
    }
}

/// Validate a browser `Origin` header to protect the localhost REST API from CSRF attacks.
pub fn is_allowed_origin(origin: &str) -> bool {
    let o = origin.trim();
    let rest = if let Some(r) = o.strip_prefix("http://") {
        r
    } else if let Some(r) = o.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('@') {
        return false;
    }
    if let Some(after_v6) = rest.strip_prefix("[::1]") {
        return after_v6.is_empty()
            || after_v6
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let host_ok = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    let port_ok = port_opt
        .map(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(true);
    host_ok && port_ok
}

/// Start the unified local REST API & embedded Web Dashboard server.
pub fn serve_http(bind_addr: &str, installs: Vec<GameInstall>) -> Result<(), String> {
    let state = Arc::new(ServerState::from_installs(installs)?);
    println!("==========================================================================================");
    println!("  XNA/MonoGame MOD SDK & WEB MANAGER  (http://{bind_addr})");
    for (g, loaded) in &state.games {
        let sum = loaded.assembly.summary();
        println!(
            "  {:<15}: {} ({} types, {} methods, {} XML docs)",
            g.display_name(),
            loaded.install.root.display(),
            sum.type_count,
            sum.method_count,
            sum.xml_docs_loaded
        );
    }
    println!("  Security       : Loopback CSRF Origin-header guard active");
    println!("  Web UI         : http://{bind_addr}/");
    println!("==========================================================================================");

    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    for stream in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _ = handle_conn(stream, &st);
        });
    }
    Ok(())
}

/// Handle one HTTP/1.1 connection (exposed for deterministic integration testing).
pub fn handle_single_connection(stream: TcpStream, state: &ServerState) -> std::io::Result<()> {
    handle_conn(stream, state)
}

fn handle_conn(mut stream: TcpStream, state: &ServerState) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(
            &mut stream,
            400,
            None,
            &json!({ "ok": false, "error": "Malformed HTTP request" }),
        );
    }
    let method = parts[0];
    let full_path = parts[1];

    let mut content_len = 0usize;
    let mut origin: Option<String> = None;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h)?;
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("origin") {
                origin = Some(v.trim().to_string());
            }
        }
    }

    if let Some(ref orig) = origin {
        if !is_allowed_origin(orig) {
            return write_json(
                &mut stream,
                403,
                None,
                &json!({
                    "ok": false,
                    "error": format!("Forbidden cross-origin request from Origin '{orig}'.")
                }),
            );
        }
    }

    if method == "OPTIONS" {
        let cors = origin
            .as_deref()
            .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
            .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n{cors}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return stream.write_all(resp.as_bytes());
    }

    let mut body = vec![0u8; content_len.min(16 * 1024 * 1024)];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query_str) = full_path.split_once('?').unwrap_or((full_path, ""));
    let q = parse_query(query_str);

    if method == "GET" && (path == "/" || path == "/index.html") {
        return write_html(&mut stream, 200, DASHBOARD_HTML);
    }

    match dispatch(method, path, &q, &body, state) {
        Ok(val) => write_json(
            &mut stream,
            200,
            origin.as_deref(),
            &json!({ "ok": true, "data": val }),
        ),
        Err((code, msg)) => write_json(
            &mut stream,
            code,
            origin.as_deref(),
            &json!({ "ok": false, "error": msg }),
        ),
    }
}

fn dispatch(
    method: &str,
    path: &str,
    q: &HashMap<String, String>,
    body: &[u8],
    state: &ServerState,
) -> Result<Value, (u16, String)> {
    match (method, path) {
        ("GET", "/api/health") => {
            let loaded: Vec<&str> = state.games.keys().map(|g| g.as_str()).collect();
            Ok(json!({
                "service": "xna-mod-api",
                "version": env!("CARGO_PKG_VERSION"),
                "loaded_games": loaded,
                "csrf_guard": true,
            }))
        }
        ("GET", "/api/detect") => Ok(serde_json::to_value(discover_all_games()).unwrap()),
        ("GET", "/api/doctor") => {
            let g = state.resolve_game(q)?;
            let mgr = XnaModManager::new(g.install.clone());
            let save_dir = discover_save_dir(g.install.game);
            let rep = mgr.doctor(save_dir.as_deref()).map_err(|e| (500, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("GET", "/api/assembly/info") => {
            let g = state.resolve_game(q)?;
            Ok(serde_json::to_value(g.assembly.summary()).unwrap())
        }
        ("GET", "/api/assembly/symbols") => {
            let g = state.resolve_game(q)?;
            let kind = q.get("kind").map(String::as_str).unwrap_or("types");
            let filter = q.get("filter").map(|s| s.to_ascii_lowercase());
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let matches = |hay: &str| {
                filter
                    .as_ref()
                    .map(|f| hay.to_ascii_lowercase().contains(f))
                    .unwrap_or(true)
            };
            let mut items = Vec::new();
            match kind {
                "types" => {
                    for t in &g.assembly.types {
                        if matches(&t.full_name) {
                            items.push(serde_json::to_value(t).unwrap());
                        }
                    }
                }
                "methods" => {
                    for m in &g.assembly.methods {
                        if matches(&m.full_name) {
                            items.push(serde_json::to_value(m).unwrap());
                        }
                    }
                }
                "fields" => {
                    for f in &g.assembly.fields {
                        let full = format!("{}::{}", f.owner_type, f.name);
                        if matches(&full) {
                            items.push(serde_json::to_value(f).unwrap());
                        }
                    }
                }
                other => return Err((400, format!("Unknown kind '{other}' (types|methods|fields)"))),
            }
            let total = items.len();
            items.truncate(limit);
            Ok(json!({ "game": g.install.game, "kind": kind, "total_matched": total, "items": items }))
        }
        ("GET", "/api/assembly/disasm") => {
            let g = state.resolve_game(q)?;
            let type_name = q.get("type").ok_or((400, "missing ?type=".into()))?;
            let method_name = q.get("method").ok_or((400, "missing ?method=".into()))?;
            let overload = q.get("overload").and_then(|s| s.parse().ok()).unwrap_or(0usize);
            let insns = g
                .assembly
                .disassemble_method(type_name, method_name, overload)
                .map_err(|e| (404, e))?;
            Ok(json!({ "type": type_name, "method": method_name, "instructions": insns }))
        }
        ("POST", "/api/assembly/diff") => {
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let old_p = v
                .get("old_assembly")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'old_assembly'".into()))?;
            let new_p = v
                .get("new_assembly")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'new_assembly'".into()))?;
            let old_a = DotNetAssembly::open(old_p).map_err(|e| (400, e))?;
            let new_a = DotNetAssembly::open(new_p).map_err(|e| (400, e))?;
            Ok(diff_assemblies(&old_a, &new_a))
        }
        ("GET", "/api/xnb/list") => {
            let g = state.resolve_game(q)?;
            let filter = q.get("filter").map(|s| s.to_ascii_lowercase());
            let limit = q
                .get("limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100usize);
            let mut files = Vec::new();
            collect_xnb_files(&g.install.content_dir, &g.install.content_dir, &mut files);
            files.sort();
            let matched: Vec<String> = files
                .into_iter()
                .filter(|f| {
                    filter
                        .as_ref()
                        .map(|pat| f.to_ascii_lowercase().contains(pat))
                        .unwrap_or(true)
                })
                .collect();
            let total = matched.len();
            let items: Vec<String> = matched.into_iter().take(limit).collect();
            Ok(json!({ "game": g.install.game, "total_matched": total, "files": items }))
        }
        ("GET", "/api/xnb/inspect") => {
            let g = state.resolve_game(q)?;
            let asset = q.get("asset").ok_or((400, "missing ?asset=".into()))?;
            let clean = asset.replace('\\', "/");
            if clean.contains("..") || clean.contains(':') {
                return Err((400, "Unsafe asset path".into()));
            }
            let full = g.install.content_dir.join(&clean);
            let doc = XnbDocument::open(&full).map_err(|e| (404, e))?;
            Ok(serde_json::to_value(doc).unwrap())
        }
        ("GET", "/api/mods") => {
            let g = state.resolve_game(q)?;
            let mgr = XnaModManager::new(g.install.clone());
            let st = mgr.load_state().map_err(|e| (500, e))?;
            let items: Vec<Value> = st
                .installed
                .values()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "version": r.version,
                        "author": r.author,
                        "description": r.description,
                        "load_order": r.load_order,
                        "il_sites": r.compiled_il_sites.len(),
                        "xnb_assets": r.touched_xnb_assets,
                        "content_files": r.owned_content_files,
                        "update_keys": r.update_keys,
                    })
                })
                .collect();
            Ok(json!({
                "game": g.install.game,
                "active_profile": st.active_profile,
                "merged_xnb_assets": st.merged_xnb_assets,
                "installed_count": items.len(),
                "installed": items,
            }))
        }
        ("POST", "/api/mods/plan") => {
            let game = state.resolve_game(q)?;
            let value: Value = serde_json::from_slice(body)
                .map_err(|e| (400, format!("invalid json: {e}")))?;
            let pkg: XmodPackage = serde_json::from_value(value.get("package").cloned().unwrap_or(value))
                .map_err(|e| (400, format!("invalid XmodPackage: {e}")))?;
            let plan = XnaModManager::new(game.install.clone()).plan_install(&pkg)
                .map_err(|e| (400, e))?;
            Ok(json!(plan))
        }
        ("POST", "/api/mods/verify") => {
            let g = state.resolve_game(q)?;
            let pkg: XmodPackage = serde_json::from_slice(body)
                .map_err(|e| (400, format!("invalid XmodPackage: {e}")))?;
            let mgr = XnaModManager::new(g.install.clone());
            let rep = mgr.verify_package(&pkg).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/install") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let (pkg_val, force) = if let Some(inner) = v.get("package") {
                (
                    inner.clone(),
                    v.get("force").and_then(Value::as_bool).unwrap_or(false),
                )
            } else {
                (v, false)
            };
            let pkg: XmodPackage = serde_json::from_value(pkg_val)
                .map_err(|e| (400, format!("invalid XmodPackage: {e}")))?;
            let mgr = XnaModManager::new(g.install.clone()).with_game_running_check(!force);
            let rep = mgr.install(&pkg).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/uninstall") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let id = v
                .get("id_or_name")
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .ok_or((400, "missing 'id_or_name'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = XnaModManager::new(g.install.clone()).with_game_running_check(!force);
            let rep = mgr.uninstall(id).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/mods/config") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .ok_or((400, "missing 'id'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = XnaModManager::new(g.install.clone()).with_game_running_check(!force);
            if let Some(key) = v.get("key").and_then(Value::as_str) {
                let val = v.get("value").cloned().ok_or((400, "missing 'value'".into()))?;
                let rep = mgr.set_mod_config_value(id, key, val).map_err(|e| (400, e))?;
                return Ok(serde_json::to_value(rep).unwrap());
            }
            if let Some(kb) = v.get("keybind_id").and_then(Value::as_str) {
                let kname = v
                    .get("key_name")
                    .and_then(Value::as_str)
                    .ok_or((400, "missing 'key_name'".into()))?;
                let rep = mgr.set_mod_keybind(id, kb, kname).map_err(|e| (400, e))?;
                return Ok(serde_json::to_value(rep).unwrap());
            }
            Err((400, "provide {key, value} or {keybind_id, key_name}".into()))
        }
        ("GET", "/api/profiles") => {
            let g = state.resolve_game(q)?;
            let mgr = XnaModManager::new(g.install.clone());
            let st = mgr.load_state().map_err(|e| (500, e))?;
            let profiles = mgr.list_profiles().map_err(|e| (500, e))?;
            Ok(json!({ "game": g.install.game, "active_profile": st.active_profile, "profiles": profiles }))
        }
        ("POST", "/api/profiles/save") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v.get("name").and_then(Value::as_str).ok_or((400, "missing 'name'".into()))?;
            let mgr = XnaModManager::new(g.install.clone());
            let rep = mgr.save_profile(name).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/profiles/switch") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v.get("name").and_then(Value::as_str).ok_or((400, "missing 'name'".into()))?;
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = XnaModManager::new(g.install.clone()).with_game_running_check(!force);
            let rep = mgr.switch_profile(name).map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/profiles/delete") => {
            let g = state.resolve_game(q)?;
            let v: Value =
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
            let name = v.get("name").and_then(Value::as_str).ok_or((400, "missing 'name'".into()))?;
            let mgr = XnaModManager::new(g.install.clone());
            mgr.delete_profile(name).map_err(|e| (400, e))?;
            Ok(json!({ "deleted": name }))
        }
        ("POST", "/api/reapply") => {
            let g = state.resolve_game(q)?;
            let v: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?
            };
            let force = v.get("force").and_then(Value::as_bool).unwrap_or(false);
            let mgr = XnaModManager::new(g.install.clone()).with_game_running_check(!force);
            let rep = mgr.reapply_all().map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        ("POST", "/api/backup-saves") => {
            let g = state.resolve_game(q)?;
            let v: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?
            };
            let max_keep = v.get("max_keep").and_then(Value::as_u64).unwrap_or(10) as usize;
            let save_dir = discover_save_dir(g.install.game).ok_or_else(|| {
                (
                    404,
                    format!("Could not auto-detect save directory for {}", g.install.game.display_name()),
                )
            })?;
            let rep = backup_saves(&save_dir, &g.install.save_backups_dir, max_keep)
                .map_err(|e| (400, e))?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        _ => Err((404, format!("Route not found: {method} {path}"))),
    }
}

pub fn collect_xnb_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p: PathBuf = entry.path();
        if p.is_dir() {
            collect_xnb_files(root, &p, out);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xnb"))
        {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn write_html(stream: &mut TcpStream, status: u16, html: &str) -> std::io::Result<()> {
    let reason = if status == 200 { "OK" } else { "Error" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        html.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(html.as_bytes())
}

fn write_json(
    stream: &mut TcpStream,
    status: u16,
    allowed_origin: Option<&str>,
    val: &Value,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let payload = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into());
    let cors = allowed_origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(payload.as_bytes())
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
