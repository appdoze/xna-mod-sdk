#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use xna_mod_sdk::{
    backup_saves, collect_xnb_files, diff_assemblies, discover_all_games, discover_game,
    discover_save_dir, generate_100pct_save_for_game, serve_http, DotNetAssembly, GameId,
    GameInstall, XmodPackage, XnaModManager, XnbDocument,
};

#[derive(Parser)]
#[command(
    name = "xna-mod-api",
    version,
    about = "100% Pure-Rust Zero-Unsafe Unified Modding SDK, ECMA-335 CIL Patcher, XNB v5 (LZX/LZ4) Engine, Portable .xmod.json Manager & Web UI for Terraria and Stardew Valley"
)]
struct Cli {
    /// Target game: 'terraria' or 'stardew'
    #[arg(short, long, global = true)]
    game: Option<String>,

    /// Override game installation directory instead of Steam auto-discovery
    #[arg(long, global = true)]
    game_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Auto-detect local Terraria and Stardew Valley Steam installations & Save directories
    Detect,
    /// Start CSRF-protected local REST API + embedded Web Manager UI (default http://127.0.0.1:7890)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(short, long, default_value_t = 7890)]
        port: u16,
    },
    /// Generate a redacted, shareable troubleshooting report (assembly SHA-1, mods, updates, saves)
    Doctor,
    /// Inspect, search, disassemble, or diff .NET assemblies (Terraria.exe / Stardew Valley.dll)
    Asm {
        #[command(subcommand)]
        action: AsmCmd,
    },
    /// List, inspect, or unpack XNA/MonoGame .xnb v5 assets (Uncompressed, LZX-64KB & LZ4)
    Xnb {
        #[command(subcommand)]
        action: XnbCmd,
    },
    /// Dry-run verify a portable .xmod.json package (IL patches, XNB patches & content files)
    VerifyMod { xmod: PathBuf },
    /// Preview a mod against the installed stack and report conflicts without writing files
    Plan { xmod: PathBuf },
    /// Safely install a portable .xmod.json package with backups, layering & rollback
    Install {
        xmod: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Uninstall a previously installed .xmod.json mod cleanly
    Uninstall {
        id_or_name: String,
        #[arg(long)]
        force: bool,
    },
    /// List installed .xmod.json mods and merged XNB assets
    List,
    /// View or update persistent per-mod config values and keybinds (hot-recompiles automatically)
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Save, list, switch, or delete named mod profiles (including built-in 'vanilla')
    Profile {
        #[command(subcommand)]
        action: ProfileCmd,
    },
    /// Recompile & auto-port all installed mods after a Steam update (quarantines incompatible mods)
    Reapply {
        #[arg(long)]
        force: bool,
    },
    /// Create a rotating timestamped backup of Terraria or Stardew Valley save files
    BackupSaves {
        #[arg(long, default_value_t = 10)]
        max_keep: usize,
    },
    /// Generate a brand-new 100% completion save slot for Terraria or Stardew Valley (never overwrites existing saves)
    #[command(name = "generate-100-save")]
    Generate100Save,
    /// Restore clean vanilla game assembly and all modified .xnb/content files
    RestoreVanilla {
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum AsmCmd {
    /// Show PE/.NET metadata summary, runtime version, assembly references & XML doc counts
    Info,
    /// Search types, methods, or fields (including official XML doc summaries when available)
    Symbols {
        #[arg(long, default_value = "types")]
        kind: String,
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
    },
    /// Disassemble a Type::Method CIL body with resolved metadata & user-string tokens
    Disasm {
        type_name: String,
        method_name: String,
        #[arg(long, default_value_t = 0)]
        overload: usize,
    },
    /// Diff two game assembly builds across updates
    Diff {
        old_assembly: PathBuf,
        new_assembly: PathBuf,
    },
}

#[derive(Subcommand)]
enum XnbCmd {
    /// List .xnb files under Content/
    List {
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
    },
    /// Decompress & inspect an .xnb asset (header, type readers, Texture2D info or Dictionary JSON)
    Inspect {
        /// Relative path under Content/ (e.g. Data/Achievements.xnb) or absolute path
        asset: PathBuf,
    },
    /// Unpack an .xnb asset to a JSON or uncompressed .xnb file
    Extract {
        asset: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// Write raw uncompressed .xnb instead of JSON metadata/dictionary dump
        #[arg(long)]
        raw_xnb: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Get { id: String },
    Set {
        id: String,
        key: String,
        value: String,
        #[arg(long)]
        force: bool,
    },
    SetKeybind {
        id: String,
        keybind_id: String,
        key_name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ProfileCmd {
    List,
    Save { name: String },
    Switch {
        name: String,
        #[arg(long)]
        force: bool,
    },
    Delete { name: String },
}

fn resolve_install(game_arg: Option<&str>, dir_arg: Option<&PathBuf>) -> Result<GameInstall, String> {
    let gid = match game_arg {
        Some(s) => GameId::parse(s)?,
        None => {
            let found = discover_all_games();
            if found.len() == 1 {
                return Ok(found.into_iter().next().unwrap());
            }
            return Err(
                "Specify --game terraria or --game stardew (both or neither detected automatically)."
                    .into(),
            );
        }
    };
    if let Some(dir) = dir_arg {
        let inst = GameInstall::from_root(gid, dir.clone());
        if !inst.primary_assembly.exists() {
            return Err(format!(
                "Primary assembly not found at {}",
                inst.primary_assembly.display()
            ));
        }
        return Ok(inst);
    }
    discover_game(gid).ok_or_else(|| {
        format!(
            "Could not auto-detect {} installation. Pass --game-dir <PATH>.",
            gid.display_name()
        )
    })
}

fn parse_cli_val(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Detect => {
            let installs = discover_all_games();
            let list: Vec<Value> = installs
                .iter()
                .map(|i| {
                    json!({
                        "game": i.game,
                        "display_name": i.game.display_name(),
                        "root": i.root,
                        "primary_assembly": i.primary_assembly,
                        "extra_assemblies": i.extra_assemblies,
                        "xml_docs": i.xml_docs,
                        "content_hashes": i.content_hashes,
                        "save_dir": discover_save_dir(i.game),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&list).unwrap());
            Ok(())
        }
        Cmd::Serve { host, port } => {
            let installs = if cli.game.is_some() || cli.game_dir.is_some() {
                vec![resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?]
            } else {
                let all = discover_all_games();
                if all.is_empty() {
                    return Err("No Terraria or Stardew Valley installs detected. Pass --game and --game-dir.".into());
                }
                all
            };
            serve_http(&format!("{host}:{port}"), installs)
        }
        Cmd::Doctor => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let save_dir = discover_save_dir(inst.game);
            let mgr = XnaModManager::new(inst);
            println!(
                "{}",
                serde_json::to_string_pretty(&mgr.doctor(save_dir.as_deref())?).unwrap()
            );
            Ok(())
        }
        Cmd::Asm { action } => match action {
            AsmCmd::Diff {
                old_assembly,
                new_assembly,
            } => {
                let old_a = DotNetAssembly::open(&old_assembly)?;
                let new_a = DotNetAssembly::open(&new_assembly)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&diff_assemblies(&old_a, &new_a)).unwrap()
                );
                Ok(())
            }
            other => {
                let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
                let mut asm = DotNetAssembly::open(inst.preferred_clean_assembly())?;
                if let Some(ref xml) = inst.xml_docs {
                    let _ = asm.load_xml_docs(xml);
                }
                match other {
                    AsmCmd::Info => {
                        println!("{}", serde_json::to_string_pretty(&asm.summary()).unwrap());
                        Ok(())
                    }
                    AsmCmd::Symbols {
                        kind,
                        filter,
                        limit,
                    } => {
                        let f_low = filter.map(|s| s.to_ascii_lowercase());
                        let m = |hay: &str| {
                            f_low
                                .as_ref()
                                .map(|pat| hay.to_ascii_lowercase().contains(pat))
                                .unwrap_or(true)
                        };
                        let mut items = Vec::new();
                        match kind.as_str() {
                            "types" => {
                                for t in &asm.types {
                                    if m(&t.full_name) {
                                        items.push(serde_json::to_value(t).unwrap());
                                    }
                                }
                            }
                            "methods" => {
                                for mt in &asm.methods {
                                    if m(&mt.full_name) {
                                        items.push(serde_json::to_value(mt).unwrap());
                                    }
                                }
                            }
                            "fields" => {
                                for fl in &asm.fields {
                                    let full = format!("{}::{}", fl.owner_type, fl.name);
                                    if m(&full) {
                                        items.push(serde_json::to_value(fl).unwrap());
                                    }
                                }
                            }
                            k => return Err(format!("Unknown symbol kind '{k}'")),
                        }
                        let total = items.len();
                        items.truncate(limit);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "game": inst.game,
                                "kind": kind,
                                "total_matched": total,
                                "items": items,
                            }))
                            .unwrap()
                        );
                        Ok(())
                    }
                    AsmCmd::Disasm {
                        type_name,
                        method_name,
                        overload,
                    } => {
                        let insns = asm.disassemble_method(&type_name, &method_name, overload)?;
                        println!("{}", serde_json::to_string_pretty(&insns).unwrap());
                        Ok(())
                    }
                    AsmCmd::Diff { .. } => unreachable!(),
                }
            }
        },
        Cmd::Xnb { action } => match action {
            XnbCmd::List { filter, limit } => {
                let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
                let mut files = Vec::new();
                collect_xnb_files(&inst.content_dir, &inst.content_dir, &mut files);
                files.sort();
                let f_low = filter.map(|s| s.to_ascii_lowercase());
                let matched: Vec<String> = files
                    .into_iter()
                    .filter(|f| {
                        f_low
                            .as_ref()
                            .map(|pat| f.to_ascii_lowercase().contains(pat))
                            .unwrap_or(true)
                    })
                    .collect();
                let total = matched.len();
                let items: Vec<String> = matched.into_iter().take(limit).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "game": inst.game,
                        "total_matched": total,
                        "files": items,
                    }))
                    .unwrap()
                );
                Ok(())
            }
            XnbCmd::Inspect { asset } => {
                let path = if asset.is_absolute() && asset.exists() {
                    asset
                } else {
                    let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
                    inst.content_dir.join(asset)
                };
                let doc = XnbDocument::open(&path)?;
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
                Ok(())
            }
            XnbCmd::Extract {
                asset,
                out,
                raw_xnb,
            } => {
                let path = if asset.is_absolute() && asset.exists() {
                    asset
                } else {
                    let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
                    inst.content_dir.join(asset)
                };
                let doc = XnbDocument::open(&path)?;
                if raw_xnb {
                    let bytes = doc.encode_uncompressed()?;
                    fs::write(&out, &bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "out": out, "bytes_written": bytes.len() }))
                            .unwrap()
                    );
                } else {
                    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
                    fs::write(&out, &text).map_err(|e| format!("write {}: {e}", out.display()))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "out": out, "bytes_written": text.len() }))
                            .unwrap()
                    );
                }
                Ok(())
            }
        },
        Cmd::Plan { xmod } => {
            let pkg = XmodPackage::load(xmod)?;
            let game = cli.game.as_deref().unwrap_or(pkg.game.as_str());
            let inst = resolve_install(Some(game), cli.game_dir.as_ref())?;
            let plan = XnaModManager::new(inst).plan_install(&pkg)?;
            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
            Ok(())
        }
        Cmd::VerifyMod { xmod } => {
            let pkg = XmodPackage::load(&xmod)?;
            let game = cli.game.as_deref().unwrap_or(pkg.game.as_str());
            let inst = resolve_install(Some(game), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst);
            let rep = mgr.verify_package(&pkg)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Install { xmod, force } => {
            let pkg = XmodPackage::load(&xmod)?;
            let game = cli.game.as_deref().unwrap_or(pkg.game.as_str());
            let inst = resolve_install(Some(game), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst).with_game_running_check(!force);
            println!(
                "{}",
                serde_json::to_string_pretty(&mgr.install(&pkg)?).unwrap()
            );
            Ok(())
        }
        Cmd::Uninstall { id_or_name, force } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst).with_game_running_check(!force);
            println!(
                "{}",
                serde_json::to_string_pretty(&mgr.uninstall(&id_or_name)?).unwrap()
            );
            Ok(())
        }
        Cmd::List => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst);
            let st = mgr.load_state()?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
            Ok(())
        }
        Cmd::Config { action } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            match action {
                ConfigCmd::Get { id } => {
                    let mgr = XnaModManager::new(inst);
                    let st = mgr.load_state()?;
                    let rec = st
                        .installed
                        .get(&id)
                        .ok_or_else(|| format!("Installed mod '{id}' not found"))?;
                    let overrides = mgr.load_user_config(&id)?;
                    let effective = rec.package.effective_config(Some(&overrides))?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "id": id,
                            "schema_config": rec.package.config,
                            "schema_keybinds": rec.package.keybinds,
                            "overrides": overrides,
                            "effective": effective,
                        }))
                        .unwrap()
                    );
                    Ok(())
                }
                ConfigCmd::Set {
                    id,
                    key,
                    value,
                    force,
                } => {
                    let mgr = XnaModManager::new(inst).with_game_running_check(!force);
                    let rep = mgr.set_mod_config_value(&id, &key, parse_cli_val(&value))?;
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    Ok(())
                }
                ConfigCmd::SetKeybind {
                    id,
                    keybind_id,
                    key_name,
                    force,
                } => {
                    let mgr = XnaModManager::new(inst).with_game_running_check(!force);
                    let rep = mgr.set_mod_keybind(&id, &keybind_id, &key_name)?;
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    Ok(())
                }
            }
        }
        Cmd::Profile { action } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            match action {
                ProfileCmd::List => {
                    let mgr = XnaModManager::new(inst);
                    let st = mgr.load_state()?;
                    let profiles = mgr.list_profiles()?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "active_profile": st.active_profile,
                            "profiles": profiles,
                        }))
                        .unwrap()
                    );
                    Ok(())
                }
                ProfileCmd::Save { name } => {
                    let mgr = XnaModManager::new(inst);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&mgr.save_profile(&name)?).unwrap()
                    );
                    Ok(())
                }
                ProfileCmd::Switch { name, force } => {
                    let mgr = XnaModManager::new(inst).with_game_running_check(!force);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&mgr.switch_profile(&name)?).unwrap()
                    );
                    Ok(())
                }
                ProfileCmd::Delete { name } => {
                    let mgr = XnaModManager::new(inst);
                    mgr.delete_profile(&name)?;
                    println!("{}", serde_json::to_string_pretty(&json!({ "deleted": name })).unwrap());
                    Ok(())
                }
            }
        }
        Cmd::Reapply { force } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst).with_game_running_check(!force);
            println!("{}", serde_json::to_string_pretty(&mgr.reapply_all()?).unwrap());
            Ok(())
        }
        Cmd::BackupSaves { max_keep } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let save_dir = discover_save_dir(inst.game).ok_or_else(|| {
                format!(
                    "Could not auto-detect save directory for {}",
                    inst.game.display_name()
                )
            })?;
            let rep = backup_saves(&save_dir, &inst.save_backups_dir, max_keep)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Generate100Save => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let rep = generate_100pct_save_for_game(&inst)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::RestoreVanilla { force } => {
            let inst = resolve_install(cli.game.as_deref(), cli.game_dir.as_ref())?;
            let mgr = XnaModManager::new(inst).with_game_running_check(!force);
            mgr.restore_vanilla()?;
            println!("{}", serde_json::to_string_pretty(&json!({ "restored": true })).unwrap());
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}
