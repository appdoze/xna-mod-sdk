use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use xna_mod_sdk::{
    backup_saves, compare_semver, diff_assemblies, discover_all_games, discover_game,
    handle_single_connection, is_allowed_origin, parse_steam_library_vdf, ConfigOption,
    ConfigValueKind, ContentFileRecipe, DotNetAssembly, GameId, GameInstall, IlPatchOp,
    IlPatchRecipe, KeybindDef, ModDependency, ServerState, XmodPackage, XnaModManager,
    XnbAssetBody, XnbDocument, XnbPatchRecipe,
};

// ---------------------------------------------------------------------------
// CI-Safe Pure-Rust Unit & Integration Tests (run anywhere without game files)
// ---------------------------------------------------------------------------

#[test]
fn test_ci_semver_vdf_and_dependency_graph() {
    assert_eq!(compare_semver("1.10.0", "1.2.0"), Ordering::Greater);
    assert_eq!(compare_semver("v1.0.0", "1.0.0"), Ordering::Equal);
    assert_eq!(compare_semver("1.0.0-alpha.1", "1.0.0"), Ordering::Less);

    let vdf = "\"libraryfolders\"\n{\n  \"0\" { \"path\" \"C:\\\\SteamLibrary\\\\Steam\" }\n}\n";
    assert_eq!(
        parse_steam_library_vdf(vdf),
        vec![PathBuf::from(r"C:\SteamLibrary\Steam")]
    );

    let root = env::temp_dir().join("xna_mod_sdk_ci_deps_test");
    let _ = fs::remove_dir_all(&root);
    let inst = GameInstall::from_root(GameId::Stardew, root.clone());
    fs::create_dir_all(&inst.content_dir).unwrap();
    let mgr = XnaModManager::new(inst).with_game_running_check(false);

    let core = XmodPackage {
        id: "sdv.core".into(),
        name: "Core".into(),
        version: "1.2.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        content_files: vec![ContentFileRecipe {
            relative_path: "Mods/core.txt".into(),
            text_data: Some("ok".into()),
            base64_data: None,
        }],
        ..XmodPackage::default()
    };

    let addon = XmodPackage {
        id: "sdv.addon".into(),
        load_order: -10,
        name: "Addon".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        dependencies: vec![ModDependency {
            id: "sdv.core".into(),
            min_version: Some("1.1.0".into()),
            optional: false,
        }],
        incompatibilities: vec!["sdv.rival".into()],
        content_files: vec![ContentFileRecipe {
            relative_path: "Mods/addon.txt".into(),
            text_data: Some("ok".into()),
            base64_data: None,
        }],
        ..XmodPackage::default()
    };

    let rival = XmodPackage {
        id: "sdv.rival".into(),
        name: "Rival".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        content_files: vec![ContentFileRecipe {
            relative_path: "Mods/rival.txt".into(),
            text_data: Some("ok".into()),
            base64_data: None,
        }],
        ..XmodPackage::default()
    };

    let blocked = mgr.plan_install(&addon).unwrap();
    assert!(!blocked.can_install);
    assert!(blocked.blocking_error.unwrap().contains("sdv.core"));
    assert!(mgr.plan_install(&core).unwrap().can_install);
    assert!(!root.join("XnaModSdk").exists());
    assert!(mgr
        .install(&addon)
        .unwrap_err()
        .contains("missing required dependency 'sdv.core'"));
    mgr.install(&core).expect("install core");
    mgr.install(&addon).expect("install addon");
    assert!(!mgr.plan_install(&core).unwrap().can_install);
    assert!(!mgr.plan_install(&rival).unwrap().can_install);
    // The add-on sorts first by load order and ID, but requires the core.
    mgr.save_profile("deps").unwrap();
    assert_eq!(mgr.reapply_all().unwrap().reapplied, ["sdv.core", "sdv.addon"]);
    mgr.switch_profile("vanilla").unwrap();
    assert_eq!(mgr.switch_profile("deps").unwrap().installed, ["sdv.core", "sdv.addon"]);
    assert!(mgr.install(&rival).unwrap_err().contains("incompatible"));
    assert!(mgr
        .uninstall("sdv.core")
        .unwrap_err()
        .contains("required by installed mod(s): sdv.addon"));

    mgr.uninstall("sdv.addon").unwrap();
    mgr.uninstall("sdv.core").unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_xnb_dictionary_layering_config_i18n_profiles_and_backups() {
    let root = env::temp_dir().join("xna_mod_sdk_ci_xnb_layering_test");
    let _ = fs::remove_dir_all(&root);
    let inst = GameInstall::from_root(GameId::Stardew, root.clone());
    fs::create_dir_all(inst.content_dir.join("Data")).unwrap();

    // Seed a synthetic uncompressed XNB v5 Dictionary<String, String> asset
    let mut base_entries = BTreeMap::new();
    base_entries.insert("VanillaKey".into(), "VanillaVal".into());
    let vanilla_xnb = XnbDocument::new_string_dictionary('w', true, base_entries)
        .encode_uncompressed()
        .unwrap();
    let xnb_path = inst.content_dir.join("Data/TestDict.xnb");
    fs::write(&xnb_path, &vanilla_xnb).unwrap();

    // Seed fake save folder & verify rotating save backups
    let save_dir = root.join("Saves");
    fs::create_dir_all(&save_dir).unwrap();
    fs::write(save_dir.join("Farm_12345"), b"SAVE_XML").unwrap();
    for _ in 0..3 {
        backup_saves(&save_dir, &inst.save_backups_dir, 2).unwrap();
    }
    let b_rep = backup_saves(&save_dir, &inst.save_backups_dir, 2).unwrap();
    assert_eq!(b_rep.total_backups_kept, 2);

    let mgr = XnaModManager::new(inst.clone()).with_game_running_check(false);

    let mut i18n = BTreeMap::new();
    let mut en = BTreeMap::new();
    en.insert("label".into(), "Hello".into());
    i18n.insert("en".into(), en);

    let mut dict_a = BTreeMap::new();
    dict_a.insert("ModA".into(), "{{i18n.label}} {{config.mult}} {{keybind.open}}".into());
    let mod_a = XmodPackage {
        id: "sdv.mod-a".into(),
        name: "ModA".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        load_order: 10,
        i18n,
        config: vec![ConfigOption {
            key: "mult".into(),
            label: "Multiplier".into(),
            description: "".into(),
            kind: ConfigValueKind::F64,
            default: serde_json::json!(1.5),
            min: Some(0.5),
            max: Some(5.0),
            bind_const_site: None,
        }],
        keybinds: vec![KeybindDef {
            id: "open".into(),
            label: "Open".into(),
            description: "".into(),
            default: "F6".into(),
        }],
        xnb_patches: vec![XnbPatchRecipe {
            asset_path: "Data/TestDict.xnb".into(),
            dict_set: dict_a,
            dict_remove: vec![],
            utf8_replace: vec![],
        }],
        ..XmodPackage::default()
    };

    let mut dict_b = BTreeMap::new();
    dict_b.insert("ModB".into(), "Layer2".into());
    let mod_b = XmodPackage {
        id: "sdv.mod-b".into(),
        name: "ModB".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        load_order: 20,
        xnb_patches: vec![XnbPatchRecipe {
            asset_path: "Data/TestDict.xnb".into(),
            dict_set: dict_b,
            dict_remove: vec![],
            utf8_replace: vec![],
        }],
        ..XmodPackage::default()
    };

    assert!(mgr.plan_install(&mod_a).unwrap().can_install);
    assert!(!inst.vanilla_backup_dir.exists());
    assert!(!inst.state_dir.exists());
    assert_eq!(fs::read(&xnb_path).unwrap(), vanilla_xnb);
    mgr.install(&mod_a).expect("install mod_a");
    let before = fs::read(&xnb_path).unwrap();
    let plan = mgr.plan_install(&mod_b).unwrap();
    assert!(plan.can_install);
    assert_eq!(plan.merged_xnb_assets, ["Data/TestDict.xnb"]);
    assert_eq!(fs::read(&xnb_path).unwrap(), before);
    let r_b = mgr.install(&mod_b).expect("install mod_b layered on same XNB");
    assert_eq!(r_b.merged_xnb_assets, vec!["Data/TestDict.xnb"]);

    // Verify BOTH mods' entries AND vanilla key exist in the merged XNB!
    let doc = XnbDocument::open(&xnb_path).unwrap();
    if let XnbAssetBody::DictionaryStringString { entries } = doc.body {
        assert_eq!(entries.get("VanillaKey").map(String::as_str), Some("VanillaVal"));
        assert_eq!(entries.get("ModA").map(String::as_str), Some("Hello 1.5 F6"));
        assert_eq!(entries.get("ModB").map(String::as_str), Some("Layer2"));
    } else {
        panic!("expected DictionaryStringString");
    }

    mgr.save_profile("defaults").unwrap();
    // Live config & keybind update hot-recompiles the merged XNB immediately!
    mgr.set_mod_config_value("sdv.mod-a", "mult", serde_json::json!(3.0))
        .unwrap();
    mgr.set_mod_keybind("sdv.mod-a", "open", "F8").unwrap();
    let doc2 = XnbDocument::open(&xnb_path).unwrap();
    if let XnbAssetBody::DictionaryStringString { entries } = doc2.body {
        assert_eq!(entries.get("ModA").map(String::as_str), Some("Hello 3.0 F8"));
        assert_eq!(entries.get("ModB").map(String::as_str), Some("Layer2"));
    } else {
        panic!("expected DictionaryStringString");
    }

    // Save profile, switch to clean vanilla (restores exact vanilla XNB bytes!), switch back!
    mgr.save_profile("coop").unwrap();
    mgr.switch_profile("vanilla").unwrap();
    assert_eq!(fs::read(&xnb_path).unwrap(), vanilla_xnb);

    mgr.switch_profile("defaults").unwrap();
    assert!(mgr.load_user_config("sdv.mod-a").unwrap().values.is_empty());
    mgr.switch_profile("coop").unwrap();
    let doc3 = XnbDocument::open(&xnb_path).unwrap();
    if let XnbAssetBody::DictionaryStringString { entries } = doc3.body {
        assert_eq!(entries.get("ModA").map(String::as_str), Some("Hello 3.0 F8"));
    } else {
        panic!("expected DictionaryStringString");
    }

    // Doctor check
    let doctor = mgr.doctor(Some(&save_dir)).unwrap();
    assert_eq!(doctor.installed_count, 2);
    assert_eq!(doctor.save_backups_count, 2);
    assert_eq!(doctor.merged_xnb_assets, vec!["Data/TestDict.xnb"]);

    // Uninstall both restores exact vanilla XNB
    mgr.uninstall("sdv.mod-b").unwrap();
    mgr.uninstall("sdv.mod-a").unwrap();
    assert_eq!(fs::read(&xnb_path).unwrap(), vanilla_xnb);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_csrf_origin_guard() {
    assert!(is_allowed_origin("http://127.0.0.1:7890"));
    assert!(is_allowed_origin("http://localhost:7890"));
    assert!(is_allowed_origin("http://[::1]:7890"));
    assert!(!is_allowed_origin("https://evil.example"));
    assert!(!is_allowed_origin("http://localhost.attacker.test"));
    assert!(!is_allowed_origin("null"));
}

// ---------------------------------------------------------------------------
// Live Terraria & Stardew Valley Integration Tests (isolated temp copies!)
// ---------------------------------------------------------------------------

#[test]
fn test_live_terraria_il_patch_hot_config_and_lzx_xnb() {
    let Some(real_ter) = discover_game(GameId::Terraria) else {
        return;
    };

    // 1. Decompress real LZX-compressed Terraria Texture2D XNB
    let img_xnb = real_ter.content_dir.join("Images/Acc_Back_1.xnb");
    if img_xnb.exists() {
        let doc = XnbDocument::open(&img_xnb).expect("decompress Terraria LZX Texture2D");
        match doc.body {
            XnbAssetBody::Texture2D { width, height, mip0_bytes, .. } => {
                assert!(width > 0 && height > 0);
                assert_eq!(mip0_bytes, (width * height * 4) as usize);
            }
            other => panic!("expected Texture2D, got {other:?}"),
        }
    }

    // 2. Test full Terraria CIL mod lifecycle on an isolated temp copy of Terraria.exe
    let root = env::temp_dir().join("xna_mod_sdk_live_terraria_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let orig_bytes = fs::read(&real_ter.primary_assembly).unwrap();
    fs::write(root.join("Terraria.exe"), &orig_bytes).unwrap();

    let fake_inst = GameInstall::from_root(GameId::Terraria, root.clone());
    let mgr = XnaModManager::new(fake_inst).with_game_running_check(false);
    let pkg = XmodPackage::load("examples/terraria_extra_accessory_slots.xmod.json").unwrap();

    let rep = mgr.install(&pkg).expect("install Terraria CIL mod");
    assert_eq!(rep.il_sites_applied, 1);
    assert!(rep.vanilla_assembly_backed_up);

    // Verify patched Terraria.exe parses cleanly and disassembles to `ldc.i4.2; ret`
    let patched_asm = DotNetAssembly::open(root.join("Terraria.exe")).unwrap();
    let insns = patched_asm
        .disassemble_method("Terraria.Player", "GetAmountOfExtraAccessorySlotsToShow", 0)
        .unwrap();
    assert_eq!(insns[0].opcode, "ldc.i4.2");
    assert_eq!(insns[1].opcode, "ret");

    // Hot-update config extra_slots -> 1 and verify disassembly changes to `ldc.i4.1; ret`!
    let re = mgr
        .set_mod_config_value("ter.extra-accessory-slots", "extra_slots", serde_json::json!(1))
        .unwrap();
    assert_eq!(re.reapplied, vec!["ter.extra-accessory-slots"]);
    let patched_asm2 = DotNetAssembly::open(root.join("Terraria.exe")).unwrap();
    let insns2 = patched_asm2
        .disassemble_method("Terraria.Player", "GetAmountOfExtraAccessorySlotsToShow", 0)
        .unwrap();
    assert_eq!(insns2[0].opcode, "ldc.i4.1");
    assert_eq!(insns2[1].opcode, "ret");

    // Diff vanilla vs patched assembly detects exactly 1 changed method!
    let vanilla_asm = DotNetAssembly::parse(orig_bytes.clone()).unwrap();
    let diff = diff_assemblies(&vanilla_asm, &patched_asm2);
    assert_eq!(diff["changed_methods_count"], 1);

    // Uninstall restores exact original Terraria.exe bytes!
    mgr.uninstall("ter.extra-accessory-slots").unwrap();
    assert_eq!(fs::read(root.join("Terraria.exe")).unwrap(), orig_bytes);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_live_stardew_xml_docs_il_patch_and_real_lzx_xnb_layering() {
    let Some(real_sdv) = discover_game(GameId::Stardew) else {
        return;
    };

    let root = env::temp_dir().join("xna_mod_sdk_live_stardew_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("Content/Data")).unwrap();

    let orig_dll = fs::read(&real_sdv.primary_assembly).unwrap();
    fs::write(root.join("Stardew Valley.dll"), &orig_dll).unwrap();

    let real_ach = real_sdv.content_dir.join("Data/Achievements.xnb");
    let orig_ach = fs::read(&real_ach).unwrap();
    fs::write(root.join("Content/Data/Achievements.xnb"), &orig_ach).unwrap();

    // 1. Verify XML docs attach cleanly to Stardew Valley.dll
    let mut asm = DotNetAssembly::open(root.join("Stardew Valley.dll")).unwrap();
    if let Some(ref xml) = real_sdv.xml_docs {
        let count = asm.load_xml_docs(xml).unwrap();
        assert!(count > 1000, "expected >1000 XML doc summaries, got {count}");
    }

    // 2. Test example Stardew XNB mod + CIL patch mod on isolated temp copy
    let fake_inst = GameInstall::from_root(GameId::Stardew, root.clone());
    let mgr = XnaModManager::new(fake_inst).with_game_running_check(false);

    let ach_pkg = XmodPackage::load("examples/stardew_custom_achievements.xmod.json").unwrap();
    mgr.install(&ach_pkg).expect("install Stardew Achievements XNB mod");

    let patched_doc = XnbDocument::open(root.join("Content/Data/Achievements.xnb")).unwrap();
    if let XnbAssetBody::DictionaryInt32String { entries } = patched_doc.body {
        assert!(entries.contains_key(&0), "vanilla achievements preserved");
        assert!(entries
            .get(&900)
            .unwrap()
            .contains("Rust Modder^Patched Stardew Valley"));
    } else {
        panic!("expected DictionaryInt32String");
    }

    // Also test a real CIL patch on StardewValley.Farmer::get_MaxStamina
    let stamina_pkg = XmodPackage {
        id: "sdv.fixed-stamina".into(),
        name: "FixedStamina".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        game: GameId::Stardew,
        il_patches: vec![IlPatchRecipe {
            site_name: "MaxStaminaReturn".into(),
            type_name: "StardewValley.Farmer".into(),
            method_name: "get_MaxStamina".into(),
            method_overload_index: 0,
            op: IlPatchOp::ReturnI32 { value: 500 },
        }],
        ..XmodPackage::default()
    };
    mgr.install(&stamina_pkg).expect("install Stardew CIL patch");
    let patched_sdv = DotNetAssembly::open(root.join("Stardew Valley.dll")).unwrap();
    let insns = patched_sdv
        .disassemble_method("StardewValley.Farmer", "get_MaxStamina", 0)
        .unwrap();
    assert_eq!(insns[0].opcode, "ldc.i4");
    assert_eq!(insns[0].operand, "500");
    assert_eq!(insns[1].opcode, "ret");

    // Restore vanilla restores BOTH Stardew Valley.dll AND Achievements.xnb byte-for-byte!
    mgr.restore_vanilla().unwrap();
    assert_eq!(fs::read(root.join("Stardew Valley.dll")).unwrap(), orig_dll);
    assert_eq!(
        fs::read(root.join("Content/Data/Achievements.xnb")).unwrap(),
        orig_ach
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_live_http_server_csrf_and_both_games() {
    let installs = discover_all_games();
    if installs.is_empty() {
        return;
    }
    let state = ServerState::from_installs(installs).expect("build server state");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let send_req = |raw: &str| -> String {
        let bytes = raw.as_bytes().to_vec();
        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(&bytes).unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        });
        let (srv, _) = listener.accept().unwrap();
        handle_single_connection(srv, &state).unwrap();
        client.join().unwrap()
    };

    // 1. CSRF rejection
    let evil = send_req("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n");
    assert!(evil.starts_with("HTTP/1.1 403 Forbidden"), "got: {evil}");

    // 2. Localhost health OK
    let ok = send_req("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:7890\r\n\r\n");
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "got: {ok}");
    assert!(ok.contains("\"csrf_guard\": true"));

    // 3. Embedded Web UI HTML
    let ui = send_req("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(ui.starts_with("HTTP/1.1 200 OK"), "got: {ui}");
    assert!(ui.contains("Unified Terraria"));
    assert!(ui.contains("Plan Install"));
    for gid in state.games.keys() {
        let body = serde_json::json!({
            "package": {
                "game": gid, "id":"preview", "name":"Preview", "version":"1.0", "author":"Test",
                "content_files":[{"relative_path":"Mods/preview.txt","text_data":"test"}],
                "dependencies":[{"id":"missing-for-preview"}]
            }
        }).to_string();
        let req = format!("POST /api/mods/plan?game={} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",gid.as_str(),body.len());
        let resp = send_req(&req);
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("\"can_install\": false"), "{resp}");
        assert!(resp.contains("missing-for-preview"));
    }
}

#[test]
fn test_live_full_terraria_mod_suite_coexistence_and_config_hot_reload() {
    let Some(real_ter) = discover_game(GameId::Terraria) else {
        return;
    };
    let root = env::temp_dir().join("xna_mod_sdk_live_ter_suite_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let orig_bytes = fs::read(&real_ter.primary_assembly).unwrap();
    fs::write(root.join("Terraria.exe"), &orig_bytes).unwrap();

    let inst = GameInstall::from_root(GameId::Terraria, root.clone());
    let mgr = XnaModManager::new(inst).with_game_running_check(false);

    let mod_files = [
        "examples/terraria_extra_accessory_slots.xmod.json",
        "examples/terraria_quick_respawn.xmod.json",
        "examples/terraria_qol_bundle.xmod.json",
        "examples/terraria_infinite_consumables.xmod.json",
    ];
    for f in mod_files {
        let pkg = XmodPackage::load(f).unwrap_or_else(|e| panic!("load {f}: {e}"));
        let rep = mgr
            .install(&pkg)
            .unwrap_or_else(|e| panic!("install {f}: {e}"));
        assert!(rep.il_sites_applied >= 1);
    }

    let mut conflict = XmodPackage::load(mod_files[1]).unwrap();
    conflict.id = "ter.conflict".into();
    let blocked = mgr.plan_install(&conflict).unwrap();
    assert!(!blocked.can_install);
    assert!(blocked.blocking_error.unwrap().contains("IL conflict"));

    // Verify all 4 mods coexist cleanly in Terraria.exe
    let asm = DotNetAssembly::open(root.join("Terraria.exe")).unwrap();
    let respawn = asm.disassemble_method("Terraria.Player", "GetRespawnTime", 0).unwrap();
    assert_eq!(respawn[0].opcode, "ldc.i4.s");
    assert_eq!(respawn[0].operand, "60");
    let consume = asm
        .disassemble_method("Terraria.Player", "CanConsumeConsumableItem", 0)
        .unwrap();
    assert_eq!(consume[0].opcode, "ldc.i4.0");
    let wind = asm
        .disassemble_method("Terraria.Player", "CanBePushedByWind", 0)
        .unwrap();
    assert_eq!(wind[0].opcode, "ldc.i4.0");

    // Hot-update respawn timer -> 120 ticks and verify!
    let re = mgr
        .set_mod_config_value("ter.quick-respawn", "respawn_ticks", serde_json::json!(120))
        .unwrap();
    assert_eq!(re.reapplied.len(), 4);
    assert!(re.quarantined.is_empty());
    let asm2 = DotNetAssembly::open(root.join("Terraria.exe")).unwrap();
    let respawn2 = asm2
        .disassemble_method("Terraria.Player", "GetRespawnTime", 0)
        .unwrap();
    assert_eq!(respawn2[0].operand, "120");

    // Restore vanilla returns exact byte-for-byte Terraria.exe
    mgr.restore_vanilla().unwrap();
    assert_eq!(fs::read(root.join("Terraria.exe")).unwrap(), orig_bytes);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_live_full_stardew_mod_suite_and_layered_xnb_merging() {
    let Some(real_sdv) = discover_game(GameId::Stardew) else {
        return;
    };
    let root = env::temp_dir().join("xna_mod_sdk_live_sdv_suite_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("Content/Data")).unwrap();
    fs::create_dir_all(root.join("Content/Strings")).unwrap();

    let orig_dll = fs::read(&real_sdv.primary_assembly).unwrap();
    fs::write(root.join("Stardew Valley.dll"), &orig_dll).unwrap();
    let orig_ach = fs::read(real_sdv.content_dir.join("Data/Achievements.xnb")).unwrap();
    fs::write(root.join("Content/Data/Achievements.xnb"), &orig_ach).unwrap();
    let orig_ui = fs::read(real_sdv.content_dir.join("Strings/UI.xnb")).unwrap();
    fs::write(root.join("Content/Strings/UI.xnb"), &orig_ui).unwrap();

    let inst = GameInstall::from_root(GameId::Stardew, root.clone());
    let mgr = XnaModManager::new(inst).with_game_running_check(false);

    // Install all 4 Stardew mods (including dependency chain + layered Achievements.xnb!)
    let mod_files = [
        "examples/stardew_speed_and_stamina.xmod.json",
        "examples/stardew_wallet_unlocker.xmod.json",
        "examples/stardew_custom_achievements.xmod.json",
        "examples/stardew_layered_ui_addon.xmod.json",
    ];
    for f in mod_files {
        let pkg = XmodPackage::load(f).unwrap_or_else(|e| panic!("load {f}: {e}"));
        mgr.install(&pkg)
            .unwrap_or_else(|e| panic!("install {f}: {e}"));
    }

    // Verify BOTH custom achievements (#900 & #901) + vanilla (#0) exist in merged Achievements.xnb!
    let ach_doc = XnbDocument::open(root.join("Content/Data/Achievements.xnb")).unwrap();
    if let XnbAssetBody::DictionaryInt32String { entries } = ach_doc.body {
        assert!(entries.contains_key(&0));
        assert!(entries.get(&900).unwrap().contains("Rust Modder"));
        assert!(entries.get(&901).unwrap().contains("Layered Patcher"));
    } else {
        panic!("expected DictionaryInt32String");
    }

    // Verify Strings/UI.xnb edit
    let ui_doc = XnbDocument::open(root.join("Content/Strings/UI.xnb")).unwrap();
    if let XnbAssetBody::DictionaryStringString { entries } = ui_doc.body {
        assert!(entries
            .get("AGO_CCB")
            .unwrap()
            .starts_with("[XNA-SDK] Community Center Bundles"));
    } else {
        panic!("expected DictionaryStringString");
    }

    // Verify Stardew CIL patches (speed + stamina + wallet keys)
    let asm = DotNetAssembly::open(root.join("Stardew Valley.dll")).unwrap();
    let tk = asm
        .disassemble_method("StardewValley.Farmer", "get_HasTownKey", 0)
        .unwrap();
    assert_eq!(tk[0].opcode, "ldc.i4.1");
    let stam = asm
        .disassemble_method("StardewValley.Farmer", "get_MaxStamina", 0)
        .unwrap();
    assert_eq!(stam[0].operand, "750");

    // Hot-update stamina -> 1200 and verify!
    let re = mgr
        .set_mod_config_value("sdv.speed-and-stamina", "max_stamina", serde_json::json!(1200))
        .unwrap();
    assert_eq!(re.reapplied.len(), 4);
    assert!(re.quarantined.is_empty());
    let asm2 = DotNetAssembly::open(root.join("Stardew Valley.dll")).unwrap();
    let stam2 = asm2
        .disassemble_method("StardewValley.Farmer", "get_MaxStamina", 0)
        .unwrap();
    assert_eq!(stam2[0].operand, "1200");

    // Restore vanilla returns exact byte-for-byte DLL + XNB files!
    mgr.restore_vanilla().unwrap();
    assert_eq!(fs::read(root.join("Stardew Valley.dll")).unwrap(), orig_dll);
    assert_eq!(
        fs::read(root.join("Content/Data/Achievements.xnb")).unwrap(),
        orig_ach
    );
    assert_eq!(fs::read(root.join("Content/Strings/UI.xnb")).unwrap(), orig_ui);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_protect_standalone_content_and_reject_path_conflicts() {
    let root = env::temp_dir().join(format!("xna-protect-{}", std::process::id()));
    let inst = GameInstall::from_root(GameId::Terraria, root.clone());
    fs::create_dir_all(&inst.content_dir).unwrap();
    let mgr = XnaModManager::new(inst.clone()).with_game_running_check(false);
    let file = |rel: &str| ContentFileRecipe {
        relative_path: rel.into(), text_data: Some("mod".into()), base64_data: None,
    };
    let mut pkg = XmodPackage {
        id: "protect".into(), name: "Protect".into(), version: "1".into(),
        game: GameId::Terraria, content_files: vec![file("a.txt"), file("original.txt")],
        ..XmodPackage::default()
    };
    let original = inst.content_dir.join("original.txt");
    fs::write(&original, b"game").unwrap();
    assert!(!mgr.plan_install(&pkg).unwrap().can_install);
    assert!(mgr.install(&pkg).unwrap_err().contains("existing content"));
    assert_eq!(fs::read(&original).unwrap(), b"game");
    assert!(!inst.content_dir.join("a.txt").exists());
    pkg.content_files[1] = file("A.TXT");
    assert!(!mgr.plan_install(&pkg).unwrap().can_install);
    pkg.content_files[1] = file("../outside.txt");
    assert!(!mgr.plan_install(&pkg).unwrap().can_install);
    pkg.content_files[1] = file("b.txt");
    assert!(mgr.plan_install(&pkg).unwrap().can_install);
    assert!(!inst.content_dir.join("b.txt").exists());
    // A file cannot also serve as the parent of a second output.
    pkg.content_files[1] = file("a.txt/child.txt");
    assert!(!mgr.plan_install(&pkg).unwrap().can_install);
    assert!(mgr.install(&pkg).is_err());
    assert!(!inst.content_dir.join("a.txt").exists());
    assert!(mgr.load_state().unwrap().installed.is_empty());
    fs::remove_dir_all(root).unwrap();
}
