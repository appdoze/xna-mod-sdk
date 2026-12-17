# `xna-mod-sdk` & `xna-mod-api`

100% pure-Rust, zero-unsafe (`#![forbid(unsafe_code)]`) unified **Modding SDK, ECMA-335 .NET/CIL Inspector & Safe Patcher, XNB v5 (LZX-64KB / LZ4 / Uncompressed) Asset Engine, Portable `.xmod.json` Mod Manager, and CSRF-Protected Local REST API + Web UI** for **Terraria** and **Stardew Valley**.

Combines the strongest design patterns from **SMAPI**, **TerrariaModder**, and **`vholume-mod-sdk`** into a single zero-C#, zero-runtime-injector Rust toolkit:

- **Unified Steam Auto-Discovery**: automatically finds both **Terraria** (`105600`) and **Stardew Valley** (`413150`) via `libraryfolders.vdf`, plus `TerrariaServer.exe`, `StardewValley.GameData.dll`, `Stardew Valley.xml`, `ContentHashes.json`, and each game's Save folder.
- **Pure-Rust ECMA-335 .NET/CIL Engine**: parses PE32/PE32+ metadata tables (`TypeDef`, `MethodDef`, `Field`, `AssemblyRef`, `MemberRef`, `#Strings`, `#US`), attaches official `Stardew Valley.xml` `<summary>` docs, disassembles CIL methods with resolved tokens, diffs builds across updates, and compiles verified equal-size IL patches (`const_i32`, `const_f32`, `const_f64`, `const_bool`, `return_i32`, `return_bool`, `return_void`, `replace_il_hex`) with overlap conflict checks and post-patch CIL verification.
- **Pure-Rust XNB v5 Engine (LZX + LZ4 + Uncompressed)**: decompresses real XNA/MonoGame LZX-64KB and LZ4 `.xnb` files, decodes `Texture2D`, `Dictionary<String, String>`, and `Dictionary<Int32, String>`, and encodes valid uncompressed XNB v5 archives natively loaded by both XNA 4.0 and MonoGame.
- **Layered Content-Patcher-Style `.xnb` Merging**: multiple `.xmod.json` mods can patch the same `Content/**/*.xnb` asset in `(load_order, id)` order from clean vanilla backups without clobbering each other, restoring exact vanilla bytes when uninstalled.
- **Portable `.xmod.json` Ecosystem**: SemVer `dependencies`, `incompatibilities`, `update_keys`, built-in `i18n` localization (`{{i18n.<key>}}`), typed `config` options (`bind_const_site` + `{{config.<key>}}`), rebindable `keybinds` (`{{keybind.<id>}}`), named profiles (`vanilla` + custom), rotating save backups, exclusive `write.lock`, running-game safety guard, transactional rollback, game-update auto-porting (`reapply` with quarantine), and redacted `doctor` diagnostics.
- **CSRF-Protected REST API + Embedded Web Dashboard**: `xna-mod-api serve` launches a loopback-only REST API with `Origin`-header CSRF rejection and serves a built-in Web Manager UI at `http://127.0.0.1:7890/`.

## Preview an install in 0.2.0

Run these commands from the project folder in PowerShell.

```powershell
.\target\release\xna-mod-api.exe plan examples/terraria_quick_respawn.xmod.json
.\target\release\xna-mod-api.exe plan examples/stardew_custom_achievements.xmod.json
```

Use **Plan Install** in the dashboard, call `XnaModManager::plan_install(&pkg)`, or POST the package JSON to `/api/mods/plan?game=terraria` or `/api/mods/plan?game=stardew`. The HTTP response wraps the plan in `data`. The CLI reads the game from the package by default. An explicit `--game` must agree with the package.

Check `can_install` in the JSON even when the command succeeds. A blocked plan gives the first `blocking_error`. A successful plan gives the IL site count, content paths and predicted merged XNB assets for the stack. The planner runs installation preparation in memory, including config overrides, required versions, incompatibilities, IL overlaps and XNB layering. It takes no write lock and creates no backups. Game activity, file permissions and changes after preview can still block installation. Use `verify-mod` to check an individual package against clean assets.

Standalone `content_files` can only create new files. Use `xnb_patches` for existing XNB assets. Installation, removal and vanilla restoration keep prior file contents in memory until the manager saves its state. An operation error triggers rollback. This does not cover a power loss or make an entire profile switch one transaction.

Profiles capture default settings and custom overrides. Reapplying mods and switching profiles installs required dependencies first. XNB layers still use `(load_order, id)` order.

## Quick Start

```bash
cargo build --release
```

```bash
# Auto-detect Terraria & Stardew Valley installs + Save folders
xna-mod-api detect

# Inspect .NET assemblies & XML docs
xna-mod-api --game terraria asm info
xna-mod-api --game stardew asm info
xna-mod-api --game terraria asm disasm Terraria.Player GetAmountOfExtraAccessorySlotsToShow
xna-mod-api --game stardew asm disasm StardewValley.Farmer get_MaxStamina

# Inspect / decompress real LZX .xnb files
xna-mod-api --game terraria xnb inspect Images/Acc_Back_1.xnb
xna-mod-api --game stardew xnb inspect Data/Achievements.xnb

# Dry-run verify example .xmod.json packages
xna-mod-api verify-mod examples/terraria_extra_accessory_slots.xmod.json
xna-mod-api verify-mod examples/stardew_custom_achievements.xmod.json

# Install, configure, manage profiles, back up saves, diagnose, or restore vanilla
xna-mod-api install examples/terraria_extra_accessory_slots.xmod.json
xna-mod-api --game terraria config set ter.extra-accessory-slots extra_slots 1
xna-mod-api --game terraria profile save custom
xna-mod-api --game terraria profile switch vanilla
xna-mod-api --game stardew backup-saves --max-keep 10
xna-mod-api --game stardew doctor
xna-mod-api --game terraria restore-vanilla

# Launch unified Web Manager UI + CSRF-protected REST API
xna-mod-api serve --port 7890
```

## Development & Testing

```bash
cargo clippy --all-targets -- -D warnings
cargo test --release
```

## License

MIT
