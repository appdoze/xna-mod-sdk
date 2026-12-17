#![forbid(unsafe_code)]

//! # `xna-mod-sdk`
//!
//! Zero-unsafe, 100% pure-Rust unified Modding SDK, ECMA-335 .NET/CIL inspector & safe patcher,
//! XNB v5 (Uncompressed / LZX-64KB / LZ4) asset engine, portable `.xmod.json` mod manager,
//! and CSRF-protected local REST API + embedded Web UI for **Terraria** and **Stardew Valley**.

pub mod crypto;
pub mod dotnet;
pub mod saves;
mod edits;
pub mod server;
pub mod steam;
pub mod xmod;
pub mod xnb;

pub use crypto::{decode_base64, decode_hex, encode_base64, encode_hex, sha1};
pub use dotnet::{
    apply_il_sites_in_memory, diff_assemblies, revert_il_sites_in_memory, AssemblySummary, CilInsn,
    CompiledIlSite, DotNetAssembly, DotNetFieldInfo, DotNetMethodInfo, DotNetTypeInfo, IlPatchOp,
};
pub use saves::{
    aes128_cbc_decrypt, aes128_cbc_encrypt, generate_100pct_save_for_game,
    generate_stardew_100pct_save, generate_terraria_100pct_saves, StardewSaveReport,
    TerrariaSaveReport,
};
pub use server::{
    collect_xnb_files, handle_single_connection, is_allowed_origin, serve_http, LoadedGame,
    ServerState,
};
pub use steam::{
    discover_all_games, discover_game, discover_save_dir, ensure_game_closed,
    parse_steam_library_vdf, redact_path_for_diagnostics, GameId, GameInstall, STARDEW_APP_ID,
    TERRARIA_APP_ID,
};
pub use xmod::{
    backup_saves, compare_semver, ConfigOption, ConfigValueKind, ContentFileRecipe, DoctorReport,
    GameUpdateStatus, IlPatchRecipe, InstallPlan, InstallReport, InstalledXmodRecord, KeybindDef, ModDependency,
    ModUserConfig, ProfileSummary, ProfileSwitchReport, QuarantinedMod, ReapplyReport,
    SaveBackupReport, UninstallReport, Utf8Replacement, VerifyXmodReport, XmodPackage,
    XnaManagerState, XnaModManager, XnaModProfile, XnbPatchRecipe, XMOD_SCHEMA_VERSION,
};
pub use xnb::{
    wrap_uncompressed_xnb, XnbAssetBody, XnbCompression, XnbDocument, XnbHeaderInfo, XnbTypeReader,
};
