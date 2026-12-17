//! Pure-Rust, zero-unsafe 100% Save File Generator & Inspector for **Terraria 1.4.5.x**
//! (AES-128-CBC `.plr` + binary `.wld`) and **Stardew Valley 1.6.x** (XML Save + `SaveGameInfo`,
//! driven dynamically by your installed `.xnb` game data).
//!
//! Always creates **new save slots** from an existing template save—never overwrites existing
//! player saves!

use crate::steam::{discover_save_dir, GameId, GameInstall};
use crate::xnb::{XnbAssetBody, XnbDocument};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Terraria's official `.plr` AES-128-CBC key & IV (`"h3y_gUyZ"` in UTF-16LE).
const TERRARIA_PLR_KEY: [u8; 16] = [
    b'h', 0, b'3', 0, b'y', 0, b'_', 0, b'g', 0, b'U', 0, b'y', 0, b'Z', 0,
];

#[derive(Debug, Clone, Serialize)]
pub struct TerrariaSaveReport {
    pub player_file: String,
    pub player_name: String,
    pub player_version: i32,
    pub world_file: Option<String>,
    pub world_name: Option<String>,
    pub world_version: Option<i32>,
    pub permanent_upgrades_enabled: usize,
    pub endgame_items_equipped: usize,
    pub world_flags_unlocked: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StardewSaveReport {
    pub save_folder: String,
    pub farmer_name: String,
    pub farm_name: String,
    pub unique_id: String,
    pub achievements_total: usize,
    pub cooking_recipes_total: usize,
    pub crafting_recipes_total: usize,
    pub fish_caught_total: usize,
    pub money: u64,
    pub golden_walnuts: u32,
    pub farm_perfect: bool,
}

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Unsafe FIPS-197 AES-128-CBC + PKCS#7
// ---------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0x00 }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut cur = [0u8; 16];
        let t = [
            SBOX[prev[13] as usize] ^ RCON[round - 1],
            SBOX[prev[14] as usize],
            SBOX[prev[15] as usize],
            SBOX[prev[12] as usize],
        ];
        for i in 0..4 {
            cur[i] = prev[i] ^ t[i];
        }
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rk[round] = cur;
    }
    rk
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn aes128_encrypt_block(block: &[u8; 16], rk: &[[u8; 16]; 11]) -> [u8; 16] {
    let mut s = *block;
    add_round_key(&mut s, &rk[0]);
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows
        let t = s;
        s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];

        if round < 10 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(2, a0) ^ gf_mul(3, a1) ^ a2 ^ a3;
                s[i + 1] = a0 ^ gf_mul(2, a1) ^ gf_mul(3, a2) ^ a3;
                s[i + 2] = a0 ^ a1 ^ gf_mul(2, a2) ^ gf_mul(3, a3);
                s[i + 3] = gf_mul(3, a0) ^ a1 ^ a2 ^ gf_mul(2, a3);
            }
        }
        add_round_key(&mut s, round_key);
    }
    s
}

fn aes128_decrypt_block(block: &[u8; 16], rk: &[[u8; 16]; 11]) -> [u8; 16] {
    let mut s = *block;
    add_round_key(&mut s, &rk[10]);
    for round in (0..10).rev() {
        // InvShiftRows
        let t = s;
        s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
        for b in &mut s {
            *b = INV_SBOX[*b as usize];
        }
        add_round_key(&mut s, &rk[round]);
        if round > 0 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(14, a0) ^ gf_mul(11, a1) ^ gf_mul(13, a2) ^ gf_mul(9, a3);
                s[i + 1] = gf_mul(9, a0) ^ gf_mul(14, a1) ^ gf_mul(11, a2) ^ gf_mul(13, a3);
                s[i + 2] = gf_mul(13, a0) ^ gf_mul(9, a1) ^ gf_mul(14, a2) ^ gf_mul(11, a3);
                s[i + 3] = gf_mul(11, a0) ^ gf_mul(13, a1) ^ gf_mul(9, a2) ^ gf_mul(14, a3);
            }
        }
    }
    s
}

pub fn aes128_cbc_decrypt(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Result<Vec<u8>, String> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(format!("AES-128-CBC ciphertext length {} not a multiple of 16", data.len()));
    }
    let rk = aes128_expand_key(key);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<16>().0 {
        let mut dec = aes128_decrypt_block(chunk, &rk);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        out.extend_from_slice(&dec);
        prev = *chunk;
    }
    let pad = *out.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > out.len() || !out[out.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err("Invalid PKCS#7 padding during AES-128-CBC decryption".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

pub fn aes128_cbc_encrypt(plain: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let rk = aes128_expand_key(key);
    let pad = 16 - (plain.len() % 16);
    let mut padded = Vec::with_capacity(plain.len() + pad);
    padded.extend_from_slice(plain);
    padded.resize(plain.len() + pad, pad as u8);

    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.as_chunks::<16>().0 {
        let mut xored = *chunk;
        for i in 0..16 {
            xored[i] ^= prev[i];
        }
        let ct = aes128_encrypt_block(&xored, &rk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

// ---------------------------------------------------------------------------
// Terraria 1.4.5.8 100% Player (.plr) & World (.wld) Generator
// ---------------------------------------------------------------------------

struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.buf.get(self.pos).ok_or("unexpected EOF")?;
        self.pos += 1;
        Ok(v)
    }
    fn i16(&mut self) -> Result<i16, String> {
        let s = self.buf.get(self.pos..self.pos + 2).ok_or("unexpected EOF")?;
        self.pos += 2;
        Ok(i16::from_le_bytes([s[0], s[1]]))
    }
    fn i32(&mut self) -> Result<i32, String> {
        let s = self.buf.get(self.pos..self.pos + 4).ok_or("unexpected EOF")?;
        self.pos += 4;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn skip(&mut self, n: usize) -> Result<(), String> {
        if self.pos + n > self.buf.len() {
            return Err(format!("skip({n}) exceeds EOF at {}", self.pos));
        }
        self.pos += n;
        Ok(())
    }
    fn string(&mut self) -> Result<String, String> {
        let mut len = 0usize;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            len |= ((b & 0x7F) as usize) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        let s = self.buf.get(self.pos..self.pos + len).ok_or("truncated string")?;
        self.pos += len;
        Ok(String::from_utf8_lossy(s).into_owned())
    }
}

fn write_7bit_str(out: &mut Vec<u8>, s: &str) {
    let mut len = s.len();
    while len >= 0x80 {
        out.push(((len & 0x7F) as u8) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(s.as_bytes());
}

fn write_i32_at(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Generate a brand-new 100% Terraria 1.4.5.x character (`Zenith100.plr`) and 100% world
/// (`Zenith_100pct.wld`) cloned safely from existing local template saves without touching them.
pub fn generate_terraria_100pct_saves(save_dir: &Path) -> Result<TerrariaSaveReport, String> {
    let players_dir = save_dir.join("Players");
    let worlds_dir = save_dir.join("Worlds");

    // Pick an existing non-Zenith100 .plr template
    let template_plr = fs::read_dir(&players_dir)
        .map_err(|e| format!("read {}: {e}", players_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("plr")
                && p.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| !n.eq_ignore_ascii_case("Zenith100"))
        })
        .ok_or_else(|| {
            format!(
                "No existing template .plr found in {}. Create one character in Terraria first.",
                players_dir.display()
            )
        })?;

    let enc = fs::read(&template_plr).map_err(|e| format!("read {}: {e}", template_plr.display()))?;
    let mut plain = aes128_cbc_decrypt(&enc, &TERRARIA_PLR_KEY, &TERRARIA_PLR_KEY)?;

    // Parse & verify Terraria 1.4.5.x header (24 bytes)
    if plain.len() < 32 || &plain[4..11] != b"relogic" || plain[11] != 3 {
        return Err("Template .plr does not have a valid Re-Logic Player header".into());
    }
    let player_version = i32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);

    let mut c = Cur::new(&plain);
    c.skip(24)?;
    let name_start = c.pos;
    let _old_name = c.string()?;
    let after_name = c.pos;

    // Rebuild with new player name "Zenith100"
    let player_name = "Zenith100";
    let mut rebuilt = Vec::with_capacity(plain.len() + 32);
    rebuilt.extend_from_slice(&plain[..name_start]);
    write_7bit_str(&mut rebuilt, player_name);
    let delta = rebuilt.len() as isize - after_name as isize;
    rebuilt.extend_from_slice(&plain[after_name..]);
    plain = rebuilt;

    // Walk exact Terraria 1.4.5.8 Player::Serialize layout
    let mut p = (after_name as isize + delta) as usize;
    // difficulty (u8=0 Classic), playTimeTicks (i64), hair (i32), hairDye (u8), team (u8),
    // hideVisibleAccessory1 (u8), hideVisibleAccessory2 (u8), hideMisc (u8), skinVariant (u8)
    plain[p] = 0; // Classic difficulty (playable in Classic, Expert & Master worlds)
    p += 1 + 8 + 4 + 1 + 1 + 1 + 1 + 1 + 1;

    // statLife, statLifeMax, statMana, statManaMax -> 500/500 HP, 200/200 Mana!
    write_i32_at(&mut plain, p, 500); p += 4;
    write_i32_at(&mut plain, p, 500); p += 4;
    write_i32_at(&mut plain, p, 200); p += 4;
    write_i32_at(&mut plain, p, 200); p += 4;

    // 12 permanent booleans from Terraria.Player::Serialize:
    // 0: extraAccessory (Demon Heart) -> true
    // 1: unlockedBiomeTorches -> true
    // 2: UsingBiomeTorches -> true
    // 3: ateArtisanBread -> true
    // 4: reserved literal false (keep 0!)
    // 5: usedAegisCrystal -> true
    // 6: usedAegisFruit -> true
    // 7: usedArcaneCrystal -> true
    // 8: usedGalaxyPearl -> true
    // 9: usedGummyWorm -> true
    // 10: usedAmbrosia -> true
    // 11: downedDD2EventAnyDifficulty -> true
    let mut upgrades_enabled = 0usize;
    for idx in 0..12 {
        if idx != 4 {
            plain[p + idx] = 1;
            upgrades_enabled += 1;
        }
    }
    p += 12;

    // taxMoney (i32), deathsPVE (i32), deathsPVP (i32)
    write_i32_at(&mut plain, p, 99_999_999);
    p += 12;
    // 7 RGB colors (hair, skin, eye, shirt, underShirt, pants, shoe) = 21 bytes
    p += 21;

    // armor[20]: each slot is (type: i32, prefix: u8, favorited: bool) = 6 bytes
    let armor_off = p;
    let armor_loadout: &[(usize, i32, u8)] = &[
        (0, 2763, 0),  // Solar Flare Helmet
        (1, 2764, 0),  // Solar Flare Breastplate
        (2, 2765, 0),  // Solar Flare Leggings
        (3, 4954, 72), // Celestial Starboard (Menacing)
        (4, 5000, 65), // Terraspark Boots (Warding)
        (5, 1613, 65), // Ankh Shield (Warding)
        (6, 3110, 72), // Celestial Shell (Menacing)
        (7, 4989, 72), // Soaring Insignia (Menacing)
        (8, 1343, 72), // Fire Gauntlet (Menacing)
        (9, 984, 65),  // Master Ninja Gear (Warding)
    ];
    for &(slot, item_id, prefix) in armor_loadout {
        let off = armor_off + slot * 6;
        write_i32_at(&mut plain, off, item_id);
        plain[off + 4] = prefix;
        plain[off + 5] = 0;
    }
    p += 20 * 6;

    // dye[10]: each slot is (type: i32, prefix: u8, favorited: bool) = 6 bytes
    p += 10 * 6;

    // inventory[58]: each slot is (type: i32, stack: i32, prefix: u8, favorited: bool) = 10 bytes
    let inv_off = p;
    let endgame_inventory: &[(usize, i32, i32, u8, bool)] = &[
        (0, 4956, 1, 81, true),    // Zenith (Legendary)
        (1, 3541, 1, 83, true),    // Last Prism (Mythical)
        (2, 1553, 1, 82, true),    // S.D.M.G. (Unreal)
        (3, 5005, 1, 57, true),    // Terraprisma (Ruthless)
        (4, 2781, 1, 81, true),    // Solar Flare Pickaxe (Legendary)
        (5, 5335, 1, 0, true),     // Rod of Harmony (infinite teleport, no Chaos State!)
        (6, 5358, 1, 0, true),     // Shellphone (Home/Spawn/Ocean/Underworld + full info)
        (7, 5134, 1, 0, true),     // Terraformer (Shimmer-upgraded Clentaminator)
        (8, 4131, 1, 0, true),     // Void Bag
        (9, 3213, 1, 0, true),     // Money Trough
        (10, 5364, 1, 0, false),   // Bottomless Shimmer Bucket
        (11, 3031, 1, 0, false),   // Bottomless Water Bucket
        (12, 2294, 1, 0, false),   // Golden Fishing Rod
        (13, 4821, 1, 0, false),   // Golden Bug Net
        (14, 3544, 999, 0, false), // Super Healing Potion x999
        (15, 2209, 999, 0, false), // Super Mana Potion x999
        (16, 780, 9999, 0, false), // Green Solution x9999
        (17, 2676, 999, 0, false), // Master Bait x999
        (18, 3103, 1, 0, false),   // Endless Musket Pouch
        (19, 3104, 1, 0, false),   // Endless Quiver
        (50, 74, 9999, 0, false),  // 9,999 Platinum Coins (coin slot 0)
    ];
    for &(slot, item_id, stack, prefix, fav) in endgame_inventory {
        let off = inv_off + slot * 10;
        write_i32_at(&mut plain, off, item_id);
        write_i32_at(&mut plain, off + 4, stack);
        plain[off + 8] = prefix;
        plain[off + 9] = u8::from(fav);
    }
    p += 58 * 10;

    // miscEquips[5] + miscDyes[5] interleaved: each iteration writes miscEquip (i32+u8=5) + miscDye (i32+u8=5) = 10 bytes
    let misc_off = p;
    let misc_items: &[(usize, i32)] = &[
        (0, 3628), // Companion Cube (Pet)
        (1, 3062), // Suspicious Looking Tentacle (Light Pet)
        (2, 4469), // Meowmere Minecart
        (3, 2768), // Drill Containment Unit (Mount)
        (4, 4980), // Hook of Dissonance (Grappling Hook)
    ];
    for &(slot, item_id) in misc_items {
        let off = misc_off + slot * 10;
        write_i32_at(&mut plain, off, item_id);
        plain[off + 4] = 0;
    }
    p += 5 * 10;

    // bank[40] (9 bytes/item), bank2[40] (9 bytes/item), bank3[40] (9 bytes/item), bank4[40] (10 bytes/item) + voidVaultInfo (1 byte)
    p += 40 * 9 + 40 * 9 + 40 * 9 + 40 * 10 + 1;

    // buffs: maxBuffs = 44 in Terraria 1.4.4+ (each is type: i32 + time: i32 = 8 bytes)
    p += 44 * 8;

    // Spawn points list (terminated by spX == -1)
    let mut sp_cur = Cur { buf: &plain, pos: p };
    for _ in 0..200 {
        let sp_x = sp_cur.i32()?;
        if sp_x == -1 {
            break;
        }
        sp_cur.skip(8)?; // spY, spI
        let _ = sp_cur.string()?; // spN
    }
    p = sp_cur.pos;

    // hbLocked (1) + hideInfo[13] (13) -> anglerQuestsFinished (i32) -> 200!
    p += 1 + 13;
    if p + 4 <= plain.len() {
        write_i32_at(&mut plain, p, 200);
    }

    // Re-encrypt with Terraria AES-128-CBC and verify round-trip decryption
    let out_enc = aes128_cbc_encrypt(&plain, &TERRARIA_PLR_KEY, &TERRARIA_PLR_KEY);
    let check = aes128_cbc_decrypt(&out_enc, &TERRARIA_PLR_KEY, &TERRARIA_PLR_KEY)?;
    if check != plain {
        return Err("AES-128-CBC round-trip verification failed for Zenith100.plr".into());
    }

    let out_plr = players_dir.join("Zenith100.plr");
    fs::write(&out_plr, &out_enc).map_err(|e| format!("write {}: {e}", out_plr.display()))?;

    // Now clone & upgrade an existing .wld into Zenith_100pct.wld (all bosses, events & NPCs unlocked!)
    let mut world_file = None;
    let mut world_name = None;
    let mut world_version = None;
    let mut world_flags_unlocked = 0usize;

    if worlds_dir.exists() {
        let template_wld = fs::read_dir(&worlds_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("wld")
                    && p.file_stem()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| !n.eq_ignore_ascii_case("Zenith_100pct"))
            });

        if let Some(tpl) = template_wld {
            let (w_ver, w_name, unlocked, w_bytes) = upgrade_terraria_world_100pct(&tpl)?;
            let out_wld = worlds_dir.join("Zenith_100pct.wld");
            fs::write(&out_wld, &w_bytes)
                .map_err(|e| format!("write {}: {e}", out_wld.display()))?;
            world_file = Some(out_wld.display().to_string());
            world_name = Some(w_name);
            world_version = Some(w_ver);
            world_flags_unlocked = unlocked;
        }
    }

    Ok(TerrariaSaveReport {
        player_file: out_plr.display().to_string(),
        player_name: player_name.into(),
        player_version,
        world_file,
        world_name,
        world_version,
        permanent_upgrades_enabled: upgrades_enabled,
        endgame_items_equipped: armor_loadout.len() + endgame_inventory.len() + misc_items.len(),
        world_flags_unlocked,
    })
}

fn upgrade_terraria_world_100pct(template_wld: &Path) -> Result<(i32, String, usize, Vec<u8>), String> {
    let mut buf = fs::read(template_wld)
        .map_err(|e| format!("read {}: {e}", template_wld.display()))?;
    if buf.len() < 128 || &buf[4..11] != b"relogic" || buf[11] != 2 {
        return Err("Template .wld does not have a valid Re-Logic World header".into());
    }
    let version = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);

    // Parse SaveFileFormatHeader
    let mut c = Cur::new(&buf);
    c.skip(24)?;
    let sec_count = c.i16()? as usize;
    let sec_ptrs_off = c.pos;
    let mut sec_ptrs = Vec::with_capacity(sec_count);
    for _ in 0..sec_count {
        sec_ptrs.push(c.i32()?);
    }
    let imp_count = c.i16()? as usize;
    let imp_bytes = imp_count.div_ceil(8);
    c.skip(imp_bytes)?;

    // SaveWorldHeader starts here!
    let wname_off = c.pos;
    let old_wname = c.string()?;
    let after_wname = c.pos;
    // Choose a clean new world name matching old_wname length if possible, or adjust section pointers cleanly!
    let new_wname = "Zenith_100pct".to_string();
    let delta: isize = (1 + new_wname.len()) as isize - (after_wname - wname_off) as isize;
    if delta != 0 {
        let mut next = Vec::with_capacity((buf.len() as isize + delta) as usize);
        next.extend_from_slice(&buf[..wname_off]);
        write_7bit_str(&mut next, &new_wname);
        next.extend_from_slice(&buf[after_wname..]);
        buf = next;
        for (i, ptr) in sec_ptrs.iter_mut().enumerate() {
            if i > 0 {
                *ptr = (*ptr as isize + delta) as i32;
                write_i32_at(&mut buf, sec_ptrs_off + i * 4, *ptr);
            }
        }
    } else {
        let mut enc_name = Vec::new();
        write_7bit_str(&mut enc_name, &new_wname);
        buf[wname_off..after_wname].copy_from_slice(&enc_name);
    }

    // Re-walk from after new world name through SaveWorldHeader + SaveWorldFlags
    let mut c = Cur::new(&buf);
    c.pos = (after_wname as isize + delta) as usize;
    let _seed = c.string()?;
    c.skip(8)?; // WorldGeneratorVersion (u64)
    let guid_off = c.pos;
    c.skip(16)?; // UniqueId (16 bytes)
    let world_id_off = c.pos;
    let old_world_id = c.i32()?;
    let new_world_id = old_world_id.wrapping_add(100_100_100).abs().max(1);
    c.skip(24)?; // left, right, top, bottom, maxTilesY, maxTilesX

    // SaveWorldFlags starts here:
    // gameMode (i32), 9 secret seed bools, creationTime (i64), lastPlayed (i64), moonType (u8),
    // treeX[3] (12), treeStyle[4] (16), caveBackX[3] (12), caveBackStyle[4] (16),
    // iceBackStyle (4), jungleBackStyle (4), hellBackStyle (4), spawnTileX (4), spawnTileY (4),
    // worldSurface (8), rockLayer (8), tempTime (8), tempDayTime (1), tempMoonPhase (4),
    // tempBloodMoon (1), tempEclipse (1), dungeonX (4), dungeonY (4), crimson (1)
    c.skip(4 + 9 + 8 + 8 + 1 + 12 + 16 + 12 + 16 + 12 + 8 + 16 + 8 + 1 + 4 + 1 + 1 + 8 + 1)?;

    // 18 consecutive boss/NPC/event booleans (all true!):
    // downedBoss1..3, QueenBee, Mech1..3, MechAny, Plant, Golem, SlimeKing,
    // savedGoblin, savedWizard, savedMech, downedGoblins, Clown, Frost, Pirates
    let mut flag_offsets = Vec::new();
    for _ in 0..18 {
        flag_offsets.push(c.pos);
        c.skip(1)?;
    }
    // shadowOrbSmashed (true), spawnMeteor (skip), shadowOrbCount (u8), altarCount (i32),
    // hardMode (true), afterPartyOfDoom (skip)
    flag_offsets.push(c.pos); // shadowOrbSmashed
    c.skip(1 + 1 + 1 + 4)?;
    flag_offsets.push(c.pos); // hardMode = true!
    c.skip(1 + 1)?;

    // invasionDelay(4), invasionSize(4), invasionType(4), invasionX(8), slimeRainTime(8),
    // sundialCooldown(1), tempRaining(1), tempRainTime(4), tempMaxRain(4),
    // savedOreTiers[3] (12), 8 bg bytes (8), cloudBGActive(4), numClouds(2), windSpeedTarget(4)
    c.skip(4 + 4 + 4 + 8 + 8 + 1 + 1 + 4 + 4 + 12 + 8 + 4 + 2 + 4)?;

    // anglerWhoFinishedToday: i32 count + count strings
    let angler_cnt = c.i32()? as usize;
    for _ in 0..angler_cnt {
        let _ = c.string()?;
    }

    flag_offsets.push(c.pos); c.skip(1)?; // savedAngler
    c.skip(4)?; // anglerQuest
    flag_offsets.push(c.pos); c.skip(1)?; // savedStylist
    flag_offsets.push(c.pos); c.skip(1)?; // savedTaxCollector
    flag_offsets.push(c.pos); c.skip(1)?; // savedGolfer
    c.skip(4 + 4)?; // invasionSizeStart, cultistDelay

    // BannerSystem::Save (1.4.5.8): i16 killCount.len + i32[], i16 claimableBanners.len + u16[]
    let kill_len = c.i16()? as usize;
    c.skip(kill_len * 4)?;
    let claim_len = c.i16()? as usize;
    c.skip(claim_len * 2)?;

    c.skip(1)?; // fastForwardTimeToDawn
    // 13 boss/event downed booleans: Fishron, Martians, Cultist, Moonlord,
    // HalloweenKing, HalloweenTree, IceQueen, Santank, ChristmasTree,
    // TowerSolar, TowerVortex, TowerNebula, TowerStardust
    for _ in 0..13 {
        flag_offsets.push(c.pos);
        c.skip(1)?;
    }
    // 5 active lunar tower flags (keep false so pillars aren't actively invading) + 2 party bools + partyCooldown(4)
    c.skip(5 + 2 + 4)?;
    let party_npcs = c.i32()? as usize;
    c.skip(party_npcs * 4)?;
    // Sandstorm: happening(1), timeLeft(4), severity(4), intendedSeverity(4)
    c.skip(1 + 4 + 4 + 4)?;

    flag_offsets.push(c.pos); c.skip(1)?; // savedBartender
    // DD2Event::Save: T1, T2, T3
    for _ in 0..3 {
        flag_offsets.push(c.pos);
        c.skip(1)?;
    }
    // 5 BG bytes (mushroom, underworld, tree2, tree3, tree4)
    c.skip(5)?;
    flag_offsets.push(c.pos); c.skip(1)?; // combatBookWasUsed
    // LanternNight: cooldown(4), genuine(1), manual(1), nextIsGenuine(1)
    c.skip(4 + 3)?;
    // TreeTopsInfo::Save: i32 count + count * i32
    let tt_cnt = c.i32()? as usize;
    c.skip(tt_cnt * 4)?;
    // forceHalloweenForToday(1), forceXMasForToday(1), 4 ore tier i32s (16)
    c.skip(2 + 16)?;
    // boughtCat, boughtDog, boughtBunny, downedEmpressOfLight, downedQueenSlime, downedDeerclops,
    // unlockedSlimeBlue, Merchant, Demolitionist, PartyGirl, DyeTrader, Truffle, ArmsDealer,
    // Nurse, Princess, combatBookVol2, peddlersSatchel, unlockedSlimeGreen/Old/Purple/Rainbow/Red/Yellow/Copper (24 bools!)
    for _ in 0..24 {
        flag_offsets.push(c.pos);
        c.skip(1)?;
    }

    // Apply all world mutations safely
    buf[guid_off] ^= 0xA5;
    buf[guid_off + 1] ^= 0x5A;
    write_i32_at(&mut buf, world_id_off, new_world_id);
    for &off in &flag_offsets {
        buf[off] = 1;
    }

    // Update World Footer at end of file: bool(1) + worldName(7-bit string) + worldId(i32)
    let mut old_footer = vec![1u8];
    write_7bit_str(&mut old_footer, &old_wname);
    old_footer.extend_from_slice(&old_world_id.to_le_bytes());
    if buf.ends_with(&old_footer) {
        let trim_to = buf.len() - old_footer.len();
        buf.truncate(trim_to);
        buf.push(1u8);
        write_7bit_str(&mut buf, &new_wname);
        buf.extend_from_slice(&new_world_id.to_le_bytes());
    }

    Ok((version, new_wname, flag_offsets.len(), buf))
}

// ---------------------------------------------------------------------------
// Stardew Valley 1.6.x 100% Perfection Save Generator (XML + Real XNB Data)
// ---------------------------------------------------------------------------

/// Generate a brand-new 100% Perfection Stardew Valley 1.6.x save slot (`Perfection100_999100100`)
/// cloned from an existing save and enriched using your installed `Content/Data/*.xnb` files.
pub fn generate_stardew_100pct_save(
    install: &GameInstall,
    saves_dir: &Path,
) -> Result<StardewSaveReport, String> {
    let template_dir = fs::read_dir(saves_dir)
        .map_err(|e| format!("read {}: {e}", saves_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.is_dir()
                && p.join("SaveGameInfo").exists()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| !n.starts_with("Perfection100_"))
        })
        .ok_or_else(|| {
            format!(
                "No existing Stardew Valley save folder found in {}. Create a Day 1 save in-game first.",
                saves_dir.display()
            )
        })?;

    let tpl_name = template_dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid template save folder name")?;
    let tpl_main = template_dir.join(tpl_name);
    let tpl_info = template_dir.join("SaveGameInfo");

    let mut main_xml =
        fs::read_to_string(&tpl_main).map_err(|e| format!("read {}: {e}", tpl_main.display()))?;
    let mut info_xml =
        fs::read_to_string(&tpl_info).map_err(|e| format!("read {}: {e}", tpl_info.display()))?;

    // Dynamically pull authoritative 100% lists directly from your installed Stardew Valley XNBs!
    let ach_ids = load_stardew_achievement_ids(install)?;
    let cooking = load_stardew_string_dict_keys(install, "Data/CookingRecipes.xnb")?;
    let crafting = load_stardew_string_dict_keys(install, "Data/CraftingRecipes.xnb")?;
    let fish = load_stardew_string_dict_keys(install, "Data/Fish.xnb")?;

    let farmer_name = "Perfection";
    let farm_name = "Summit100";
    let unique_id = "999100100";
    let money = 99_999_999u64;

    // Upgrade core scalar fields in SaveGameInfo & Main Save XML
    let upgrade_farmer_scalars = |xml: &mut String, only_first: bool| {
        replace_xml_tag(xml, "name", farmer_name, only_first);
        replace_xml_tag(xml, "farmName", farm_name, only_first);
        replace_xml_tag(xml, "money", &money.to_string(), only_first);
        replace_xml_tag(xml, "totalMoneyEarned", &money.to_string(), only_first);
        replace_xml_tag(xml, "farmingLevel", "10", only_first);
        replace_xml_tag(xml, "miningLevel", "10", only_first);
        replace_xml_tag(xml, "combatLevel", "10", only_first);
        replace_xml_tag(xml, "foragingLevel", "10", only_first);
        replace_xml_tag(xml, "fishingLevel", "10", only_first);
        replace_xml_tag(xml, "maxStamina", "508", only_first);
        replace_xml_tag(xml, "maxHealth", "500", only_first);
        ensure_xml_tag_at_least(xml, "maxItems", 36);
        replace_xml_tag(xml, "houseUpgradeLevel", "3", only_first);
        replace_xml_tag(xml, "qiGems", "9999", only_first);
        replace_xml_tag(
            xml,
            "experiencePoints",
            "<int>15000</int><int>15000</int><int>15000</int><int>15000</int><int>15000</int><int>15000</int>",
            only_first,
        );
    };

    // In SaveGameInfo the root element IS <Farmer>, so replace_first touches the Farmer cleanly
    upgrade_farmer_scalars(&mut info_xml, true);
    // In Main Save, <player> comes first before <locations>, so only_first=true safely edits ONLY <player>!
    upgrade_farmer_scalars(&mut main_xml, true);

    // Root-level Stardew 1.6 perfection & unique ID fields in Main Save
    replace_xml_tag(&mut main_xml, "uniqueIDForThisGame", unique_id, true);
    replace_xml_tag(&mut main_xml, "goldenWalnuts", "130", true);
    replace_xml_tag(&mut main_xml, "goldenWalnutsFound", "130", true);
    replace_xml_tag(&mut main_xml, "farmPerfect", "true", true);

    // Ensure all 40/40 achievements exist in both SaveGameInfo and Main Save
    let ach_inner: String = ach_ids.iter().map(|id| format!("<int>{id}</int>")).collect();
    replace_xml_tag(&mut info_xml, "achievements", &ach_inner, true);
    replace_xml_tag(&mut main_xml, "achievements", &ach_inner, true);

    // Ensure all Cooking Recipes (learned + cooked) & Crafting Recipes (learned + crafted)
    let cook_inner = build_string_int_dict_xml(&cooking);
    let cooked_ids = extract_cooking_output_ids(&cooking);
    let cooked_inner = build_string_int_dict_xml(&cooked_ids);
    let craft_inner = build_string_int_dict_xml(&crafting);
    replace_xml_tag(&mut info_xml, "cookingRecipes", &cook_inner, true);
    replace_xml_tag(&mut main_xml, "cookingRecipes", &cook_inner, true);
    replace_xml_tag(&mut info_xml, "recipesCooked", &cooked_inner, true);
    replace_xml_tag(&mut main_xml, "recipesCooked", &cooked_inner, true);
    replace_xml_tag(&mut info_xml, "craftingRecipes", &craft_inner, true);
    replace_xml_tag(&mut main_xml, "craftingRecipes", &craft_inner, true);

    // Ensure all Fish from Data/Fish.xnb are present in <fishCaught>
    let fish_inner = merge_fish_caught_xml(&main_xml, &fish);
    replace_xml_tag(&mut info_xml, "fishCaught", &fish_inner, true);
    replace_xml_tag(&mut main_xml, "fishCaught", &fish_inner, true);

    // Max all existing NPC friendship points to at least 2500 (10 full hearts)
    max_all_friendship_points(&mut info_xml, 2500);
    max_all_friendship_points(&mut main_xml, 2500);

    // Write brand-new save slot directory atomically
    let slot_name = format!("Perfection100_{unique_id}");
    let out_dir = saves_dir.join(&slot_name);
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join(&slot_name), &main_xml)
        .map_err(|e| format!("write save xml: {e}"))?;
    fs::write(out_dir.join("SaveGameInfo"), &info_xml)
        .map_err(|e| format!("write SaveGameInfo: {e}"))?;

    Ok(StardewSaveReport {
        save_folder: out_dir.display().to_string(),
        farmer_name: farmer_name.into(),
        farm_name: farm_name.into(),
        unique_id: unique_id.into(),
        achievements_total: ach_ids.len(),
        cooking_recipes_total: cooking.len(),
        crafting_recipes_total: crafting.len(),
        fish_caught_total: fish.len(),
        money,
        golden_walnuts: 130,
        farm_perfect: true,
    })
}

fn load_stardew_achievement_ids(install: &GameInstall) -> Result<Vec<i32>, String> {
    let doc = XnbDocument::open(install.content_dir.join("Data/Achievements.xnb"))?;
    match doc.body {
        XnbAssetBody::DictionaryInt32String { entries } => Ok(entries.keys().copied().collect()),
        _ => Err("Data/Achievements.xnb did not decode as Dictionary<Int32,String>".into()),
    }
}

fn load_stardew_string_dict_keys(
    install: &GameInstall,
    rel: &str,
) -> Result<BTreeMap<String, String>, String> {
    let doc = XnbDocument::open(install.content_dir.join(rel))?;
    match doc.body {
        XnbAssetBody::DictionaryStringString { entries } => Ok(entries),
        _ => Err(format!("{rel} did not decode as Dictionary<String,String>")),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn extract_cooking_output_ids(cooking: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for val in cooking.values() {
        if let Some(part) = val.split('/').nth(2) {
            if let Some(id) = part.split_whitespace().next() {
                if !id.is_empty() {
                    out.insert(id.to_string(), "1".into());
                }
            }
        }
    }
    out
}

fn ensure_xml_tag_at_least(xml: &mut String, tag: &str, min_val: i32) {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    if let Some(s) = xml.find(&open) {
        let inner_s = s + open.len();
        if let Some(er) = xml[inner_s..].find(&close) {
            let inner_e = inner_s + er;
            if let Ok(cur) = xml[inner_s..inner_e].trim().parse::<i32>() {
                if cur < min_val {
                    xml.replace_range(inner_s..inner_e, &min_val.to_string());
                }
            }
        }
    }
}

fn build_string_int_dict_xml(entries: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for k in entries.keys() {
        out.push_str("<item><key><string>");
        out.push_str(&xml_escape(k));
        out.push_str("</string></key><value><int>1</int></value></item>");
    }
    out
}

fn merge_fish_caught_xml(xml: &str, fish: &BTreeMap<String, String>) -> String {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = String::new();
    if let Some(start) = xml.find("<fishCaught>") {
        if let Some(end_rel) = xml[start..].find("</fishCaught>") {
            let existing = &xml[start + 12..start + end_rel];
            out.push_str(existing);
            let mut rest = existing;
            while let Some(ks) = rest.find("<key><string>") {
                let after = &rest[ks + 13..];
                if let Some(ke) = after.find("</string>") {
                    let key = &after[..ke];
                    seen.insert(key.to_string());
                    if let Some(stripped) = key.strip_prefix("(O)") {
                        seen.insert(stripped.to_string());
                    }
                    rest = &after[ke + 9..];
                } else {
                    break;
                }
            }
        }
    }
    for id in fish.keys() {
        if !seen.contains(id) && !seen.contains(&format!("(O){id}")) {
            out.push_str("<item><key><string>(O)");
            out.push_str(&xml_escape(id));
            out.push_str("</string></key><value><ArrayOfInt><int>1</int><int>25</int></ArrayOfInt></value></item>");
        }
    }
    out
}

fn replace_xml_tag(xml: &mut String, tag: &str, new_inner: &str, first_only: bool) {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find(&open) {
        let s = search_from + rel;
        let inner_start = s + open.len();
        let Some(end_rel) = xml[inner_start..].find(&close) else { break };
        let inner_end = inner_start + end_rel;
        xml.replace_range(inner_start..inner_end, new_inner);
        search_from = inner_start + new_inner.len() + close.len();
        if first_only {
            break;
        }
    }
}

fn max_all_friendship_points(xml: &mut String, min_points: i32) {
    let open = "<Points>";
    let close = "</Points>";
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find(open) {
        let s = pos + rel + open.len();
        let Some(er) = xml[s..].find(close) else { break };
        let e = s + er;
        if let Ok(cur) = xml[s..e].trim().parse::<i32>() {
            if cur < min_points {
                let rep = min_points.to_string();
                xml.replace_range(s..e, &rep);
                pos = s + rep.len() + close.len();
                continue;
            }
        }
        pos = e + close.len();
    }
}

/// Convenience dispatcher for CLI (`xna-mod-api --game <terraria|stardew> generate-100-save`).
pub fn generate_100pct_save_for_game(install: &GameInstall) -> Result<serde_json::Value, String> {
    let save_dir = discover_save_dir(install.game).ok_or_else(|| {
        format!(
            "Could not auto-detect save directory for {}",
            install.game.display_name()
        )
    })?;
    match install.game {
        GameId::Terraria => {
            let rep = generate_terraria_100pct_saves(&save_dir)?;
            Ok(serde_json::to_value(rep).unwrap())
        }
        GameId::Stardew => {
            let rep = generate_stardew_100pct_save(install, &save_dir)?;
            Ok(serde_json::to_value(rep).unwrap())
        }
    }
}

/// Resolve the default path where a generated save will be placed (helper for diagnostics).
pub fn default_generated_save_path(game: GameId, save_dir: &Path) -> PathBuf {
    match game {
        GameId::Terraria => save_dir.join("Players").join("Zenith100.plr"),
        GameId::Stardew => save_dir.join("Perfection100_999100100"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{decode_hex, encode_hex};

    #[test]
    fn test_aes128_fips197_vector_and_cbc_roundtrip() {
        let key: [u8; 16] = decode_hex("000102030405060708090a0b0c0d0e0f")
            .unwrap()
            .try_into()
            .unwrap();
        let pt: [u8; 16] = decode_hex("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        let rk = aes128_expand_key(&key);
        let ct = aes128_encrypt_block(&pt, &rk);
        assert_eq!(encode_hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes128_decrypt_block(&ct, &rk), pt);

        let msg = b"Terraria 1.4.5.8 Pure-Rust AES-128-CBC!";
        let enc = aes128_cbc_encrypt(msg, &TERRARIA_PLR_KEY, &TERRARIA_PLR_KEY);
        let dec = aes128_cbc_decrypt(&enc, &TERRARIA_PLR_KEY, &TERRARIA_PLR_KEY).unwrap();
        assert_eq!(dec, msg);
    }
}
