//! Pure-Rust, zero-unsafe XNA / MonoGame XNB v5 asset engine (Uncompressed, LZX-64KB & LZ4).
//!
//! Supports inspecting, decompressing, decoding, patching, and repacking `.xnb` files shared by
//! both Terraria (XNA 4.0) and Stardew Valley (MonoGame).
//!
//! Supported typed asset codecs:
//! - `Dictionary<String, String>` (Stardew Valley `Content/Data/*.xnb`, `Content/Strings/*.xnb`)
//! - `Dictionary<Int32, String>` (Stardew Valley `Content/Data/Achievements.xnb`, `ObjectInformation.xnb`)
//! - `Texture2D` metadata + pixel payload inspection (Terraria `Content/Images/*.xnb` & Stardew sprites)
//! - Generic raw payload inspection & UTF-8/byte patching for all other XNB types (`Effect`, `SpriteFont`, etc.)

use crate::crypto::{encode_hex, sha1};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XnbCompression {
    None,
    Lzx,
    Lz4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XnbTypeReader {
    pub name: String,
    pub version: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct XnbHeaderInfo {
    pub platform: char,
    pub format_version: u8,
    pub hi_def: bool,
    pub compression: XnbCompression,
    pub file_size: u32,
    pub uncompressed_size: usize,
    pub sha1: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XnbAssetBody {
    DictionaryStringString {
        entries: BTreeMap<String, String>,
    },
    DictionaryInt32String {
        entries: BTreeMap<i32, String>,
    },
    Texture2D {
        surface_format: i32,
        width: u32,
        height: u32,
        mip_count: u32,
        mip0_bytes: usize,
    },
    Raw {
        primary_reader: String,
        payload_bytes: usize,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct XnbDocument {
    pub header: XnbHeaderInfo,
    pub type_readers: Vec<XnbTypeReader>,
    pub shared_resource_count: usize,
    pub body: XnbAssetBody,
    /// Full decompressed XNB content stream (starting at the type-reader count).
    #[serde(skip)]
    pub decompressed_payload: Vec<u8>,
}

impl XnbDocument {
    /// Open and decode an `.xnb` file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let bytes = fs::read(path.as_ref())
            .map_err(|e| format!("read xnb {}: {e}", path.as_ref().display()))?;
        Self::parse(&bytes)
    }

    /// Parse and decompress an `.xnb` byte buffer (v5: Uncompressed, LZX, or LZ4).
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 10 || &bytes[0..3] != b"XNB" {
            return Err("Not a valid XNB file (missing 'XNB' magic)".into());
        }
        let platform = bytes[3] as char;
        let format_version = bytes[4];
        if format_version != 5 {
            return Err(format!("Unsupported XNB format version {format_version} (expected 5)"));
        }
        let flags = bytes[5];
        let hi_def = (flags & 0x01) != 0;
        let is_lzx = (flags & 0x80) != 0;
        let is_lz4 = (flags & 0x40) != 0;
        let file_size = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);

        let (compression, decompressed_payload) = if is_lzx {
            if bytes.len() < 14 {
                return Err("Truncated LZX XNB header".into());
            }
            let uncomp_sz = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
            let payload = decompress_xna_lzx(&bytes[14..], uncomp_sz)?;
            (XnbCompression::Lzx, payload)
        } else if is_lz4 {
            if bytes.len() < 14 {
                return Err("Truncated LZ4 XNB header".into());
            }
            let uncomp_sz = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
            let payload = decompress_lz4_block(&bytes[14..], uncomp_sz)?;
            (XnbCompression::Lz4, payload)
        } else {
            (XnbCompression::None, bytes[10..].to_vec())
        };

        let header = XnbHeaderInfo {
            platform,
            format_version,
            hi_def,
            compression,
            file_size,
            uncompressed_size: decompressed_payload.len(),
            sha1: encode_hex(&sha1(bytes)),
        };

        let mut r = BinReader::new(&decompressed_payload);
        let reader_count = r.read_7bit_u32()? as usize;
        let mut type_readers = Vec::with_capacity(reader_count);
        for _ in 0..reader_count {
            let name = r.read_string()?;
            let version = r.read_i32()?;
            type_readers.push(XnbTypeReader { name, version });
        }
        let shared_resource_count = r.read_7bit_u32()? as usize;
        let primary_type_idx = r.read_7bit_u32()? as usize;

        let primary_reader = if primary_type_idx == 0 {
            "null".to_string()
        } else {
            type_readers
                .get(primary_type_idx - 1)
                .map(|tr| tr.name.clone())
                .unwrap_or_else(|| format!("Reader#{primary_type_idx}"))
        };

        let body = decode_primary_asset(&mut r, &type_readers, &primary_reader)
            .unwrap_or_else(|_| XnbAssetBody::Raw {
                primary_reader: primary_reader.clone(),
                payload_bytes: decompressed_payload.len(),
            });

        Ok(Self {
            header,
            type_readers,
            shared_resource_count,
            body,
            decompressed_payload,
        })
    }

    /// Encode this document as a valid **uncompressed XNB v5** file (natively loaded by both
    /// Microsoft XNA 4.0 in Terraria and MonoGame in Stardew Valley).
    pub fn encode_uncompressed(&self) -> Result<Vec<u8>, String> {
        let payload = match &self.body {
            XnbAssetBody::DictionaryStringString { entries } => {
                encode_dict_str_str_payload(&self.type_readers, self.shared_resource_count, entries)
            }
            XnbAssetBody::DictionaryInt32String { entries } => {
                encode_dict_i32_str_payload(&self.type_readers, self.shared_resource_count, entries)
            }
            _ => self.decompressed_payload.clone(),
        };
        Ok(wrap_uncompressed_xnb(
            self.header.platform,
            self.header.hi_def,
            &payload,
        ))
    }

    /// Build a brand-new uncompressed `Dictionary<String, String>` XNB v5 file from scratch.
    pub fn new_string_dictionary(
        platform: char,
        hi_def: bool,
        entries: BTreeMap<String, String>,
    ) -> Self {
        let type_readers = vec![
            XnbTypeReader {
                name: "Microsoft.Xna.Framework.Content.DictionaryReader`2[[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089],[System.String, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]".into(),
                version: 0,
            },
            XnbTypeReader {
                name: "Microsoft.Xna.Framework.Content.StringReader".into(),
                version: 0,
            },
        ];
        let payload = encode_dict_str_str_payload(&type_readers, 0, &entries);
        let full = wrap_uncompressed_xnb(platform, hi_def, &payload);
        Self {
            header: XnbHeaderInfo {
                platform,
                format_version: 5,
                hi_def,
                compression: XnbCompression::None,
                file_size: full.len() as u32,
                uncompressed_size: payload.len(),
                sha1: encode_hex(&sha1(&full)),
            },
            type_readers,
            shared_resource_count: 0,
            body: XnbAssetBody::DictionaryStringString { entries },
            decompressed_payload: payload,
        }
    }
}

pub fn wrap_uncompressed_xnb(platform: char, hi_def: bool, payload: &[u8]) -> Vec<u8> {
    let total = (10 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(b"XNB");
    out.push(platform as u8);
    out.push(5); // XNA 4.0 / MonoGame format v5
    out.push(if hi_def { 0x01 } else { 0x00 });
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_primary_asset(
    r: &mut BinReader<'_>,
    readers: &[XnbTypeReader],
    primary: &str,
) -> Result<XnbAssetBody, String> {
    if primary.contains("Texture2DReader") {
        let surface_format = r.read_i32()?;
        let width = r.read_u32()?;
        let height = r.read_u32()?;
        let mip_count = r.read_u32()?;
        let mip0_bytes = if mip_count > 0 {
            r.read_u32()? as usize
        } else {
            0
        };
        return Ok(XnbAssetBody::Texture2D {
            surface_format,
            width,
            height,
            mip_count,
            mip0_bytes,
        });
    }

    if primary.contains("DictionaryReader") {
        let is_str_str = primary.contains("[[System.String") && primary.matches("System.String").count() >= 2;
        let is_i32_str = primary.contains("[[System.Int32") && primary.contains("System.String");
        if is_str_str {
            let count = r.read_u32()? as usize;
            let mut entries = BTreeMap::new();
            for _ in 0..count {
                let k = read_xnb_string_object(r, readers)?;
                let v = read_xnb_string_object(r, readers)?;
                entries.insert(k, v);
            }
            return Ok(XnbAssetBody::DictionaryStringString { entries });
        }
        if is_i32_str {
            let count = r.read_u32()? as usize;
            let mut entries = BTreeMap::new();
            for _ in 0..count {
                let k = r.read_i32()?;
                let v = read_xnb_string_object(r, readers)?;
                entries.insert(k, v);
            }
            return Ok(XnbAssetBody::DictionaryInt32String { entries });
        }
    }

    Ok(XnbAssetBody::Raw {
        primary_reader: primary.to_string(),
        payload_bytes: r.buf.len(),
    })
}

fn read_xnb_string_object(r: &mut BinReader<'_>, readers: &[XnbTypeReader]) -> Result<String, String> {
    let type_idx = r.read_7bit_u32()? as usize;
    if type_idx == 0 {
        return Ok(String::new());
    }
    let name = readers
        .get(type_idx - 1)
        .map(|tr| tr.name.as_str())
        .unwrap_or("");
    if !name.contains("StringReader") {
        return Err(format!("Expected StringReader at index {type_idx}, got '{name}'"));
    }
    r.read_string()
}

fn find_string_reader_index(readers: &[XnbTypeReader]) -> u32 {
    readers
        .iter()
        .position(|tr| tr.name.contains("StringReader"))
        .map(|i| (i + 1) as u32)
        .unwrap_or(2)
}

fn encode_dict_str_str_payload(
    readers: &[XnbTypeReader],
    shared_count: usize,
    entries: &BTreeMap<String, String>,
) -> Vec<u8> {
    let mut w = Vec::new();
    write_7bit_u32(&mut w, readers.len() as u32);
    for tr in readers {
        write_string(&mut w, &tr.name);
        w.extend_from_slice(&tr.version.to_le_bytes());
    }
    write_7bit_u32(&mut w, shared_count as u32);
    write_7bit_u32(&mut w, 1); // primary reader = #1 (DictionaryReader)
    let str_idx = find_string_reader_index(readers);
    w.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (k, v) in entries {
        write_7bit_u32(&mut w, str_idx);
        write_string(&mut w, k);
        write_7bit_u32(&mut w, str_idx);
        write_string(&mut w, v);
    }
    w
}

fn encode_dict_i32_str_payload(
    readers: &[XnbTypeReader],
    shared_count: usize,
    entries: &BTreeMap<i32, String>,
) -> Vec<u8> {
    let mut w = Vec::new();
    write_7bit_u32(&mut w, readers.len() as u32);
    for tr in readers {
        write_string(&mut w, &tr.name);
        w.extend_from_slice(&tr.version.to_le_bytes());
    }
    write_7bit_u32(&mut w, shared_count as u32);
    write_7bit_u32(&mut w, 1); // primary reader = #1
    let str_idx = find_string_reader_index(readers);
    w.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (&k, v) in entries {
        w.extend_from_slice(&k.to_le_bytes());
        write_7bit_u32(&mut w, str_idx);
        write_string(&mut w, v);
    }
    w
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("XNB unexpected EOF")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or("XNB unexpected EOF reading u32")?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        Ok(self.read_u32()? as i32)
    }

    fn read_7bit_u32(&mut self) -> Result<u32, String> {
        let mut result = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.read_u8()?;
            result |= ((b & 0x7F) as u32) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 35 {
                return Err("XNB invalid 7-bit integer".into());
            }
        }
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_7bit_u32()? as usize;
        let s = self
            .buf
            .get(self.pos..self.pos + len)
            .ok_or("XNB unexpected EOF reading string")?;
        self.pos += len;
        Ok(String::from_utf8_lossy(s).into_owned())
    }
}

fn write_7bit_u32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    write_7bit_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

// ---------------------------------------------------------------------------
// Pure-Rust LZ4 block decompressor (for MonoGame 0x40 XNB files)
// ---------------------------------------------------------------------------

fn decompress_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    while i < src.len() && out.len() < expected_len {
        let token = src[i];
        i += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *src.get(i).ok_or("LZ4 truncated literal length")?;
                i += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = i + lit_len;
        if lit_end > src.len() {
            return Err("LZ4 literal extends past input".into());
        }
        out.extend_from_slice(&src[i..lit_end]);
        i = lit_end;
        if i >= src.len() || out.len() >= expected_len {
            break;
        }
        let offset = u16::from_le_bytes([
            *src.get(i).ok_or("LZ4 truncated offset")?,
            *src.get(i + 1).ok_or("LZ4 truncated offset")?,
        ]) as usize;
        i += 2;
        if offset == 0 || offset > out.len() {
            return Err(format!("LZ4 invalid match offset {offset}"));
        }
        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(i).ok_or("LZ4 truncated match length")?;
                i += 1;
                match_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust XNA LZX (64KB window) Decompressor (used by Terraria & Stardew)
// ---------------------------------------------------------------------------

const LZX_MIN_MATCH: usize = 2;
const LZX_NUM_CHARS: usize = 256;
const LZX_NUM_PRIMARY_LENGTHS: usize = 7;
const LZX_NUM_SECONDARY_LENGTHS: usize = 249;
const LZX_PRETREE_NUM_ELEMENTS: usize = 20;
const LZX_ALIGNED_NUM_ELEMENTS: usize = 8;
const LZX_PRETREE_TABLEBITS: usize = 6;
const LZX_MAINTREE_TABLEBITS: usize = 12;
const LZX_LENGTH_TABLEBITS: usize = 12;
const LZX_ALIGNED_TABLEBITS: usize = 7;

const EXTRA_BITS: [u8; 51] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

fn position_base() -> [u32; 51] {
    let mut base = [0u32; 51];
    let mut sum = 0u32;
    for i in 0..51 {
        base[i] = sum;
        sum = sum.wrapping_add(1u32 << EXTRA_BITS[i]);
    }
    base
}

struct BitBuf<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    bits: u32,
}

impl<'a> BitBuf<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn ensure(&mut self, n: u32) {
        while self.bits < n {
            let lo = self.data.get(self.pos).copied().unwrap_or(0) as u32;
            let hi = self.data.get(self.pos + 1).copied().unwrap_or(0) as u32;
            self.pos = (self.pos + 2).min(self.data.len() + 4);
            let word = (hi << 8) | lo;
            self.buf |= word << (16 - self.bits);
            self.bits += 16;
        }
    }

    fn peek(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.ensure(n);
        self.buf >> (32 - n)
    }

    fn remove(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        self.buf <<= n;
        self.bits = self.bits.saturating_sub(n);
    }

    fn read(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.remove(n);
        v
    }

    fn align_to_16(&mut self) {
        if self.bits >= 16 {
            let extra_words = (self.bits / 16) as usize;
            self.pos = self.pos.saturating_sub(extra_words * 2);
        }
        self.buf = 0;
        self.bits = 0;
    }

    fn read_raw_u32_le(&mut self) -> Result<u32, String> {
        let s = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or("LZX uncompressed header EOF")?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_raw_byte(&mut self) -> u8 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }
}

struct HuffTable {
    table: Vec<u16>,
    left: Vec<u16>,
    right: Vec<u16>,
    table_bits: usize,
    max_syms: usize,
}

impl HuffTable {
    fn build(num_syms: usize, table_bits: usize, lens: &[u8]) -> Result<Self, String> {
        let table_size = 1usize << table_bits;
        let mut table = vec![0u16; table_size];
        let mut left = vec![0u16; num_syms * 2 + 16];
        let mut right = vec![0u16; num_syms * 2 + 16];
        let mut pos = 0usize;
        let mut bit_mask = table_size >> 1;
        let mut next_sym = num_syms;

        for bit_num in 1..=table_bits {
            for (sym, &len) in lens.iter().enumerate().take(num_syms) {
                if len as usize == bit_num {
                    let leaf = pos;
                    pos += bit_mask;
                    if pos > table_size {
                        return Err("LZX Huffman table overrun".into());
                    }
                    for slot in table.iter_mut().take(pos).skip(leaf) {
                        *slot = sym as u16;
                    }
                }
            }
            bit_mask >>= 1;
        }

        if pos != table_size {
            for slot in table.iter_mut().take(table_size).skip(pos) {
                *slot = 0xFFFF;
            }
            pos <<= 16;
            let table_mask_32 = table_size << 16;
            let mut bit_mask_32 = 1usize << 15;

            for bit_num in (table_bits + 1)..=16 {
                for (sym, &len) in lens.iter().enumerate().take(num_syms) {
                    if len as usize == bit_num {
                        let root = pos >> 16;
                        if table[root] == 0xFFFF {
                            let node = next_sym;
                            next_sym += 1;
                            if node - num_syms >= left.len() {
                                left.resize(node - num_syms + 16, 0xFFFF);
                                right.resize(node - num_syms + 16, 0xFFFF);
                            }
                            left[node - num_syms] = 0xFFFF;
                            right[node - num_syms] = 0xFFFF;
                            table[root] = node as u16;
                        }
                        let mut cur = table[root] as usize;
                        let depth = bit_num - table_bits;
                        for fill in 0..depth {
                            let go_right = ((pos >> (15 - fill)) & 1) != 0;
                            let idx = cur - num_syms;
                            let child_slot = if go_right {
                                &mut right[idx]
                            } else {
                                &mut left[idx]
                            };
                            if fill + 1 == depth {
                                *child_slot = sym as u16;
                            } else {
                                if *child_slot == 0xFFFF {
                                    let node = next_sym;
                                    next_sym += 1;
                                    if node - num_syms >= left.len() {
                                        left.resize(node - num_syms + 16, 0xFFFF);
                                        right.resize(node - num_syms + 16, 0xFFFF);
                                    }
                                    left[node - num_syms] = 0xFFFF;
                                    right[node - num_syms] = 0xFFFF;
                                    if go_right {
                                        right[idx] = node as u16;
                                    } else {
                                        left[idx] = node as u16;
                                    }
                                    cur = node;
                                } else {
                                    cur = *child_slot as usize;
                                }
                            }
                        }
                        pos += bit_mask_32;
                        if pos > table_mask_32 {
                            return Err("LZX Huffman overflow".into());
                        }
                    }
                }
                bit_mask_32 >>= 1;
            }
        }

        Ok(Self {
            table,
            left,
            right,
            table_bits,
            max_syms: num_syms,
        })
    }

    fn decode(&self, bb: &mut BitBuf<'_>, lens: &[u8]) -> Result<usize, String> {
        bb.ensure(16);
        let mut sym = self.table[bb.peek(self.table_bits as u32) as usize] as usize;
        if sym >= self.max_syms {
            let mut bit_mask = 1u32 << (31 - self.table_bits);
            while sym >= self.max_syms {
                let idx = sym
                    .checked_sub(self.max_syms)
                    .ok_or("LZX Huffman internal node underflow")?;
                sym = if (bb.buf & bit_mask) != 0 {
                    *self.right.get(idx).ok_or("LZX Huffman right out of bounds")? as usize
                } else {
                    *self.left.get(idx).ok_or("LZX Huffman left out of bounds")? as usize
                };
                if sym == 0xFFFF {
                    return Err("LZX Huffman uninitialized branch".into());
                }
                bit_mask >>= 1;
            }
        }
        let n = lens.get(sym).copied().unwrap_or(0) as u32;
        if n == 0 {
            return Err("LZX decoded zero-length Huffman symbol".into());
        }
        bb.remove(n);
        Ok(sym)
    }
}

struct XnaLzxDecoder {
    window: Vec<u8>,
    window_size: usize,
    window_pos: usize,
    r0: u32,
    r1: u32,
    r2: u32,
    main_elements: usize,
    header_read: bool,
    block_type: u8,
    block_length: usize,
    block_remaining: usize,
    main_lens: Vec<u8>,
    length_lens: Vec<u8>,
    aligned_lens: [u8; LZX_ALIGNED_NUM_ELEMENTS],
    main_table: Option<HuffTable>,
    length_table: Option<HuffTable>,
    aligned_table: Option<HuffTable>,
    pos_base: [u32; 51],
}

impl XnaLzxDecoder {
    fn new(window_bits: u32) -> Self {
        let window_size = 1usize << window_bits;
        let num_pos_slots = match window_bits {
            15 => 30,
            16 => 32,
            17 => 34,
            18 => 36,
            19 => 38,
            20 => 42,
            21 => 50,
            _ => 32,
        };
        let main_elements = LZX_NUM_CHARS + (num_pos_slots << 3);
        Self {
            window: vec![0u8; window_size],
            window_size,
            window_pos: 0,
            r0: 1,
            r1: 1,
            r2: 1,
            main_elements,
            header_read: false,
            block_type: 0,
            block_length: 0,
            block_remaining: 0,
            main_lens: vec![0u8; main_elements],
            length_lens: vec![0u8; LZX_NUM_SECONDARY_LENGTHS],
            aligned_lens: [0u8; LZX_ALIGNED_NUM_ELEMENTS],
            main_table: None,
            length_table: None,
            aligned_table: None,
            pos_base: position_base(),
        }
    }

    fn read_lengths(bb: &mut BitBuf<'_>, lens: &mut [u8], first: usize, last: usize) -> Result<(), String> {
        let mut pre_lens = [0u8; LZX_PRETREE_NUM_ELEMENTS];
        for slot in &mut pre_lens {
            *slot = bb.read(4) as u8;
        }
        let pre_table = HuffTable::build(LZX_PRETREE_NUM_ELEMENTS, LZX_PRETREE_TABLEBITS, &pre_lens)?;

        let mut x = first;
        while x < last {
            let z = pre_table.decode(bb, &pre_lens)?;
            if z == 17 {
                let count = (bb.read(4) as usize) + 4;
                for _ in 0..count {
                    if x < last {
                        lens[x] = 0;
                        x += 1;
                    }
                }
            } else if z == 18 {
                let count = (bb.read(5) as usize) + 20;
                for _ in 0..count {
                    if x < last {
                        lens[x] = 0;
                        x += 1;
                    }
                }
            } else if z == 19 {
                let count = (bb.read(1) as usize) + 4;
                let z2 = pre_table.decode(bb, &pre_lens)?;
                let mut val = (lens[x] as isize) - (z2 as isize);
                if val < 0 {
                    val += 17;
                }
                for _ in 0..count {
                    if x < last {
                        lens[x] = val as u8;
                        x += 1;
                    }
                }
            } else {
                let mut val = (lens[x] as isize) - (z as isize);
                if val < 0 {
                    val += 17;
                }
                lens[x] = val as u8;
                x += 1;
            }
        }
        Ok(())
    }

    fn decompress_frame(&mut self, chunk: &[u8], out_len: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let mut bb = BitBuf::new(chunk);
        if !self.header_read {
            let intel_flag = bb.read(1);
            if intel_flag != 0 {
                let _hi = bb.read(16);
                let _lo = bb.read(16);
            }
            self.header_read = true;
        }

        let mut togo = out_len;
        while togo > 0 {
            if self.block_remaining == 0 {
                if self.block_type == 3 && (self.block_length & 1) == 1 {
                    let _ = bb.read_raw_byte();
                }
                self.block_type = bb.read(3) as u8;
                let hi = bb.read(16) as usize;
                let lo = bb.read(8) as usize;
                self.block_length = (hi << 8) | lo;
                self.block_remaining = self.block_length;

                match self.block_type {
                    2 => {
                        for slot in &mut self.aligned_lens {
                            *slot = bb.read(3) as u8;
                        }
                        self.aligned_table = Some(HuffTable::build(
                            LZX_ALIGNED_NUM_ELEMENTS,
                            LZX_ALIGNED_TABLEBITS,
                            &self.aligned_lens,
                        )?);
                        Self::read_lengths(&mut bb, &mut self.main_lens, 0, LZX_NUM_CHARS)?;
                        Self::read_lengths(
                            &mut bb,
                            &mut self.main_lens,
                            LZX_NUM_CHARS,
                            self.main_elements,
                        )?;
                        self.main_table = Some(HuffTable::build(
                            self.main_elements,
                            LZX_MAINTREE_TABLEBITS,
                            &self.main_lens,
                        )?);
                        Self::read_lengths(
                            &mut bb,
                            &mut self.length_lens,
                            0,
                            LZX_NUM_SECONDARY_LENGTHS,
                        )?;
                        self.length_table = Some(HuffTable::build(
                            LZX_NUM_SECONDARY_LENGTHS,
                            LZX_LENGTH_TABLEBITS,
                            &self.length_lens,
                        )?);
                    }
                    1 => {
                        Self::read_lengths(&mut bb, &mut self.main_lens, 0, LZX_NUM_CHARS)?;
                        Self::read_lengths(
                            &mut bb,
                            &mut self.main_lens,
                            LZX_NUM_CHARS,
                            self.main_elements,
                        )?;
                        self.main_table = Some(HuffTable::build(
                            self.main_elements,
                            LZX_MAINTREE_TABLEBITS,
                            &self.main_lens,
                        )?);
                        Self::read_lengths(
                            &mut bb,
                            &mut self.length_lens,
                            0,
                            LZX_NUM_SECONDARY_LENGTHS,
                        )?;
                        self.length_table = Some(HuffTable::build(
                            LZX_NUM_SECONDARY_LENGTHS,
                            LZX_LENGTH_TABLEBITS,
                            &self.length_lens,
                        )?);
                    }
                    3 => {
                        bb.align_to_16();
                        self.r0 = bb.read_raw_u32_le()?;
                        self.r1 = bb.read_raw_u32_le()?;
                        self.r2 = bb.read_raw_u32_le()?;
                    }
                    other => return Err(format!("LZX invalid block type {other}")),
                }
            }

            let mut this_run = self.block_remaining.min(togo);
            togo -= this_run;
            self.block_remaining -= this_run;

            match self.block_type {
                1 | 2 => {
                    let aligned_mode = self.block_type == 2;
                    let main_table = self.main_table.as_ref().ok_or("LZX missing main table")?;
                    let length_table = self.length_table.as_ref().ok_or("LZX missing length table")?;
                    let aligned_table = self.aligned_table.as_ref();

                    while this_run > 0 {
                        let main_el = main_table.decode(&mut bb, &self.main_lens)?;
                        if main_el < LZX_NUM_CHARS {
                            let b = main_el as u8;
                            self.window[self.window_pos] = b;
                            self.window_pos = (self.window_pos + 1) & (self.window_size - 1);
                            out.push(b);
                            this_run -= 1;
                        } else {
                            let el = main_el - LZX_NUM_CHARS;
                            let mut match_len = el & LZX_NUM_PRIMARY_LENGTHS;
                            if match_len == LZX_NUM_PRIMARY_LENGTHS {
                                match_len += length_table.decode(&mut bb, &self.length_lens)?;
                            }
                            match_len += LZX_MIN_MATCH;

                            let slot = el >> 3;
                            let match_offset = match slot {
                                0 => self.r0,
                                1 => {
                                    std::mem::swap(&mut self.r1, &mut self.r0);
                                    self.r0
                                }
                                2 => {
                                    std::mem::swap(&mut self.r2, &mut self.r0);
                                    self.r0
                                }
                                s => {
                                    let extra = EXTRA_BITS[s] as u32;
                                    let formatted = if aligned_mode && extra >= 3 {
                                        let vbits = bb.read(extra - 3) << 3;
                                        let abits = aligned_table
                                            .ok_or("LZX missing aligned table")?
                                            .decode(&mut bb, &self.aligned_lens)?
                                            as u32;
                                        self.pos_base[s] - 2 + vbits + abits
                                    } else {
                                        self.pos_base[s] - 2 + bb.read(extra)
                                    };
                                    self.r2 = self.r1;
                                    self.r1 = self.r0;
                                    self.r0 = formatted;
                                    formatted
                                }
                            } as usize;

                            if match_len > this_run {
                                match_len = this_run;
                            }
                            this_run -= match_len;
                            let mut src_pos =
                                (self.window_pos + self.window_size - (match_offset & (self.window_size - 1)))
                                    & (self.window_size - 1);
                            for _ in 0..match_len {
                                let b = self.window[src_pos];
                                src_pos = (src_pos + 1) & (self.window_size - 1);
                                self.window[self.window_pos] = b;
                                self.window_pos = (self.window_pos + 1) & (self.window_size - 1);
                                out.push(b);
                            }
                        }
                    }
                }
                3 => {
                    for _ in 0..this_run {
                        let b = bb.read_raw_byte();
                        self.window[self.window_pos] = b;
                        self.window_pos = (self.window_pos + 1) & (self.window_size - 1);
                        out.push(b);
                    }
                }
                _ => unreachable!(),
            }
        }
        Ok(())
    }
}

fn decompress_xna_lzx(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut dec = XnaLzxDecoder::new(16);
    let mut out = Vec::with_capacity(expected_len);
    let mut pos = 0usize;

    while pos + 2 <= src.len() && out.len() < expected_len {
        let hi = src[pos];
        let lo = src[pos + 1];
        let (frame_size, block_size) = if hi == 0xFF {
            if pos + 5 > src.len() {
                break;
            }
            let fs = ((lo as usize) << 8) | (src[pos + 2] as usize);
            let bs = ((src[pos + 3] as usize) << 8) | (src[pos + 4] as usize);
            pos += 5;
            (fs, bs)
        } else {
            let bs = ((hi as usize) << 8) | (lo as usize);
            pos += 2;
            (0x8000usize, bs)
        };

        if block_size == 0 || frame_size == 0 {
            break;
        }
        let end = pos + block_size;
        if end > src.len() {
            return Err(format!(
                "LZX chunk exceeds input bounds (pos={pos}, block_size={block_size}, len={})",
                src.len()
            ));
        }
        let need = frame_size.min(expected_len - out.len());
        dec.decompress_frame(&src[pos..end], need, &mut out)?;
        pos = end;
    }

    if out.len() != expected_len {
        return Err(format!(
            "LZX decompressed {} bytes, expected {expected_len}",
            out.len()
        ));
    }
    Ok(out)
}
