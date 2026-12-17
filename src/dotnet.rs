//! Pure-Rust, zero-unsafe ECMA-335 .NET PE + CLI Metadata Inspector, CIL Disassembler,
//! Safe Declarative IL Patcher, Assembly Differ, and XML Doc Indexer.
//!
//! Works directly on both Terraria (`Terraria.exe`, .NET Framework 4.0 PE32) and
//! Stardew Valley (`Stardew Valley.dll` / `StardewValley.GameData.dll`, .NET 6.0).

use crate::crypto::{decode_hex, encode_hex, sha1};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    raw_ptr: u32,
    raw_size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotNetTypeInfo {
    pub token: u32,
    pub full_name: String,
    pub namespace: String,
    pub name: String,
    pub field_start: usize,
    pub field_count: usize,
    pub method_start: usize,
    pub method_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotNetFieldInfo {
    pub token: u32,
    pub owner_type: String,
    pub name: String,
    pub flags: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotNetMethodInfo {
    pub token: u32,
    pub owner_type: String,
    pub name: String,
    pub full_name: String,
    pub rva: u32,
    pub flags: u16,
    pub impl_flags: u16,
    pub code_file_offset: Option<usize>,
    pub code_size: usize,
    pub is_fat_header: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CilInsn {
    pub offset: usize,
    pub size: usize,
    pub opcode: String,
    pub operand: String,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssemblySummary {
    pub is_pe64: bool,
    pub runtime_version: String,
    pub size_bytes: usize,
    pub sha1: String,
    pub assembly_refs: Vec<String>,
    pub type_count: usize,
    pub method_count: usize,
    pub field_count: usize,
    pub xml_docs_loaded: usize,
}

/// Declarative IL patch operation applied safely to a resolved `Type::Method` CIL body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IlPatchOp {
    /// Patch the `occurrence`-th `ldc.i4*` pushing `old_value` to `new_value` in-place.
    ConstI32 {
        old_value: i32,
        new_value: i32,
        #[serde(default)]
        occurrence: usize,
    },
    /// Patch the `occurrence`-th `ldc.r4` pushing `old_value` to `new_value` in-place.
    ConstF32 {
        old_value: f32,
        new_value: f32,
        #[serde(default)]
        occurrence: usize,
    },
    /// Patch the `occurrence`-th `ldc.r8` pushing `old_value` to `new_value` in-place.
    ConstF64 {
        old_value: f64,
        new_value: f64,
        #[serde(default)]
        occurrence: usize,
    },
    /// Patch the `occurrence`-th `ldc.i4.0`/`ldc.i4.1` boolean constant in-place.
    ConstBool {
        old_value: bool,
        new_value: bool,
        #[serde(default)]
        occurrence: usize,
    },
    /// Short-circuit the method to immediately return `true` (`ldc.i4.1; ret`) or `false` (`ldc.i4.0; ret`).
    ReturnBool { value: bool },
    /// Short-circuit the method to immediately return a constant `i32`.
    ReturnI32 { value: i32 },
    /// Short-circuit a `void` method to immediately return (`ret`).
    ReturnVoid,
    /// Exact equal-length hex byte replacement inside the method's CIL code stream.
    ReplaceIlHex {
        original_hex: String,
        patched_hex: String,
        #[serde(default)]
        occurrence: usize,
    },
}

/// Verified compiled binary site inside a `.NET` assembly (exact file offset + original/patched bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledIlSite {
    pub site_name: String,
    pub type_name: String,
    pub method_name: String,
    pub file_offset: usize,
    pub original_hex: String,
    pub patched_hex: String,
}

/// Loaded ECMA-335 .NET assembly with full metadata tables, token resolution & XML docs.
#[derive(Debug, Clone)]
pub struct DotNetAssembly {
    pub bytes: Vec<u8>,
    pub is_pe64: bool,
    pub runtime_version: String,
    sections: Vec<PeSection>,
    pub assembly_refs: Vec<String>,
    pub types: Vec<DotNetTypeInfo>,
    pub fields: Vec<DotNetFieldInfo>,
    pub methods: Vec<DotNetMethodInfo>,
    token_names: HashMap<u32, String>,
    us_heap_range: Option<(usize, usize)>,
    pub xml_docs: HashMap<String, String>,
}

fn r_u16(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| format!("unexpected EOF reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn r_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("unexpected EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn r_u64(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| format!("unexpected EOF reading u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn r_idx(b: &[u8], off: usize, wide: bool) -> Result<(u32, usize), String> {
    if wide {
        Ok((r_u32(b, off)?, off + 4))
    } else {
        Ok((r_u16(b, off)? as u32, off + 2))
    }
}

fn read_cstr(heap: &[u8], idx: u32) -> String {
    let start = idx as usize;
    if start >= heap.len() {
        return String::new();
    }
    let end = heap[start..]
        .iter()
        .position(|&c| c == 0)
        .map(|p| start + p)
        .unwrap_or(heap.len());
    String::from_utf8_lossy(&heap[start..end]).into_owned()
}

fn rva_to_off(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_ptr + delta) as usize);
            }
        }
    }
    None
}

fn coded_index_wide(row_counts: &[u32; 64], tables: &[usize], tag_bits: u32) -> bool {
    let max_rows = tables
        .iter()
        .filter_map(|&t| row_counts.get(t).copied())
        .max()
        .unwrap_or(0);
    let threshold = 1u32 << (16 - tag_bits);
    max_rows >= threshold
}

fn table_row_size(t: usize, rc: &[u32; 64], str_w: usize, guid_w: usize, blob_w: usize) -> Option<usize> {
    let tid = |id: usize| if rc[id] >= 65536 { 4 } else { 2 };
    let ci = |tables: &[usize], bits: u32| if coded_index_wide(rc, tables, bits) { 4 } else { 2 };

    let type_def_or_ref = ci(&[0x02, 0x01, 0x1B], 2);
    let has_constant = ci(&[0x04, 0x08, 0x17], 2);
    let has_custom_attr = ci(
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ],
        5,
    );
    let has_field_marshal = ci(&[0x04, 0x08], 1);
    let has_decl_sec = ci(&[0x02, 0x06, 0x20], 2);
    let member_ref_parent = ci(&[0x02, 0x01, 0x1A, 0x06, 0x1B], 3);
    let has_semantics = ci(&[0x14, 0x17], 1);
    let method_def_or_ref = ci(&[0x06, 0x0A], 1);
    let member_forwarded = ci(&[0x04, 0x06], 1);
    let implementation = ci(&[0x26, 0x23, 0x27], 2);
    let custom_attr_type = ci(&[0x06, 0x0A], 3);
    let resolution_scope = ci(&[0x00, 0x1A, 0x23, 0x01], 2);
    let type_or_method_def = ci(&[0x02, 0x06], 1);

    let sz = match t {
        0x00 => 2 + str_w + guid_w * 3,                                  // Module
        0x01 => resolution_scope + str_w * 2,                            // TypeRef
        0x02 => 4 + str_w * 2 + type_def_or_ref + tid(0x04) + tid(0x06), // TypeDef
        0x03 => tid(0x04),                                               // FieldPtr
        0x04 => 2 + str_w + blob_w,                                      // Field
        0x05 => tid(0x06),                                               // MethodPtr
        0x06 => 4 + 2 + 2 + str_w + blob_w + tid(0x08),                  // MethodDef
        0x07 => tid(0x08),                                               // ParamPtr
        0x08 => 2 + 2 + str_w,                                           // Param
        0x09 => tid(0x02) + type_def_or_ref,                             // InterfaceImpl
        0x0A => member_ref_parent + str_w + blob_w,                      // MemberRef
        0x0B => 2 + has_constant + blob_w,                               // Constant
        0x0C => has_custom_attr + custom_attr_type + blob_w,             // CustomAttribute
        0x0D => has_field_marshal + blob_w,                              // FieldMarshal
        0x0E => 2 + has_decl_sec + blob_w,                               // DeclSecurity
        0x0F => 2 + 4 + tid(0x02),                                       // ClassLayout
        0x10 => 4 + tid(0x04),                                           // FieldLayout
        0x11 => blob_w,                                                  // StandAloneSig
        0x12 => tid(0x02) + tid(0x14),                                   // EventMap
        0x13 => tid(0x14),                                               // EventPtr
        0x14 => 2 + str_w + type_def_or_ref,                             // Event
        0x15 => tid(0x02) + tid(0x17),                                   // PropertyMap
        0x16 => tid(0x17),                                               // PropertyPtr
        0x17 => 2 + str_w + blob_w,                                      // Property
        0x18 => 2 + tid(0x06) + has_semantics,                           // MethodSemantics
        0x19 => tid(0x02) + method_def_or_ref * 2,                       // MethodImpl
        0x1A => str_w,                                                   // ModuleRef
        0x1B => blob_w,                                                  // TypeSpec
        0x1C => 2 + member_forwarded + str_w + tid(0x1A),                // ImplMap
        0x1D => 4 + tid(0x04),                                           // FieldRVA
        0x1E => 4 + 4,                                                   // ENCLog
        0x1F => 4,                                                       // ENCMap
        0x20 => 4 + 2 * 4 + 4 + blob_w + str_w * 2,                      // Assembly
        0x21 => 4,                                                       // AssemblyProcessor
        0x22 => 4 * 3,                                                   // AssemblyOS
        0x23 => 2 * 4 + 4 + blob_w + str_w * 2 + blob_w,                 // AssemblyRef
        0x24 => 4 + tid(0x23),                                           // AssemblyRefProcessor
        0x25 => 4 * 3 + tid(0x23),                                       // AssemblyRefOS
        0x26 => 4 + str_w + blob_w,                                      // File
        0x27 => 4 + 4 + str_w * 2 + implementation,                      // ExportedType
        0x28 => 4 + 4 + str_w + implementation,                          // ManifestResource
        0x29 => tid(0x02) * 2,                                           // NestedClass
        0x2A => 2 + 2 + type_or_method_def + str_w,                      // GenericParam
        0x2B => method_def_or_ref + blob_w,                              // MethodSpec
        0x2C => tid(0x2A) + type_def_or_ref,                             // GenericParamConstraint
        _ => return None,
    };
    Some(sz)
}

impl DotNetAssembly {
    /// Open and parse an ECMA-335 `.exe` or `.dll` assembly from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let bytes = fs::read(path.as_ref())
            .map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
        Self::parse(bytes)
    }

    /// Parse an ECMA-335 .NET PE binary from memory.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
            return Err("Not a valid PE/MZ executable or DLL".into());
        }
        let pe_off = r_u32(&bytes, 0x3C)? as usize;
        if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            return Err("Missing PE signature".into());
        }
        let num_sections = r_u16(&bytes, pe_off + 6)? as usize;
        let opt_size = r_u16(&bytes, pe_off + 20)? as usize;
        let opt_off = pe_off + 24;
        let magic = r_u16(&bytes, opt_off)?;
        let (is_pe64, dd_off) = match magic {
            0x010B => (false, opt_off + 96),
            0x020B => (true, opt_off + 112),
            other => return Err(format!("Unsupported PE optional magic 0x{other:04x}")),
        };

        // Parse sections
        let sec_table_off = opt_off + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let base = sec_table_off + i * 40;
            sections.push(PeSection {
                virtual_size: r_u32(&bytes, base + 8)?,
                virtual_address: r_u32(&bytes, base + 12)?,
                raw_size: r_u32(&bytes, base + 16)?,
                raw_ptr: r_u32(&bytes, base + 20)?,
            });
        }

        // DataDirectory[14] = CLR Runtime Header
        let clr_rva = r_u32(&bytes, dd_off + 14 * 8)?;
        if clr_rva == 0 {
            return Err("PE file does not contain a .NET CLR metadata header".into());
        }
        let clr_off = rva_to_off(&sections, clr_rva)
            .ok_or("CLR header RVA could not be mapped to a file offset")?;
        let meta_rva = r_u32(&bytes, clr_off + 8)?;
        let meta_off = rva_to_off(&sections, meta_rva)
            .ok_or("CLI Metadata RVA could not be mapped to a file offset")?;

        if r_u32(&bytes, meta_off)? != 0x424A5342 {
            return Err("Missing BSJB metadata signature".into());
        }
        let ver_len = r_u32(&bytes, meta_off + 12)? as usize;
        let ver_bytes = bytes
            .get(meta_off + 16..meta_off + 16 + ver_len)
            .ok_or("Truncated CLI version string")?;
        let runtime_version = String::from_utf8_lossy(ver_bytes)
            .trim_end_matches('\0')
            .to_string();

        let mut pos = meta_off + 16 + ((ver_len + 3) & !3);
        pos += 2; // flags
        let stream_count = r_u16(&bytes, pos)? as usize;
        pos += 2;

        let mut streams: HashMap<String, (usize, usize)> = HashMap::new();
        for _ in 0..stream_count {
            let s_off = r_u32(&bytes, pos)? as usize;
            let s_size = r_u32(&bytes, pos + 4)? as usize;
            pos += 8;
            let name_start = pos;
            while pos < bytes.len() && bytes[pos] != 0 {
                pos += 1;
            }
            let name = String::from_utf8_lossy(&bytes[name_start..pos]).into_owned();
            pos += 1;
            pos = (pos + 3) & !3;
            streams.insert(name, (meta_off + s_off, s_size));
        }

        let (tilde_off, tilde_sz) = streams
            .get("#~")
            .or_else(|| streams.get("#-"))
            .copied()
            .ok_or("Missing #~ metadata tables stream")?;
        let (str_off, str_sz) = streams
            .get("#Strings")
            .copied()
            .ok_or("Missing #Strings metadata heap")?;
        let str_heap = bytes
            .get(str_off..str_off + str_sz)
            .ok_or("Truncated #Strings heap")?;
        let us_heap_range = streams.get("#US").copied();

        // Parse #~ header
        let heap_sizes = *bytes
            .get(tilde_off + 6)
            .ok_or("Truncated #~ stream header")?;
        let str_wide = (heap_sizes & 0x01) != 0;
        let guid_wide = (heap_sizes & 0x02) != 0;
        let blob_wide = (heap_sizes & 0x04) != 0;
        let str_w = if str_wide { 4 } else { 2 };
        let guid_w = if guid_wide { 4 } else { 2 };
        let blob_w = if blob_wide { 4 } else { 2 };

        let valid_mask = r_u64(&bytes, tilde_off + 8)?;
        let mut cur = tilde_off + 24;
        let mut row_counts = [0u32; 64];
        for (t, slot) in row_counts.iter_mut().enumerate() {
            if (valid_mask & (1u64 << t)) != 0 {
                *slot = r_u32(&bytes, cur)?;
                cur += 4;
            }
        }

        // Compute table offsets
        let mut table_offs = [0usize; 64];
        let mut table_row_sz = [0usize; 64];
        for t in 0..64 {
            if (valid_mask & (1u64 << t)) == 0 {
                continue;
            }
            let rsz = table_row_size(t, &row_counts, str_w, guid_w, blob_w)
                .ok_or_else(|| format!("Unsupported ECMA-335 metadata table 0x{t:02x}"))?;
            table_offs[t] = cur;
            table_row_sz[t] = rsz;
            cur += (row_counts[t] as usize) * rsz;
            if cur > tilde_off + tilde_sz + 16 {
                return Err(format!("Metadata table 0x{t:02x} exceeds #~ stream bounds"));
            }
        }

        let mut token_names: HashMap<u32, String> = HashMap::new();

        // 1. AssemblyRef (0x23)
        let mut assembly_refs = Vec::new();
        for i in 0..row_counts[0x23] as usize {
            let row = table_offs[0x23] + i * table_row_sz[0x23];
            // 4*u16 version + u32 flags + blob(public_key) + str(name)
            let name_off = row + 12 + blob_w;
            let (name_idx, _) = r_idx(&bytes, name_off, str_wide)?;
            let name = read_cstr(str_heap, name_idx);
            if !name.is_empty() {
                assembly_refs.push(name);
            }
        }

        // 2. TypeRef (0x01) for token resolution in disassembler
        let res_scope_w = if coded_index_wide(&row_counts, &[0x00, 0x1A, 0x23, 0x01], 2) {
            4
        } else {
            2
        };
        for i in 0..row_counts[0x01] as usize {
            let row = table_offs[0x01] + i * table_row_sz[0x01];
            let (name_idx, p2) = r_idx(&bytes, row + res_scope_w, str_wide)?;
            let (ns_idx, _) = r_idx(&bytes, p2, str_wide)?;
            let name = read_cstr(str_heap, name_idx);
            let ns = read_cstr(str_heap, ns_idx);
            let full = if ns.is_empty() {
                name
            } else {
                format!("{ns}.{name}")
            };
            token_names.insert(0x0100_0000 | ((i + 1) as u32), full);
        }

        // 3. TypeDef (0x02)
        let tdr_w = if coded_index_wide(&row_counts, &[0x02, 0x01, 0x1B], 2) {
            4
        } else {
            2
        };
        let field_wide = row_counts[0x04] >= 65536;
        let method_wide = row_counts[0x06] >= 65536;

        let mut raw_types: Vec<(u32, String, String, String, usize, usize)> =
            Vec::with_capacity(row_counts[0x02] as usize);
        for i in 0..row_counts[0x02] as usize {
            let row = table_offs[0x02] + i * table_row_sz[0x02];
            let (name_idx, p2) = r_idx(&bytes, row + 4, str_wide)?;
            let (ns_idx, p3) = r_idx(&bytes, p2, str_wide)?;
            let p4 = p3 + tdr_w;
            let (field_list, p5) = r_idx(&bytes, p4, field_wide)?;
            let (method_list, _) = r_idx(&bytes, p5, method_wide)?;
            let name = read_cstr(str_heap, name_idx);
            let ns = read_cstr(str_heap, ns_idx);
            let full = if ns.is_empty() {
                name.clone()
            } else {
                format!("{ns}.{name}")
            };
            let token = 0x0200_0000 | ((i + 1) as u32);
            token_names.insert(token, full.clone());
            raw_types.push((
                token,
                full,
                ns,
                name,
                field_list.saturating_sub(1) as usize,
                method_list.saturating_sub(1) as usize,
            ));
        }

        // Compute field & method spans per TypeDef
        let total_fields = row_counts[0x04] as usize;
        let total_methods = row_counts[0x06] as usize;
        let mut field_owner = vec![String::new(); total_fields];
        let mut method_owner = vec![String::new(); total_methods];
        let mut types = Vec::with_capacity(raw_types.len());

        for idx in 0..raw_types.len() {
            let (token, ref full, ref ns, ref name, f_start, m_start) = raw_types[idx];
            let f_end = if idx + 1 < raw_types.len() {
                raw_types[idx + 1].4.min(total_fields)
            } else {
                total_fields
            };
            let m_end = if idx + 1 < raw_types.len() {
                raw_types[idx + 1].5.min(total_methods)
            } else {
                total_methods
            };
            let f_s = f_start.min(total_fields);
            let m_s = m_start.min(total_methods);
            for slot in field_owner.iter_mut().take(f_end).skip(f_s) {
                *slot = full.clone();
            }
            for slot in method_owner.iter_mut().take(m_end).skip(m_s) {
                *slot = full.clone();
            }
            types.push(DotNetTypeInfo {
                token,
                full_name: full.clone(),
                namespace: ns.clone(),
                name: name.clone(),
                field_start: f_s,
                field_count: f_end.saturating_sub(f_s),
                method_start: m_s,
                method_count: m_end.saturating_sub(m_s),
                doc: None,
            });
        }

        // 4. Field (0x04)
        let mut fields = Vec::with_capacity(total_fields);
        for (i, owner) in field_owner.iter().enumerate() {
            let row = table_offs[0x04] + i * table_row_sz[0x04];
            let flags = r_u16(&bytes, row)?;
            let (name_idx, _) = r_idx(&bytes, row + 2, str_wide)?;
            let name = read_cstr(str_heap, name_idx);
            let token = 0x0400_0000 | ((i + 1) as u32);
            token_names.insert(token, format!("{owner}::{name}"));
            fields.push(DotNetFieldInfo {
                token,
                owner_type: owner.clone(),
                name,
                flags,
                doc: None,
            });
        }

        // 5. MethodDef (0x06)
        let mut methods = Vec::with_capacity(total_methods);
        for (i, owner) in method_owner.iter().enumerate() {
            let row = table_offs[0x06] + i * table_row_sz[0x06];
            let rva = r_u32(&bytes, row)?;
            let impl_flags = r_u16(&bytes, row + 4)?;
            let flags = r_u16(&bytes, row + 6)?;
            let (name_idx, _) = r_idx(&bytes, row + 8, str_wide)?;
            let name = read_cstr(str_heap, name_idx);
            let full_name = format!("{owner}::{name}");
            let token = 0x0600_0000 | ((i + 1) as u32);
            token_names.insert(token, full_name.clone());

            let (code_file_offset, code_size, is_fat_header) = if rva != 0 {
                if let Some(hdr_off) = rva_to_off(&sections, rva) {
                    parse_method_body_header(&bytes, hdr_off).unwrap_or((None, 0, false))
                } else {
                    (None, 0, false)
                }
            } else {
                (None, 0, false)
            };

            methods.push(DotNetMethodInfo {
                token,
                owner_type: owner.clone(),
                name,
                full_name,
                rva,
                flags,
                impl_flags,
                code_file_offset,
                code_size,
                is_fat_header,
                doc: None,
            });
        }

        // 6. MemberRef (0x0A) for readable call/field token labels in disasm
        let mrp_wide = coded_index_wide(&row_counts, &[0x02, 0x01, 0x1A, 0x06, 0x1B], 3);
        for i in 0..row_counts[0x0A] as usize {
            let row = table_offs[0x0A] + i * table_row_sz[0x0A];
            let (parent_coded, p2) = r_idx(&bytes, row, mrp_wide)?;
            let (name_idx, _) = r_idx(&bytes, p2, str_wide)?;
            let name = read_cstr(str_heap, name_idx);
            let parent_tag = parent_coded & 0x7;
            let parent_row = parent_coded >> 3;
            let parent_token = match parent_tag {
                0 => 0x0200_0000 | parent_row,
                1 => 0x0100_0000 | parent_row,
                3 => 0x0600_0000 | parent_row,
                _ => 0,
            };
            let label = if let Some(p_name) = token_names.get(&parent_token) {
                format!("{p_name}::{name}")
            } else {
                name
            };
            token_names.insert(0x0A00_0000 | ((i + 1) as u32), label);
        }

        Ok(Self {
            bytes,
            is_pe64,
            runtime_version,
            sections,
            assembly_refs,
            types,
            fields,
            methods,
            token_names,
            us_heap_range,
            xml_docs: HashMap::new(),
        })
    }

    /// Attach official XML `<summary>` documentation (e.g. `Stardew Valley.xml`) to types, fields, and methods.
    pub fn load_xml_docs(&mut self, xml_path: impl AsRef<Path>) -> Result<usize, String> {
        let raw = fs::read_to_string(xml_path.as_ref())
            .map_err(|e| format!("read xml docs {}: {e}", xml_path.as_ref().display()))?;
        let parsed = parse_xml_doc_summaries(&raw);
        let count = parsed.len();
        for t in &mut self.types {
            if let Some(d) = parsed.get(&format!("T:{}", t.full_name)) {
                t.doc = Some(d.clone());
            }
        }
        for f in &mut self.fields {
            if let Some(d) = parsed.get(&format!("F:{}.{}", f.owner_type, f.name)) {
                f.doc = Some(d.clone());
            }
        }
        for m in &mut self.methods {
            if let Some(d) = parsed.get(&format!("M:{}.{}", m.owner_type, m.name)) {
                m.doc = Some(d.clone());
            }
        }
        self.xml_docs = parsed;
        Ok(count)
    }

    pub fn summary(&self) -> AssemblySummary {
        AssemblySummary {
            is_pe64: self.is_pe64,
            runtime_version: self.runtime_version.clone(),
            size_bytes: self.bytes.len(),
            sha1: encode_hex(&sha1(&self.bytes)),
            assembly_refs: self.assembly_refs.clone(),
            type_count: self.types.len(),
            method_count: self.methods.len(),
            field_count: self.fields.len(),
            xml_docs_loaded: self.xml_docs.len(),
        }
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        rva_to_off(&self.sections, rva)
    }

    /// Resolve a `Type::Method` overload (index 0 by default).
    pub fn find_method(
        &self,
        type_name: &str,
        method_name: &str,
        overload_index: usize,
    ) -> Result<&DotNetMethodInfo, String> {
        let matches: Vec<&DotNetMethodInfo> = self
            .methods
            .iter()
            .filter(|m| {
                (m.owner_type == type_name || m.owner_type.ends_with(&format!(".{type_name}")))
                    && m.name == method_name
            })
            .collect();
        if matches.is_empty() {
            return Err(format!("Method '{type_name}::{method_name}' not found"));
        }
        matches.get(overload_index).copied().ok_or_else(|| {
            format!(
                "Method '{type_name}::{method_name}' has {} overload(s), requested index {overload_index}",
                matches.len()
            )
        })
    }

    /// Read a `#US` user string literal by metadata token (`0x70xxxxxx`).
    pub fn read_user_string(&self, token: u32) -> Option<String> {
        if (token >> 24) != 0x70 {
            return None;
        }
        let (us_off, us_sz) = self.us_heap_range?;
        let idx = (token & 0x00FF_FFFF) as usize;
        if idx >= us_sz {
            return None;
        }
        let heap = self.bytes.get(us_off..us_off + us_sz)?;
        let (byte_len, hdr) = read_compressed_uint(heap, idx)?;
        let start = idx + hdr;
        let raw = heap.get(start..start + byte_len)?;
        let utf16_len = raw.len() / 2;
        let mut units = Vec::with_capacity(utf16_len);
        for c in raw.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([c[0], c[1]]));
        }
        Some(String::from_utf16_lossy(&units))
    }

    /// Disassemble a resolved method body into CIL instructions with resolved token names.
    pub fn disassemble_method(
        &self,
        type_name: &str,
        method_name: &str,
        overload_index: usize,
    ) -> Result<Vec<CilInsn>, String> {
        let m = self.find_method(type_name, method_name, overload_index)?;
        let off = m
            .code_file_offset
            .ok_or_else(|| format!("Method '{}' has no IL body (abstract/extern)", m.full_name))?;
        let code = self
            .bytes
            .get(off..off + m.code_size)
            .ok_or("Method IL body exceeds file bounds")?;
        decode_cil(code, &self.token_names, |tok| self.read_user_string(tok))
    }

    /// Compile and CIL-verify a declarative `IlPatchOp` into an exact binary `CompiledIlSite`.
    pub fn compile_il_patch(
        &self,
        site_name: &str,
        type_name: &str,
        method_name: &str,
        overload_index: usize,
        op: &IlPatchOp,
    ) -> Result<CompiledIlSite, String> {
        let m = self.find_method(type_name, method_name, overload_index)?;
        let base_off = m
            .code_file_offset
            .ok_or_else(|| format!("Method '{}' has no IL body", m.full_name))?;
        let orig_code = self
            .bytes
            .get(base_off..base_off + m.code_size)
            .ok_or("Method IL body exceeds file bounds")?;
        let insns = decode_cil(orig_code, &self.token_names, |tok| self.read_user_string(tok))?;

        let mut patched_code = orig_code.to_vec();
        let (rel_off, slice_len) = match op {
            IlPatchOp::ConstI32 {
                old_value,
                new_value,
                occurrence,
            } => {
                let mut hits = Vec::new();
                for insn in &insns {
                    if let Some(v) = decode_ldc_i4(&orig_code[insn.offset..insn.offset + insn.size]) {
                        if v == *old_value {
                            hits.push(insn);
                        }
                    }
                }
                let target = hits.get(*occurrence).ok_or_else(|| {
                    format!(
                        "ConstI32({old_value}) occurrence #{occurrence} not found in '{}' (found {})",
                        m.full_name,
                        hits.len()
                    )
                })?;
                let enc = encode_ldc_i4_exact_size(*new_value, target.size)?;
                patched_code[target.offset..target.offset + target.size].copy_from_slice(&enc);
                (target.offset, target.size)
            }
            IlPatchOp::ConstF32 {
                old_value,
                new_value,
                occurrence,
            } => {
                let mut hits = Vec::new();
                for insn in &insns {
                    if orig_code[insn.offset] == 0x22 && insn.size == 5 {
                        let v = f32::from_le_bytes([
                            orig_code[insn.offset + 1],
                            orig_code[insn.offset + 2],
                            orig_code[insn.offset + 3],
                            orig_code[insn.offset + 4],
                        ]);
                        if (v - old_value).abs() <= f32::EPSILON * 4.0 || v.to_bits() == old_value.to_bits() {
                            hits.push(insn);
                        }
                    }
                }
                let target = hits.get(*occurrence).ok_or_else(|| {
                    format!(
                        "ConstF32({old_value}) occurrence #{occurrence} not found in '{}' (found {})",
                        m.full_name,
                        hits.len()
                    )
                })?;
                patched_code[target.offset + 1..target.offset + 5]
                    .copy_from_slice(&new_value.to_le_bytes());
                (target.offset, 5)
            }
            IlPatchOp::ConstF64 {
                old_value,
                new_value,
                occurrence,
            } => {
                let mut hits = Vec::new();
                for insn in &insns {
                    if orig_code[insn.offset] == 0x23 && insn.size == 9 {
                        let v = f64::from_le_bytes([
                            orig_code[insn.offset + 1],
                            orig_code[insn.offset + 2],
                            orig_code[insn.offset + 3],
                            orig_code[insn.offset + 4],
                            orig_code[insn.offset + 5],
                            orig_code[insn.offset + 6],
                            orig_code[insn.offset + 7],
                            orig_code[insn.offset + 8],
                        ]);
                        if (v - old_value).abs() <= 1e-12 || v.to_bits() == old_value.to_bits() {
                            hits.push(insn);
                        }
                    }
                }
                let target = hits.get(*occurrence).ok_or_else(|| {
                    format!(
                        "ConstF64({old_value}) occurrence #{occurrence} not found in '{}' (found {})",
                        m.full_name,
                        hits.len()
                    )
                })?;
                patched_code[target.offset + 1..target.offset + 9]
                    .copy_from_slice(&new_value.to_le_bytes());
                (target.offset, 9)
            }
            IlPatchOp::ConstBool {
                old_value,
                new_value,
                occurrence,
            } => {
                let old_op = if *old_value { 0x17u8 } else { 0x16u8 };
                let new_op = if *new_value { 0x17u8 } else { 0x16u8 };
                let hits: Vec<&CilInsn> = insns
                    .iter()
                    .filter(|i| i.size == 1 && orig_code[i.offset] == old_op)
                    .collect();
                let target = hits.get(*occurrence).ok_or_else(|| {
                    format!(
                        "ConstBool({old_value}) occurrence #{occurrence} not found in '{}' (found {})",
                        m.full_name,
                        hits.len()
                    )
                })?;
                patched_code[target.offset] = new_op;
                (target.offset, 1)
            }
            IlPatchOp::ReturnBool { value } => {
                if patched_code.len() < 2 {
                    return Err(format!("Method '{}' body too small (<2 bytes) for ReturnBool", m.full_name));
                }
                patched_code.fill(0x00); // nop pad
                patched_code[0] = if *value { 0x17 } else { 0x16 }; // ldc.i4.1 / ldc.i4.0
                patched_code[1] = 0x2A; // ret
                (0, patched_code.len())
            }
            IlPatchOp::ReturnI32 { value } => {
                let mut stub = encode_ldc_i4_minimal(*value);
                stub.push(0x2A); // ret
                if patched_code.len() < stub.len() {
                    return Err(format!(
                        "Method '{}' body ({} bytes) too small for ReturnI32 ({} bytes)",
                        m.full_name,
                        patched_code.len(),
                        stub.len()
                    ));
                }
                patched_code.fill(0x00);
                patched_code[..stub.len()].copy_from_slice(&stub);
                (0, patched_code.len())
            }
            IlPatchOp::ReturnVoid => {
                if patched_code.is_empty() {
                    return Err(format!("Method '{}' has empty body", m.full_name));
                }
                patched_code.fill(0x00);
                patched_code[0] = 0x2A; // ret
                (0, patched_code.len())
            }
            IlPatchOp::ReplaceIlHex {
                original_hex,
                patched_hex,
                occurrence,
            } => {
                let orig = decode_hex(original_hex)?;
                let repl = decode_hex(patched_hex)?;
                if orig.len() != repl.len() || orig.is_empty() {
                    return Err("ReplaceIlHex requires non-empty equal-length original_hex and patched_hex".into());
                }
                let hits = crate::crypto::find_all(orig_code, &orig);
                let &off = hits.get(*occurrence).ok_or_else(|| {
                    format!(
                        "ReplaceIlHex occurrence #{occurrence} not found in '{}' (found {})",
                        m.full_name,
                        hits.len()
                    )
                })?;
                patched_code[off..off + orig.len()].copy_from_slice(&repl);
                (off, orig.len())
            }
        };

        // Post-patch full CIL decode verification!
        decode_cil(&patched_code, &self.token_names, |tok| self.read_user_string(tok))
            .map_err(|e| format!("Post-patch CIL verification failed for '{}': {e}", m.full_name))?;

        Ok(CompiledIlSite {
            site_name: site_name.to_string(),
            type_name: m.owner_type.clone(),
            method_name: m.name.clone(),
            file_offset: base_off + rel_off,
            original_hex: encode_hex(&orig_code[rel_off..rel_off + slice_len]),
            patched_hex: encode_hex(&patched_code[rel_off..rel_off + slice_len]),
        })
    }
}

/// Apply compiled IL sites in memory (verifying original bytes match at each exact file offset).
pub fn apply_il_sites_in_memory(
    bytes: &[u8],
    sites: &[CompiledIlSite],
) -> Result<Vec<u8>, String> {
    let mut out = bytes.to_vec();
    for s in sites {
        let orig = decode_hex(&s.original_hex)?;
        let repl = decode_hex(&s.patched_hex)?;
        if orig.len() != repl.len() {
            return Err(format!("IL site '{}' has mismatched byte lengths", s.site_name));
        }
        let end = s.file_offset + orig.len();
        let cur = out
            .get(s.file_offset..end)
            .ok_or_else(|| format!("IL site '{}' offset 0x{:x} out of bounds", s.site_name, s.file_offset))?;
        if cur == repl.as_slice() {
            continue; // idempotent
        }
        if cur != orig.as_slice() {
            return Err(format!(
                "IL site '{}' ({}::{}) byte mismatch at 0x{:x} (another mod or game update modified these bytes)",
                s.site_name, s.type_name, s.method_name, s.file_offset
            ));
        }
        out[s.file_offset..end].copy_from_slice(&repl);
    }
    Ok(out)
}

/// Revert compiled IL sites back to their original bytes in memory.
pub fn revert_il_sites_in_memory(
    bytes: &[u8],
    sites: &[CompiledIlSite],
) -> Result<Vec<u8>, String> {
    let mut out = bytes.to_vec();
    for s in sites.iter().rev() {
        let orig = decode_hex(&s.original_hex)?;
        let repl = decode_hex(&s.patched_hex)?;
        let end = s.file_offset + orig.len();
        let cur = out
            .get(s.file_offset..end)
            .ok_or_else(|| format!("IL site '{}' offset out of bounds", s.site_name))?;
        if cur == orig.as_slice() {
            continue;
        }
        if cur != repl.as_slice() {
            return Err(format!(
                "Cannot cleanly revert IL site '{}' at 0x{:x}: unexpected bytes",
                s.site_name, s.file_offset
            ));
        }
        out[s.file_offset..end].copy_from_slice(&orig);
    }
    Ok(out)
}

/// Compare two .NET game builds to detect added/removed/changed types & methods across updates.
pub fn diff_assemblies(old: &DotNetAssembly, new: &DotNetAssembly) -> serde_json::Value {
    let old_types: BTreeMap<&str, usize> = old
        .types
        .iter()
        .map(|t| (t.full_name.as_str(), t.method_count))
        .collect();
    let new_types: BTreeMap<&str, usize> = new
        .types
        .iter()
        .map(|t| (t.full_name.as_str(), t.method_count))
        .collect();

    let added_types: Vec<&str> = new_types
        .keys()
        .filter(|k| !old_types.contains_key(*k))
        .copied()
        .collect();
    let removed_types: Vec<&str> = old_types
        .keys()
        .filter(|k| !new_types.contains_key(*k))
        .copied()
        .collect();

    let hash_methods = |asm: &DotNetAssembly| -> HashMap<String, [u8; 20]> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        let mut map = HashMap::with_capacity(asm.methods.len());
        for m in &asm.methods {
            let idx = counts.entry(m.full_name.as_str()).or_insert(0);
            let key = format!("{}#{}", m.full_name, *idx);
            *idx += 1;
            if let Some(off) = m.code_file_offset {
                if let Some(code) = asm.bytes.get(off..off + m.code_size) {
                    map.insert(key, sha1(code));
                }
            }
        }
        map
    };

    let old_m = hash_methods(old);
    let new_m = hash_methods(new);
    let mut changed_methods = Vec::new();
    let mut removed_methods = Vec::new();
    for (k, h) in &old_m {
        match new_m.get(k) {
            Some(nh) if nh != h => changed_methods.push(k.clone()),
            None => removed_methods.push(k.clone()),
            _ => {}
        }
    }
    let added_methods: Vec<String> = new_m
        .keys()
        .filter(|k| !old_m.contains_key(*k))
        .cloned()
        .collect();
    changed_methods.sort();
    removed_methods.sort();

    serde_json::json!({
        "old_sha1": encode_hex(&sha1(&old.bytes)),
        "new_sha1": encode_hex(&sha1(&new.bytes)),
        "added_types_count": added_types.len(),
        "removed_types_count": removed_types.len(),
        "added_methods_count": added_methods.len(),
        "removed_methods_count": removed_methods.len(),
        "changed_methods_count": changed_methods.len(),
        "sample_added_types": added_types.into_iter().take(25).collect::<Vec<_>>(),
        "sample_removed_types": removed_types.into_iter().take(25).collect::<Vec<_>>(),
        "sample_changed_methods": changed_methods.into_iter().take(25).collect::<Vec<_>>(),
    })
}

fn parse_method_body_header(bytes: &[u8], off: usize) -> Option<(Option<usize>, usize, bool)> {
    let b0 = *bytes.get(off)?;
    match b0 & 0x03 {
        0x02 => {
            let size = (b0 >> 2) as usize;
            Some((Some(off + 1), size, false))
        }
        0x03 => {
            let flags_sz = r_u16(bytes, off).ok()?;
            let hdr_dwords = (flags_sz >> 12) as usize;
            let code_size = r_u32(bytes, off + 4).ok()? as usize;
            Some((Some(off + hdr_dwords * 4), code_size, true))
        }
        _ => None,
    }
}

fn read_compressed_uint(buf: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *buf.get(off)?;
    if (b0 & 0x80) == 0 {
        Some((b0 as usize, 1))
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *buf.get(off + 1)?;
        Some(((((b0 & 0x3F) as usize) << 8) | (b1 as usize), 2))
    } else if (b0 & 0xE0) == 0xC0 {
        let b1 = *buf.get(off + 1)? as usize;
        let b2 = *buf.get(off + 2)? as usize;
        let b3 = *buf.get(off + 3)? as usize;
        Some(((((b0 & 0x1F) as usize) << 24) | (b1 << 16) | (b2 << 8) | b3, 4))
    } else {
        None
    }
}

fn decode_ldc_i4(insn_bytes: &[u8]) -> Option<i32> {
    match *insn_bytes.first()? {
        0x15 => Some(-1),
        0x16 => Some(0),
        0x17 => Some(1),
        0x18 => Some(2),
        0x19 => Some(3),
        0x1A => Some(4),
        0x1B => Some(5),
        0x1C => Some(6),
        0x1D => Some(7),
        0x1E => Some(8),
        0x1F if insn_bytes.len() == 2 => Some(insn_bytes[1] as i8 as i32),
        0x20 if insn_bytes.len() == 5 => Some(i32::from_le_bytes([
            insn_bytes[1],
            insn_bytes[2],
            insn_bytes[3],
            insn_bytes[4],
        ])),
        _ => None,
    }
}

fn encode_ldc_i4_minimal(v: i32) -> Vec<u8> {
    match v {
        -1..=8 => vec![(0x16 + v) as u8],
        -128..=127 => vec![0x1F, v as i8 as u8],
        _ => {
            let mut out = vec![0x20];
            out.extend_from_slice(&v.to_le_bytes());
            out
        }
    }
}

fn encode_ldc_i4_exact_size(v: i32, size: usize) -> Result<Vec<u8>, String> {
    match size {
        1 => {
            if (-1..=8).contains(&v) {
                Ok(vec![(0x16 + v) as u8])
            } else {
                Err(format!(
                    "Cannot fit i32 value {v} into 1-byte ldc.i4.x instruction (allowed: -1..=8)"
                ))
            }
        }
        2 => {
            if (-128..=127).contains(&v) {
                Ok(vec![0x1F, v as i8 as u8])
            } else {
                Err(format!(
                    "Cannot fit i32 value {v} into 2-byte ldc.i4.s instruction (allowed: -128..=127)"
                ))
            }
        }
        5 => {
            let mut out = vec![0x20];
            out.extend_from_slice(&v.to_le_bytes());
            Ok(out)
        }
        other => Err(format!("Unexpected ldc.i4 instruction size {other}")),
    }
}

/// Complete ECMA-335 CIL bytecode decoder (single-byte + `0xFE` two-byte opcodes + `switch`).
fn decode_cil<F>(
    code: &[u8],
    token_names: &HashMap<u32, String>,
    read_us: F,
) -> Result<Vec<CilInsn>, String>
where
    F: Fn(u32) -> Option<String>,
{
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let start = pc;
        let op = code[pc];
        pc += 1;

        let (mnemonic, operand) = if op == 0xFE {
            let op2 = *code.get(pc).ok_or("Truncated 0xFE two-byte CIL opcode")?;
            pc += 1;
            let (name, arg_kind) = cil_fe_opcode(op2)
                .ok_or_else(|| format!("Unknown CIL opcode 0xFE 0x{op2:02X} at IL_{start:04X}"))?;
            let opr = decode_operand(code, &mut pc, arg_kind, token_names, &read_us)?;
            (name, opr)
        } else {
            let (name, arg_kind) = cil_opcode(op)
                .ok_or_else(|| format!("Unknown CIL opcode 0x{op:02X} at IL_{start:04X}"))?;
            let opr = decode_operand(code, &mut pc, arg_kind, token_names, &read_us)?;
            (name, opr)
        };

        out.push(CilInsn {
            offset: start,
            size: pc - start,
            opcode: mnemonic.to_string(),
            operand,
            hex: encode_hex(&code[start..pc]),
        });
    }
    Ok(out)
}

#[derive(Copy, Clone)]
enum ArgKind {
    None,
    I8,
    U8,
    U16,
    I32,
    I64,
    F32,
    F64,
    Br8,
    Br32,
    Token,
    StringTok,
    Switch,
}

fn decode_operand<F>(
    code: &[u8],
    pc: &mut usize,
    kind: ArgKind,
    token_names: &HashMap<u32, String>,
    read_us: &F,
) -> Result<String, String>
where
    F: Fn(u32) -> Option<String>,
{
    match kind {
        ArgKind::None => Ok(String::new()),
        ArgKind::I8 => {
            let v = *code.get(*pc).ok_or("Truncated I8 operand")? as i8;
            *pc += 1;
            Ok(v.to_string())
        }
        ArgKind::U8 => {
            let v = *code.get(*pc).ok_or("Truncated U8 operand")?;
            *pc += 1;
            Ok(v.to_string())
        }
        ArgKind::U16 => {
            let v = r_u16(code, *pc)?;
            *pc += 2;
            Ok(v.to_string())
        }
        ArgKind::I32 => {
            let v = r_u32(code, *pc)? as i32;
            *pc += 4;
            Ok(v.to_string())
        }
        ArgKind::I64 => {
            let v = r_u64(code, *pc)? as i64;
            *pc += 8;
            Ok(v.to_string())
        }
        ArgKind::F32 => {
            let v = f32::from_bits(r_u32(code, *pc)?);
            *pc += 4;
            Ok(format!("{v}"))
        }
        ArgKind::F64 => {
            let v = f64::from_bits(r_u64(code, *pc)?);
            *pc += 8;
            Ok(format!("{v}"))
        }
        ArgKind::Br8 => {
            let delta = *code.get(*pc).ok_or("Truncated Br8 operand")? as i8 as isize;
            *pc += 1;
            let target = (*pc as isize + delta) as usize;
            Ok(format!("IL_{target:04X}"))
        }
        ArgKind::Br32 => {
            let delta = r_u32(code, *pc)? as i32 as isize;
            *pc += 4;
            let target = (*pc as isize + delta) as usize;
            Ok(format!("IL_{target:04X}"))
        }
        ArgKind::Token => {
            let tok = r_u32(code, *pc)?;
            *pc += 4;
            if let Some(name) = token_names.get(&tok) {
                Ok(format!("{name} (0x{tok:08X})"))
            } else {
                Ok(format!("0x{tok:08X}"))
            }
        }
        ArgKind::StringTok => {
            let tok = r_u32(code, *pc)?;
            *pc += 4;
            if let Some(s) = read_us(tok) {
                Ok(format!("{s:?}"))
            } else {
                Ok(format!("0x{tok:08X}"))
            }
        }
        ArgKind::Switch => {
            let count = r_u32(code, *pc)? as usize;
            *pc += 4;
            let need = count
                .checked_mul(4)
                .ok_or("switch table overflow")?;
            if *pc + need > code.len() {
                return Err("Truncated switch jump table".into());
            }
            let base = *pc + need;
            let mut targets = Vec::with_capacity(count.min(8));
            for i in 0..count {
                let d = r_u32(code, *pc + i * 4)? as i32 as isize;
                if i < 8 {
                    targets.push(format!("IL_{:04X}", (base as isize + d) as usize));
                }
            }
            *pc = base;
            Ok(format!("[{} targets: {}]", count, targets.join(", ")))
        }
    }
}

fn cil_opcode(op: u8) -> Option<(&'static str, ArgKind)> {
    use ArgKind::*;
    let pair = match op {
        0x00 => ("nop", None),
        0x01 => ("break", None),
        0x02 => ("ldarg.0", None),
        0x03 => ("ldarg.1", None),
        0x04 => ("ldarg.2", None),
        0x05 => ("ldarg.3", None),
        0x06 => ("ldloc.0", None),
        0x07 => ("ldloc.1", None),
        0x08 => ("ldloc.2", None),
        0x09 => ("ldloc.3", None),
        0x0A => ("stloc.0", None),
        0x0B => ("stloc.1", None),
        0x0C => ("stloc.2", None),
        0x0D => ("stloc.3", None),
        0x0E => ("ldarg.s", U8),
        0x0F => ("ldarga.s", U8),
        0x10 => ("starg.s", U8),
        0x11 => ("ldloc.s", U8),
        0x12 => ("ldloca.s", U8),
        0x13 => ("stloc.s", U8),
        0x14 => ("ldnull", None),
        0x15 => ("ldc.i4.m1", None),
        0x16 => ("ldc.i4.0", None),
        0x17 => ("ldc.i4.1", None),
        0x18 => ("ldc.i4.2", None),
        0x19 => ("ldc.i4.3", None),
        0x1A => ("ldc.i4.4", None),
        0x1B => ("ldc.i4.5", None),
        0x1C => ("ldc.i4.6", None),
        0x1D => ("ldc.i4.7", None),
        0x1E => ("ldc.i4.8", None),
        0x1F => ("ldc.i4.s", I8),
        0x20 => ("ldc.i4", I32),
        0x21 => ("ldc.i8", I64),
        0x22 => ("ldc.r4", F32),
        0x23 => ("ldc.r8", F64),
        0x25 => ("dup", None),
        0x26 => ("pop", None),
        0x27 => ("jmp", Token),
        0x28 => ("call", Token),
        0x29 => ("calli", Token),
        0x2A => ("ret", None),
        0x2B => ("br.s", Br8),
        0x2C => ("brfalse.s", Br8),
        0x2D => ("brtrue.s", Br8),
        0x2E => ("beq.s", Br8),
        0x2F => ("bge.s", Br8),
        0x30 => ("bgt.s", Br8),
        0x31 => ("ble.s", Br8),
        0x32 => ("blt.s", Br8),
        0x33 => ("bne.un.s", Br8),
        0x34 => ("bge.un.s", Br8),
        0x35 => ("bgt.un.s", Br8),
        0x36 => ("ble.un.s", Br8),
        0x37 => ("blt.un.s", Br8),
        0x38 => ("br", Br32),
        0x39 => ("brfalse", Br32),
        0x3A => ("brtrue", Br32),
        0x3B => ("beq", Br32),
        0x3C => ("bge", Br32),
        0x3D => ("bgt", Br32),
        0x3E => ("ble", Br32),
        0x3F => ("blt", Br32),
        0x40 => ("bne.un", Br32),
        0x41 => ("bge.un", Br32),
        0x42 => ("bgt.un", Br32),
        0x43 => ("ble.un", Br32),
        0x44 => ("blt.un", Br32),
        0x45 => ("switch", Switch),
        0x46 => ("ldind.i1", None),
        0x47 => ("ldind.u1", None),
        0x48 => ("ldind.i2", None),
        0x49 => ("ldind.u2", None),
        0x4A => ("ldind.i4", None),
        0x4B => ("ldind.u4", None),
        0x4C => ("ldind.i8", None),
        0x4D => ("ldind.i", None),
        0x4E => ("ldind.r4", None),
        0x4F => ("ldind.r8", None),
        0x50 => ("ldind.ref", None),
        0x51 => ("stind.ref", None),
        0x52 => ("stind.i1", None),
        0x53 => ("stind.i2", None),
        0x54 => ("stind.i4", None),
        0x55 => ("stind.i8", None),
        0x56 => ("stind.r4", None),
        0x57 => ("stind.r8", None),
        0x58 => ("add", None),
        0x59 => ("sub", None),
        0x5A => ("mul", None),
        0x5B => ("div", None),
        0x5C => ("div.un", None),
        0x5D => ("rem", None),
        0x5E => ("rem.un", None),
        0x5F => ("and", None),
        0x60 => ("or", None),
        0x61 => ("xor", None),
        0x62 => ("shl", None),
        0x63 => ("shr", None),
        0x64 => ("shr.un", None),
        0x65 => ("neg", None),
        0x66 => ("not", None),
        0x67 => ("conv.i1", None),
        0x68 => ("conv.i2", None),
        0x69 => ("conv.i4", None),
        0x6A => ("conv.i8", None),
        0x6B => ("conv.r4", None),
        0x6C => ("conv.r8", None),
        0x6D => ("conv.u4", None),
        0x6E => ("conv.u8", None),
        0x6F => ("callvirt", Token),
        0x70 => ("cpobj", Token),
        0x71 => ("ldobj", Token),
        0x72 => ("ldstr", StringTok),
        0x73 => ("newobj", Token),
        0x74 => ("castclass", Token),
        0x75 => ("isinst", Token),
        0x76 => ("conv.r.un", None),
        0x79 => ("unbox", Token),
        0x7A => ("throw", None),
        0x7B => ("ldfld", Token),
        0x7C => ("ldflda", Token),
        0x7D => ("stfld", Token),
        0x7E => ("ldsfld", Token),
        0x7F => ("ldsflda", Token),
        0x80 => ("stsfld", Token),
        0x81 => ("stobj", Token),
        0x82 => ("conv.ovf.i1.un", None),
        0x83 => ("conv.ovf.i2.un", None),
        0x84 => ("conv.ovf.i4.un", None),
        0x85 => ("conv.ovf.i8.un", None),
        0x86 => ("conv.ovf.u1.un", None),
        0x87 => ("conv.ovf.u2.un", None),
        0x88 => ("conv.ovf.u4.un", None),
        0x89 => ("conv.ovf.u8.un", None),
        0x8A => ("conv.ovf.i.un", None),
        0x8B => ("conv.ovf.u.un", None),
        0x8C => ("box", Token),
        0x8D => ("newarr", Token),
        0x8E => ("ldlen", None),
        0x8F => ("ldelema", Token),
        0x90 => ("ldelem.i1", None),
        0x91 => ("ldelem.u1", None),
        0x92 => ("ldelem.i2", None),
        0x93 => ("ldelem.u2", None),
        0x94 => ("ldelem.i4", None),
        0x95 => ("ldelem.u4", None),
        0x96 => ("ldelem.i8", None),
        0x97 => ("ldelem.i", None),
        0x98 => ("ldelem.r4", None),
        0x99 => ("ldelem.r8", None),
        0x9A => ("ldelem.ref", None),
        0x9B => ("stelem.i", None),
        0x9C => ("stelem.i1", None),
        0x9D => ("stelem.i2", None),
        0x9E => ("stelem.i4", None),
        0x9F => ("stelem.i8", None),
        0xA0 => ("stelem.r4", None),
        0xA1 => ("stelem.r8", None),
        0xA2 => ("stelem.ref", None),
        0xA3 => ("ldelem", Token),
        0xA4 => ("stelem", Token),
        0xA5 => ("unbox.any", Token),
        0xB3 => ("conv.ovf.i1", None),
        0xB4 => ("conv.ovf.u1", None),
        0xB5 => ("conv.ovf.i2", None),
        0xB6 => ("conv.ovf.u2", None),
        0xB7 => ("conv.ovf.i4", None),
        0xB8 => ("conv.ovf.u4", None),
        0xB9 => ("conv.ovf.i8", None),
        0xBA => ("conv.ovf.u8", None),
        0xC2 => ("refanyval", Token),
        0xC3 => ("ckfinite", None),
        0xC6 => ("mkrefany", Token),
        0xD0 => ("ldtoken", Token),
        0xD1 => ("conv.u2", None),
        0xD2 => ("conv.u1", None),
        0xD3 => ("conv.i", None),
        0xD4 => ("conv.ovf.i", None),
        0xD5 => ("conv.ovf.u", None),
        0xD6 => ("add.ovf", None),
        0xD7 => ("add.ovf.un", None),
        0xD8 => ("mul.ovf", None),
        0xD9 => ("mul.ovf.un", None),
        0xDA => ("sub.ovf", None),
        0xDB => ("sub.ovf.un", None),
        0xDC => ("endfinally", None),
        0xDD => ("leave", Br32),
        0xDE => ("leave.s", Br8),
        0xDF => ("stind.i", None),
        0xE0 => ("conv.u", None),
        _ => return Option::None,
    };
    Some(pair)
}

fn cil_fe_opcode(op2: u8) -> Option<(&'static str, ArgKind)> {
    use ArgKind::*;
    let pair = match op2 {
        0x00 => ("arglist", None),
        0x01 => ("ceq", None),
        0x02 => ("cgt", None),
        0x03 => ("cgt.un", None),
        0x04 => ("clt", None),
        0x05 => ("clt.un", None),
        0x06 => ("ldftn", Token),
        0x07 => ("ldvirtftn", Token),
        0x09 => ("ldarg", U16),
        0x0A => ("ldarga", U16),
        0x0B => ("starg", U16),
        0x0C => ("ldloc", U16),
        0x0D => ("ldloca", U16),
        0x0E => ("stloc", U16),
        0x0F => ("localloc", None),
        0x11 => ("endfilter", None),
        0x12 => ("unaligned.", U8),
        0x13 => ("volatile.", None),
        0x14 => ("tail.", None),
        0x15 => ("initobj", Token),
        0x16 => ("constrained.", Token),
        0x17 => ("cpblk", None),
        0x18 => ("initblk", None),
        0x19 => ("no.", U8),
        0x1A => ("rethrow", None),
        0x1C => ("sizeof", Token),
        0x1D => ("refanytype", None),
        0x1E => ("readonly.", None),
        _ => return Option::None,
    };
    Some(pair)
}

/// Lightweight parser extracting `<member name="..."><summary>...</summary></member>` entries
/// from `Stardew Valley.xml` (and similar C# XML doc files).
fn parse_xml_doc_summaries(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<member name=\"") {
        let after = &rest[pos + 14..];
        let Some(end_q) = after.find('"') else { break };
        let raw_name = &after[..end_q];
        // Strip parameter list `( ... )` from method signatures so lookup by M:Type.Method works
        let clean_key = raw_name.split('(').next().unwrap_or(raw_name).to_string();
        let after_tag = &after[end_q..];
        let Some(mem_end) = after_tag.find("</member>") else { break };
        let block = &after_tag[..mem_end];
        if let Some(s_start) = block.find("<summary>") {
            let s_body = &block[s_start + 9..];
            if let Some(s_end) = s_body.find("</summary>") {
                let text = strip_xml_tags(&s_body[..s_end]);
                if !text.is_empty() {
                    map.entry(clean_key).or_insert(text);
                }
            }
        }
        rest = &after_tag[mem_end + 9..];
    }
    map
}

fn strip_xml_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
