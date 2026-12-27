use sha1::{Digest, Sha1};

use crate::error::{put_u32, u16_at, u32_at, Error, Result};

pub const LAUNCHER_CLASS: &str = "Lcom/discord/phoenix_launch/PhoenixLaunch;";
pub const PREF_KEY: &str = "launch_client";
pub const PREF_VALUE: &str = "phoenix";
const SHARED_PREFS: &str = "Landroid/content/SharedPreferences;";

struct Layout {
    strings_size: usize,
    strings_off: usize,
    types_off: usize,
    methods_size: usize,
    methods_off: usize,
    classes_size: usize,
    classes_off: usize,
}

impl Layout {
    fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 0x70 || &data[..4] != b"dex\n" {
            return Err(Error::Format("not a DEX file".into()));
        }
        let layout = Self {
            strings_size: u32_at(data, 56)? as usize,
            strings_off: u32_at(data, 60)? as usize,
            types_off: u32_at(data, 68)? as usize,
            methods_size: u32_at(data, 88)? as usize,
            methods_off: u32_at(data, 92)? as usize,
            classes_size: u32_at(data, 96)? as usize,
            classes_off: u32_at(data, 100)? as usize,
        };
        let bound = |count: usize, off: usize, stride: usize| -> Result<()> {
            let end = off
                .checked_add(count.checked_mul(stride).ok_or_else(|| Error::Format("dex table overflow".into()))?)
                .ok_or_else(|| Error::Format("dex table overflow".into()))?;
            if end > data.len() {
                return Err(Error::Format("dex table out of bounds".into()));
            }
            Ok(())
        };
        bound(layout.strings_size, layout.strings_off, 4)?;
        bound(layout.methods_size, layout.methods_off, 8)?;
        bound(layout.classes_size, layout.classes_off, 32)?;
        Ok(layout)
    }

    fn string(&self, data: &[u8], id: usize) -> Result<String> {
        if id >= self.strings_size {
            return Err(Error::Format(format!("dex string id {id} out of range")));
        }
        let mut pos = u32_at(data, self.strings_off + id * 4)? as usize;
        while *data
            .get(pos)
            .ok_or_else(|| Error::Format("dex string header out of bounds".into()))?
            & 0x80
            != 0
        {
            pos += 1;
        }
        pos += 1;
        let tail = data
            .get(pos..)
            .ok_or_else(|| Error::Format("dex string data out of bounds".into()))?;
        let end = tail
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| Error::Format("unterminated dex string".into()))?;
        Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
    }

    fn type_name(&self, data: &[u8], id: usize) -> Result<String> {
        let size = u32_at(data, 64)? as usize;
        if id >= size {
            return Err(Error::Format(format!("dex type id {id} out of range")));
        }
        let string_id = u32_at(data, self.types_off + id * 4)? as usize;
        self.string(data, string_id)
    }

    fn method(&self, data: &[u8], id: usize) -> Result<(String, String)> {
        if id >= self.methods_size {
            return Err(Error::Format(format!("dex method id {id} out of range")));
        }
        let at = self.methods_off + id * 8;
        let class = self.type_name(data, u16_at(data, at)? as usize)?;
        let name = self.string(data, u32_at(data, at + 4)? as usize)?;
        Ok((class, name))
    }
}

struct Site {
    insns_start: usize,
    invoke_unit: usize,
    result_reg: u16,
}

struct Scan {
    phoenix_idx: u16,
    sites: Vec<Site>,
}

fn scan(data: &[u8]) -> Result<Scan> {
    let layout = Layout::parse(data)?;
    let mut class_data_offsets = Vec::new();
    for class_index in 0..layout.classes_size {
        let def = layout.classes_off + class_index * 32;
        let class_type = layout.type_name(data, u32_at(data, def)? as usize)?;
        if class_type == LAUNCHER_CLASS {
            let class_data = u32_at(data, def + 24)? as usize;
            if class_data != 0 {
                class_data_offsets.push(class_data);
            }
        }
    }
    if class_data_offsets.is_empty() {
        return Ok(Scan {
            phoenix_idx: 0,
            sites: Vec::new(),
        });
    }

    let mut phoenix_idx = None;
    for id in 0..layout.strings_size {
        if layout.string(data, id)? == PREF_VALUE {
            if id <= 0xffff {
                phoenix_idx = Some(id as u16);
                break;
            }
        }
    }
    let phoenix_idx = phoenix_idx.ok_or_else(|| Error::NotFound(format!("dex string {PREF_VALUE:?}")))?;

    let mut sites = Vec::new();
    for class_data in class_data_offsets {
        let mut pos = class_data;
        let static_fields = uleb(data, &mut pos)?;
        let instance_fields = uleb(data, &mut pos)?;
        let direct_methods = uleb(data, &mut pos)?;
        let virtual_methods = uleb(data, &mut pos)?;
        for _ in 0..static_fields.saturating_add(instance_fields) {
            uleb(data, &mut pos)?;
            uleb(data, &mut pos)?;
        }
        for _ in 0..direct_methods.saturating_add(virtual_methods) {
            let _method_diff = uleb(data, &mut pos)?;
            let _access = uleb(data, &mut pos)?;
            let code_off = uleb(data, &mut pos)? as usize;
            if code_off == 0 {
                continue;
            }
            if code_off + 16 > data.len() {
                return Err(Error::Format("dex code item out of bounds".into()));
            }
            let insns_start = code_off + 16;
            let insns_size = u32_at(data, code_off + 12)? as usize;
            let insns_end = insns_start
                .checked_add(insns_size.checked_mul(2).ok_or_else(|| Error::Format("dex insns overflow".into()))?)
                .ok_or_else(|| Error::Format("dex insns overflow".into()))?;
            if insns_end > data.len() {
                return Err(Error::Format("dex insns out of bounds".into()));
            }
            let unit = |index: usize| -> u16 {
                let at = insns_start + index * 2;
                u16::from_le_bytes([data[at], data[at + 1]])
            };
            let mut i = 0usize;
            while i + 1 < insns_size {
                let first = unit(i);
                if first & 0xff != 0x1a {
                    i += 1;
                    continue;
                }
                let key_reg = (first >> 8) & 0xff;
                let key_string = unit(i + 1) as usize;
                let is_key = layout
                    .string(data, key_string)
                    .map(|value| value == PREF_KEY)
                    .unwrap_or(false);
                if !is_key {
                    i += 1;
                    continue;
                }
                let window_end = (i + 10).min(insns_size);
                let mut j = i + 2;
                let mut jumped = false;
                while j + 3 < window_end {
                    let call = unit(j);
                    let opcode = call & 0xff;
                    if (0x6e..=0x72).contains(&opcode) {
                        let method_id = unit(j + 1) as usize;
                        let (class, name) = layout.method(data, method_id)?;
                        if class == SHARED_PREFS && name == "getString" {
                            let count = usize::from((call >> 12) & 0xf);
                            let args = unit(j + 2);
                            let regs = [
                                args & 0xf,
                                (args >> 4) & 0xf,
                                (args >> 8) & 0xf,
                                (args >> 12) & 0xf,
                                (call >> 8) & 0xf,
                            ];
                            let follow = unit(j + 3);
                            if (2..=5).contains(&count)
                                && key_reg < 16
                                && regs[1] == key_reg
                                && follow & 0xff == 0x0c
                            {
                                sites.push(Site {
                                    insns_start,
                                    invoke_unit: j,
                                    result_reg: (follow >> 8) & 0xff,
                                });
                                i = j + 3;
                                jumped = true;
                                break;
                            }
                        }
                    }
                    j += 1;
                }
                if !jumped {
                    i += 1;
                }
            }
        }
    }
    Ok(Scan { phoenix_idx, sites })
}

fn uleb(data: &[u8], pos: &mut usize) -> Result<u32> {
    let mut result: u32 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| Error::Format("dex uleb128 out of bounds".into()))?;
        *pos += 1;
        if shift >= 32 {
            return Err(Error::Format("dex uleb128 too long".into()));
        }
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn write_unit(data: &mut [u8], insns_start: usize, index: usize, value: u16) {
    let at = insns_start + index * 2;
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// Number of launcher preference call sites found in a DEX file (0 if the
/// Phoenix launcher class is absent from this dex).
pub fn launch_site_count(data: &[u8]) -> Result<usize> {
    Ok(scan(data)?.sites.len())
}

/// Forces the Phoenix launcher preference lookup to resolve to `"phoenix"`.
///
/// Every `SharedPreferences.getString("launch_client", default)` call inside
/// `PhoenixLaunch` is replaced in place (same instruction count, so branch
/// targets and try ranges stay valid) by a `const-string` of the result
/// register. Returns the number of rewritten call sites.
pub fn patch_launch_preference(data: &mut [u8]) -> Result<usize> {
    let found = scan(data)?;
    if found.sites.is_empty() {
        return Ok(0);
    }
    for site in &found.sites {
        let unit0 = 0x1a | (site.result_reg << 8);
        write_unit(data, site.insns_start, site.invoke_unit, unit0);
        write_unit(data, site.insns_start, site.invoke_unit + 1, found.phoenix_idx);
        write_unit(data, site.insns_start, site.invoke_unit + 2, 0);
        write_unit(data, site.insns_start, site.invoke_unit + 3, 0);
    }
    refresh_integrity(data);
    Ok(found.sites.len())
}

/// Recomputes the DEX header SHA-1 signature and Adler-32 checksum.
pub fn refresh_integrity(data: &mut [u8]) {
    if data.len() < 32 {
        return;
    }
    let digest = Sha1::digest(&data[32..]);
    data[12..32].copy_from_slice(&digest);
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in &data[12..] {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    put_u32(data, 8, (b << 16) | a);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dex_string(value: &str) -> Vec<u8> {
        let mut out = vec![value.chars().count() as u8];
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        out
    }

    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn build_fixture() -> Vec<u8> {
        let strings = [
            "Lcom/discord/phoenix_launch/PhoenixLaunch;",
            "Ljava/lang/Object;",
            "Landroid/content/SharedPreferences;",
            "launch_client",
            "phoenix",
            "getString",
        ];
        let type_ids = [0usize, 1, 2];
        let method_ids = [(2usize, 5usize)];

        let header_size = 0x70usize;
        let string_ids_off = header_size;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let method_ids_off = type_ids_off + type_ids.len() * 4;
        let class_defs_off = method_ids_off + method_ids.len() * 8;
        let string_data_off = class_defs_off + 32;
        let mut cursor = string_data_off;
        let mut offsets = Vec::new();
        let mut blob = Vec::new();
        for value in strings {
            offsets.push(cursor as u32);
            let encoded = dex_string(value);
            cursor += encoded.len();
            blob.extend_from_slice(&encoded);
        }
        let class_data_off = cursor;
        // static 0, instance 0, direct 1, virtual 0; method diff 0, public static, code_off
        let mut class_data = vec![0u8, 0, 1, 0, 0, 0x09];
        let code_off = class_data_off + 8;
        encode_uleb(code_off, &mut class_data);
        assert_eq!(class_data.len(), 8, "fixture code_off must stay a 2-byte uleb");
        cursor = code_off;
        let mut code = Vec::new();
        push_u16(&mut code, 3); // registers
        push_u16(&mut code, 3); // ins
        push_u16(&mut code, 0); // outs
        push_u16(&mut code, 0); // tries
        push_u32(&mut code, 0); // debug
        push_u32(&mut code, 8); // insns_size
        let units: [u16; 8] = [
            0x011a, 3, // const-string v1, "launch_client"
            0x0212, // const/4 v2, #0
            0x3072, 0, 0x0210, // invoke-interface {v0, v1, v2}, getString
            0x030c, // move-result-object v3
            0x0311, // return-object v3
        ];
        for unit in units {
            push_u16(&mut code, unit);
        }
        cursor += code.len();

        let mut out = vec![0u8; cursor];
        out[..8].copy_from_slice(b"dex\n035\0");
        push_into(&mut out, 32, &[0xab; 32]);
        push_into(&mut out, 56, &(strings.len() as u32).to_le_bytes());
        push_into(&mut out, 60, &(string_ids_off as u32).to_le_bytes());
        push_into(&mut out, 64, &(type_ids.len() as u32).to_le_bytes());
        push_into(&mut out, 68, &(type_ids_off as u32).to_le_bytes());
        push_into(&mut out, 88, &(method_ids.len() as u32).to_le_bytes());
        push_into(&mut out, 92, &(method_ids_off as u32).to_le_bytes());
        push_into(&mut out, 96, &1u32.to_le_bytes());
        push_into(&mut out, 100, &(class_defs_off as u32).to_le_bytes());
        for (i, value) in offsets.iter().enumerate() {
            push_into(&mut out, string_ids_off + i * 4, &value.to_le_bytes());
        }
        for (i, value) in type_ids.iter().enumerate() {
            push_into(&mut out, type_ids_off + i * 4, &(*value as u32).to_le_bytes());
        }
        for (i, (class_id, name_id)) in method_ids.iter().enumerate() {
            let at = method_ids_off + i * 8;
            push_into(&mut out, at, &(*class_id as u16).to_le_bytes());
            push_into(&mut out, at + 2, &0u16.to_le_bytes());
            push_into(&mut out, at + 4, &(*name_id as u32).to_le_bytes());
        }
        push_into(&mut out, string_data_off, &blob);
        push_into(&mut out, class_defs_off, &0u32.to_le_bytes());
        push_into(&mut out, class_defs_off + 4, &0x1u32.to_le_bytes());
        push_into(&mut out, class_defs_off + 8, &1u32.to_le_bytes());
        push_into(&mut out, class_defs_off + 24, &(class_data_off as u32).to_le_bytes());
        push_into(&mut out, class_data_off, &class_data);
        push_into(&mut out, code_off, &code);
        refresh_integrity(&mut out);
        out
    }

    fn push_into(out: &mut [u8], at: usize, bytes: &[u8]) {
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn encode_uleb(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    #[test]
    fn rewrites_launcher_preference_lookup() {
        let mut dex = build_fixture();
        assert_eq!(launch_site_count(&dex).unwrap(), 1);
        let patched = patch_launch_preference(&mut dex).unwrap();
        assert_eq!(patched, 1);
        assert_eq!(launch_site_count(&dex).unwrap(), 0);
        // Locate the rewritten instruction sequence in the code item.
        let mut needle = Vec::new();
        for unit in [0x031au16, 4, 0, 0, 0x0311] {
            needle.extend_from_slice(&unit.to_le_bytes());
        }
        let pos = dex
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("patched launcher code");
        let insns_start = pos;
        let unit = |i: usize| u16::from_le_bytes([dex[insns_start + i * 2], dex[insns_start + i * 2 + 1]]);
        assert_eq!(unit(0), 0x031a);
        assert_eq!(unit(1), 4);
        assert_eq!(unit(2), 0);
        assert_eq!(unit(3), 0);
        assert_eq!(unit(4), 0x0311);
        // Integrity header was refreshed.
        let mut expected = dex.clone();
        let saved_sig = expected[12..32].to_vec();
        let saved_sum = expected[8..12].to_vec();
        expected[12..32].fill(0);
        expected[8..12].fill(0);
        refresh_integrity(&mut expected);
        assert_eq!(expected[12..32], saved_sig[..]);
        assert_eq!(expected[8..12], saved_sum[..]);
    }

    #[test]
    fn rejects_non_dex() {
        assert!(matches!(Layout::parse(b"not a dex"), Err(Error::Format(_))));
    }
}
