use crate::error::{put_u16, put_u32, u16_at, u32_at, Error, Result};

const RES_STRING_POOL: u16 = 0x0001;
const RES_XML: u16 = 0x0003;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_END_ELEMENT: u16 = 0x0103;
const TYPE_STRING: u8 = 0x03;

const ORIGINAL_PACKAGE: &str = "com.discord";

const SPLIT_META_NAMES: [&str; 3] = [
    "com.android.vending.splits",
    "com.android.vending.splits.required",
    "com.android.vending.derived.apk.id",
];
const SPLIT_ATTRS: [&str; 3] = ["requiredSplitTypes", "splitTypes", "isSplitRequired"];
const PREFIX_ATTRS: [&str; 6] = [
    "authorities",
    "permission",
    "readPermission",
    "writePermission",
    "taskAffinity",
    "process",
];

#[derive(Debug, Clone)]
struct Pool {
    strings: Vec<String>,
    utf8: bool,
}

impl Pool {
    fn parse(chunk: &[u8]) -> Result<Self> {
        if u16_at(chunk, 0)? != RES_STRING_POOL {
            return Err(Error::Format("expected string pool chunk".into()));
        }
        let header_size = u16_at(chunk, 2)? as usize;
        let count = u32_at(chunk, 8)? as usize;
        let flags = u32_at(chunk, 16)?;
        let strings_start = u32_at(chunk, 20)? as usize;
        let utf8 = flags & 0x100 != 0;
        let mut strings = Vec::with_capacity(count);
        for index in 0..count {
            let offset = u32_at(chunk, header_size + index * 4)? as usize;
            let mut pos = strings_start
                .checked_add(offset)
                .ok_or_else(|| Error::Format("string offset overflow".into()))?;
            if utf8 {
                let first = *chunk
                    .get(pos)
                    .ok_or_else(|| Error::Format("utf8 string out of bounds".into()))?;
                pos += if first & 0x80 != 0 { 2 } else { 1 };
                let mut len = *chunk
                    .get(pos)
                    .ok_or_else(|| Error::Format("utf8 length out of bounds".into()))?
                    as usize;
                pos += 1;
                if len & 0x80 != 0 {
                    let next = *chunk
                        .get(pos)
                        .ok_or_else(|| Error::Format("utf8 long length out of bounds".into()))?
                        as usize;
                    pos += 1;
                    len = ((len & 0x7f) << 8) | next;
                }
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| Error::Format("utf8 string overflow".into()))?;
                let bytes = chunk
                    .get(pos..end)
                    .ok_or_else(|| Error::Format("utf8 string out of bounds".into()))?;
                strings.push(String::from_utf8_lossy(bytes).into_owned());
            } else {
                let mut len = u16_at(chunk, pos)? as usize;
                pos += 2;
                if len & 0x8000 != 0 {
                    let low = u16_at(chunk, pos)? as usize;
                    pos += 2;
                    len = ((len & 0x7fff) << 16) | low;
                }
                let end = pos
                    .checked_add(len * 2)
                    .ok_or_else(|| Error::Format("utf16 string overflow".into()))?;
                let bytes = chunk
                    .get(pos..end)
                    .ok_or_else(|| Error::Format("utf16 string out of bounds".into()))?;
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect();
                strings.push(String::from_utf16_lossy(&units));
            }
        }
        Ok(Self { strings, utf8 })
    }

    fn write(&self) -> Vec<u8> {
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(self.strings.len());
        for value in &self.strings {
            if self.utf8 {
                let body = value.as_bytes();
                let mut out = Vec::with_capacity(body.len() + 4);
                put_len8(&mut out, value.chars().count());
                put_len8(&mut out, body.len());
                out.extend_from_slice(body);
                out.push(0);
                encoded.push(out);
            } else {
                let units: Vec<u16> = value.encode_utf16().collect();
                let len = units.len();
                let mut out = Vec::with_capacity(len * 2 + 4);
                if len < 0x8000 {
                    out.extend_from_slice(&(len as u16).to_le_bytes());
                } else {
                    out.extend_from_slice(&(0x8000u16 | ((len >> 16) as u16)).to_le_bytes());
                    out.extend_from_slice(&((len & 0xffff) as u16).to_le_bytes());
                }
                for unit in units {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                out.extend_from_slice(&0u16.to_le_bytes());
                encoded.push(out);
            }
        }
        let header_size = 28usize;
        let strings_start = header_size + self.strings.len() * 4;
        let mut data = Vec::new();
        let mut offsets: Vec<u32> = Vec::with_capacity(encoded.len());
        for item in &encoded {
            offsets.push(data.len() as u32);
            data.extend_from_slice(item);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let total_size = strings_start + data.len();
        let mut out = Vec::with_capacity(total_size);
        let mut header = [0u8; 28];
        put_u16(&mut header, 0, RES_STRING_POOL);
        put_u16(&mut header, 2, header_size as u16);
        put_u32(&mut header, 4, total_size as u32);
        put_u32(&mut header, 8, self.strings.len() as u32);
        put_u32(&mut header, 16, if self.utf8 { 0x100 } else { 0 });
        put_u32(&mut header, 20, strings_start as u32);
        out.extend_from_slice(&header);
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(&data);
        out
    }

    fn index_of(&self, value: &str) -> Option<u32> {
        self.strings
            .iter()
            .position(|existing| existing == value)
            .map(|index| index as u32)
    }

    fn intern(&mut self, value: &str) -> u32 {
        if let Some(index) = self.index_of(value) {
            return index;
        }
        self.strings.push(value.to_owned());
        (self.strings.len() - 1) as u32
    }
}

fn put_len8(out: &mut Vec<u8>, value: usize) {
    if value < 128 {
        out.push(value as u8);
    } else {
        out.push(((value >> 8) as u8) | 0x80);
        out.push((value & 0xff) as u8);
    }
}

fn chunk_ranges(data: &[u8]) -> Result<Vec<std::ops::Range<usize>>> {
    if data.len() < 8 || u16_at(data, 0)? != RES_XML {
        return Err(Error::Format("not a binary AndroidManifest.xml".into()));
    }
    let mut offset = u16_at(data, 2)? as usize;
    let mut ranges = Vec::new();
    while offset < data.len() {
        let size = u32_at(data, offset + 4)? as usize;
        if size < 8 || offset + size > data.len() {
            return Err(Error::Format("invalid XML chunk size".into()));
        }
        ranges.push(offset..offset + size);
        offset += size;
    }
    Ok(ranges)
}

fn rewrite_prefixed(value: &str, original: &str, package: &str) -> String {
    if value == original {
        return package.to_owned();
    }
    if let Some(rest) = value.strip_prefix(original) {
        if rest.starts_with('.') || rest.starts_with(':') {
            return format!("{package}{rest}");
        }
    }
    let mut changed = false;
    let joined: Vec<String> = value
        .split(';')
        .map(|part| match part.strip_prefix(original) {
            Some(rest) if rest.starts_with('.') => {
                changed = true;
                format!("{package}{rest}")
            }
            _ => part.to_owned(),
        })
        .collect();
    if changed {
        joined.join(";")
    } else {
        value.to_owned()
    }
}

/// Returns the `package` attribute of the `<manifest>` element, if present.
pub fn manifest_package(input: &[u8]) -> Result<Option<String>> {
    let mut pool: Option<Pool> = None;
    for range in chunk_ranges(input)? {
        let chunk = &input[range];
        let kind = u16_at(chunk, 0)?;
        if kind == RES_STRING_POOL {
            pool = Some(Pool::parse(chunk)?);
            continue;
        }
        if kind != RES_XML_START_ELEMENT {
            continue;
        }
        let Some(pool) = pool.as_ref() else { continue };
        let tag = pool
            .strings
            .get(u32_at(chunk, 20)? as usize)
            .cloned()
            .unwrap_or_default();
        if tag != "manifest" {
            continue;
        }
        let attr_start = u16_at(chunk, 24)? as usize;
        let attr_size = u16_at(chunk, 26)? as usize;
        let attr_count = u16_at(chunk, 28)? as usize;
        let start = 16 + attr_start;
        for index in 0..attr_count {
            let at = start + index * attr_size;
            let name = pool
                .strings
                .get(u32_at(chunk, at + 4)? as usize)
                .cloned()
                .unwrap_or_default();
            if name == "package" && chunk.get(at + 15) == Some(&TYPE_STRING) {
                return Ok(pool.strings.get(u32_at(chunk, at + 16)? as usize).cloned());
            }
        }
    }
    Ok(None)
}

/// Rewrites a base split's binary manifest so it installs as a standalone app
/// with `package` as its application id. Class names are left untouched; the
/// package prefix is only replaced in package-identifying attributes.
pub fn edit_manifest(input: &[u8], package: &str) -> Result<Vec<u8>> {
    if package.is_empty() || package.len() > 100 || !package.contains('.') {
        return Err(Error::Format(format!("invalid package name {package:?}")));
    }
    let ranges = chunk_ranges(input)?;
    let mut pool: Option<Pool> = None;
    let mut out_chunks: Vec<Vec<u8>> = Vec::with_capacity(ranges.len());
    let mut skip_depth = 0usize;
    let mut renamed = false;
    for range in ranges {
        let chunk = &input[range];
        let kind = u16_at(chunk, 0)?;
        if pool.is_none() && kind == RES_STRING_POOL {
            pool = Some(Pool::parse(chunk)?);
            out_chunks.push(Vec::new());
            continue;
        }
        if kind == RES_XML_END_ELEMENT {
            if skip_depth > 0 {
                skip_depth -= 1;
                continue;
            }
            out_chunks.push(chunk.to_vec());
            continue;
        }
        if kind != RES_XML_START_ELEMENT {
            if skip_depth == 0 {
                out_chunks.push(chunk.to_vec());
            }
            continue;
        }
        if skip_depth > 0 {
            skip_depth += 1;
            continue;
        }
        let Some(pool_ref) = pool.as_mut() else {
            return Err(Error::Format("manifest element before string pool".into()));
        };
        let attr_start = u16_at(chunk, 24)? as usize;
        let attr_size = u16_at(chunk, 26)? as usize;
        let attr_count = u16_at(chunk, 28)? as usize;
        let header_len = 16 + attr_start;
        if attr_size < 20 || header_len + attr_size * attr_count > chunk.len() {
            return Err(Error::Format("invalid XML attributes".into()));
        }
        let tag = pool_ref
            .strings
            .get(u32_at(chunk, 20)? as usize)
            .cloned()
            .unwrap_or_default();
        let mut attrs = chunk[header_len..header_len + attr_size * attr_count].to_vec();
        let mut keep: Vec<usize> = Vec::with_capacity(attr_count);
        let mut drop_element = false;
        for index in 0..attr_count {
            let at = index * attr_size;
            let name = pool_ref
                .strings
                .get(u32_at(&attrs, at + 4)? as usize)
                .cloned()
                .unwrap_or_default();
            if matches!(tag.as_str(), "manifest" | "application") && SPLIT_ATTRS.contains(&name.as_str()) {
                continue;
            }
            if attrs[at + 15] == TYPE_STRING {
                let value_index = u32_at(&attrs, at + 16)? as usize;
                let value = pool_ref.strings.get(value_index).cloned().unwrap_or_default();
                if tag == "meta-data" && name == "name" && SPLIT_META_NAMES.contains(&value.as_str()) {
                    drop_element = true;
                    break;
                }
                let replacement = if tag == "manifest" && name == "package" {
                    if value != ORIGINAL_PACKAGE {
                        return Err(Error::Format(format!(
                            "unexpected base package {value:?}, expected {ORIGINAL_PACKAGE}"
                        )));
                    }
                    renamed = true;
                    package.to_owned()
                } else if PREFIX_ATTRS.contains(&name.as_str())
                    || (name == "name"
                        && matches!(
                            tag.as_str(),
                            "permission" | "uses-permission" | "uses-permission-sdk-23"
                        ))
                {
                    rewrite_prefixed(&value, ORIGINAL_PACKAGE, package)
                } else if (name == "name" || name == "targetActivity") && value.starts_with('.') {
                    format!("{ORIGINAL_PACKAGE}{value}")
                } else {
                    value
                };
                if replacement != pool_ref.strings.get(value_index).cloned().unwrap_or_default() {
                    let new_index = pool_ref.intern(&replacement);
                    put_u32(&mut attrs, at + 8, new_index);
                    put_u32(&mut attrs, at + 16, new_index);
                }
            }
            keep.push(index);
        }
        if drop_element {
            skip_depth = 1;
            continue;
        }
        let mut rebuilt = Vec::with_capacity(header_len + keep.len() * attr_size);
        rebuilt.extend_from_slice(&chunk[..header_len]);
        for index in keep {
            let at = index * attr_size;
            rebuilt.extend_from_slice(&attrs[at..at + attr_size]);
        }
        let kept_count = ((rebuilt.len() - header_len) / attr_size) as u16;
        let rebuilt_len = rebuilt.len() as u32;
        put_u16(&mut rebuilt, 26, attr_size as u16);
        put_u16(&mut rebuilt, 28, kept_count);
        put_u32(&mut rebuilt, 4, rebuilt_len);
        out_chunks.push(rebuilt);
    }
    let pool = pool.ok_or_else(|| Error::Format("manifest has no string pool".into()))?;
    if let Some(first) = out_chunks.iter_mut().find(|chunk| chunk.is_empty()) {
        *first = pool.write();
    }
    if !renamed {
        return Err(Error::Format(
            "manifest has no com.discord package attribute".into(),
        ));
    }
    let body: Vec<u8> = out_chunks.concat();
    let mut out = Vec::with_capacity(8 + body.len());
    put_u16(&mut out, 0, RES_XML);
    put_u16(&mut out, 2, 8);
    out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Rewrites the package name stored in a resources.arsc package chunk in place.
pub fn patch_resources_package(data: &mut [u8], package: &str) -> Result<()> {
    let header_size = u16_at(data, 2)? as usize;
    let units: Vec<u16> = package.encode_utf16().collect();
    if units.len() > 127 {
        return Err(Error::Format("package name too long for resources.arsc".into()));
    }
    let mut offset = header_size;
    while offset + 8 <= data.len() {
        let kind = u16_at(data, offset)?;
        let size = u32_at(data, offset + 4)? as usize;
        if size < 8 || offset + size > data.len() {
            return Err(Error::Format("invalid resources.arsc chunk".into()));
        }
        if kind == 0x0200 {
            if offset + 12 + 256 > data.len() {
                return Err(Error::Format("truncated resources.arsc package chunk".into()));
            }
            let name_field = &mut data[offset + 12..offset + 12 + 256];
            name_field.fill(0);
            for (index, unit) in units.iter().enumerate() {
                let at = index * 2;
                name_field[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            }
            return Ok(());
        }
        offset += size;
    }
    Err(Error::NotFound("package chunk in resources.arsc".into()))
}
