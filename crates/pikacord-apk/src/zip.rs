use std::io::{Cursor, Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::error::{put_u16, put_u32, u16_at, u32_at, Error, Result};

const LOCAL_HEADER: u32 = 0x0403_4b50;
const CENTRAL_HEADER: u32 = 0x0201_4b50;
const END_OF_CENTRAL: u32 = 0x0605_4b50;
const UTF8_FLAG: u16 = 0x0800;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub size: u32,
    pub unix_mode: u32,
    pub data: Vec<u8>,
    pub data_offset: usize,
    pub local_extra_len: u16,
}

impl Entry {
    pub fn is_stored(&self) -> bool {
        self.method == 0
    }

    pub fn read_all(&self) -> Result<Vec<u8>> {
        if self.method == 0 {
            if self.data.len() != self.size as usize {
                return Err(Error::Format(format!("{}: stored size mismatch", self.name)));
            }
            return Ok(self.data.clone());
        }
        if self.method != 8 {
            return Err(Error::Unsupported(format!(
                "{}: zip method {}",
                self.name, self.method
            )));
        }
        let mut out = Vec::with_capacity(self.size as usize);
        DeflateDecoder::new(Cursor::new(&self.data))
            .read_to_end(&mut out)
            .map_err(|err| Error::Format(format!("{}: inflate: {err}", self.name)))?;
        if out.len() != self.size as usize {
            return Err(Error::Format(format!(
                "{}: inflated size {}, expected {}",
                self.name,
                out.len(),
                self.size
            )));
        }
        Ok(out)
    }

    pub fn set_bytes(&mut self, bytes: &[u8], compress: bool) {
        self.crc = crc32fast::hash(bytes);
        self.size = bytes.len() as u32;
        if compress {
            self.method = 8;
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(6));
            encoder.write_all(bytes).expect("writing to Vec cannot fail");
            self.data = encoder.finish().expect("writing to Vec cannot fail");
        } else {
            self.method = 0;
            self.data = bytes.to_vec();
        }
    }
}

#[derive(Debug)]
pub struct ApkZip {
    pub entries: Vec<Entry>,
}

impl ApkZip {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 22 {
            return Err(Error::Format("file too short for zip".into()));
        }
        let mut eocd = None;
        let lowest = bytes.len().saturating_sub(22 + 0xffff);
        for offset in (lowest..=bytes.len() - 22).rev() {
            if u32_at(bytes, offset)? == END_OF_CENTRAL {
                if bytes.len() - offset == 22 {
                    eocd = Some(offset);
                    break;
                }
            }
        }
        let eocd = eocd.ok_or_else(|| Error::Format("zip end record not found".into()))?;
        let total = u16_at(bytes, eocd + 10)? as usize;
        let dir_size = u32_at(bytes, eocd + 12)? as usize;
        let dir_offset = u32_at(bytes, eocd + 16)? as usize;
        if dir_offset.checked_add(dir_size).map_or(true, |end| end > bytes.len()) {
            return Err(Error::Format("central directory out of bounds".into()));
        }
        let mut entries = Vec::with_capacity(total);
        let mut pos = dir_offset;
        let dir_end = dir_offset + dir_size;
        for _ in 0..total {
            if pos + 46 > dir_end || u32_at(bytes, pos)? != CENTRAL_HEADER {
                return Err(Error::Format("invalid central directory entry".into()));
            }
            let method = u16_at(bytes, pos + 10)?;
            let crc = u32_at(bytes, pos + 16)?;
            let compressed_size = u32_at(bytes, pos + 20)? as usize;
            let size = u32_at(bytes, pos + 24)?;
            let name_len = u16_at(bytes, pos + 28)? as usize;
            let extra_len = u16_at(bytes, pos + 30)? as usize;
            let comment_len = u16_at(bytes, pos + 32)? as usize;
            let external_attrs = u32_at(bytes, pos + 38)?;
            let local_offset = u32_at(bytes, pos + 42)? as usize;
            let name_bytes = bytes
                .get(pos + 46..pos + 46 + name_len)
                .ok_or_else(|| Error::Format("entry name out of bounds".into()))?;
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            if local_offset + 30 > bytes.len() || u32_at(bytes, local_offset)? != LOCAL_HEADER {
                return Err(Error::Format(format!("{name}: invalid local header")));
            }
            let local_name_len = u16_at(bytes, local_offset + 26)? as usize;
            let local_extra_len = u16_at(bytes, local_offset + 28)? as usize;
            let data_offset = local_offset + 30 + local_name_len + local_extra_len;
            let data = bytes
                .get(data_offset..data_offset + compressed_size)
                .ok_or_else(|| Error::Format(format!("{name}: compressed data out of bounds")))?
                .to_vec();
            let unix_mode = external_attrs >> 16;
            entries.push(Entry {
                name,
                method,
                crc,
                size,
                unix_mode,
                data,
                data_offset,
                local_extra_len: local_extra_len as u16,
            });
            pos += 46 + name_len + extra_len + comment_len;
        }
        Ok(Self { entries })
    }

    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|entry| entry.name == name)
    }

    pub fn upsert(&mut self, name: &str, bytes: &[u8], compress: bool) {
        if let Some(entry) = self.get_mut(name) {
            entry.set_bytes(bytes, compress);
            return;
        }
        let mut entry = Entry {
            name: name.to_owned(),
            method: 0,
            crc: 0,
            size: 0,
            unix_mode: 0o100644,
            data: Vec::new(),
            data_offset: 0,
            local_extra_len: 0,
        };
        entry.set_bytes(bytes, compress);
        self.entries.push(entry);
    }

    pub fn remove(&mut self, name: &str) {
        self.entries.retain(|entry| entry.name != name);
    }

    pub fn write(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for entry in &self.entries {
            if entry.name.is_empty() {
                continue;
            }
            if entry.data.len() > u32::MAX as usize || entry.size == u32::MAX {
                return Err(Error::Unsupported("ZIP64 entry".into()));
            }
            let name = entry.name.as_bytes();
            let alignment = if entry.method == 0 {
                if entry.name.ends_with(".so") {
                    16384usize
                } else if entry.name == "resources.arsc" {
                    4usize
                } else {
                    1usize
                }
            } else {
                1usize
            };
            let local_offset = out.len();
            let start = local_offset + 30 + name.len();
            let mut extra: Vec<u8> = Vec::new();
            if alignment > 1 {
                let padding = (alignment - ((start + 6) % alignment)) % alignment;
                extra.extend_from_slice(&0xd935u16.to_le_bytes());
                extra.extend_from_slice(&((2 + padding) as u16).to_le_bytes());
                extra.extend_from_slice(&(alignment as u16).to_le_bytes());
                extra.resize(6 + padding, 0);
                debug_assert_eq!((start + extra.len()) % alignment, 0);
            }
            if entry.method != 0 && entry.method != 8 {
                return Err(Error::Unsupported(format!(
                    "{}: zip method {}",
                    entry.name, entry.method
                )));
            }
            let flags = UTF8_FLAG;
            let mut local = [0u8; 30];
            put_u32(&mut local, 0, LOCAL_HEADER);
            put_u16(&mut local, 4, 20);
            put_u16(&mut local, 6, flags);
            put_u16(&mut local, 8, entry.method);
            put_u16(&mut local, 10, 0);
            put_u16(&mut local, 12, 0x21);
            put_u32(&mut local, 14, entry.crc);
            put_u32(&mut local, 18, entry.data.len() as u32);
            put_u32(&mut local, 22, entry.size);
            put_u16(&mut local, 26, name.len() as u16);
            put_u16(&mut local, 28, extra.len() as u16);
            out.extend_from_slice(&local);
            out.extend_from_slice(name);
            out.extend_from_slice(&extra);
            out.extend_from_slice(&entry.data);

            let mut record = [0u8; 46];
            put_u32(&mut record, 0, CENTRAL_HEADER);
            put_u16(&mut record, 4, 0x0314);
            put_u16(&mut record, 6, 20);
            put_u16(&mut record, 8, flags);
            put_u16(&mut record, 10, entry.method);
            put_u16(&mut record, 12, 0);
            put_u16(&mut record, 14, 0x21);
            put_u32(&mut record, 16, entry.crc);
            put_u32(&mut record, 20, entry.data.len() as u32);
            put_u32(&mut record, 24, entry.size);
            put_u16(&mut record, 28, name.len() as u16);
            put_u16(&mut record, 30, 0);
            put_u16(&mut record, 32, 0);
            put_u16(&mut record, 34, 0);
            put_u16(&mut record, 36, 0);
            put_u32(&mut record, 38, (entry.unix_mode & 0xffff) << 16);
            put_u32(&mut record, 42, local_offset as u32);
            central.extend_from_slice(&record);
            central.extend_from_slice(name);
        }
        if self.entries.len() >= 0xffff {
            return Err(Error::Unsupported("too many zip entries".into()));
        }
        let dir_offset = out.len();
        out.extend_from_slice(&central);
        if dir_offset > u32::MAX as usize || dir_offset + central.len() > u32::MAX as usize {
            return Err(Error::Unsupported("ZIP64 archive".into()));
        }
        let mut end = [0u8; 22];
        put_u32(&mut end, 0, END_OF_CENTRAL);
        put_u16(&mut end, 8, self.entries.len() as u16);
        put_u16(&mut end, 10, self.entries.len() as u16);
        put_u32(&mut end, 12, central.len() as u32);
        put_u32(&mut end, 16, dir_offset as u32);
        out.extend_from_slice(&end);
        Ok(out)
    }
}

pub fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    u32_at(data, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_aligns_native_libs() {
        let mut archive = ApkZip {
            entries: Vec::new(),
        };
        archive.upsert("AndroidManifest.xml", b"manifest-placeholder", false);
        let dex = b"dex\n035\0".repeat(100);
        archive.upsert("classes.dex", &dex, true);
        let blob = vec![0x5au8; 4096];
        archive.upsert("lib/arm64-v8a/libpkc.so", &blob, false);

        let written = archive.write().unwrap();
        let parsed = ApkZip::read(&written).unwrap();
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.get("AndroidManifest.xml").unwrap().read_all().unwrap(), b"manifest-placeholder");
        assert_eq!(parsed.get("classes.dex").unwrap().read_all().unwrap(), dex);
        let lib = parsed.get("lib/arm64-v8a/libpkc.so").unwrap();
        assert!(lib.is_stored());
        assert_eq!(lib.data_offset % 16384, 0);
        assert_eq!(lib.read_all().unwrap(), blob);

        let mut again = ApkZip::read(&written).unwrap();
        let replacement = b"#!";
        again.get_mut("classes.dex").unwrap().set_bytes(replacement, false);
        let written2 = again.write().unwrap();
        let parsed2 = ApkZip::read(&written2).unwrap();
        assert_eq!(parsed2.get("classes.dex").unwrap().read_all().unwrap(), b"#!");
        assert!(parsed2.get("classes.dex").unwrap().is_stored());
    }
}
