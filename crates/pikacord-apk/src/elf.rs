use crate::error::{u16_at, u32_at, u64_at, Error, Result};

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const SHT_DYNAMIC: u32 = 6;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Elf32,
    Elf64,
}

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub class: Class,
    pub machine: u16,
    pub shoff: u64,
    pub shentsize: u16,
    pub shnum: u16,
    pub phoff: u64,
    pub phentsize: u16,
    pub phnum: u16,
    pub shstrndx: u16,
}

impl Header {
    pub fn word_size(self) -> usize {
        match self.class {
            Class::Elf32 => 4,
            Class::Elf64 => 8,
        }
    }
}

pub fn header(data: &[u8]) -> Result<Header> {
    if data.len() < 52 || data[..4] != ELF_MAGIC {
        return Err(Error::Format("not an ELF file".into()));
    }
    let class = match data[4] {
        1 => Class::Elf32,
        2 => Class::Elf64,
        other => return Err(Error::Format(format!("ELF class {other}"))),
    };
    if data[5] != 1 {
        return Err(Error::Unsupported("big-endian ELF".into()));
    }
    let machine = u16_at(data, 18)?;
    Ok(match class {
        Class::Elf64 => Header {
            class,
            machine,
            shoff: u64_at(data, 40)?,
            shentsize: u16_at(data, 58)?,
            shnum: u16_at(data, 60)?,
            phoff: u64_at(data, 32)?,
            phentsize: u16_at(data, 54)?,
            phnum: u16_at(data, 56)?,
            shstrndx: u16_at(data, 62)?,
        },
        Class::Elf32 => Header {
            class,
            machine,
            shoff: u32_at(data, 32)? as u64,
            shentsize: u16_at(data, 46)?,
            shnum: u16_at(data, 48)?,
            phoff: u32_at(data, 28)? as u64,
            phentsize: u16_at(data, 42)?,
            phnum: u16_at(data, 44)?,
            shstrndx: u16_at(data, 50)?,
        },
    })
}

#[derive(Debug, Clone, Copy)]
pub struct Section {
    pub kind: u32,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
}

#[derive(Debug, Clone)]
pub struct NamedSection {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entry_size: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Segment {
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
}

/// Reads the section table including names from `.shstrtab`.
pub fn named_sections(data: &[u8], h: Header) -> Result<Vec<NamedSection>> {
    let min_size = match h.class {
        Class::Elf64 => 64,
        Class::Elf32 => 40,
    };
    if h.shnum == 0 || h.shoff == 0 || h.shstrndx == 0 {
        return Ok(Vec::new());
    }
    let table = sections(data, h)?;
    let stride = h.shentsize as usize;
    let base = h.shoff as usize;
    let names_section = *table
        .get(h.shstrndx as usize)
        .ok_or_else(|| Error::Format("section name table index out of range".into()))?;
    let names = data
        .get(names_section.offset as usize..(names_section.offset + names_section.size) as usize)
        .ok_or_else(|| Error::Format("section name table out of bounds".into()))?;
    let mut out = Vec::with_capacity(table.len());
    for index in 0..table.len() {
        let at = base + index * stride;
        let name_at = if h.class == Class::Elf64 {
            u32_at(data, at)?
        } else {
            u32_at(data, at)?
        } as usize;
        let tail = names
            .get(name_at..)
            .ok_or_else(|| Error::Format("section name offset out of bounds".into()))?;
        let end = tail
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| Error::Format("unterminated section name".into()))?;
        let name = String::from_utf8_lossy(&tail[..end]).into_owned();
        let plain = table[index];
        out.push(NamedSection {
            name,
            kind: plain.kind,
            flags: if h.class == Class::Elf64 {
                u64_at(data, at + 8)?
            } else {
                u32_at(data, at + 8)? as u64
            },
            addr: if h.class == Class::Elf64 {
                u64_at(data, at + 16)?
            } else {
                u32_at(data, at + 12)? as u64
            },
            offset: plain.offset,
            size: plain.size,
            link: plain.link,
            entry_size: plain.entry_size,
        });
    }
    let _ = min_size;
    Ok(out)
}

/// Reads the program header table (only the fields needed for segment mapping).
pub fn segments(data: &[u8], h: Header) -> Result<Vec<Segment>> {
    let min_size = if h.class == Class::Elf64 { 56 } else { 32 };
    let stride = h.phentsize as usize;
    if h.phnum == 0 || stride < min_size {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(h.phnum as usize);
    for index in 0..h.phnum as usize {
        let at = h.phoff as usize + index * stride;
        if at + min_size > data.len() {
            return Err(Error::Format("program headers out of bounds".into()));
        }
        let (kind_unused, flags, offset, vaddr, filesz) = if h.class == Class::Elf64 {
            (
                u32_at(data, at)?,
                u32_at(data, at + 4)?,
                u64_at(data, at + 8)?,
                u64_at(data, at + 16)?,
                u64_at(data, at + 32)?,
            )
        } else {
            (
                u32_at(data, at)?,
                u32_at(data, at + 24)?,
                u32_at(data, at + 4)? as u64,
                u32_at(data, at + 8)? as u64,
                u32_at(data, at + 16)? as u64,
            )
        };
        let _ = kind_unused;
        out.push(Segment {
            flags,
            offset,
            vaddr,
            filesz,
        });
    }
    Ok(out)
}

fn sections(data: &[u8], h: Header) -> Result<Vec<Section>> {
    let min_size = match h.class {
        Class::Elf64 => 64,
        Class::Elf32 => 40,
    };
    if h.shnum == 0 || h.shoff == 0 {
        return Ok(Vec::new());
    }
    if (h.shentsize as usize) < min_size {
        return Err(Error::Format("bad section header stride".into()));
    }
    let stride = h.shentsize as usize;
    let count = h.shnum as usize;
    let table = h.shoff as usize;
    let end = table
        .checked_add(
            stride
                .checked_mul(count)
                .ok_or_else(|| Error::Format("section table overflow".into()))?,
        )
        .ok_or_else(|| Error::Format("section table overflow".into()))?;
    if end > data.len() {
        return Err(Error::Format("section table out of bounds".into()));
    }
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let at = table + index * stride;
        out.push(match h.class {
            Class::Elf64 => Section {
                kind: u32_at(data, at + 4)?,
                offset: u64_at(data, at + 24)?,
                size: u64_at(data, at + 32)?,
                link: u32_at(data, at + 40)?,
                entry_size: u64_at(data, at + 56)?,
            },
            Class::Elf32 => Section {
                kind: u32_at(data, at + 4)?,
                offset: u32_at(data, at + 16)? as u64,
                size: u32_at(data, at + 20)? as u64,
                link: u32_at(data, at + 24)?,
                entry_size: u32_at(data, at + 36)? as u64,
            },
        });
    }
    Ok(out)
}

fn matches_name(data: &[u8], at: usize, name: &str) -> bool {
    let expected = name.as_bytes();
    data.get(at..at + expected.len()) == Some(expected) && data.get(at + expected.len()) == Some(&0)
}

fn replace_in_place(data: &mut [u8], at: usize, old: &str, new: &str) -> bool {
    if !matches_name(data, at, old) {
        return false;
    }
    data[at..at + new.len()].copy_from_slice(new.as_bytes());
    data[at + new.len()] = 0;
    true
}

fn patch_dynamic_entries(
    data: &mut [u8],
    h: Header,
    dynamic_offset: usize,
    dynamic_size: usize,
    strtab_offset: usize,
    old: &str,
    new: &str,
) -> Result<usize> {
    let width = h.word_size();
    let limit = dynamic_offset
        .checked_add(dynamic_size)
        .ok_or_else(|| Error::Format("dynamic range overflow".into()))?;
    if limit > data.len() {
        return Err(Error::Format("dynamic section out of bounds".into()));
    }
    let mut patched = 0usize;
    let mut at = dynamic_offset;
    while at + 2 * width <= limit {
        let (tag, value) = if width == 8 {
            (u64_at(data, at)?, u64_at(data, at + 8)?)
        } else {
            (u32_at(data, at)? as u64, u32_at(data, at + 4)? as u64)
        };
        if tag == DT_NULL {
            break;
        }
        if tag == DT_NEEDED {
            let name_at = strtab_offset
                .checked_add(value as usize)
                .ok_or_else(|| Error::Format("dynstr offset overflow".into()))?;
            if replace_in_place(data, name_at, old, new) {
                patched += 1;
            }
        }
        at += 2 * width;
    }
    Ok(patched)
}

/// True when `data` is likely a shared object whose `DT_NEEDED` list contains `name`.
pub fn needs(data: &[u8], name: &str) -> bool {
    if data.len() < 52 || data[..4] != ELF_MAGIC {
        return false;
    }
    let Ok(h) = header(data) else { return false };
    let width = h.word_size();
    let Ok(table) = sections(data, h) else {
        return false;
    };
    for dynamic in table.iter().filter(|section| section.kind == SHT_DYNAMIC) {
        let Some(strtab) = table.get(dynamic.link as usize) else {
            continue;
        };
        let limit = dynamic.offset as usize + dynamic.size as usize;
        let mut at = dynamic.offset as usize;
        while at + 2 * width <= limit && limit <= data.len() {
            let (tag, value) = if width == 8 {
                (u64_at(data, at).unwrap_or(0), u64_at(data, at + 8).unwrap_or(0))
            } else {
                (u32_at(data, at).unwrap_or(0) as u64, u32_at(data, at + 4).unwrap_or(0) as u64)
            };
            if tag == DT_NULL {
                break;
            }
            if tag == DT_NEEDED {
                let name_at = strtab.offset as usize + value as usize;
                if matches_name(data, name_at, name) {
                    return true;
                }
            }
            at += 2 * width;
        }
    }
    false
}

/// Replaces every `DT_NEEDED` name equal to `old` with `new`, in place.
/// Both names must have the same byte length so offsets, sizes and hashes stay valid.
pub fn rewrite_needed(data: &mut [u8], old: &str, new: &str) -> Result<usize> {
    if old.len() != new.len() {
        return Err(Error::Unsupported(format!(
            "in-place DT_NEEDED rename requires equal lengths: {old:?} vs {new:?}"
        )));
    }
    let h = header(data)?;
    let table = sections(data, h)?;
    for dynamic in table
        .iter()
        .filter(|section| section.kind == SHT_DYNAMIC && section.entry_size >= 8)
    {
        let Some(strtab) = table.get(dynamic.link as usize) else {
            continue;
        };
        let patched = patch_dynamic_entries(
            data,
            h,
            dynamic.offset as usize,
            dynamic.size as usize,
            strtab.offset as usize,
            old,
            new,
        )?;
        if patched > 0 {
            return Ok(patched);
        }
    }
    // Section headers can be missing or stripped; fall back to the program headers.
    rewrite_needed_via_phdr(data, h, old, new)
}

fn rewrite_needed_via_phdr(data: &mut [u8], h: Header, old: &str, new: &str) -> Result<usize> {
    let stride = h.phentsize as usize;
    let min_size = if h.class == Class::Elf64 { 56 } else { 32 };
    if h.phnum == 0 || stride < min_size {
        return Err(Error::NotFound(format!("DT_NEEDED {old:?}")));
    }
    let count = h.phnum as usize;
    let table = h.phoff as usize;
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic: Option<(usize, usize)> = None;
    for index in 0..count {
        let at = table + index * stride;
        if at + min_size > data.len() {
            return Err(Error::Format("program headers out of bounds".into()));
        }
        let (kind, offset, vaddr, filesz) = if h.class == Class::Elf64 {
            (
                u32_at(data, at)?,
                u64_at(data, at + 8)?,
                u64_at(data, at + 16)?,
                u64_at(data, at + 32)?,
            )
        } else {
            (
                u32_at(data, at)?,
                u32_at(data, at + 4)? as u64,
                u32_at(data, at + 8)? as u64,
                u32_at(data, at + 16)? as u64,
            )
        };
        if kind == PT_LOAD {
            loads.push((vaddr, offset, filesz));
        } else if kind == PT_DYNAMIC {
            dynamic = Some((offset as usize, filesz as usize));
        }
    }
    let (dyn_offset, dyn_size) = dynamic.ok_or_else(|| Error::NotFound("PT_DYNAMIC".into()))?;
    let width = h.word_size();
    let mut strtab_addr: Option<u64> = None;
    let mut strtab_size: Option<u64> = None;
    let mut at = dyn_offset;
    let limit = dyn_offset + dyn_size;
    while at + 2 * width <= limit && limit <= data.len() {
        let (tag, value) = if width == 8 {
            (u64_at(data, at)?, u64_at(data, at + 8)?)
        } else {
            (u32_at(data, at)? as u64, u32_at(data, at + 4)? as u64)
        };
        if tag == DT_NULL {
            break;
        }
        if tag == DT_STRTAB {
            strtab_addr = Some(value);
        } else if tag == DT_STRSZ {
            strtab_size = Some(value);
        }
        at += 2 * width;
    }
    let strtab_addr = strtab_addr.ok_or_else(|| Error::NotFound("DT_STRTAB".into()))?;
    let strtab_size = strtab_size.ok_or_else(|| Error::NotFound("DT_STRSZ".into()))?;
    let strtab_offset = loads
        .iter()
        .find_map(|&(vaddr, offset, filesz)| {
            if strtab_addr >= vaddr && strtab_addr + strtab_size <= vaddr + filesz {
                Some((strtab_addr - vaddr + offset) as usize)
            } else {
                None
            }
        })
        .ok_or_else(|| Error::Format("DT_STRTAB is not mapped by a PT_LOAD segment".into()))?;
    let patched = patch_dynamic_entries(data, h, dyn_offset, dyn_size, strtab_offset, old, new)?;
    if patched == 0 {
        return Err(Error::NotFound(format!("DT_NEEDED {old:?}")));
    }
    Ok(patched)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_elf64() -> Vec<u8> {
        let shoff = 64usize;
        let dyn_off = 64 + 64 * 3;
        let dynstr_off = dyn_off + 64;
        let mut elf = vec![0u8; dynstr_off + 32];
        elf[..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        let s1 = shoff + 64;
        elf[s1 + 4..s1 + 8].copy_from_slice(&SHT_DYNAMIC.to_le_bytes());
        elf[s1 + 24..s1 + 32].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        elf[s1 + 32..s1 + 40].copy_from_slice(&48u64.to_le_bytes());
        elf[s1 + 40..s1 + 44].copy_from_slice(&2u32.to_le_bytes());
        elf[s1 + 56..s1 + 64].copy_from_slice(&16u64.to_le_bytes());
        let s2 = shoff + 128;
        elf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[s2 + 24..s2 + 32].copy_from_slice(&(dynstr_off as u64).to_le_bytes());
        elf[s2 + 32..s2 + 40].copy_from_slice(&20u64.to_le_bytes());
        for (index, value) in [1u64, 1, 1, 11, 0].iter().enumerate() {
            let at = dyn_off + index * 16;
            elf[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf[dynstr_off..dynstr_off + 10].copy_from_slice(b"liblog.so\0");
        elf[dynstr_off + 10..dynstr_off + 20].copy_from_slice(b"libfoo.so\0");
        elf
    }

    #[test]
    fn rewrites_needed_in_place() {
        let mut elf = build_elf64();
        assert!(needs(&elf, "liblog.so"));
        let count = rewrite_needed(&mut elf, "liblog.so", "libpkc.so").unwrap();
        assert_eq!(count, 1);
        let dynstr_off = 64 + 64 * 3 + 64;
        assert_eq!(&elf[dynstr_off..dynstr_off + 10], b"libpkc.so\0");
        assert!(!needs(&elf, "liblog.so"));
        assert!(needs(&elf, "libpkc.so"));
        assert!(matches!(
            rewrite_needed(&mut elf, "liblog.so", "libpkc.so"),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            rewrite_needed(&mut elf, "liblog.so", "libpkc.so.x"),
            Err(Error::Unsupported(_))
        ));
    }
}
