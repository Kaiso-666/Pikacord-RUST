use std::collections::HashSet;

use crate::elf::{self, Class};
use crate::error::{u32_at, u64_at, Error, Result};

/// Experiment names shipped by Phoenix alpha builds that gate app access.
pub const ACCESS_EXPERIMENTS: [&str; 9] = [
    "2026-11-phoenix-app-access",
    "2026-12-phoenix-app-access",
    "2026-12-phoenix-app-access-desktop",
    "2027-01-phoenix-app-access",
    "2027-01-phoenix-app-access-desktop",
    "2027-02-phoenix-app-access",
    "2027-02-phoenix-app-access-desktop",
    "2027-03-phoenix-app-access",
    "2027-03-phoenix-app-access-desktop",
];

const SHF_ALLOC: u64 = 0x2;
const SHT_RELA: u32 = 4;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const PF_X: u32 = 0x1;
const MACHINE_ARM64: u16 = 183;
const MACHINE_X86_64: u16 = 62;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arch {
    Arm64,
    X86_64,
}

impl Arch {
    fn from_abi(abi: &str) -> Result<Self> {
        match abi {
            "arm64-v8a" | "arm64_v8a" => Ok(Self::Arm64),
            "x86_64" => Ok(Self::X86_64),
            other => Err(Error::Unsupported(format!(
                "{other}: host experiment gate patch supports arm64-v8a and x86_64"
            ))),
        }
    }

    fn relative_type(self) -> Option<u32> {
        match self {
            Self::Arm64 => Some(1027),
            Self::X86_64 => Some(8),
        }
    }

    fn return_true(self) -> &'static [u8] {
        match self {
            // mov w0, #1 ; ret
            Self::Arm64 => &[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
            // mov al, 1 ; ret
            Self::X86_64 => &[0xb0, 0x01, 0xc3],
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HostPatchReport {
    pub experiments_found: Vec<String>,
    pub evaluators: Vec<usize>,
    pub patch_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct Reference {
    start: u64,
    end: u64,
}

fn slice_at(data: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let start = usize::try_from(offset).map_err(|_| Error::Format("section offset too large".into()))?;
    let len = usize::try_from(size).map_err(|_| Error::Format("section size too large".into()))?;
    data.get(start..start + len)
        .ok_or_else(|| Error::Format("section out of bounds".into()))
}

fn find_slice(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return hits;
    }
    let mut at = 0usize;
    while at + needle.len() <= haystack.len() {
        if &haystack[at..at + needle.len()] == needle {
            hits.push(at);
        }
        at += 1;
    }
    hits
}

fn sleb128(data: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut value: i64 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = *data
            .get(*cursor)
            .ok_or_else(|| Error::Format("packed relocation truncated".into()))?;
        *cursor += 1;
        if shift > 49 {
            return Err(Error::Format("packed relocation value too long".into()));
        }
        value |= i64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if byte & 0x40 != 0 {
                value |= !0i64 << shift;
            }
            return Ok(value);
        }
    }
}

fn unpack_aps2(data: &[u8], relative_type: u32, budget: usize, with_initial_addend: bool) -> Result<Vec<(u64, i64)>> {
    if data.len() < 4 || &data[..4] != b"APS2" {
        return Err(Error::Format("invalid Android packed relocation stream".into()));
    }
    let mut cursor = 4usize;
    let mut remaining = sleb128(data, &mut cursor)?;
    let mut address = sleb128(data, &mut cursor)?;
    let mut addend = if with_initial_addend {
        sleb128(data, &mut cursor)?
    } else {
        0
    };
    if remaining < 0 || address < 0 {
        return Err(Error::Format("invalid packed relocation header".into()));
    }
    if remaining as usize > budget {
        return Err(Error::Format("packed relocations exceed expansion budget".into()));
    }
    let mut out = Vec::new();
    while remaining > 0 {
        let count = sleb128(data, &mut cursor)?;
        let flags = sleb128(data, &mut cursor)?;
        let has_addend = flags & 8 != 0;
        let grouped_addend = flags & 4 != 0;
        if count <= 0 || count > remaining || !(0..=15).contains(&flags) || (grouped_addend && !has_addend) {
            return Err(Error::Format("invalid packed relocation group".into()));
        }
        remaining -= count;
        let offset_delta = if flags & 2 != 0 {
            Some(sleb128(data, &mut cursor)?)
        } else {
            None
        };
        let info = if flags & 1 != 0 {
            Some(sleb128(data, &mut cursor)?)
        } else {
            None
        };
        if grouped_addend {
            addend = addend
                .checked_add(sleb128(data, &mut cursor)?)
                .ok_or_else(|| Error::Format("packed addend overflow".into()))?;
        } else if !has_addend {
            addend = 0;
        }
        for _ in 0..count {
            let step = match offset_delta {
                Some(delta) => delta,
                None => sleb128(data, &mut cursor)?,
            };
            address = address
                .checked_add(step)
                .ok_or_else(|| Error::Format("packed relocation address overflow".into()))?;
            let relocation_info = match info {
                Some(value) => value,
                None => sleb128(data, &mut cursor)?,
            };
            if has_addend && !grouped_addend {
                addend = addend
                    .checked_add(sleb128(data, &mut cursor)?)
                    .ok_or_else(|| Error::Format("packed addend overflow".into()))?;
            }
            if address < 0 {
                return Err(Error::Format("negative packed relocation address".into()));
            }
            if relocation_info == i64::from(relative_type) {
                out.push((address as u64, addend));
            }
        }
    }
    Ok(out)
}

fn relative_relocations(
    data: &[u8],
    sections: &[elf::NamedSection],
    relative_type: Option<u32>,
    limit: usize,
) -> Result<Vec<(u64, i64)>> {
    let mut out = Vec::new();
    let Some(relative) = relative_type else {
        return Ok(out);
    };
    let mut budget = limit;
    for section in sections {
        if section.size == 0
            || section.flags & SHF_ALLOC == 0
            || (section.kind != SHT_RELA && section.kind != SHT_ANDROID_RELA)
        {
            continue;
        }
        let bytes = slice_at(data, section.offset, section.size)?;
        if section.kind == SHT_RELA {
            if bytes.len() % 24 != 0 {
                return Err(Error::Format("ELF64 RELA section has a partial entry".into()));
            }
            for entry in bytes.chunks_exact(24) {
                let info = u64::from_le_bytes(entry[8..16].try_into().expect("8 bytes"));
                if info & 0xffff_ffff != u64::from(relative) {
                    continue;
                }
                let address = u64::from_le_bytes(entry[0..8].try_into().expect("8 bytes"));
                let addend = i64::from_le_bytes(entry[16..24].try_into().expect("8 bytes"));
                out.push((address, addend));
            }
        } else {
            // Phoenix builds carry APS2 either without or with an initial addend;
            // pick whichever layout parses cleanly.
            let first = unpack_aps2(bytes, relative, budget, false)
                .or_else(|_| unpack_aps2(bytes, relative, budget, true))?;
            if first.len() > budget {
                return Err(Error::Format("packed relocations exceed expansion budget".into()));
            }
            budget -= first.len();
            out.extend(first);
        }
    }
    Ok(out)
}

struct SlotsInput<'a> {
    rodata_addr: u64,
    rodata: &'a [u8],
    segments: &'a [(u64, &'a [u8])],
    relocs: &'a [(u64, i64)],
    has_relocs: bool,
    image_end: u64,
}

fn experiment_slots(input: &SlotsInput<'_>, experiment: &str) -> Result<Option<HashSet<u64>>> {
    const WIDTH: usize = 8;
    let name = experiment.as_bytes();
    let strings: HashSet<u64> = find_slice(input.rodata, name)
        .into_iter()
        .map(|offset| input.rodata_addr + offset as u64)
        .collect();
    if strings.is_empty() {
        return Ok(None);
    }
    let has_length = |bytes: &[u8], offset: usize, len: usize| -> bool {
        u32_at(bytes, offset + WIDTH).map(|v| v as usize == len).unwrap_or(false)
            && u32_at(bytes, offset + WIDTH + 4).map(|v| v == 0).unwrap_or(false)
    };
    let read_ptr = |bytes: &[u8], offset: usize| -> u64 { u64_at(bytes, offset).unwrap_or(0) };

    let mut slots: HashSet<u64> = HashSet::new();
    for &(address, bytes) in input.segments {
        let alignment = ((WIDTH as u64 - (address % WIDTH as u64)) % WIDTH as u64) as usize;
        let mut offset = alignment;
        while offset + 2 * WIDTH <= bytes.len() {
            if has_length(bytes, offset, name.len()) && strings.contains(&read_ptr(bytes, offset)) {
                slots.insert(address + offset as u64);
            }
            offset += WIDTH;
        }
    }
    if input.has_relocs {
        for &(address, addend) in input.relocs {
            if addend < 0 || !strings.contains(&(addend as u64)) || address % WIDTH as u64 != 0 {
                continue;
            }
            for &(seg_addr, bytes) in input.segments {
                if address < seg_addr {
                    continue;
                }
                let offset = (address - seg_addr) as usize;
                if offset + 2 * WIDTH <= bytes.len() && has_length(bytes, offset, name.len()) {
                    slots.insert(address);
                    break;
                }
            }
        }
    }
    if slots.is_empty() {
        return Err(Error::NotFound(format!(
            "Phoenix host experiment table for {experiment}"
        )));
    }

    // Adjacent slice fields (e.g. treatment values) may precede the name slice.
    let is_data_pointer = |pointer: u64| pointer >= input.rodata_addr && pointer < input.image_end;
    let mut preceding_candidates: HashSet<u64> = HashSet::new();
    let mut chains: Vec<Vec<(u64, bool)>> = Vec::new();
    for &slot in &slots {
        let mut owner = None;
        for &(seg_addr, bytes) in input.segments {
            if slot >= seg_addr && slot < seg_addr + bytes.len() as u64 {
                owner = Some((seg_addr, bytes));
                break;
            }
        }
        let Some((seg_addr, bytes)) = owner else { continue };
        let slot_offset = (slot - seg_addr) as usize;
        let mut chain = Vec::new();
        for step in 1..=2usize {
            let back = step * 2 * WIDTH;
            if back > slot_offset {
                break;
            }
            let prev = slot_offset - back;
            let small = u32_at(bytes, prev + WIDTH)
                .map(|len| len > 0 && len <= 256)
                .unwrap_or(false)
                && u32_at(bytes, prev + WIDTH + 4).map(|v| v == 0).unwrap_or(false);
            if !small {
                break;
            }
            let address = seg_addr + prev as u64;
            let inline = is_data_pointer(read_ptr(bytes, prev));
            if !inline && !input.has_relocs {
                break;
            }
            chain.push((address, inline));
            if !inline {
                preceding_candidates.insert(address);
            }
        }
        if !chain.is_empty() {
            chains.push(chain);
        }
    }
    let mut relocated_preceding: HashSet<u64> = HashSet::new();
    if input.has_relocs && !preceding_candidates.is_empty() {
        for &(address, addend) in input.relocs {
            if preceding_candidates.contains(&address) && addend >= 0 && is_data_pointer(addend as u64) {
                relocated_preceding.insert(address);
            }
        }
    }
    for chain in &chains {
        for &(address, inline) in chain {
            if !inline && !relocated_preceding.contains(&address) {
                break;
            }
            slots.insert(address);
        }
    }

    // Follow one level of indirection (e.g. GOT-style pointer tables).
    let definitions: HashSet<u64> = slots.clone();
    if input.has_relocs {
        for &(address, addend) in input.relocs {
            if addend >= 0 && definitions.contains(&(addend as u64)) && address % WIDTH as u64 == 0 {
                slots.insert(address);
            }
        }
    } else {
        for &(address, bytes) in input.segments {
            let alignment = ((WIDTH as u64 - (address % WIDTH as u64)) % WIDTH as u64) as usize;
            let mut offset = alignment;
            while offset + WIDTH <= bytes.len() {
                if definitions.contains(&read_ptr(bytes, offset)) {
                    slots.insert(address + offset as u64);
                }
                offset += WIDTH;
            }
        }
    }
    Ok(Some(slots))
}

fn arm64_adrp_page(insn: u32, pc: u64) -> u64 {
    let immediate = u64::from((insn >> 5) & 0x7ffff) * 4 + u64::from((insn >> 29) & 3);
    let displacement = ((immediate as i64) << 43) >> 43;
    let base = (pc & !0xfff) as i64;
    base.wrapping_add(displacement.wrapping_mul(4096)) as u64
}

fn code_references(arch: Arch, code_addr: u64, code: &[u8], slots: &HashSet<u64>) -> Vec<Reference> {
    let mut out = Vec::new();
    match arch {
        Arch::Arm64 => {
            let mut offset = 0usize;
            while offset + 8 <= code.len() {
                let insn = u32_at(code, offset).unwrap_or(0);
                if insn & 0x9f00_0000 != 0x9000_0000 {
                    offset += 4;
                    continue;
                }
                let pc = code_addr + offset as u64;
                let page = arm64_adrp_page(insn, pc);
                let register = insn & 31;
                let last = (offset + 16).min(code.len() - 4);
                let mut next = offset + 4;
                while next <= last {
                    let partner = u32_at(code, next).unwrap_or(0);
                    if (partner >> 5) & 31 == register {
                        let displacement = u64::from((partner >> 10) & 0xfff);
                        let opcode = partner & 0xffc0_0000;
                        let target = if opcode == 0xf940_0000 {
                            Some(page.wrapping_add(displacement.wrapping_mul(8)))
                        } else if opcode == 0x9100_0000 {
                            let shift = (partner >> 22) & 3;
                            Some(page.wrapping_add(if shift == 1 {
                                displacement << 12
                            } else {
                                displacement
                            }))
                        } else {
                            None
                        };
                        if let Some(target) = target {
                            if slots.contains(&target) {
                                out.push(Reference {
                                    start: pc,
                                    end: code_addr + next as u64 + 4,
                                });
                                break;
                            }
                        }
                    }
                    next += 4;
                }
                offset += 4;
            }
        }
        Arch::X86_64 => {
            let mut index = 1usize;
            while index + 6 <= code.len() {
                let opcode = code[index];
                if (opcode == 0x8b || opcode == 0x8d)
                    && (code[index - 1] == 0x48 || code[index - 1] == 0x4c)
                    && (code[index + 1] & 0xc7) == 5
                {
                    let pc = code_addr + (index - 1) as u64;
                    let displacement = i32::from_le_bytes(code[index + 2..index + 6].try_into().expect("4 bytes"));
                    let target = pc.wrapping_add(7).wrapping_add(displacement as i64 as u64);
                    if slots.contains(&target) {
                        out.push(Reference {
                            start: pc,
                            end: pc + 7,
                        });
                    }
                }
                index += 1;
            }
        }
    }
    out
}

fn is_arm64_terminator(insn: u32) -> bool {
    (insn & 0xffff_fc1f) == 0xd65f_0000
        || insn == 0xd65f_0bff
        || insn == 0xd65f_0fff
        || (insn & 0xffff_fc1f) == 0xd61f_0000
        || (insn & 0xfc00_0000) == 0x1400_0000
        || (insn & 0xffe0_001f) == 0xd420_0000
        || (insn & 0xffff_0000) == 0
}

fn is_arm64_prologue(insn: u32) -> bool {
    (insn & 0xffc0_7fff) == 0xa980_7bfd
        || (insn & 0xff80_03ff) == 0xd100_03ff
        || insn == 0xd503_233f
        || insn == 0xd503_237f
        || insn == 0xd503_245f
        || insn == 0xd503_24df
}

fn arm64_function_start(code_addr: u64, code: &[u8], lowest: u64, address: u64) -> Option<u64> {
    let nop = 0xd503_201f;
    if (address - code_addr) % 4 != 0 {
        return None;
    }
    let at = |target: u64| -> Option<u32> {
        if target < code_addr || target + 4 > code_addr + code.len() as u64 {
            return None;
        }
        u32_at(code, (target - code_addr) as usize).ok()
    };
    let floor = lowest.max(address.saturating_sub(0x1_0000));
    let mut cursor = address.saturating_sub(4);
    loop {
        if cursor < floor || cursor < code_addr {
            break;
        }
        if let Some(insn) = at(cursor) {
            if is_arm64_terminator(insn) {
                let mut start = cursor + 4;
                while start < address && at(start) == Some(nop) {
                    start += 4;
                }
                return if start < address && at(start).map(is_arm64_prologue).unwrap_or(false) {
                    Some(start)
                } else {
                    None
                };
            }
        }
        cursor = cursor.saturating_sub(4);
    }
    None
}

fn arm64_is_call_target(code_addr: u64, code: &[u8], target: u64) -> bool {
    if target < code_addr || (target - code_addr) % 4 != 0 || target >= code_addr + code.len() as u64 {
        return false;
    }
    let mut offset = 0usize;
    while offset + 4 <= code.len() {
        let insn = u32_at(code, offset).unwrap_or(0);
        if insn & 0xfc00_0000 == 0x9400_0000 {
            let displacement = ((insn as i32) << 6) >> 6;
            let pc = (code_addr + offset as u64) as i64;
            if pc.wrapping_add(i64::from(displacement) * 4) == target as i64 {
                return true;
            }
        }
        offset += 4;
    }
    false
}

struct Unwind<'a> {
    hdr_addr: u64,
    hdr: &'a [u8],
    frame_addr: u64,
    frame: &'a [u8],
}

impl Unwind<'_> {
    fn start_at(&self, index: usize) -> Result<u64> {
        let at = 12 + index * 8;
        let rel = i32::from_le_bytes(
            self.hdr[at..at + 4]
                .try_into()
                .map_err(|_| Error::Format("truncated .eh_frame_hdr entry".into()))?,
        );
        Ok(self.hdr_addr.wrapping_add(rel as i64 as u64))
    }

    fn end_at(&self, index: usize, start: u64) -> Result<u64> {
        let at = 12 + index * 8 + 4;
        let rel = i32::from_le_bytes(
            self.hdr[at..at + 4]
                .try_into()
                .map_err(|_| Error::Format("truncated .eh_frame_hdr entry".into()))?,
        );
        let fde_addr = self.hdr_addr.wrapping_add(rel as i64 as u64);
        if fde_addr < self.frame_addr {
            return Err(Error::Format("FDE pointer outside .eh_frame".into()));
        }
        let offset = (fde_addr - self.frame_addr) as usize;
        if offset + 16 > self.frame.len() {
            return Err(Error::Format("FDE record out of bounds".into()));
        }
        let size = u32_at(self.frame, offset)?;
        let init_rel = i32::from_le_bytes(self.frame[offset + 8..offset + 12].try_into().expect("4 bytes"));
        let initial_location = fde_addr.wrapping_add(8).wrapping_add(init_rel as i64 as u64);
        let length = i32::from_le_bytes(self.frame[offset + 12..offset + 16].try_into().expect("4 bytes"));
        if size < 12 || size as usize > self.frame.len() - offset - 4 || initial_location != start || length <= 0 {
            return Err(Error::Unsupported("unexpected .eh_frame FDE layout".into()));
        }
        Ok(start.wrapping_add(length as i64 as u64))
    }

    fn function_start(
        &self,
        reference: Reference,
        patch_size: usize,
        machine: u16,
        code_addr: u64,
        code: &[u8],
    ) -> Result<u64> {
        if self.hdr.len() < 12 || self.hdr[..4] != [0x01, 0x1b, 0x03, 0x3b] {
            return Err(Error::Unsupported(".eh_frame_hdr encoding".into()));
        }
        let count = u32_at(self.hdr, 8)? as usize;
        if count > (self.hdr.len() - 12) / 8 {
            return Err(Error::Format("truncated .eh_frame_hdr".into()));
        }
        let mut low = 0usize;
        let mut high = count;
        while low < high {
            let middle = (low + high) / 2;
            if self.start_at(middle)? <= reference.start {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low == 0 {
            return Err(Error::NotFound("function boundary for experiment reference".into()));
        }
        let index = low - 1;
        let mut start = self.start_at(index)?;
        let mut end = self.end_at(index, start)?;
        let code_end = code_addr + code.len() as u64;
        if machine == MACHINE_ARM64 && reference.start >= end {
            let limit = if index + 1 < count {
                self.start_at(index + 1)?.min(code_end)
            } else {
                code_end
            };
            if let Some(recovered) = arm64_function_start(code_addr, code, end.max(code_addr), reference.start) {
                if reference.end <= limit && arm64_is_call_target(code_addr, code, recovered) {
                    start = recovered;
                    end = limit;
                }
            }
        }
        if start < code_addr
            || end > code_end
            || reference.end > end
            || start + patch_size as u64 > end
        {
            return Err(Error::Format(
                "experiment reference is outside a patchable function".into(),
            ));
        }
        Ok(start)
    }
}

fn find_section<'a>(sections: &'a [elf::NamedSection], name: &str) -> Result<&'a elf::NamedSection> {
    sections
        .iter()
        .find(|section| section.name == name)
        .ok_or_else(|| Error::NotFound(format!("ELF section {name}")))
}

fn analyze(data: &[u8], arch: Arch) -> Result<HostPatchReport> {
    let h = elf::header(data)?;
    let expected = match arch {
        Arch::Arm64 => (Class::Elf64, MACHINE_ARM64),
        Arch::X86_64 => (Class::Elf64, MACHINE_X86_64),
    };
    if h.class != expected.0 || h.machine != expected.1 {
        return Err(Error::Format(format!(
            "host ELF class/machine does not match {:?}",
            arch
        )));
    }
    let sections = elf::named_sections(data, h)?;
    let loads = elf::segments(data, h)?;
    let code_sec = find_section(&sections, ".text")?;
    if code_sec.kind != 1 || code_sec.flags & 0x4 == 0 {
        return Err(Error::Format(".text is not executable code".into()));
    }
    let rodata_sec = find_section(&sections, ".rodata")?;
    let hdr_sec = find_section(&sections, ".eh_frame_hdr")?;
    let frame_sec = find_section(&sections, ".eh_frame")?;
    let code_addr = code_sec.addr;
    let code = slice_at(data, code_sec.offset, code_sec.size)?;
    let rodata = slice_at(data, rodata_sec.offset, rodata_sec.size)?;
    let relocs = relative_relocations(data, &sections, arch.relative_type(), data.len() / 4)?;

    let mut segments: Vec<(u64, &[u8])> = Vec::new();
    for segment in &loads {
        if segment.flags & PF_X == 0 && segment.filesz > 0 {
            segments.push((segment.vaddr, slice_at(data, segment.offset, segment.filesz)?));
        }
    }
    let image_end = segments
        .iter()
        .map(|(address, bytes)| address + bytes.len() as u64)
        .max()
        .unwrap_or(0)
        .max(rodata_sec.addr + rodata_sec.size);
    let slots_input = SlotsInput {
        rodata_addr: rodata_sec.addr,
        rodata,
        segments: &segments,
        relocs: &relocs,
        has_relocs: arch.relative_type().is_some(),
        image_end,
    };
    let unwind = Unwind {
        hdr_addr: hdr_sec.addr,
        hdr: slice_at(data, hdr_sec.offset, hdr_sec.size)?,
        frame_addr: frame_sec.addr,
        frame: slice_at(data, frame_sec.offset, frame_sec.size)?,
    };

    let patch = arch.return_true();
    let mut found = Vec::new();
    let mut evaluators: HashSet<u64> = HashSet::new();
    for experiment in ACCESS_EXPERIMENTS {
        let slots = match experiment_slots(&slots_input, experiment) {
            Ok(Some(slots)) => slots,
            // The name may be absent, or present only as a prefix of a longer
            // experiment name (e.g. the `-desktop` variant).
            Ok(None) | Err(Error::NotFound(_)) => continue,
            Err(other) => return Err(other),
        };
        found.push(experiment.to_owned());
        for reference in code_references(arch, code_addr, code, &slots) {
            let start = unwind.function_start(reference, patch.len(), h.machine, code_addr, code)?;
            evaluators.insert(start);
        }
    }
    if found.is_empty() {
        return Err(Error::NotFound(format!(
            "Phoenix host app-access experiment (looked for {})",
            ACCESS_EXPERIMENTS.join(", ")
        )));
    }
    if evaluators.is_empty() {
        return Err(Error::NotFound(format!(
            "Phoenix host function referencing {}",
            found.join(", ")
        )));
    }
    let mut offsets: Vec<usize> = evaluators
        .into_iter()
        .map(|address| (address - code_addr) as usize)
        .collect();
    offsets.sort_unstable();
    Ok(HostPatchReport {
        experiments_found: found,
        evaluators: offsets,
        patch_len: patch.len(),
    })
}

/// Rewrites every host function that evaluates a Phoenix app-access experiment
/// so it returns `true` immediately. Works on ELF64 hosts (arm64-v8a, x86_64).
pub fn patch_experiment_gate(data: &mut [u8], abi: &str) -> Result<HostPatchReport> {
    let arch = Arch::from_abi(abi)?;
    let report = analyze(data, arch)?;
    let patch = arch.return_true();
    let h = elf::header(data)?;
    let sections = elf::named_sections(data, h)?;
    let text = find_section(&sections, ".text")?;
    let code_offset = text.offset as usize;
    for relative in &report.evaluators {
        let at = code_offset + relative;
        data[at..at + patch.len()].copy_from_slice(patch);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(out: &mut [u8], at: usize, value: u16) {
        out[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(out: &mut [u8], at: usize, value: u32) {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(out: &mut [u8], at: usize, value: u64) {
        out[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn shdr(out: &mut [u8], index: usize, name_off: u32, kind: u32, flags: u64, addr: u64, offset: u64, size: u64) {
        let at = 0x3000 + index * 64;
        put_u32(out, at, name_off);
        put_u32(out, at + 4, kind);
        put_u64(out, at + 8, flags);
        put_u64(out, at + 16, addr);
        put_u64(out, at + 24, offset);
        put_u64(out, at + 32, size);
        put_u64(out, at + 48, 4);
    }

    fn build_host() -> Vec<u8> {
        let mut out = vec![0u8; 0x3000 + 6 * 64];
        out[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        put_u16(&mut out, 16, 3);
        put_u16(&mut out, 18, MACHINE_ARM64);
        put_u32(&mut out, 20, 1);
        put_u64(&mut out, 32, 64);
        put_u64(&mut out, 40, 0x3000);
        put_u16(&mut out, 52, 64);
        put_u16(&mut out, 54, 56);
        put_u16(&mut out, 56, 2);
        put_u16(&mut out, 58, 64);
        put_u16(&mut out, 60, 6);
        put_u16(&mut out, 62, 5);
        // PT_LOAD 0: R|X 0x1000..0x1040 (file offset 0x1000)
        let p0 = 64usize;
        put_u32(&mut out, p0, 1);
        put_u32(&mut out, p0 + 4, 5);
        put_u64(&mut out, p0 + 8, 0x1000);
        put_u64(&mut out, p0 + 16, 0x1000);
        put_u64(&mut out, p0 + 32, 0x40);
        // PT_LOAD 1: R|W 0x2000..0x4000 (file offset 0x2000)
        let p1 = 64 + 56;
        put_u32(&mut out, p1, 1);
        put_u32(&mut out, p1 + 4, 6);
        put_u64(&mut out, p1 + 8, 0x2000);
        put_u64(&mut out, p1 + 16, 0x2000);
        put_u64(&mut out, p1 + 32, 0x1180);
        // .text: stp x29, x30, [sp, #-n]! ; adrp x0, 0x2000 ; add x0, x0, #0x400 ; ret
        let text = [0xa980_7bfdu32, 0xb000_0000, 0x9110_0000, 0xd65f_03c0];
        for (index, insn) in text.iter().enumerate() {
            put_u32(&mut out, 0x1000 + index * 4, *insn);
        }
        let name = b"2026-12-phoenix-app-access";
        out[0x2000..0x2000 + name.len()].copy_from_slice(name);
        // {ptr, len} descriptor at 0x2400 pointing at the name in .rodata
        put_u64(&mut out, 0x2400, 0x2000);
        put_u32(&mut out, 0x2408, name.len() as u32);
        // .eh_frame_hdr at 0x2800
        out[0x2800..0x2804].copy_from_slice(&[0x01, 0x1b, 0x03, 0x3b]);
        put_u32(&mut out, 0x2808, 1);
        put_u32(&mut out, 0x280c, (0x1000i64 - 0x2800i64) as u32);
        put_u32(&mut out, 0x2810, (0x2900i64 - 0x2800i64) as u32);
        // FDE at 0x2900 covering 0x1000..0x1020
        put_u32(&mut out, 0x2900, 20);
        put_u32(&mut out, 0x2908, (0x1000i64 - 0x2908i64) as u32);
        put_u32(&mut out, 0x290c, 0x20);
        // .shstrtab at 0x2a00
        let names = b"\0.text\0.rodata\0.eh_frame_hdr\0.eh_frame\0.shstrtab\0";
        out[0x2a00..0x2a00 + names.len()].copy_from_slice(names);
        shdr(&mut out, 0, 0, 0, 0, 0, 0, 0);
        shdr(&mut out, 1, 1, 1, 6, 0x1000, 0x1000, 0x40);
        shdr(&mut out, 2, 7, 1, 2, 0x2000, 0x2000, 0x100);
        shdr(&mut out, 3, 15, 1, 2, 0x2800, 0x2800, 0x20);
        shdr(&mut out, 4, 29, 1, 2, 0x2900, 0x2900, 0x100);
        shdr(&mut out, 5, 39, 3, 0, 0, 0x2a00, names.len() as u64);
        out
    }

    #[test]
    fn patches_experiment_evaluator_to_return_true() {
        let mut host = build_host();
        let report = patch_experiment_gate(&mut host, "arm64-v8a").unwrap();
        assert_eq!(report.experiments_found, vec!["2026-12-phoenix-app-access".to_owned()]);
        assert_eq!(report.evaluators, vec![0]);
        assert_eq!(report.patch_len, 8);
        assert_eq!(&host[0x1000..0x1008], &[0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
        // Instructions after the 8-byte patch are untouched.
        assert_eq!(u32_at(&host, 0x1008).unwrap(), 0x9110_0000);
        assert_eq!(u32_at(&host, 0x100c).unwrap(), 0xd65f_03c0);
    }
}

/// Human-readable diagnostics for the host experiment gate analysis.
pub fn diagnose(data: &[u8], abi: &str) -> Result<String> {
    use std::fmt::Write as _;
    let arch = Arch::from_abi(abi)?;
    let h = elf::header(data)?;
    let sections = elf::named_sections(data, h)?;
    let loads = elf::segments(data, h)?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "elf class={:?} machine={} sections={} phdrs={} file={}",
        h.class,
        h.machine,
        sections.len(),
        loads.len(),
        data.len()
    );
    for section in &sections {
        if !section.name.is_empty() {
            let _ = writeln!(
                out,
                "  sec {:<20} kind={:#x} flags={:#x} addr={:#x} off={:#x} size={:#x}",
                section.name, section.kind, section.flags, section.addr, section.offset, section.size
            );
        }
    }
    let mut segments: Vec<(u64, &[u8])> = Vec::new();
    for load in &loads {
        let _ = writeln!(
            out,
            "  load flags={:#x} vaddr={:#x} off={:#x} filesz={:#x}",
            load.flags, load.vaddr, load.offset, load.filesz
        );
        if load.flags & PF_X == 0 {
            if let Ok(bytes) = slice_at(data, load.offset, load.filesz) {
                segments.push((load.vaddr, bytes));
            }
        }
    }
    let relocs = relative_relocations(data, &sections, arch.relative_type(), data.len() / 4)?;
    let _ = writeln!(out, "relative relocations parsed: {}", relocs.len());
    let Some(rodata_sec) = sections.iter().find(|section| section.name == ".rodata") else {
        return Ok(out);
    };
    let Ok(rodata) = slice_at(data, rodata_sec.offset, rodata_sec.size) else {
        return Ok(out);
    };
    let image_end = segments
        .iter()
        .map(|(address, bytes)| address + bytes.len() as u64)
        .max()
        .unwrap_or(0)
        .max(rodata_sec.addr + rodata_sec.size);
    let input = SlotsInput {
        rodata_addr: rodata_sec.addr,
        rodata,
        segments: &segments,
        relocs: &relocs,
        has_relocs: arch.relative_type().is_some(),
        image_end,
    };
    for experiment in ACCESS_EXPERIMENTS {
        let hits = find_slice(rodata, experiment.as_bytes());
        if hits.is_empty() {
            continue;
        }
        let strings: Vec<u64> = hits
            .iter()
            .map(|offset| rodata_sec.addr + *offset as u64)
            .collect();
        let slots = match experiment_slots(&input, experiment) {
            Ok(Some(set)) => set.len().to_string(),
            Ok(None) => "absent".into(),
            Err(error) => format!("error({error})"),
        };
        let _ = writeln!(
            out,
            "experiment {experiment}: rodata_hits={} slots={}",
            hits.len(),
            slots
        );
        for &string_addr in strings.iter().take(2) {
            let needle = string_addr.to_le_bytes();
            let mut occurrences = Vec::new();
            for (address, bytes) in &segments {
                let mut at = 0usize;
                while at + 8 <= bytes.len() {
                    if bytes[at..at + 8] == needle {
                        occurrences.push(*address + at as u64);
                    }
                    at += 8;
                }
            }
            let _ = writeln!(
                out,
                "  string@{string_addr:#x} ({}) ptr occurrences in data: {} {:x?}",
                experiment.len(),
                occurrences.len(),
                occurrences.iter().take(8).collect::<Vec<_>>()
            );
            for &where_addr in occurrences.iter().take(2) {
                for (address, bytes) in &segments {
                    if where_addr >= *address && where_addr < address + bytes.len() as u64 {
                        let off = (where_addr - address) as usize;
                        let start = off.saturating_sub(16);
                        let end = (off + 32).min(bytes.len());
                        let _ = write!(out, "    ctx@{where_addr:#x}: ");
                        for byte in &bytes[start..end] {
                            let _ = write!(out, "{byte:02x}");
                        }
                        let _ = writeln!(out);
                    }
                }
            }
        }
    }
    Ok(out)
}
