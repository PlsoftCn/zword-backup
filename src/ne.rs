//! Decoding of 16-bit NE (New Executable) format binaries.
//!
//! NE is the 16-bit executable format used by Windows 3.x and OS/2 1.x.
//! It uses a segmented memory model and 16-bit x86 instructions. The
//! layout here follows the documented NE header: a 64-byte header whose
//! table offsets count from the header itself, an 8-byte-per-segment
//! segment table, and a CS:IP entry whose high word is a segment number
//! from 1.
//!
//! zword analyses NE code with a linearized address space: a segment's
//! offset `o` in segment number `n` is the address `(n << 16) | o`. Each
//! segment then occupies its own 64 KiB window, so 16-bit near branches
//! and the traversal's instruction addresses stay inside the segment the
//! image declared them in.

use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

/// The NE header, with the field offsets of the documented format.
#[derive(Debug, Clone)]
pub struct NeHeader {
    /// Signature: must be `NE`.
    pub signature: [u8; 2],
    /// Linker version major.
    pub linker_major: u8,
    /// Linker version minor.
    pub linker_minor: u8,
    /// Offset of the entry table from the start of the NE header.
    pub entry_table_offset: u16,
    /// Size of the entry table in bytes.
    pub entry_table_size: u16,
    /// Module flags.
    pub module_flags: u16,
    /// The automatic data segment's number, from 1, or 0.
    pub automatic_data_segment: u16,
    /// Initial size of the local heap, in bytes.
    pub initial_local_heap_size: u16,
    /// Initial size of the stack, in bytes.
    pub initial_stack_size: u16,
    /// The entry point: the segment number in the high word, the offset
    /// in the low word.
    pub entry_point: u32,
    /// The initial stack: the segment number in the high word, SP in the
    /// low word.
    pub initial_ss_sp: u32,
    /// Entries in the segment table.
    pub segment_count: u16,
    /// Entries in the module reference table.
    pub module_reference_count: u16,
    /// Offset of the segment table from the start of the NE header.
    pub segment_table_offset: u16,
    /// Offset of the resource table from the start of the NE header.
    pub resource_table_offset: u16,
    /// Offset of the resident name table from the start of the NE header.
    pub resident_name_table_offset: u16,
    /// Offset of the module reference table from the start of the NE
    /// header. Each of its `module_reference_count` words is the offset of
    /// a module's name in the imported names table.
    pub module_reference_table_offset: u16,
    /// Offset of the imported names table from the start of the NE header.
    /// It holds length-prefixed strings: the module names and the names of
    /// functions imported by name.
    pub imported_names_table_offset: u16,
    /// Alignment shift for segment offsets; 0 means 9. A segment at
    /// sector n is at file offset n * 2^shift.
    pub alignment_shift: u16,
    /// The target system: 0 unknown, 1 OS/2, 2 Windows, and so on.
    pub target_os: u8,
    /// The Windows version the program was built for.
    pub expected_windows_version: u16,
}

/// One entry of the NE segment table.
#[derive(Debug, Clone)]
pub struct NeSegment {
    /// The segment's number, from 1.
    pub number: u16,
    /// Where the segment's data starts, in units of 2^alignment_shift
    /// bytes; 0 means it has no data in the file.
    pub sector: u16,
    /// The number of bytes of data in the file; 0 means 65,536 when the
    /// sector is not 0.
    pub length: u16,
    /// The segment's flags (Wine's `NE_SEGFLAGS_*`).
    pub flags: u16,
    /// The size of the segment in memory; 0 means 65,536.
    pub memory_size: u16,
}

impl NeSegment {
    /// Whether the segment holds code rather than data (the type bits of
    /// the flags).
    pub fn is_code(&self) -> bool {
        self.flags & 0x0007 == 0
    }
    /// Whether relocation records follow the segment's data.
    pub fn has_relocations(&self) -> bool {
        self.flags & 0x0100 != 0
    }
    /// The file offset of the segment's data. An alignment shift of 0 means
    /// 9 (512-byte sectors).
    pub fn file_offset(&self, alignment_shift: u16) -> u64 {
        let shift = if alignment_shift == 0 { 9 } else { alignment_shift };
        u64::from(self.sector) << u32::from(shift.min(24))
    }
    /// The bytes of the segment stored in the file.
    pub fn file_size(&self) -> u64 {
        if self.sector == 0 {
            0
        } else if self.length == 0 {
            0x10000
        } else {
            u64::from(self.length)
        }
    }
    /// The segment's size in memory.
    pub fn memory_extent(&self) -> u64 {
        if self.memory_size == 0 {
            0x10000
        } else {
            u64::from(self.memory_size)
        }
    }
    /// The linearized base address of the segment.
    pub fn address(&self) -> u64 {
        (u64::from(self.number)) << 16
    }
}

/// A parsed NE module: its header, its segment table and the linearized
/// address of its entry point.
#[derive(Debug, Clone)]
pub struct NeModule {
    /// The NE header.
    pub header: NeHeader,
    /// The segment table, numbered from 1.
    pub segments: Vec<NeSegment>,
    /// The file offset of the NE header.
    pub ne_offset: u64,
    /// The file size.
    pub file_size: u64,
    /// The linearized entry point: `(segment << 16) | offset`.
    pub entry: u64,
}

/// Read the 64-byte NE header at `offset` and the segment table it names.
pub fn parse_ne<R: Read + Seek>(source: &mut R, offset: u64) -> Result<NeModule> {
    let file_size = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; 0x40];
    source.read_exact(&mut header).context("reading the NE header")?;
    ensure!(header[..2] == *b"NE", "invalid NE signature");
    let word = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    let dword = |at: usize| u32::from_le_bytes([
        header[at],
        header[at + 1],
        header[at + 2],
        header[at + 3],
    ]);
    let parsed = NeHeader {
        signature: [header[0], header[1]],
        linker_major: header[2],
        linker_minor: header[3],
        entry_table_offset: word(0x04),
        entry_table_size: word(0x06),
        module_flags: word(0x0c),
        automatic_data_segment: word(0x0e),
        initial_local_heap_size: word(0x10),
        initial_stack_size: word(0x12),
        entry_point: dword(0x14),
        initial_ss_sp: dword(0x18),
        segment_count: word(0x1c),
        module_reference_count: word(0x1e),
        segment_table_offset: word(0x22),
        resource_table_offset: word(0x24),
        resident_name_table_offset: word(0x26),
        module_reference_table_offset: word(0x28),
        imported_names_table_offset: word(0x2a),
        alignment_shift: word(0x32),
        target_os: header[0x36],
        expected_windows_version: word(0x3e),
    };
    let shift = if parsed.alignment_shift == 0 {
        9
    } else {
        parsed.alignment_shift
    };
    ensure!(shift <= 24, "NE alignment shift {shift} is too large");
    let count = usize::from(parsed.segment_count);
    ensure!(count > 0, "the NE module declares no segments");
    let table_at = offset
        .checked_add(u64::from(parsed.segment_table_offset))
        .context("the segment table offset overflows the file")?;
    ensure!(
        table_at
            .checked_add(count as u64 * 8)
            .is_some_and(|end| end <= file_size),
        "the segment table does not fit in the file"
    );
    source
        .seek(SeekFrom::Start(table_at))
        .context("seeking to the NE segment table")?;
    let mut segments = Vec::with_capacity(count);
    for number in 1..=count as u16 {
        let mut entry = [0u8; 8];
        source.read_exact(&mut entry)?;
        let segment = NeSegment {
            number,
            sector: u16::from_le_bytes([entry[0], entry[1]]),
            length: u16::from_le_bytes([entry[2], entry[3]]),
            flags: u16::from_le_bytes([entry[4], entry[5]]),
            memory_size: u16::from_le_bytes([entry[6], entry[7]]),
        };
        let end = segment
            .file_offset(shift)
            .checked_add(segment.file_size())
            .context("the NE segment offset overflows the file")?;
        ensure!(end <= file_size, "NE segment {number} extends past the file");
        segments.push(segment);
    }
    let entry = (u64::from(parsed.entry_point >> 16) << 16)
        | u64::from(parsed.entry_point & 0xffff);
    Ok(NeModule {
        header: parsed,
        segments,
        ne_offset: offset,
        file_size,
        entry,
    })
}

/// The file offset of the NE header of an MZ-lead image, when the image
/// is an NE executable: the DOS header's `e_lfanew` names a 64-byte
/// header that starts with `NE` and whose segment table fits in the file.
pub fn probe(source: &mut (impl Read + Seek)) -> Result<Option<u64>> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    if length < 0x40 {
        return Ok(None);
    }
    let mut dos = [0u8; 0x40];
    source.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]);
    if u64::from(lfanew) + 2 > length || lfanew < 0x40 {
        return Ok(None);
    }
    let mut signature = [0u8; 2];
    source.seek(SeekFrom::Start(u64::from(lfanew)))?;
    source.read_exact(&mut signature)?;
    if &signature != b"NE" {
        return Ok(None);
    }
    // The header alone is not enough: the segment table it names must fit.
    Ok(parse_ne(source, u64::from(lfanew)).is_ok().then_some(u64::from(lfanew)))
}

/// Information extracted from an NE executable.
#[derive(Debug, Clone)]
pub struct NeImageInfo {
    /// The parsed NE header.
    pub header: NeHeader,
    /// The segment table.
    pub segments: Vec<NeSegment>,
    /// The offset where the NE header starts in the file.
    pub ne_offset: u64,
    /// File size.
    pub file_size: u64,
    /// The linearized entry point.
    pub entry: u64,
}

/// Parse an NE file and extract its header information.
pub fn parse_ne_file(path: &std::path::Path) -> Result<NeImageInfo> {
    let mut file = std::fs::File::open(path).context("failed to open NE file")?;
    let offset = probe(&mut file)?
        .with_context(|| format!("{} is not an NE executable", path.display()))?;
    let module = parse_ne(&mut file, offset)?;
    Ok(NeImageInfo {
        header: module.header,
        segments: module.segments,
        ne_offset: module.ne_offset,
        file_size: module.file_size,
        entry: module.entry,
    })
}

/// Decode 16-bit x86 instructions at the entry point of an NE file.
pub fn decode_ne_entry_point(path: &std::path::Path, instruction_count: usize) -> Result<Vec<String>> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, MasmFormatter};
    use std::fs;

    let module = {
        let mut file = std::fs::File::open(path).context("failed to open NE file")?;
        let offset = probe(&mut file)?
            .with_context(|| format!("{} is not an NE executable", path.display()))?;
        parse_ne(&mut file, offset)?
    };
    let file_data = fs::read(path)?;

    let entry_segment = module.segments.iter().find(|segment| segment.address() == (module.entry & !0xffff));
    let Some(entry_segment) = entry_segment else {
        bail!("the entry segment {} is not in the segment table", module.entry >> 16);
    };
    let delta = (module.entry & 0xffff) as usize;
    let shift = if module.header.alignment_shift == 0 {
        9
    } else {
        module.header.alignment_shift
    };
    let start = entry_segment.file_offset(shift) as usize + delta;
    if start >= file_data.len() {
        return Ok(vec![format!(
            "entry point 0x{:X} is past the end of the file",
            module.entry
        )]);
    }

    let bytes = &file_data[start..];
    let mut decoder = Decoder::with_ip(16, bytes, module.entry, DecoderOptions::NONE);
    let mut formatter = MasmFormatter::new();
    let mut instructions = Vec::new();
    let mut instruction = iced_x86::Instruction::default();
    for _ in 0..instruction_count {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            instructions.push(format!(
                "<invalid instruction at 0x{:08X}>",
                instruction.ip()
            ));
            break;
        }
        let mut output = String::new();
        formatter.format(&instruction, &mut output);
        instructions.push(format!("0x{:08X}: {}", instruction.ip(), output));
    }
    Ok(instructions)
}
/// What an NE relocation record patches a far pointer to: a place inside
/// this module (linearized), or an import from another module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeRelocation {
    /// An internal reference: the linearized address of the target.
    Internal { address: u64 },
    /// An import from another module: the module's name, and either the
    /// imported function's name or its ordinal.
    Import {
        library: String,
        name: Option<String>,
        ordinal: Option<u16>,
    },
}

/// The most places one relocation record's chain may patch. A chain is a
/// linked list of far pointers that share one target, ended by 0xFFFF.
const MAX_RELOCATION_CHAIN: usize = 4096;

/// Read the relocation records of every code segment of an NE module and
/// resolve them, keyed by the linearized address of each patched far
/// pointer. A record patches a chain of places that share its target; the
/// first place is the record's offset and each patched place holds the next
/// one until 0xFFFF, so the chain is followed here.
pub fn read_ne_relocations(
    source: &mut (impl Read + Seek),
    module: &NeModule,
) -> Result<BTreeMap<u64, NeRelocation>> {
    // The records, the entry table and the name tables are read by offset,
    // and an NE module is small: read the whole file once.
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    let mut file = vec![0u8; usize::try_from(length).context("file too large")?];
    source.read_exact(&mut file)?;
    read_ne_relocations_from_bytes(&file, module)
}

/// [`read_ne_relocations`] over bytes already read from the file.
pub fn read_ne_relocations_from_bytes(
    file: &[u8],
    module: &NeModule,
) -> Result<BTreeMap<u64, NeRelocation>> {
    let header = &module.header;
    let ne = usize::try_from(module.ne_offset).context("NE offset too large")?;
    let entry_points = entry_table_points(file, ne, header)?;
    let module_names = module_reference_names(file, ne, header);

    let mut map = BTreeMap::new();
    for segment in &module.segments {
        if !segment.is_code() || !segment.has_relocations() || segment.sector == 0 {
            continue;
        }
        let data_at = segment.file_offset(header.alignment_shift) as usize;
        let data_len = segment.file_size() as usize;
        // A 16-bit count of relocation records follows the segment data.
        let Some(count) = read_u16_at(file, data_at + data_len) else {
            continue;
        };
        let mut at = data_at + data_len + 2;
        for _ in 0..count {
            let Some(record) = read_slice(file, at, 8) else {
                break;
            };
            at += 8;
            let reloc_type = record[1] & 0x03;
            // An operating-system fixup is not a far pointer this pass names.
            if reloc_type == 3 {
                continue;
            }
            // An additive record adds its target to what is already at the
            // one place it names; it carries no chain.
            let additive = record[1] & 0x04 != 0;
            let place_offset = u16::from_le_bytes([record[2], record[3]]) as usize;
            let Some(target) = resolve_target(
                file,
                ne,
                header,
                &entry_points,
                &module_names,
                reloc_type,
                record,
            ) else {
                continue;
            };
            // The record's offset is the first patched place; for a chained
            // record the value held there is the next place, until 0xFFFF
            // ends the chain.
            let mut place = place_offset;
            for _ in 0..MAX_RELOCATION_CHAIN {
                let address = segment.address() | u64::from(place as u16);
                map.entry(address).or_insert_with(|| target.clone());
                if additive {
                    break;
                }
                let Some(link) = read_u16_at(file, data_at + place) else {
                    break;
                };
                if link == 0xFFFF || link as usize >= data_len {
                    break;
                }
                place = link as usize;
            }
        }
    }
    Ok(map)
}

/// Resolve one relocation record's target, or `None` when it is not a far
/// pointer this pass names.
fn resolve_target(
    file: &[u8],
    ne: usize,
    header: &NeHeader,
    entry_points: &[Option<u64>],
    module_names: &[String],
    reloc_type: u8,
    record: &[u8],
) -> Option<NeRelocation> {
    let ordinal = u16::from_le_bytes([record[6], record[7]]);
    match reloc_type {
        // An internal reference: a fixed segment, or a movable segment's
        // entry point by its entry-table ordinal.
        0 => {
            if record[4] == 0xFF {
                // The entry-table ordinal counts from 1; the table is 0-indexed.
                let address = entry_points
                    .get(usize::from(ordinal).checked_sub(1)?)
                    .copied()
                    .flatten()?;
                if address == 0 {
                    return None;
                }
                Some(NeRelocation::Internal { address })
            } else {
                let number = u16::from(record[4]);
                let offset = u16::from_le_bytes([record[6], record[7]]);
                Some(NeRelocation::Internal {
                    address: (u64::from(number) << 16) | u64::from(offset),
                })
            }
        }
        // An import by ordinal or by name from another module.
        1 | 2 => {
            let index = usize::from(u16::from_le_bytes([record[4], record[5]]));
            let library = module_names.get(index.checked_sub(1)?).cloned();
            let library = library.filter(|name| !name.is_empty())
                .unwrap_or_else(|| format!("module_{index}"));
            if reloc_type == 2 {
                let name = read_pascal(file, ne + usize::from(header.imported_names_table_offset) + usize::from(ordinal));
                Some(NeRelocation::Import {
                    library,
                    name: name.filter(|name| !name.is_empty()),
                    ordinal: None,
                })
            } else {
                Some(NeRelocation::Import {
                    library,
                    name: None,
                    ordinal: Some(ordinal),
                })
            }
        }
        _ => None,
    }
}

/// The entry table's entry points by ordinal (1-based), or `None` for an
/// ordinal that is a constant or has no entry point.
fn entry_table_points(file: &[u8], ne: usize, header: &NeHeader) -> Result<Vec<Option<u64>>> {
    let start = ne + usize::from(header.entry_table_offset);
    let end = start
        .checked_add(usize::from(header.entry_table_size))
        .context("the NE entry table overflows")?;
    let table = read_slice(file, start, end.saturating_sub(start))
        .context("the NE entry table does not fit in the file")?;
    let mut points: Vec<Option<u64>> = Vec::new();
    let mut at = 0;
    while at + 2 <= table.len() {
        let count = usize::from(table[at]);
        let kind = table[at + 1];
        at += 2;
        if count == 0 {
            break;
        }
        match kind {
            // A bundle of ordinals with no entry point.
            0x00 => points.extend(std::iter::repeat(None).take(count)),
            // Entry points in the fixed segment the kind names.
            0x01..=0xFD => {
                for _ in 0..count {
                    let entry = read_slice(table, at, 3).context("truncated entry")?;
                    at += 3;
                    let offset = u16::from_le_bytes([entry[1], entry[2]]);
                    points.push(Some((u64::from(kind) << 16) | u64::from(offset)));
                }
            }
            // Constants rather than addresses.
            0xFE => {
                for _ in 0..count {
                    at = at.checked_add(3).context("truncated entry")?;
                    points.push(None);
                }
            }
            // Entry points in movable segments.
            0xFF => {
                for _ in 0..count {
                    let entry = read_slice(table, at, 6).context("truncated entry")?;
                    at += 6;
                    let number = u16::from(entry[3]);
                    let offset = u16::from_le_bytes([entry[4], entry[5]]);
                    points.push(Some((u64::from(number) << 16) | u64::from(offset)));
                }
            }
        }
    }
    Ok(points)
}

/// The module names the module reference table lists, by reference index.
fn module_reference_names(file: &[u8], ne: usize, header: &NeHeader) -> Vec<String> {
    let table_at = ne + usize::from(header.module_reference_table_offset);
    let names_at = ne + usize::from(header.imported_names_table_offset);
    (0..usize::from(header.module_reference_count))
        .map(|index| {
            read_u16_at(file, table_at + index * 2)
                .map(|offset| read_pascal(file, names_at + usize::from(offset)).unwrap_or_default())
                .unwrap_or_default()
        })
        .collect()
}

/// A length-prefixed string: one length byte and that many characters.
fn read_pascal(file: &[u8], at: usize) -> Option<String> {
    let len = *file.get(at)?;
    let start = at.checked_add(1)?;
    let end = start.checked_add(usize::from(len))?;
    let bytes = file.get(start..end)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn read_u16_at(file: &[u8], at: usize) -> Option<u16> {
    let bytes = file.get(at..at + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_slice<'a>(file: &'a [u8], at: usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    file.get(at..end)
}

/// A relocated far pointer whose target is internal: the data reference
/// zword indexes for it.
#[derive(Debug, Clone)]
pub struct NeFarPointerRef {
    /// The linearized address of the far pointer itself.
    pub source: u64,
    /// The resolved internal target.
    pub target: u64,
    /// The far pointer's four bytes at the source.
    pub bytes: [u8; 4],
}

/// The module's relocated far pointers whose target is internal, with the
/// bytes stored at each. A far call or jump operand is included too; the
/// caller — which knows the graph's instructions — filters those out.
pub fn ne_internal_far_pointers(module: &NeModule, file: &[u8]) -> Vec<NeFarPointerRef> {
    let Ok(map) = read_ne_relocations_from_bytes(file, module) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (source, target) in &map {
        let NeRelocation::Internal { address } = target else {
            continue;
        };
        // The file offset of the linearized address: the segment's data
        // offset plus the offset within the segment.
        let number = source >> 16;
        let Some(segment) = module
            .segments
            .iter()
            .find(|segment| u64::from(segment.number) == number)
        else {
            continue;
        };
        let Some(file_offset) =
            usize::try_from(segment.file_offset(module.header.alignment_shift) + (source & 0xffff))
                .ok()
        else {
            continue;
        };
        let Some(bytes) = file.get(file_offset..file_offset + 4) else {
            continue;
        };
        out.push(NeFarPointerRef {
            source: *source,
            target: *address,
            bytes: bytes.try_into().unwrap_or([0; 4]),
        });
    }
    out
}
