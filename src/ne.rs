//! Decoding of 16-bit NE (New Executable) format binaries.
//!
//! NE is the 16-bit executable format used by Windows 3.x and OS/2 1.x.
//! It uses a segmented memory model and 16-bit x86 instructions.

use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// NE header structure (16-bit).
#[derive(Debug, Clone)]
pub struct NeHeader {
    /// Signature: must be "NE"
    pub signature: [u8; 2],
    /// Linker version major
    pub linker_major: u8,
    /// Linker version minor
    pub linker_minor: u8,
    /// Entry point table offset from NE header
    pub entry_table_offset: u16,
    /// File offset of entry point table
    pub entry_table_file_offset: u32,
    /// Number of entries in entry point table
    pub entry_table_count: u16,
    /// Segment table offset from NE header
    pub segment_table_offset: u16,
    /// File offset of segment table
    pub segment_table_file_offset: u32,
    /// Number of segments
    pub segment_count: u16,
    /// Module flags
    pub module_flags: u16,
    /// Automatic data segment size
    pub automatic_data_size: u16,
    /// Initial local heap size
    pub initial_local_heap_size: u16,
    /// Stack size (stack segment:offset)
    pub stack_size: u16,
    /// Initial IP (stack segment:offset)
    pub initial_ip: u16,
    /// Initial CS:IP
    pub initial_cs_ip: u32,
    /// Initial SS:SP
    pub initial_ss_sp: u32,
    /// Checksum table offset
    pub checksum_table_offset: u16,
    /// Program segment prefix entry offset
    pub program_segment_prefix: u16,
    /// Unique module reference number
    pub unique_id: u16,
    /// Application entry point (CS:IP)
    pub application_entry_point: u32,
    /// File alignment shift
    pub file_alignment_shift: u16,
    /// Resource segment table offset
    pub resource_segment_offset: u16,
    /// Resource segment table file offset
    pub resource_segment_file_offset: u32,
    /// Resident-name table offset
    pub resident_name_table_offset: u16,
    /// Moveable entry point table offset
    pub moveable_entry_table_offset: u16,
    /// Preview icon file offset
    pub preview_icon_file_offset: u32,
    /// Preview icon size
    pub preview_icon_size: u32,
}

/// NE segment structure.
#[derive(Debug, Clone)]
pub struct NeSegment {
    /// Page count
    pub page_count: u8,
    /// Alignment
    pub alignment: u8,
    /// Non-resident names table
    pub non_resident_names: bool,
    /// Preload
    pub preload: bool,
    /// Data
    pub data: bool,
    /// Execute-only
    pub execute_only: bool,
    /// Segment number (for relocation)
    pub segment_number: u8,
    /// 16-bit offset to data within segment
    pub data_offset: u16,
}

/// Read and parse an NE header from a file.
pub fn parse_ne_header(file: &mut File, ne_offset: u64) -> Result<NeHeader> {
    file.seek(SeekFrom::Start(ne_offset))?;
    
    let mut buffer = [0u8; 0x40];
    file.read_exact(&mut buffer)?;
    
    let signature = [buffer[0], buffer[1]];
    ensure!(signature == *b"NE", "Invalid NE signature");
    
    let header = NeHeader {
        signature,
        linker_major: buffer[2],
        linker_minor: buffer[3],
        entry_table_offset: u16::from_le_bytes([buffer[4], buffer[5]]),
        entry_table_file_offset: u32::from_le_bytes([buffer[6], buffer[7], buffer[8], buffer[9]]),
        entry_table_count: u16::from_le_bytes([buffer[10], buffer[11]]),
        segment_table_offset: u16::from_le_bytes([buffer[12], buffer[13]]),
        segment_table_file_offset: u32::from_le_bytes([buffer[14], buffer[15], buffer[16], buffer[17]]),
        segment_count: u16::from_le_bytes([buffer[18], buffer[19]]),
        module_flags: u16::from_le_bytes([buffer[20], buffer[21]]),
        automatic_data_size: u16::from_le_bytes([buffer[22], buffer[23]]),
        initial_local_heap_size: u16::from_le_bytes([buffer[24], buffer[25]]),
        stack_size: u16::from_le_bytes([buffer[26], buffer[27]]),
        initial_ip: u16::from_le_bytes([buffer[28], buffer[29]]),
        initial_cs_ip: u32::from_le_bytes([buffer[30], buffer[31], buffer[32], buffer[33]]),
        initial_ss_sp: u32::from_le_bytes([buffer[34], buffer[35], buffer[36], buffer[37]]),
        checksum_table_offset: u16::from_le_bytes([buffer[38], buffer[39]]),
        program_segment_prefix: u16::from_le_bytes([buffer[40], buffer[41]]),
        unique_id: u16::from_le_bytes([buffer[42], buffer[43]]),
        application_entry_point: u32::from_le_bytes([buffer[44], buffer[45], buffer[46], buffer[47]]),
        file_alignment_shift: u16::from_le_bytes([buffer[48], buffer[49]]),
        resource_segment_offset: u16::from_le_bytes([buffer[50], buffer[51]]),
        resource_segment_file_offset: u32::from_le_bytes([buffer[52], buffer[53], buffer[54], buffer[55]]),
        resident_name_table_offset: u16::from_le_bytes([buffer[56], buffer[57]]),
        moveable_entry_table_offset: u16::from_le_bytes([buffer[58], buffer[59]]),
        preview_icon_file_offset: u32::from_le_bytes([buffer[60], buffer[61], buffer[62], buffer[63]]),
        preview_icon_size: 0, // Not in first 0x40 bytes
    };
    
    Ok(header)
}

/// Information extracted from an NE executable.
#[derive(Debug, Clone)]
pub struct NeImageInfo {
    /// The parsed NE header.
    pub header: NeHeader,
    /// The offset where the NE header starts in the file.
    pub ne_offset: u64,
    /// File size.
    pub file_size: u64,
}

/// Parse an NE file and extract its header information.
pub fn parse_ne_file(path: &std::path::Path) -> Result<NeImageInfo> {
    let mut file = File::open(path).context("Failed to open NE file")?;
    
    // Find the NE header offset (after MZ stub)
    let mut dos_header = [0u8; 0x40];
    file.read_exact(&mut dos_header)?;
    ensure!(&dos_header[..2] == b"MZ", "Invalid MZ header");
    
    let lfanew = u32::from_le_bytes([dos_header[0x3c], dos_header[0x3d], dos_header[0x3e], dos_header[0x3f]]);
    ensure!(lfanew >= 0x40, "Invalid lfanew");
    
    let ne_offset = u64::from(lfanew);
    file.seek(SeekFrom::Start(ne_offset))?;
    let header = parse_ne_header(&mut file, ne_offset)?;
    
    let file_size = file.seek(SeekFrom::End(0))?;
    
    Ok(NeImageInfo {
        header,
        ne_offset,
        file_size,
    })
}

/// Decode 16-bit x86 instructions at the entry point of an NE file.
pub fn decode_ne_entry_point(path: &std::path::Path, instruction_count: usize) -> Result<Vec<String>> {
    use iced_x86::{Decoder, DecoderOptions, Instruction, MasmFormatter, Formatter};
    use std::fs;
    
    let ne_info = parse_ne_file(path)?;
    let file_data = fs::read(path)?;
    
    // Calculate the file offset for the entry point
    // The application_entry_point is a CS:IP pair
    // For NE, we need to find the code segment and calculate the actual file offset
    let entry_offset = ne_info.ne_offset + u64::from(ne_info.header.application_entry_point & 0xFFFF);
    
    if entry_offset >= file_data.len() as u64 {
        return Ok(vec![format!("Entry point offset 0x{:X} is past end of file", entry_offset)]);
    }
    
    let mut decoder = Decoder::new(16, &file_data[entry_offset as usize..], DecoderOptions::NONE);
    let mut formatter = MasmFormatter::new();
    
    let mut instructions = Vec::new();
    let mut instruction = Instruction::default();
    
    for _ in 0..instruction_count {
        if !decoder.can_decode() {
            break;
        }
        
        decoder.decode_out(&mut instruction);
        
        if instruction.is_invalid() {
            instructions.push(format!("<invalid instruction at 0x{:08X}>", 
                entry_offset + (instruction.ip() - entry_offset)
            ));
            break;
        }
        
        let mut output = String::new();
        formatter.format(&instruction, &mut output);
        instructions.push(format!("0x{:08X}: {}", instruction.ip(), output));
    }
    
    Ok(instructions)
}