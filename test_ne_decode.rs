use zword::ne;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = Path::new("/home/isaiah/dev/dad/encryptit/ENCRYP.EXE");
    
    println!("Parsing NE file: {:?}", path);
    
    let ne_info = ne::parse_ne_file(path)?;
    
    println!("\n=== NE Header Information ===");
    println!("NE Offset: 0x{:X}", ne_info.ne_offset);
    println!("File Size: {} bytes", ne_info.file_size);
    println!("Linker Version: {}.{}", ne_info.header.linker_major, ne_info.header.linker_minor);
    println!("Entry Table Offset: 0x{:X}", ne_info.header.entry_table_offset);
    println!("Entry Table Count: {}", ne_info.header.entry_table_count);
    println!("Segment Count: {}", ne_info.header.segment_count);
    println!("Module Flags: 0x{:04X}", ne_info.header.module_flags);
    println!("Application Entry Point: 0x{:08X}", ne_info.header.application_entry_point);
    println!("Initial IP: 0x{:04X}", ne_info.header.initial_ip);
    println!("Initial CS:IP: 0x{:08X}", ne_info.header.initial_cs_ip);
    
    println!("\n=== Segment Information ===");
    // TODO: Parse and display segments
    
    println!("\nDone!");
    
    Ok(())
}