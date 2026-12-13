use zword::ne;
use std::env;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    
    if args.len() < 2 {
        eprintln!("Usage: {} <ne-file>", args[0]);
        eprintln!("Example: {} ENCRYP.EXE", args[0]);
        std::process::exit(1);
    }
    
    let path = Path::new(&args[1]);
    
    if !path.exists() {
        eprintln!("Error: File not found: {:?}", path);
        std::process::exit(1);
    }
    
    println!("Decoding NE file: {:?}\n", path);
    
    match ne::parse_ne_file(path) {
        Ok(ne_info) => {
            println!("=== NE Header Information ===");
            println!("NE Offset in file: 0x{:X}", ne_info.ne_offset);
            println!("Total file size: {} bytes (0x{:X} bytes)", ne_info.file_size, ne_info.file_size);
            println!();
            
            println!("=== Version Information ===");
            println!("Linker version: {}.{}", ne_info.header.linker_major, ne_info.header.linker_minor);
            println!();
            
            println!("=== Entry Points ===");
            println!("Entry table offset: 0x{:X}", ne_info.header.entry_table_offset);
            println!("Entry table count: {}", ne_info.header.entry_table_count);
            println!("Application entry point: 0x{:08X}", ne_info.header.application_entry_point);
            println!("Initial CS:IP: 0x{:08X}", ne_info.header.initial_cs_ip);
            println!("Initial SS:SP: 0x{:08X}", ne_info.header.initial_ss_sp);
            println!("Initial IP: 0x{:04X}", ne_info.header.initial_ip);
            println!();
            
            println!("=== Segments ===");
            println!("Segment count: {}", ne_info.header.segment_count);
            println!("Segment table offset: 0x{:X}", ne_info.header.segment_table_offset);
            println!();
            
            println!("=== Module Information ===");
            println!("Module flags: 0x{:04X}", ne_info.header.module_flags);
            println!("Stack size: 0x{:04X}", ne_info.header.stack_size);
            println!("Initial local heap size: 0x{:04X}", ne_info.header.initial_local_heap_size);
            println!();
            
            println!("=== Resource Information ===");
            println!("Resource segment offset: 0x{:X}", ne_info.header.resource_segment_offset);
            println!("Resident-name table offset: 0x{:X}", ne_info.header.resident_name_table_offset);
            println!();
            
            println!("=== Decoding 16-bit x86 Instructions at Entry Point ===");
            match ne::decode_ne_entry_point(path, 20) {
                Ok(instructions) => {
                    for instr in instructions {
                        println!("{}", instr);
                    }
                }
                Err(e) => {
                    eprintln!("Error decoding instructions: {}", e);
                }
            }
            println!();
            
            println!("Successfully parsed NE executable!");
        }
        Err(e) => {
            eprintln!("Error parsing NE file: {}", e);
            std::process::exit(1);
        }
    }
}