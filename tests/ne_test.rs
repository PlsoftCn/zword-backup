#[test]
fn test_ne_header_parsing() {
    use zword::ne;
    use std::path::Path;
    
    let path = Path::new("/home/isaiah/dev/dad/encryptit/ENCRYP.EXE");
    
    // Skip if file doesn't exist
    if !path.exists() {
        eprintln!("Test file not found: {:?}", path);
        return;
    }
    
    let result = ne::parse_ne_file(path);
    assert!(result.is_ok(), "Failed to parse NE file: {:?}", result.err());
    
    let ne_info = result.unwrap();
    
    // Basic sanity checks
    assert_eq!(ne_info.header.signature, *b"NE", "Invalid NE signature");
    assert!(ne_info.file_size > 0, "File size should be positive");
    
    println!("Successfully parsed NE file:");
    println!("  Linker version: {}.{}", ne_info.header.linker_major, ne_info.header.linker_minor);
    println!("  Segment count: {}", ne_info.header.segment_count);
    println!("  Entry table count: {}", ne_info.header.entry_table_count);
    println!("  Application entry point: 0x{:08X}", ne_info.header.application_entry_point);
}