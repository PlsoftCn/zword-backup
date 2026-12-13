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
    assert!(!ne_info.segments.is_empty(), "Segment table should not be empty");
    // The entry point must be inside one of the module's segments.
    assert!(
        ne_info.segments.iter().any(|segment| segment.address() == (ne_info.entry & !0xffff)),
        "Entry segment 0x{:X} is not in the segment table",
        ne_info.entry >> 16
    );

    println!("Successfully parsed NE file:");
    println!(
        "  Linker version: {}.{}",
        ne_info.header.linker_major, ne_info.header.linker_minor
    );
    println!("  Segment count: {}", ne_info.segments.len());
    println!("  Entry point: 0x{:08X}", ne_info.entry);
}

#[test]
fn test_ne_relocations_resolve_the_entry_far_call() {
    use zword::ne;
    use std::path::Path;

    let path = Path::new("/home/isaiah/dev/dad/encryptit/ENCRYP.EXE");
    if !path.exists() {
        eprintln!("Test file not found: {:?}", path);
        return;
    }

    let mut file = std::fs::File::open(path).unwrap();
    let offset = ne::probe(&mut file).unwrap().expect("not an NE executable");
    let module = ne::parse_ne(&mut file, offset).unwrap();
    let relocs = ne::read_ne_relocations_from_bytes(&std::fs::read(path).unwrap(), &module)
        .expect("relocations failed to resolve");

    // The entry point is a far call whose inline pointer a relocation record
    // patches: it imports VBRUN300 function 100.
    let entry_pointer = module.entry + 1;
    match relocs.get(&entry_pointer) {
        Some(ne::NeRelocation::Import {
            library,
            name,
            ordinal,
        }) => {
            assert_eq!(library, "VBRUN300");
            assert_eq!(*ordinal, Some(100));
            assert!(name.is_none());
        }
        other => panic!("the entry far pointer resolved to {other:?}"),
    }

    // Every resolved place is inside one of the module's segments.
    for address in relocs.keys() {
        assert!(
            module.segments.iter().any(|s| s.address() == (*address & !0xffff)),
            "relocation at {address:#x} is outside every segment"
        );
    }
}