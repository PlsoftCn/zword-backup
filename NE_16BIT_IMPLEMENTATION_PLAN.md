# Implementation Plan: 16-bit NE Binary Decoding Support

## Overview
Add support for decoding 16-bit NE (New Executable) format binaries from Windows 3.x and OS/2 1.x era applications.

## Current State
- **Branch**: `feature/add-16bit-ne-binary-decode`
- **Existing support**: NE format is detected and reported as "unsupported"
- **Detection**: Already implemented in `src/pe_header/legacy.rs`
- **Location**: After an MZ stub, identified by "NE" signature

## What NE Format Is
- 16-bit executable format used by Windows 3.x and OS/2 1.x
- Predecessor to PE (Portable Executable) format
- Uses segmented memory model (code, data, segments)
- 16-bit x86 instructions

## Implementation Scope

### Phase 1: Foundation (Current Branch)
1. ✅ Branch created: `feature/add-16bit-ne-binary-decode`
2. ⏳ Research existing 16-bit x86 instruction decoding support
3. ⏳ Understand NE segment and header structure
4. ⏳ Identify where in the codebase to add NE decoding

### Phase 2: NE Header Parsing
- [ ] Parse NE header fields beyond what's currently read
  - Entry point table
  - Segment table (code, data, etc.)
  - Resource table
  - Resident-name table (partially done)
- [ ] Map segments to virtual address space
- [ ] Extract entry point from NE header

### Phase 3: 16-bit x86 Decoding
- [ ] Check if existing x86 decoder can handle 16-bit mode
- [ ] If not, add 16-bit x86 instruction decoding support
- [ ] Test with real Windows 3.x NE binaries

### Phase 4: Integration
- [ ] Remove "unsupported" status from NE format detection
- [ ] Integrate NE image loading with existing Image/analysis pipeline
- [ ] Update artifact classification to handle NE decoding
- [ ] Add NE-specific analysis if needed

### Phase 5: Testing & Documentation
- [ ] Add test cases with real NE binaries
- [ ] Update documentation
- [ ] Test against Windows 3.x and OS/2 executables

## Key Files to Modify
1. `src/pe_header/legacy.rs` - Enhance NE header parsing
2. `src/image.rs` - Add NE image loading
3. Possibly `src/arm32.rs` or similar - Check for 16-bit x86 support
4. `src/artifact.rs` - Update artifact handling if needed

## Research Findings

### 16-bit x86 Support
- **Current state**: zword uses `iced_x86` for x86 decoding
- **iced_x86 capabilities**: Supports 16-bit, 32-bit, and 64-bit modes
- **Current usage**: Only 64-bit mode is used (`Decoder::new(64, ...)`)
- **Solution**: Can use `Decoder::new(16, ...)` for NE binaries

### Key Files Identified
- `src/x86_core.rs` - Core x86-64 lifting (may need 16-bit variant)
- `src/analysis.rs` - Uses `InstructionDecoder` for instruction decoding
- iced_x86 documentation confirms 16-bit mode support

## Research Questions
1. ~~Does zword already have 16-bit x86 instruction decoding?~~ **Answer: Not yet, but iced_x86 supports it**
2. How should NE segments be mapped to the Image structure?
3. What's the entry point convention for NE binaries?

## Related Existing Support
- 32-bit PE format: Fully supported
- LX (32-bit OS/2): Detected but unsupported
- LE (16/32-bit Windows 3.x/9x VxD): Detected but unsupported

## Next Steps
1. Research existing x86 decoder capabilities in the codebase
2. Find or create test NE binaries
3. Implement NE header parsing enhancements
4. Add NE to the image loading pipeline
5. Test and iterate

## Notes
- NE format uses 16-bit segmented memory model
- May require adding 16-bit x86 mode to the decoder
- Focus on getting basic decoding working first, then enhance
- Test with multiple real-world NE binaries from Windows 3.x era