# 16-bit NE Binary Decoding — Implementation Summary

## Status: ✅ IMPLEMENTED AND WORKING

16-bit NE (New Executable) binaries — the format of Windows 3.x and OS/2 1.x
programs — are now decoded and **decompiled to pseudocode** by zword's native
analysis engine, the same pipeline that handles 64-bit PE images.

The earlier standalone decoder (header parsing plus a 16-bit disassembler at
the entry point) has been replaced by a full integration: an NE file opens as
an `Image`, is traversed from its entry point, lifted to IR, and rendered as
C-like pseudocode.

## How NE code is addressed

NE is segmented: code lives in segments of up to 64 KiB, and the header's
entry point is a `CS:IP` pair where the high word is a *segment number* (from
1), not an address. zword linearizes this so the existing traversal and the
decompiler work unchanged:

> a segment's offset `o` in segment number `n` is the address `(n << 16) | o`

Each segment therefore occupies its own 64 KiB window. The module's entry is
`ne_csip` linearized the same way. A 16-bit near branch is relative to the
segment's offset space, so the analysis and the IR lift both wrap it back
inside the instruction's 64 KiB window.

## What was done

### 1. NE format parsing (`src/ne.rs`)
Rewritten against the documented NE layout:
- The 64-byte header, including the `CS:IP` entry point, the segment-table
  offset and the alignment shift.
- The segment table (8 bytes per segment: sector, length, flags, memory size),
  with the file offset of each segment computed as `sector << alignment_shift`.
- `probe` / `parse_ne` validate that the tables fit in the file.

### 2. Image integration (`src/image.rs`)
`Image::open` recognises an MZ-lead NE module and builds an `ImageInfo` with
format `ne`, architecture `i386`, the linearized entry, and one `Segment` per
NE segment (code segments executable, data segments readable/writable). This
is what makes the image traversable and readable through the existing
`read_code` path.

### 3. 16-bit instruction set (`src/analysis.rs`)
A new `InstructionSet::X86_16` decodes with iced-x86's 16-bit mode. The
traversal reuses the existing x86 flow handling; a 16-bit fall-through that
leaves a segment's window starts a new block, and near branches wrap within
the window.

### 4. Pseudocode lifting (`src/x86_16_ir.rs`, wired in `src/ir.rs`)
A 16-bit lift mirrors the 32-bit one over the same IR effects: register
moves, arithmetic with flags, push/pop against a 16-bit `sp`, `leave`, direct
and indirect branches/calls, returns and `iret`, `setcc`/`cmovcc`, sign
extension, segment-override memory operands, and segment register moves
(`mov ax,ds`, `push ds`, `mov ds,ax`, …) that lift to the `ds`/`es`/`ss`/`cs`
register values. A far call or far jump whose inline pointer a relocation
record patches is lifted as a call/branch to the resolved target. The
remaining unmodelled forms (DOS interrupts, …) stay explicitly opaque rather
than guessing.

### 5. Relocation resolution (`src/ne.rs`, `src/analysis.rs`, `src/decompile/calls.rs`)
NE patches far pointers at load time through relocation records that follow
each code segment's data. `read_ne_relocations` walks those records and
resolves each to its target — an internal address (a fixed segment, or a
movable segment's entry point through the entry table) or an import (a module
name from the module-reference and imported-names tables, plus the function's
name or ordinal) — following each record's chain of patched places. The
analysis attaches the resolved target to the far call or jump it patches (as
the same import-transfer record a PE import uses), and the decompiler prints
the call under its NE name: `MODULE!Name` for an import by name,
`MODULE.ordinal` for one by ordinal, or the resolved internal address. This
is what turns a Windows 3.x entry stub's placeholder far call into the real
callee (for example `VBRUN300.100`).

An internal far pointer that is pure data — not a call or jump operand, but a
pointer stored in a data table — is surfaced as a `data_address` reference at
the place its record patches. It shows up in the persisted reference index
(built with `zword xref-build --include-data`) and in the `zword xrefs`
listing, so a pointer table's entries can be followed like any other data
reference.

### 6. Status plumbing
- `src/artifact.rs` / `src/pe_header/legacy.rs`: an NE artifact is reported
  as `decoded` with its image layout, not `unsupported` (LE and LX remain
  unsupported).
- `src/sweep.rs` / `src/lookup.rs`: NE is a natively analysable input, so the
  sweep and one-call decompile paths accept it.
- `src/bin/zword-mcp.rs`: the MCP inspect status reflects the opened image.

## Usage

```bash
# Inspect: shows the NE layout and the decoded status
zword inspect ENCRYP.EXE

# Decompile the module's entry point
zword decompile --entry CMDIALOG.VBX

# Decompile a function at a linearized address (segment n, offset o -> (n<<16)|o)
zword decompile COMMDLG.DLL 0x20000 --assume-entry

# The standalone header/disassembly dump still exists as an example
cargo run --example decode_ne -- ENCRYP.EXE

# Dump a module's resolved relocations (the far pointers and their targets)
cargo run --example ne_relocs -- ENCRYP.EXE

# Cross-reference a linearized address; the relocation-patched data far
# pointers are listed here as data_address references
zword xrefs ENCRYP.EXE 0x40000
```

## Verified against real binaries

Tested with Windows 3.x / VB 3.0 era files in `/home/isaiah/dev/dad/encryptit`:

- `CMDIALOG.VBX` — entry point decompiles to ~45 lines of pseudocode with a
  recovered control-flow graph.
- `COMMDLG.DLL` — functions at `0x20000`, `0x20140`, `0x20283` decompile to
  structured pseudocode (loops, stack frames, `es:`-relative memory).
- `VBDB300.DLL` — entry point (an init routine) decompiles.
- `ENCRYP.EXE` — the entry stub's far call resolves to `VBRUN300.100`.
- `COMMDLG.DLL` entry — its far calls resolve to `KERNEL.91`, `KERNEL.4` and
  the internal `sub_70155` (a movable-segment entry point).
- `CMDIALOG.VBX` entry — its far calls resolve to `KERNEL.3`, `KERNEL.4`,
  `KERNEL.23` and `KERNEL.102`.

## Testing

- `src/x86_16_ir.rs` unit tests: register slices, 16-bit addressing, segment
  window wrap, push/pop/return, and unmodelled-control opacity.
- `tests/ne_test.rs`: parses a real NE file and checks the entry point lies in
  a declared segment.
- `src/pe_header/tests.rs`: NE is recognised and reported decoded; LE/LX stay
  unsupported.
- No regressions in the `analysis`, `ir`, `image`, `decompile`, `x86`,
  `pe_header`, `sweep`, `references`, `quick_refs` and `artifact` suites (the
  few `artifact` failures are a pre-existing environment issue with
  temp-directory ancestors, present on a clean tree too).

## Known limitations / next steps

- NE has no function symbol table, so the function index comes from traversal
  only; names are `sub_<address>`.
- Data segments are mapped, but beyond the relocation-patched far pointers
  (now surfaced as `data_address` references) they are not yet scanned for
  general cross-references.
- A few control forms (like `jcxz`) and far transfers with no relocation
  record remain unmodelled.