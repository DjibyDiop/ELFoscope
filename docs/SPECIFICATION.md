# ELFoscope Technical Specification (v0.5)

> **Understand every ELF binary.**  
> A lightweight, dependency-free ELF inspection and validation toolkit written in C11.

## 1. Scope of v0.5

ELFoscope v0.5 implements strict static inspection, structural validation, rule-based security auditing, and multi-object/archive linker intelligence for:

- **Target format**: ELF64 (`EI_CLASS = 2`)
- **Endianness**: Little-endian (`EI_DATA = 1`)
- **Architecture**: Linux x86-64 (`e_machine = 62`, `EM_X86_64`)
- **Supported ELF header, program header, section header, symbol & relocation tables**:
  - `e_ident[16]` verification (`ELFMAG`, `EI_CLASS`, `EI_DATA`, `EI_VERSION`, `EI_OSABI`, `EI_ABIVERSION`)
  - Full `Elf64_Ehdr` decoding (`e_type`, `e_machine`, `e_version`, `e_entry`, `e_phoff`, `e_shoff`, `e_flags`, `e_ehsize`, `e_phentsize`, `e_phnum`, `e_shentsize`, `e_shnum`, `e_shstrndx`)
  - Full `Elf64_Phdr` decoding (`p_type`, `p_flags`, `p_offset`, `p_vaddr`, `p_paddr`, `p_filesz`, `p_memsz`, `p_align`) and `PT_LOAD` security checks
  - Full `Elf64_Shdr` decoding (`PROGBITS`, `NOBITS`, `SYMTAB`, `DYNSYM`, `STRTAB`, `RELA`, `REL`, `SYMTAB_SHNDX`), `.shstrtab` string resolution, and extended section numbering (`SHN_XINDEX`)
  - Full `Elf64_Sym` (`24` bytes) decoding for `SHT_SYMTAB` and `SHT_DYNSYM`, linked `STRTAB` resolution, `SHT_SYMTAB_SHNDX` lookup, binding/type/visibility classification, and `STN_UNDEF` / `sh_info` ordering / `st_shndx` checks
  - Full `Elf64_Rela` (`24` bytes) and `Elf64_Rel` (`16` bytes) decoding with `r_info` unpacking (`sym_idx`, `r_type`), signed `r_addend`, `x86-64` relocation names, symbol resolution, `sh_info` bounds, and `ET_REL` `r_offset` bounds checks
  - Rule-based Security Audit Engine (`elfo_run_security_audit()`) evaluating segments, sections, symbols, relocations, `.dynamic` mitigation tags (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`, `DT_TEXTREL`/`DF_TEXTREL`, `DF_1_PIE`), header cross-consistency, configurable `min_severity`, `fail_threshold`, rule disabling, risk scoring (`0..100`), and `PASS`/`WARN`/`FAIL` verdicts
  - Zero-`malloc` Linker Intelligence Engine (`elfo_link_analyze()`) parsing 1..N `ET_REL` `.o` objects and UNIX `ar` (`"!<arch>\n"`) static archives (including SVR4 `//` longnames & GNU `/` index), constructing directed dependency graphs, simulating single-pass `ld` archive extraction vs demand closure, detecting circular dependencies and archive order inversions, computing topological link order, classifying symbol linkage (strong, weak override, `SHN_COMMON`, duplicate strong, unresolved, entry symbol), and performing x86-64 relocation constraint intelligence (`PC-rel`, `Abs`, `GOT/TLS`, `-fno-pic` `R_X86_64_32`/`PC32`, `TEXTREL` risk, 32-bit addends, alignment, bounds)

### Explicitly Unsupported in v0.5

- **ELF32** (`EI_CLASS = 1`) and **big-endian** (`EI_DATA = 2`) binaries (rejected deterministically with explicit status codes)
- Non-x86-64 architectures (`e_machine != 62`)
- Full DWARF debug section decoding

## 2. Safety & Parsing Guarantees

1. **Zero Execution**: ELFoscope strictly opens inputs as raw byte streams and never loads, `mmap(..., PROT_EXEC)`s, or executes inspected files.
2. **No Heap Requirement in Core**: Parsing functions operate on caller-supplied `ElfoBuffer` slices and caller-supplied output arrays (`ElfoPhdr[]`, `ElfoFinding[]`). The core parser never calls `malloc`, `calloc`, `realloc`, or `free`.
3. **No Direct Struct Casting**: Raw file bytes are never cast to C structs (`(const Elf64_Ehdr *)buf`). Every multi-byte integer is decoded explicitly in little-endian order with bounds verification before every read.
4. **Overflow-Safe Arithmetic**: All `offset + size`, `count * entsize`, and `vaddr + memsz` computations use explicit `uint64_t` overflow guards prior to comparison against buffer or address-space limits.

## 3. Validation Rules

| Rule ID | Condition Checked | Severity |
| :--- | :--- | :--- |
| `ELFO-HDR-TRUNCATED` | File size `< 64` bytes | Error |
| `ELFO-HDR-MAGIC` | `e_ident[0..3] != "\x7fELF"` | Error |
| `ELFO-HDR-CLASS` | `EI_CLASS != ELFCLASS64 (2)` | Error |
| `ELFO-HDR-ENDIAN` | `EI_DATA != ELFDATA2LSB (1)` | Error |
| `ELFO-HDR-VERSION` | `EI_VERSION != 1` or `e_version != 1` | Error |
| `ELFO-HDR-MACHINE` | `e_machine != EM_X86_64 (62)` | Error |
| `ELFO-HDR-EHSIZE` | `e_ehsize != 64` | Error |
| `ELFO-PHDR-OVERFLOW` | `e_phoff + e_phnum * e_phentsize` overflows `uint64_t` | Error |
| `ELFO-PHDR-OOB` | Program header table exceeds file length | Error |
| `ELFO-PHDR-ENTSIZE` | `e_phentsize != 56` when `e_phnum > 0` | Error |
| `ELFO-PHDR-OVERLAP-HDR` | `e_phoff < e_ehsize` when `e_phnum > 0` | Error |
| `ELFO-PHDR-OVERSIZED` | `e_phnum == 0xFFFF` or `e_phnum > ELFO_MAX_SANE_PHNUM` | Error |
| `ELFO-SHDR-HDR-BOUNDS` | Declared section header table overflows or exceeds file length | Warning |
| `ELFO-SEG-OVERFLOW` | `p_offset + p_filesz` or `p_vaddr + p_memsz` overflows `uint64_t` | Error |
| `ELFO-SEG-OOB` | `p_offset + p_filesz > file_size` | Error |
| `ELFO-SEG-FILESZ-GT-MEMSZ` | `PT_LOAD` has `p_filesz > p_memsz` | Error |
| `ELFO-SEG-BAD-ALIGN` | `p_align > 1` is not a power of two | Error |
| `ELFO-SEG-CONGRUENCE` | `PT_LOAD` with `p_align > 1` violates `p_vaddr % p_align == p_offset % p_align` | Error |
| `ELFO-SEG-WX` | `PT_LOAD` maps both `PF_W` and `PF_X` (W^X violation) | Security |
| `ELFO-STACK-EXEC` | `PT_GNU_STACK` has `PF_X` (executable stack) | Security |
| `ELFO-SEG-VA-OVERLAP` | Two `PT_LOAD` virtual address ranges overlap | Error |
| `ELFO-SEG-FILE-OVERLAP` | Two non-empty `PT_LOAD` file ranges overlap | Warning |
| `ELFO-NO-PT-LOAD` | `ET_EXEC` or `ET_DYN` defines zero `PT_LOAD` segments | Warning |
| `ELFO-ENTRY-NOT-EXEC` | Non-zero `e_entry` in `ET_EXEC`/`ET_DYN` is outside any executable `PT_LOAD` | Warning |
| `ELFO-SYM-UNDEF-NONZERO` | Symbol #0 (`STN_UNDEF`) is not all zeroes | Error |
| `ELFO-SYM-ORDER-LOCAL` | Symbol below `sh_info` does not have `STB_LOCAL` binding | Error |
| `ELFO-SYM-ORDER-GLOBAL` | Symbol at or above `sh_info` has `STB_LOCAL` binding | Error |
| `ELFO-SYM-NAME-OOB` / `UNTERM` | `st_name` exceeds linked `STRTAB` or string lacks NUL terminator | Error |
| `ELFO-SYM-SHNDX-OOB` | `st_shndx` (`< SHN_LORESERVE`) or resolved `SHN_XINDEX` `>= shdr_count` | Error |
| `ELFO-SYM-XINDEX-MISSING` | `st_shndx == SHN_XINDEX` without valid `SHT_SYMTAB_SHNDX` entry | Error |
| `ELFO-RELA-BAD-LINK` | Relocation `sh_link` does not reference a valid `SYMTAB`/`DYNSYM` | Error |
| `ELFO-RELA-BAD-INFO` | Relocation `sh_info != 0` exceeds section count | Error |
| `ELFO-RELA-SYM-OOB` | Relocation `sym_idx >= linked_sym_count` | Error |
| `ELFO-RELA-OFFSET-OOB` | `ET_REL` relocation `r_offset >= target_section.sh_size` | Error |

## 4. Security Audit Rules (`elf_audit.c`)

| Rule ID | Category | Severity | Condition Checked |
| :--- | :--- | :--- | :--- |
| `AUD-HDR-OVERFLOW` | `header` | `CRITICAL` | 64-bit arithmetic overflow in header/table bounds |
| `AUD-HDR-TRUNCATED` | `header` | `HIGH` | Truncated ELF header or out-of-bounds metadata table |
| `AUD-HDR-TABLE-OVERLAP` | `header` | `HIGH` | `e_phoff`/`e_shoff` overlaps ELF header or Phdr/Shdr tables overlap |
| `AUD-HDR-ENTRY-INVALID` | `header` | `HIGH` | `e_entry` outside executable `PT_LOAD`, zero `e_entry` on `ET_EXEC`, or zero `PT_LOAD` |
| `AUD-SEG-WX` | `segment` | `CRITICAL` | `PT_LOAD` maps both `PF_W` and `PF_X` |
| `AUD-SEG-EXEC-STACK` | `segment` | `CRITICAL` | `PT_GNU_STACK` has `PF_X` |
| `AUD-SEG-NO-STACK` | `segment` | `MEDIUM` | Missing `PT_GNU_STACK` on `ET_EXEC`/`ET_DYN` |
| `AUD-SEG-NO-RELRO` | `segment` | `HIGH` | Missing `PT_GNU_RELRO` on dynamic binary |
| `AUD-SEG-VA-OVERLAP` | `segment` | `HIGH` | Overlapping `PT_LOAD` virtual ranges |
| `AUD-SEG-RW-SENSITIVE` | `segment` | `HIGH` | Writable `PT_LOAD` covers `.text`, or `.init_array`/`.fini_array`/`.got` without `PT_GNU_RELRO` |
| `AUD-SEG-FLAG-MISMATCH` | `segment` | `HIGH` | Contradictory `p_flags` vs `sh_flags` (`SHF_EXECINSTR` in non-`PF_X` or `SHF_WRITE` in non-`PF_W`) |
| `AUD-SEG-ALIGN` | `segment` | `MEDIUM` | Zero/non-pow2 `p_align` or `p_vaddr % p_align != p_offset % p_align` |
| `AUD-SEC-WX` | `section` | `CRITICAL` | Section has `SHF_WRITE \| SHF_EXECINSTR` |
| `AUD-SEC-FILE-OVERLAP` | `section` | `HIGH` | Overlapping non-`NOBITS` section file ranges |
| `AUD-SEC-OOB` | `section` | `HIGH` | Section file range exceeds file bounds or overflows `uint64_t` |
| `AUD-SEC-NOBITS-ANOMALY` | `section` | `MEDIUM` | `SHT_NOBITS` with `SHF_EXECINSTR`, out-of-bounds `sh_offset`, or code/GOT section name |
| `AUD-SEC-SHLIB-ENTSIZE` | `section` | `MEDIUM` | Reserved `SHT_SHLIB` type or invalid `sh_entsize` / unaligned `sh_size` |
| `AUD-SEC-EXEC-NOTE-STACK` | `section` | `MEDIUM` | `ET_REL` missing `.note.GNU-stack` or marked `SHF_EXECINSTR` |
| `AUD-SEC-WRITABLE-EH-FINI` | `section` | `MEDIUM` | Writable `.eh_frame` or writable init/fini array outside `PT_GNU_RELRO` |
| `AUD-SYM-XINDEX-MISSING` | `symbol` | `HIGH` | `SHN_XINDEX` without valid `SHT_SYMTAB_SHNDX` |
| `AUD-SYM-SHNDX-OOB` | `symbol` | `HIGH` | `st_shndx` or resolved `SHN_XINDEX` out of range |
| `AUD-SYM-VAL-OOB` | `symbol` | `MEDIUM` | Defined symbol value/size outside matching section bounds |
| `AUD-SYM-TYPE-MISMATCH` | `symbol` | `LOW` | Undefined/local/hidden mismatch, `STT_FILE` attribute mismatch, or `STT_FUNC` in non-exec section |
| `AUD-SYM-IFUNC-UNIQUE` | `symbol` | `INFO` | `STT_GNU_IFUNC` resolver or `STB_GNU_UNIQUE` binding note |
| `AUD-SYM-STRIPPED` | `symbol` | `INFO` | Stripped `.symtab` with retained `.dynsym` (or fully stripped) |
| `AUD-REL-TEXTREL` | `relocation` | `HIGH` | `DT_TEXTREL`/`DF_TEXTREL` or relocation targeting read-only/executable section/segment |
| `AUD-REL-OFFSET-OOB` | `relocation` | `HIGH` | Relocation `r_offset` outside target `sh_info` section or `PT_LOAD` |
| `AUD-REL-BAD-SYM` | `relocation` | `HIGH` | Invalid `r_sym >= symtab_count` or invalid `sh_link`/`sh_info` |
| `AUD-REL-NO-PIE` | `relocation` | `MEDIUM` | Non-PIE `ET_EXEC` binary (no ASLR) |
| `AUD-REL-NO-BIND-NOW` | `relocation` | `LOW`/`MED` | `GLOB_DAT`/`JUMP_SLOT` without `BIND_NOW` (Partial RELRO) |
| `AUD-REL-SUSPICIOUS` | `relocation` | `LOW`/`MED` | `R_X86_64_COPY`, `R_X86_64_IRELATIVE`, or out-of-range `R_X86_64_RELATIVE` addend |

## 5. Linker Intelligence Rules (`elf_link.c`)

| Diagnostic Code | Severity | Condition Checked |
| :--- | :--- | :--- |
| `ELFO-LNK-BAD-INPUT` | `ERROR` | Non-ELF/non-`ar` input or malformed slice |
| `ELFO-LNK-NOT-REL` | `ERROR` | Input ELF is not `ET_REL` (e.g. `ET_EXEC` or `ET_DYN`) |
| `ELFO-LNK-ARCHIVE-THIN` | `ERROR` | Unsupported `!<thin>\n` archive |
| `ELFO-LNK-ARCHIVE-BAD` | `ERROR` | Invalid `ar_fmag`, decimal `ar_size`, or SVR4 `//` longname offset |
| `ELFO-LNK-ARCHIVE-TRUNCATED` | `ERROR` | Truncated `ar` member header or payload |
| `ELFO-LNK-ARCHIVE-EMPTY` | `WARN` | Static archive contains zero ELF object members |
| `ELFO-LNK-BAD-OBJECT` | `ERROR` | Corrupt `ET_REL` ELF64 object |
| `ELFO-LNK-UNRESOLVED` | `ERROR` | Undefined `STB_GLOBAL` symbol lacks provider across active objects |
| `ELFO-LNK-WEAK-UNDEF` | `INFO` | Undefined `STB_WEAK` symbol (resolves to `0x0`) |
| `ELFO-LNK-DUP-SYMBOL` | `ERROR` | Multiple strong definitions of the same symbol |
| `ELFO-LNK-WEAK-OVERRIDE` | `INFO` | Strong definition overrides weak definition(s) |
| `ELFO-LNK-MULTI-COMMON` | `WARN` | Multiple `SHN_COMMON` tentative definitions merged |
| `ELFO-LNK-COMMON-ALIGN` | `WARN` | `SHN_COMMON` alignment (`st_value`) is zero or not a power of two |
| `ELFO-LNK-ARCHIVE-ORDER` | `ERROR` | Archive member needed by consumer appears too early for single-pass `ld` |
| `ELFO-LNK-ARCHIVE-UNUSED` | `INFO` | Unused static archive member(s) pruned from link |
| `ELFO-LNK-CYCLE` | `ERROR`/`WARN` | Circular symbol dependency (`ERROR` across static `.a` boundaries, `WARN` across `.o` only) |
| `ELFO-LNK-ENTRY-MISSING` | `ERROR`/`WARN` | Entry symbol missing (`ERROR` for explicit `--entry`, `WARN` for default `_start`) |
| `ELFO-LNK-RELOC-OOB` | `ERROR` | Relocation `r_offset + width` exceeds target section bounds or targets `NOBITS` |
| `ELFO-LNK-RELOC-NONPIC` | `WARN` | Non-PIC `R_X86_64_32`/`32S` in `SHF_ALLOC` section |
| `ELFO-LNK-RELOC-PC32-EXT` | `WARN` | `R_X86_64_PC32` against external `SHN_UNDEF` symbol without `PLT32`/`GOTPCREL` |
| `ELFO-LNK-TEXTREL-RISK` | `WARN` | Absolute relocation in read-only or executable `SHF_ALLOC` section |
| `ELFO-LNK-RELOC-ADDEND32` | `WARN` | 32-bit relocation addend risks signed/unsigned 32-bit overflow |
| `ELFO-LNK-RELOC-ALIGN` | `WARN` | Unaligned relocation `r_offset` in non-code `SHF_ALLOC` data section |
| `ELFO-LNK-EXEC-STACK` | `WARN` | Object requests executable stack via `.note.GNU-stack` `SHF_EXECINSTR` |

## 6. CLI Exit Codes

- `0`: Command succeeded; for `validate`, zero `ERROR` or `SECURITY` findings; for `audit`, verdict is `PASS` or `WARN` (`--strict` fails on `LOW`+ or `>= --min-severity`); for `link`, verdict is `READY` or `WARN` (`--strict` fails on any `WARN`).
- `1`: Parse failure, validation `ERROR`/`SECURITY` finding, `audit` verdict `FAIL`, or `link` verdict `FAIL`.
- `2`: Invalid CLI arguments or file I/O failure.
