# ELFoscope

> **Understand every ELF binary.**  
> A lightweight, dependency-free ELF inspection and validation toolkit written in C11.

ELFoscope is a standalone, zero-dependency C11 library and CLI tool for inspecting and structurally validating ELF binaries without ever loading or executing them.

## Scope (v0.5)

- **Format**: ELF64, little-endian (`ELFDATA2LSB`), Linux x86-64 (`EM_X86_64`)
- **Features**:
  - Safe bounded ELF64 identification & header parsing (`e_ident`, `Elf64_Ehdr`)
  - Program header decoding & `PT_LOAD` segment analysis
  - Section Header Table explorer (`Elf64_Shdr`), `.shstrtab` & `STRTAB` string decoding, `PROGBITS`/`NOBITS`/`SYMTAB`/`DYNSYM`/`RELA`/`REL`, and `SHN_XINDEX` extended section numbering
  - Symbol table decoding (`Elf64_Sym` for `SHT_SYMTAB` and `SHT_DYNSYM`, `SHT_SYMTAB_SHNDX`, bindings/types/visibility, `STN_UNDEF` & local-before-global ordering validation)
  - Relocation decoding (`Elf64_Rela` and `Elf64_Rel` for `x86-64`, `r_info` unpacking, signed `r_addend`, symbol resolution, and `ET_REL` `r_offset` bounds verification)
  - Rule-based Security Audit Engine (`elfo_run_security_audit()`): `W^X` segments & sections, executable `PT_GNU_STACK` / `.note.GNU-stack`, missing `PT_GNU_RELRO` / `BIND_NOW` (Full vs Partial RELRO), `DF_TEXTREL` / read-only section relocations, non-PIE `ET_EXEC`, `p_flags`/`sh_flags` mismatches, symbol/relocation bounds, table overlaps, integer overflows, risk score, `PASS`/`WARN`/`FAIL` verdict, and remediation guidance
  - Human-readable CLI (`inspect`, `validate`, `audit`, `link`), `--json` output (`--min-severity`, `--disable-rule`, `--strict`, `--fail-on`, `--entry`), and interactive `tui` with Security Audit view (`5`)
  - **Linker Intelligence (`elf_link.c` / `elfoscope link`)**: multi-object (`ET_REL` `.o`) & static archive (`ar` `"!<arch>\n"` `.a`, SVR4 `//` longnames, `/` symbol index) analysis, directed dependency graphs, archive extraction demand & unused-member pruning, left-to-right archive link-order diagnostics (`ELFO-LNK-ARCHIVE-ORDER`), circular dependency detection (`ELFO-LNK-CYCLE`), topological link ordering, symbol linkage resolution (strong, weak override, `SHN_COMMON`, duplicate strong, unresolved, entry availability), and x86-64 relocation intelligence (`PC-rel` vs `Abs` vs `GOT/TLS`, `-fno-pic` `R_X86_64_32`/`PC32`, `TEXTREL` risk, 32-bit addend bounds, alignment)
  - Zero `malloc` required in the core parser, audit, and linker intelligence APIs
- **Not Yet Implemented**:
  - ELF32, big-endian, non-x86-64 architectures
  - Full DWARF debug section & call-frame decoding

## Build & Test

Requires a C11 compiler (`gcc` or `clang`) and `make`:

```sh
make
make test
```

Run explicit GCC and Clang verification suites (`-Wall -Wextra -Werror`):

```sh
make gcc
make clang
```

## Usage

```sh
# Human-readable ELF64 header + program header inspection
./build/elfoscope inspect ./program

# Structural and W^X validation (exit 0 = valid, exit 1 = error/security finding)
./build/elfoscope validate ./program

# Rule-based security audit with remediation hints & strict policy options
./build/elfoscope audit ./program
./build/elfoscope audit --strict --min-severity low --json ./program
./build/elfoscope inspect --audit --disable-rule AUD-REL-NO-PIE ./program

# Multi-object & static archive Linker Intelligence
./build/elfoscope link main.o util.o libmath.a
./build/elfoscope link --entry main --strict --json main.o libmath.a

# Machine-readable JSON output
./build/elfoscope inspect --json ./program
```

## Library Example (Zero-Malloc Core)

See [examples/sample_inspect.c](examples/sample_inspect.c) for how callers supply their own memory buffer, `ElfoPhdr[]`, and `ElfoFinding[]` storage to `elfo_inspect_buffer()`.

## License

MIT — see [LICENSE](LICENSE).
