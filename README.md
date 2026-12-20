# ELFoscope

> **Understand every ELF binary.**  
> A lightweight, dependency-free ELF inspection and validation toolkit written in C11.

ELFoscope is a standalone, zero-dependency C11 library and CLI tool for inspecting and structurally validating ELF binaries without ever loading or executing them.

## Scope (v0.3)

- **Format**: ELF64, little-endian (`ELFDATA2LSB`), Linux x86-64 (`EM_X86_64`)
- **Features**:
  - Safe bounded ELF64 identification & header parsing (`e_ident`, `Elf64_Ehdr`)
  - Program header decoding & `PT_LOAD` segment analysis
  - Section Header Table explorer (`Elf64_Shdr`), `.shstrtab` & `STRTAB` string decoding, `PROGBITS`/`NOBITS`/`SYMTAB`/`DYNSYM`/`RELA`/`REL`, and `SHN_XINDEX` extended section numbering
  - Symbol table decoding (`Elf64_Sym` for `SHT_SYMTAB` and `SHT_DYNSYM`, `SHT_SYMTAB_SHNDX`, bindings/types/visibility, `STN_UNDEF` & local-before-global ordering validation)
  - Relocation decoding (`Elf64_Rela` and `Elf64_Rel` for `x86-64`, `r_info` unpacking, signed `r_addend`, symbol resolution, and `ET_REL` `r_offset` bounds verification)
  - Overflow-checked offset/size/virtual-address boundary, alignment, link, entry-size, and overlap verification
  - Security checks: `W^X` (`PF_W | PF_X`) segments, `SHF_WRITE | SHF_EXECINSTR` ALLOC sections, executable `PT_GNU_STACK`
  - Human-readable CLI, `--json` output, and Blinkenlights-inspired interactive `tui`
  - Zero `malloc` required in the core parser API
- **Not Yet Implemented**:
  - ELF32, big-endian, non-x86-64 architectures
  - `.dynamic` tag decoding & DWARF/unwind section parsing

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

# Machine-readable JSON output
./build/elfoscope inspect --json ./program
```

## Library Example (Zero-Malloc Core)

See [examples/sample_inspect.c](examples/sample_inspect.c) for how callers supply their own memory buffer, `ElfoPhdr[]`, and `ElfoFinding[]` storage to `elfo_inspect_buffer()`.

## License

MIT — see [LICENSE](LICENSE).
