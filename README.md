# ELFoscope

> **Understand every ELF binary.**  
> A lightweight, dependency-free ELF inspection and validation toolkit written in C11.

ELFoscope is a standalone, zero-dependency C11 library and CLI tool for inspecting and structurally validating ELF binaries without ever loading or executing them.

## Scope (v0.1)

- **Format**: ELF64, little-endian (`ELFDATA2LSB`), Linux x86-64 (`EM_X86_64`)
- **Features**:
  - Safe bounded ELF64 identification & header parsing (`e_ident`, `Elf64_Ehdr`)
  - Program header decoding & `PT_LOAD` segment analysis
  - Overflow-checked offset/size/virtual-address boundary verification
  - Structural checks: truncation, magic/class/endianness/machine mismatches, oversized tables, `p_filesz > p_memsz`, non-power-of-two `p_align`, `p_vaddr % p_align != p_offset % p_align`, overlapping `PT_LOAD` ranges
  - Security checks: `W^X` (`PF_W | PF_X`) segment detection, executable `PT_GNU_STACK` detection
  - Human-readable terminal output and `--json` output
  - Zero `malloc` required in the core parser API
- **Not Yet Implemented**:
  - ELF32, big-endian, non-x86-64 architectures
  - Section headers, symbol tables, and relocation decoding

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
