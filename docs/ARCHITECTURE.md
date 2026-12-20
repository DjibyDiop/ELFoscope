# ELFoscope Architecture

## 1. Design Principles

- **Zero external dependencies**: Pure C11 standard library (`<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<string.h>`, `<limits.h>`, and `<stdio.h>`/`<stdlib.h>` only in reader/CLI layers).
- **Zero hidden allocations**: The parser, audit, and linker intelligence modules (`elf_reader.c`, `elf_header.c`, `elf_program.c`, `elf_section.c`, `elf_symbol.c`, `elf_validate.c`, `elf_audit.c`, `elf_link.c`, `elf_error.c`) never invoke `malloc` or `free`. Callers control all storage.
- **Strict layer separation**: Binary decoding produces typed structs and structured findings; CLI formatting (`main.c`) renders either human-readable tables or deterministic JSON without embedding parsing logic.

## 2. Module Map

```
include/elfoscope.h       Public C11 API, constants, data structures, error codes
src/elf_error.c           Deterministic status & enum stringifiers
src/elf_reader.c          Bounds-checked slice reader, LE decoders, overflow arithmetic, bounded stdio reader
src/elf_header.c          ELF64 identification & Ehdr parser + header sanity diagnostics
src/elf_program.c         ELF64 Phdr parser & PT_LOAD summary extraction
src/elf_section.c         ELF64 Shdr parser, .shstrtab resolution & section validation
src/elf_symbol.c          ELF64 Symtab/Dynsym & x86-64 Rel/Rela parser and validator
src/elf_validate.c        Cross-segment invariant checker (W^X, overlaps, congruence, entry containment)
src/elf_audit.c           Zero-malloc rule-based Security Audit Engine (5 categories, mitigations, remediation)
src/elf_link.c            Zero-malloc multi-object & ar archive Linker Intelligence engine
src/main.c                CLI argument handling (inspect/validate/audit/link/tui), text & JSON emitters
```

## 3. Data Flow

```
  Input file ─▶ Bounded stdio read into caller buffer (main.c / caller)
                      │
                      ▼
               ElfoBuffer { data, size }
                      │
        ┌─────────────┼─────────────┐
        ▼             ▼             ▼
  elf_header.c   elf_program.c  elf_validate.c
  (ElfoHeader)   (ElfoPhdr[])   (ElfoFinding[])
        │             │             │
        └─────────────┴─────────────┘
                      │
                      ▼
            ElfoReport (library model)
                      │
          ┌───────────┴───────────┐
          ▼                       ▼
     Terminal CLI              JSON CLI
```

## 4. Portability

The core parser (`elf_header.c`, `elf_program.c`, `elf_validate.c`, `elf_error.c`) uses only freestanding-friendly C11 headers plus `snprintf` for formatting finding messages (`<stdio.h>`). No POSIX headers (`unistd.h`, `fcntl.h`, `sys/mman.h`) are required anywhere in the library or CLI.
