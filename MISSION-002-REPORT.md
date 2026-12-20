# ELFoscope — Mission 002 Report: ELF Sections Explorer

## Summary

Mission 002 (`0.2.0`) adds complete ELF64 Section Header Table decoding, `.shstrtab`/`STRTAB` string resolution, extended section numbering (`SHN_XINDEX`), structural & `W+X` security validation, CLI text/`--json` output, and the interactive `Sections Explorer` (`View 3`) in the TUI — while keeping zero-malloc guarantees in the C11 core parser and 100% compatibility with v0.1 APIs.

## Capabilities Added

1. **Core Section Header Parser & String Tables** (`include/elfoscope.h`, `src/elf_section.c`, `src/elf_error.c`):
   - `elfo_parse_section_headers()` with overflow-checked table sizing (`ELFO_MAX_SANE_SHNUM = 4096`), `e_shentsize == 64` enforcement, and header-overlap rejection (`ELFO-SHDR-OVERLAP-HDR`).
   - Extended section numbering (`e_shnum == 0 && e_shoff != 0` via `sh[0].sh_size`, and `e_shstrndx == SHN_XINDEX` via `sh[0].sh_link`).
   - `elfo_read_string_table_entry()` bounded string-table extraction with non-NUL-termination detection (`ELFO-SHDR-STRTAB-UNTERM`) and out-of-bounds `sh_name` rejection (`ELFO-SHDR-BAD-NAME`).
   - Support for `PROGBITS`, `NOBITS`, `SYMTAB`, `DYNSYM`, `STRTAB`, `RELA`, `REL`, `DYNAMIC`, `NOTE`, `INIT_ARRAY`, `FINI_ARRAY`, `GNU_HASH`, `VERSYM`/`VERNEED`/`VERDEF`, and `X86_64_UNWIND`.
2. **Section Validation Engine** (`elfo_validate_section_headers()`, `elfo_inspect_full()`):
   - File offset/size overflow (`ELFO-SHDR-OVERFLOW`) and bounds (`ELFO-SHDR-OOB`) checks (skipping file bytes on `SHT_NOBITS`).
   - `SHF_ALLOC` virtual address overflow (`ELFO-SHDR-VA-OVERFLOW`), power-of-two `sh_addralign` (`ELFO-SHDR-BAD-ALIGN`), VA congruence (`ELFO-SHDR-UNALIGNED-VA`), and `SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR` W+X security findings (`ELFO-SHDR-WX`).
   - Entry size & link validation for `SYMTAB`/`DYNSYM`/`RELA`/`REL` (`ELFO-SHDR-ENTSIZE`, `ELFO-SHDR-BAD-LINK`), pairwise file overlaps (`ELFO-SHDR-FILE-OVERLAP`), and non-TLS `SHF_ALLOC` VA overlaps (`ELFO-SHDR-VA-OVERLAP`).
3. **CLI & TUI Integration** (`src/main.c`, `include/elfo_tui.h`, `src/tui_app.c`, `src/tui_render.c`):
   - `elfoscope inspect` / `inspect --json` / `validate` execute `elfo_inspect_full()` and report decoded `sections` and `section_summary`.
   - `View 3` (`[ 3:Sections Explorer (Shdr) ]`) displays resolved section names, types, compact `WAXMSIT` flags, offsets, addresses, sizes, and `sh_link`, supports keyboard scrolling (`Up`/`Down`/`j`/`k`/`PgUp`/`PgDn`/`Home`/`End`), and `Enter` jumps Hex View directly to the selected section's `sh_offset`.

## Verification Results (`-std=c11 -O2 -Wall -Wextra -Werror -pedantic`)

Both `make gcc` and `make clang` compiled with **0 warnings / 0 errors** and passed:
- `test_header`: PASS
- `test_program`: PASS
- `test_section`: ALL PASS (**15 checks**, including `SHN_XINDEX`, `W+X`, uint64 overflow, OOB, alignment, `sh_entsize`, `sh_link`, file/VA overlaps, unterminated strtab)
- `test_validate`: PASS
- `test_tui`: ALL PASS (**40 checks**, including Sections Explorer rendering, scroll to `.text`, and `Enter` -> Hex jump)
- Real ELF64 fixtures (`readelf -h` parity):
  - `gcc`: `real_pie.elf` (`shdrs=31`), `real_exec.elf` (`shdrs=31`), `real_rel.o` (`shdrs=15`, `phdrs=0`)
  - `clang`: `real_pie.elf` (`shdrs=31`), `real_exec.elf` (`shdrs=30`), `real_rel.o` (`shdrs=11`, `phdrs=0`)
- Interactive PTY TUI + `--text` fallback + malformed ELF rejection (`rc=1`): ALL PASS.
