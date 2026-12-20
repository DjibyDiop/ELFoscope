# ELFoscope — Mission 003 Report: Symbols & Relocations

## Summary

Mission 003 (`0.3.0`) delivers complete ELF64 symbol table (`SHT_SYMTAB`, `SHT_DYNSYM`, `SHT_SYMTAB_SHNDX`) and x86-64 relocation (`SHT_RELA`, `SHT_REL`) decoding, structural validation, CLI text/`--json` output, and the interactive `Symbols & Relocations` (`View 4`) panel in the TUI — while preserving zero-malloc guarantees in the C11 core parser and full backwards compatibility with `elfo_inspect_buffer()` and `elfo_inspect_full()`.

## Capabilities Added

1. **Core Symbol & Relocation Engine** (`include/elfoscope.h`, `src/elf_symbol.c`, `src/elf_error.c`):
   - `elfo_parse_symbols()`: Explicit little-endian `Elf64_Sym` (`24` bytes) decoding for `SHT_SYMTAB` and `SHT_DYNSYM` with linked `STRTAB` (`sh_link`) resolution, optional `SHT_SYMTAB_SHNDX` (`SHN_XINDEX`) extended section index resolution, binding (`LOCAL`/`GLOBAL`/`WEAK`/`LOOS`/`LOPROC`), type (`NOTYPE`/`OBJECT`/`FUNC`/`SECTION`/`FILE`/`COMMON`/`TLS`/`GNU_IFUNC`), visibility (`DEFAULT`/`INTERNAL`/`HIDDEN`/`PROTECTED`), and category flags (`is_defined`, `is_undef`, `is_common`, `is_abs`, `is_local`, `is_global`, `is_weak`, `is_dynamic`, `uses_xindex`).
   - `elfo_parse_relocations()`: Explicit little-endian `Elf64_Rela` (`24` bytes) and `Elf64_Rel` (`16` bytes) decoding with `r_info` unpacking (`sym_idx = r_info >> 32`, `r_type = r_info & 0xFFFFFFFF`), signed `int64_t` `r_addend`, `x86-64` relocation name formatting (`elfo_x86_64_reloc_str()`), linked symbol resolution (with section-name fallback for `STT_SECTION` symbols), and target section metadata.
   - `elfo_inspect_complete()` & `ElfoSymbolSummary`: Unified pipeline returning `symtab_count`, `dynsym_count`, `defined_count`, `undef_count`, `local_count`, `global_count`, `weak_count`, `common_count`, `abs_count`, `rela_count`, `rel_count`, and `unresolved_reloc_count`.
   - Validation findings (`ELFO-SYM-*` / `ELFO-RELA-*`): `STN_UNDEF` zero check (`ELFO-SYM-UNDEF-NONZERO`), `sh_info` local-before-global ordering (`ELFO-SYM-ORDER-LOCAL`, `ELFO-SYM-ORDER-GLOBAL`), `st_name` OOB/unterminated (`ELFO-SYM-NAME-OOB`, `ELFO-SYM-NAME-UNTERM`), `st_shndx` OOB (`ELFO-SYM-SHNDX-OOB`), missing `SHT_SYMTAB_SHNDX` (`ELFO-SYM-XINDEX-MISSING`), relocation `sh_link`/`sh_info` bounds (`ELFO-RELA-BAD-LINK`, `ELFO-RELA-BAD-INFO`), `sym_idx` OOB (`ELFO-RELA-SYM-OOB`), and `ET_REL` `r_offset` bounds (`ELFO-RELA-OFFSET-OOB`).
2. **CLI & TUI Integration** (`src/main.c`, `include/elfo_tui.h`, `src/tui_app.c`, `src/tui_render.c`):
   - `elfoscope inspect` / `validate` report decoded `Symbols` and `Relocations` tables and summaries in text mode, and `"symbols"`, `"relocations"`, and `"symbol_summary"` in `--json` mode.
   - `View 4` (`[ 4:Symbols & Relocations ]`) added to the interactive TUI (shifting `Security & Findings` to `5` and `Hex View` to `6`), with `'s'` cycling `ALL` → `SYMS` → `RELOCS` filtering.
3. **Tests & Documentation** (`tests/test_symbol.c`, `tests/test_tui.c`, `tests/run_tests.sh`, `README.md`, `docs/SPECIFICATION.md`, `docs/TUI.md`, `docs/ARCHITECTURE.md`):
   - Added `test_symbol` (`28` checks) covering `ET_REL`, `ET_DYN`, `SHT_SYMTAB_SHNDX`, and negative/malformed cases.
   - Extended `tests/run_tests.sh` to verify symbol and relocation counts against `readelf -sW` / `readelf -rW` and test View `4` + `'s'` filter + View `6` in live PTY.

## Verification Results (`-std=c11 -O2 -Wall -Wextra -Werror -pedantic`)

Both `make gcc` and `make clang` compiled with **0 warnings / 0 errors** and passed:
- `test_header`: ALL PASS
- `test_program`: ALL PASS
- `test_section`: ALL PASS (`15` checks)
- `test_symbol`: ALL PASS (`28` checks)
- `test_validate`: ALL PASS
- `test_tui`: ALL PASS (`47` checks)
- Real ELF64 fixtures (`readelf` parity):
  - `gcc`: `real_pie.elf` (`syms=43`, `relocs=9`), `real_exec.elf` (`syms=38`, `relocs=3`), `real_rel.o` (`syms=6`, `relocs=3`)
  - `clang`: `real_pie.elf` (`syms=43`, `relocs=9`), `real_exec.elf` (`syms=38`, `relocs=3`), `real_rel.o` (`syms=6`, `relocs=3`)
- Zero-malloc core check & zero OO/Blink leak check: PASS.
- Interactive PTY TUI (`1/2/3/4/s/6`, resize `+`, `SIGWINCH`, clean `q` & `SIGINT`) + `--text` fallback + malformed rejections (`rc=1`): ALL PASS.
