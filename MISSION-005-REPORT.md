# ELFoscope — Mission 005 Report: Linker Intelligence

## Summary

Mission 005 (`0.5.0`) introduces a zero-`malloc` ELF64 multi-object & static-archive **Linker Intelligence** engine (`src/elf_link.c`), structured `elfoscope link` CLI & JSON reporting (`src/main.c`), and comprehensive real-binary verification (`tests/test_link.c`, `tests/run_tests.sh`), while preserving 100% backwards compatibility with all existing `inspect`, `validate`, `audit`, and `tui` Views `1..6` and strict `-std=c11 -O2 -Wall -Wextra -Werror -pedantic` compilation under both GCC and Clang.

## Capabilities Added

1. **Multi-Object & UNIX `ar` Static Archive Engine** (`include/elfoscope.h`, `src/elf_link.c`, `src/elf_error.c`):
   - Bounded fixed-capacity API: `ElfoLinkInput`, `ElfoLinkConfig`, `ElfoLinkGraph`, `ElfoLinkDiagnostic`, `ElfoLinkReport`, `elfo_link_config_init()`, and `elfo_link_analyze()`.
   - Parses 1..N raw byte slices containing ELF64 `ET_REL` `.o` objects and UNIX `ar` static archives (`"!<arch>\n"`), including GNU/SVR4 `/` symbol index, SVR4 `//` longname string table (members > 15 chars), BSD `#1/<len>` names, 2-byte alignment padding, and deterministic rejection of `!<thin>\n`, truncated headers/payloads, bad `ar_fmag`, and non-`ET_REL` inputs.
   - Zero `malloc`/`calloc`/`realloc`/`free` anywhere in `src/elf_link.c` or any `src/elf_*.c` core module.

2. **Dependency Graph, Archive Extraction & Cycle Detection**:
   - Models both demand-driven closure (`archive_needed`) and real single-pass left-to-right `ld` archive extraction (`single_pass_extracted`).
   - Builds directed dependency edges (`consumer_obj -> provider_obj`, symbol, archive boundary, order inversion flag, relocation count).
   - Detects unused `.a` members (`ELFO-LNK-ARCHIVE-UNUSED`), single-pass archive link-order inversions (`ELFO-LNK-ARCHIVE-ORDER`), and elementary circular dependency cycles (`ELFO-LNK-CYCLE`, `ERROR` across static `.a` boundaries vs `WARN` across `.o`-only cycles).
   - Computes topological link order (`topo_order[]`) and recommended CLI input order (`recommended_input_order[]`).

3. **Symbol Linkage & Entry Availability Analysis**:
   - Classifies all active non-local symbols across inputs: strong definitions, weak definitions (left weak or overridden via `ELFO-LNK-WEAK-OVERRIDE`), `SHN_COMMON` tentative symbols (`ELFO-LNK-MULTI-COMMON` size/alignment merging), duplicate strong collisions (`ELFO-LNK-DUP-SYMBOL` naming exact objects), unresolved `STB_GLOBAL` references (`ELFO-LNK-UNRESOLVED` with relocation context) vs non-fatal `STB_WEAK` undefined references (`ELFO-LNK-WEAK-UNDEF`), and `_start` / `--entry <sym>` availability (`ELFO-LNK-ENTRY-MISSING`, `ELFO-LNK-ENTRY-TYPE`).

4. **x86-64 Relocation Intelligence**:
   - Classifies all `SHT_RELA` / `SHT_REL` entries (`PC-relative`, `Absolute`, `GOT/TLS`, `Other`) via `elfo_x86_64_reloc_class()` (also surfaced in single-file `inspect` text summary).
   - Checks section/offset bounds (`ELFO-LNK-RELOC-OOB`), non-PIC `R_X86_64_32`/`32S` (`ELFO-LNK-RELOC-NONPIC`), external `R_X86_64_PC32` (`ELFO-LNK-RELOC-PC32-EXT`), absolute relocations targeting read-only/executable `SHF_ALLOC` sections (`ELFO-LNK-TEXTREL-RISK`), 32-bit signed/unsigned addend overflow (`ELFO-LNK-RELOC-ADDEND32`), and data-section alignment (`ELFO-LNK-RELOC-ALIGN`).

5. **CLI, JSON & Verification** (`src/main.c`, `tests/test_link.c`, `tests/run_tests.sh`, `docs/*.md`, `README.md`):
   - Added `elfoscope link <input1.o|lib1.a> [input2.o|lib2.a ...] [--entry <sym>] [--json] [--strict]`.
   - `tests/test_link.c` (`90` checks) + `tests/run_tests.sh` exercise real GCC and Clang compiled `.o` objects and `ar rcs` `.a` archives alongside malformed/synthetic edge cases (`SHN_COMMON` precedence/alignment, archive `--entry`, odd-sized `ar` padding, BSD `#1/<len>` & SVR4 `//` bounds + control-byte sanitization).

## Verification

- `make gcc` & `make clang`: `-std=c11 -O2 -Wall -Wextra -Werror -pedantic` (0 warnings, all test suites & CLI/PTY checks passing).
- `ZERO_MALLOC_OK` across all `src/elf_*.c` and `build/elf_*.o`.
- `NO_LEAKS` verified with `-fsanitize=address,leak`.
- Clean-clone verification performed cleanly.
