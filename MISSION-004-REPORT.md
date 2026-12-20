# ELFoscope — Mission 004 Report: Security Audit Engine

## Summary

Mission 004 (`0.4.0`) introduces a rule-based, zero-`malloc` Security Audit Engine (`src/elf_audit.c`), configurable CLI audit policies (`elfoscope audit`, `--audit`, `--min-severity`, `--disable-rule`, `--strict`, `--fail-on`, `--json`), and full integration into TUI View `5` (`[ 5:Security Audit ]`) with live mitigation telemetry, `'f'` severity filtering, and per-finding remediation hints — while maintaining strict `-std=c11 -O2 -Wall -Wextra -Werror -pedantic` compliance under GCC and Clang and backwards compatibility with all v0.1–v0.3 APIs and JSON schemas.

## Capabilities Added

1. **Core Security Audit Engine** (`include/elfoscope.h`, `src/elf_audit.c`):
   - `elfo_run_security_audit()`: Inspects already-decoded headers, Phdrs, Shdrs, symbols, relocations, and bounded `.dynamic` entries (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`, `DT_TEXTREL`/`DF_TEXTREL`, `DF_1_PIE`) without duplicating ELF parsing or allocating heap memory.
   - **5 Rule Categories & Severities** (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`):
     - **Header / Cross-Consistency (`header`)**: `AUD-HDR-OVERFLOW`, `AUD-HDR-TRUNCATED`, `AUD-HDR-TABLE-OVERLAP`, `AUD-HDR-ENTRY-INVALID`.
     - **Segments & Permissions (`segment`)**: `AUD-SEG-WX`, `AUD-SEG-EXEC-STACK`, `AUD-SEG-NO-STACK`, `AUD-SEG-NO-RELRO`, `AUD-SEG-VA-OVERLAP`, `AUD-SEG-RW-SENSITIVE`, `AUD-SEG-FLAG-MISMATCH`, `AUD-SEG-ALIGN`.
     - **Sections & Layout (`section`)**: `AUD-SEC-WX`, `AUD-SEC-FILE-OVERLAP`, `AUD-SEC-OOB`, `AUD-SEC-NOBITS-ANOMALY`, `AUD-SEC-SHLIB-ENTSIZE`, `AUD-SEC-EXEC-NOTE-STACK`, `AUD-SEC-WRITABLE-EH-FINI`.
     - **Symbols & References (`symbol`)**: `AUD-SYM-XINDEX-MISSING`, `AUD-SYM-SHNDX-OOB`, `AUD-SYM-VAL-OOB`, `AUD-SYM-TYPE-MISMATCH`, `AUD-SYM-IFUNC-UNIQUE`, `AUD-SYM-STRIPPED`.
     - **Relocations & Control-Flow/GOT (`relocation`)**: `AUD-REL-TEXTREL`, `AUD-REL-OFFSET-OOB`, `AUD-REL-BAD-SYM`, `AUD-REL-NO-PIE`, `AUD-REL-NO-BIND-NOW`, `AUD-REL-SUSPICIOUS`.
   - Policy configuration (`ElfoAuditConfig`), weighted risk score (`0..100`), and `PASS`/`WARN`/`FAIL` verdict.

2. **CLI & Structured JSON Output** (`src/main.c`):
   - Added `elfoscope audit` subcommand plus `--audit`, `--min-severity`, `--disable-rule`, `--strict`, and `--fail-on` flags across `audit`, `inspect`, and `validate`.
   - Standalone `audit --json` emits `verdict`, `risk_score`, `mitigations`, `summary`, and `findings[]` (with `rule_id`, `category`, `severity`, `object_kind`, `object_index`, `related_index`, `offset`, `title`, `message`, `remediation`); `inspect --json` without `--audit` preserves the exact v0.3 schema, while `inspect --audit --json` embeds `"audit"`.

3. **TUI View 5 Integration** (`include/elfo_tui.h`, `src/tui_app.c`, `src/tui_render.c`):
   - Upgraded View `5` (`[ 5:Security Audit ]`) to render verdict, risk score, mitigation flags (`PIE`, `NX-Stack`, `RELRO`, `TEXTREL`), scrollable findings table, selection highlight, selected finding detail + remediation footer, and `'f'` key cycling minimum severity (`INFO+` .. `CRITICAL+`).

4. **Tests & Documentation** (`tests/test_audit.c`, `tests/test_tui.c`, `tests/run_tests.sh`, `Makefile`, `README.md`, `docs/*.md`):
   - Added `tests/test_audit.c` (`47` checks) and extended `tests/test_tui.c` (`50` checks) and `tests/run_tests.sh` (real compiled `-Wl,-z,relro,-z,now`, `-no-pie -Wl,-z,norelro`, and `-Wl,-z,execstack` binaries, JSON schema checks, and PTY Views `1..6` + `'s'`/`'f'` filters).

## Verification

Verified under both `make gcc` and `make clang` (`-std=c11 -O2 -Wall -Wextra -Werror -pedantic`, 0 warnings), zero-malloc check on `src/elf_*.c` (`ZERO_MALLOC_OK`), leak check (`NO_LEAKS`), and clean-clone build/test verification.
