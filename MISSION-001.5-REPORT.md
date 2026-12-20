# ELFoscope — Mission 001.5 Report: Blinkenlights-Inspired TUI Foundation

## Summary

Mission 001.5 adds a portable, dependency-free, Blinkenlights-inspired terminal user interface (`elfoscope tui`) on top of the existing ELF64 inspection core, while preserving 100% of Mission 001 CLI behavior and maintaining strict separation between analysis, terminal I/O, input decoding, rendering, and application control.

## Architecture Implemented

1. **ELF Analysis Core** (unchanged parser, zero duplication):
   - Single source of truth: `elfo_inspect_buffer()`, `elfo_file_query_size()`, `elfo_file_read_bounded()` (`src/elf_header.c`, `src/elf_program.c`, `src/elf_validate.c`, `src/elf_reader.c`, `src/elf_error.c`).
2. **Portable Terminal Layer**:
   - `include/elfo_term.h`: backend-neutral raw mode, window query, event polling, terminal restore, and capability detection API.
   - `src/term_posix.c` (`#ifndef _WIN32`): `termios` raw mode, `TIOCGWINSZ`, `SIGWINCH`/`SIGINT`/`SIGTERM` signal flags, alternate screen (`\x1b[?1049h` / `\x1b[?1049l`), SGR mouse reporting, `poll()`, and `atexit` clean terminal restoration.
   - `src/term_win32.c` (`#ifdef _WIN32`): Win32 Console `SetConsoleMode` VT processing, `WINDOW_BUFFER_SIZE_EVENT`, `MOUSE_EVENT`, `KEY_EVENT`, `SetConsoleCtrlHandler`, and `atexit` restoration.
3. **Input/Event Decoder**:
   - `src/tui_input.c`: pure byte-stream parser for ASCII keys, Ctrl sequences, VT/CSI/SS3 arrows/PageUp/PageDown/Home/End, and SGR mouse clicks.
4. **TUI Rendering Engine**:
   - `src/tui_render.c`: Blinkenlights-inspired resizable multi-pane renderer (Header & Overview pane, 5-view Detail pane, Bottom Findings & Hints pane, Status & Shortcut bars, plus `< 64x18` too-small notice).
5. **Application Controller & CLI Integration**:
   - `include/elfo_tui.h` & `src/tui_app.c`: manages `ElfoTuiDocument`, view switching (`1..5`: Header, Segments, Sections metadata, Security Audit, Hex View), focus/scroll, resizable splits (`-`/`+`, `<`/`>`), segment-to-hex jump (`Enter`), real file prompt (`o`), help (`?`), and plain-text fallback (`--text` or non-TTY).
   - `src/main.c` & `docs/TUI.md`: adds `elfoscope tui [--text] [<file>]` alongside `inspect` / `validate`, with shortcut and minimum-size documentation in [docs/TUI.md](docs/TUI.md).

## Real ELF Capture (100x26 PTY, ANSI decoded)

### Valid PIE ELF64 (`tests/fixtures/real_pie.elf`, clang build)

```text
 ELFoscope 0.1.0 | tests/fixtures/real_pie.elf | View:1/5 | Split:42%/62%
+-[ Header & Overview ]------------------++-[ 1:Header Detail ]------------------------------------+
|Status : OK                             ||e_ident   : 7f 45 4c 46 class=2 data=1 ver=1            |
|Size   : 16016 bytes (0 findings)       ||e_version : 1 | e_flags : 0x00000000 | e_ehsize : 64    |
|Class  : ELF64                          ||e_entry   : 0x0000000000001050 | entry_in_exec_load : ye|
|Data   : 2's complement, little endian  ||PT_LOAD   : 4 | W^X=0 | Exec=1 | VA-ovl=0 | File-ovl=0  |
|OS/ABI : UNIX - System V (v0)           ||VA Bounds : 0x0 .. 0x4020                               |
|Type   : DYN (Shared object / PIE)      ||Metadata  : INTERP=yes DYNAMIC=yes RELRO=yes            |
|Machine: Advanced Micro Devices X86-64  ||GNU_STACK : present=yes executable=no                   |
|Entry  : 0x0000000000001050             ||Tip       : Keys 1-5 switch views, Tab changes pane, +/-|
|Phdrs  : 13 @ 0x40 (56 B)               ||                                                        |
|Shdrs  : 31 @ 0x36d0 (strndx=30)        ||                                                        |
|SecCnt : err=0 sec=0 warn=0             ||                                                        |
|                                        ||                                                        |
+----------------------------------------++--------------------------------------------------------+
+-[ Log / Findings & Hints ]-----------------------------------------------------------------------+
|Validation clean: 0 errors, 0 security alerts, 0 warnings.                                        |
```

### Hex View (`View:5/5`, key `5`)

```text
+-[ Header & Overview ]------------------++-[ 5:Hex View ]-----------------------------------------+
|Status : OK                             ||00000000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 0|
|Size   : 16016 bytes (0 findings)       ||00000010: 03 00 3e 00 01 00 00 00 50 10 00 00 00 00 00 0|
|Class  : ELF64                          ||00000020: 40 00 00 00 00 00 00 00 d0 36 00 00 00 00 00 0|
```

### Malformed Truncated ELF (`tests/fixtures/malformed_trunc.elf`)

```text
+-[ Header & Overview ]------------------++-[ 1:Header Detail ]------------------------------------+
|Status : truncated ELF file             ||Header missing or invalid ELF64/LE.                     |
|Size   : 24 bytes (1 findings)          ||                                                        |
...
+-[ Log / Findings & Hints ]-----------------------------------------------------------------------+
|[ERROR] ELFO-HDR-TRUNCATED: Truncated ELF header: 24 bytes available, 64 bytes required for ELF64 |
```

## Verification Results (`-std=c11 -O2 -Wall -Wextra -Werror -pedantic`)

Both `make gcc` and `make clang` compiled with **0 warnings / 0 errors** and passed:
- `test_header`: PASS
- `test_program`: PASS
- `test_validate`: PASS
- `test_tui`: PASS (**34 checks**)
- Real ELF64 GCC & Clang binaries (`real_pie.elf`, `real_exec.elf`): matched `readelf -h` entry point and `phdrs=13`
- Malformed fixtures (`malformed_trunc.elf`, `malformed_magic.elf`, `malformed_oversized_phnum.elf`): cleanly rejected (`rc=1`)
- TUI plain-text fallback (`./build/elfoscope tui --text tests/fixtures/real_pie.elf`): PASS
- Interactive PTY checks (`views 1/2/5`, resize `+`, `SIGWINCH 90x24`, clean `q` exit, `SIGINT` terminal restore `\x1b[?1049l`): PASS

## Boundaries Preserved

- Zero dependency on external TUI libraries, OO, or Blink.
- Parent repository `OO` tracks 0 files under `ELFoscope/`.
- Mission 002 (section header table / symbol / relocation decoding) has not been started.
