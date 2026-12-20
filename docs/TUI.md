# ELFoscope TUI Reference

The interactive terminal UI (`elfoscope tui <file>`) renders live structural and security data from the core ELFoscope parser into resizable VT100 panels.

## Launch

```sh
./build/elfoscope tui ./program
./build/elfoscope tui --text ./program   # Force plain-text fallback
```

When `stdin`/`stdout` is not a TTY or `TERM=dumb`, `elfoscope tui` automatically falls back to plain-text output without altering terminal state.

## Keyboard & Mouse Controls

| Input | Action |
|---|---|
| `1` – `6` | Switch detail view: `1` Header, `2` Segments, `3` Sections Explorer, `4` Symbols & Relocations, `5` Security Audit, `6` Hex View |
| `s` | Jump to Symbols & Relocations view or cycle filter (`ALL` → `SYMS` → `RELOCS`) |
| `f` | Jump to Security Audit view or cycle minimum severity filter (`INFO+` → `LOW+` → `MEDIUM+` → `HIGH+` → `CRITICAL+`) |
| `Tab` / `Shift-Tab` | Cycle focus across Left (Overview), Right (Detail), and Bottom (Findings/Help) panes |
| `↑` / `↓`, `k` / `j`, Mouse Wheel | Scroll focused view or move segment / section selection |
| `PgUp` / `PgDn`, `Home` / `End` | Page scroll or jump to start/end |
| `Enter` (Segments / Sections view) | Jump Hex View directly to selected segment (`p_offset`) or section (`sh_offset`) |
| `[` / `-` and `]` / `+` | Shrink or widen the left/right pane split (`25%` – `70%`) |
| `<` and `>` | Shrink or expand the upper/lower pane height (`40%` – `78%`) |
| `o` | Open another ELF binary path (`Enter` to load, `Esc` to cancel) |
| `?` | Toggle inline shortcut legend in the bottom pane |
| `q` / `Ctrl-C` | Clean exit, exiting the alternate screen and restoring terminal settings |

## Minimum Terminal Dimensions

- Minimum supported size: **64 columns × 18 rows**. Below this threshold, ELFoscope pauses panel drawing and displays a clean resize notice rather than garbling frames.
