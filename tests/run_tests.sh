#!/usr/bin/env bash
set -euo pipefail

CC="${1:-gcc}"
BUILD_DIR="${2:-build}"
BIN="${BUILD_DIR}/elfoscope"

echo "=== Building real ELF64 fixtures (${CC}) ==="
"${CC}" -O2 -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_pie.elf
"${CC}" -O2 -no-pie -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_exec.elf
"${CC}" -O2 -c -Wall -Wextra tests/fixtures/hello_fixture.c -o "${BUILD_DIR}/real_rel.o"

echo "=== Running ELFoscope C unit tests (${CC}) ==="
"${BUILD_DIR}/test_header"
"${BUILD_DIR}/test_program"
"${BUILD_DIR}/test_section"
"${BUILD_DIR}/test_symbol"
"${BUILD_DIR}/test_validate"
"${BUILD_DIR}/test_tui"

for f in tests/fixtures/real_pie.elf tests/fixtures/real_exec.elf "${BUILD_DIR}/real_rel.o"; do
    echo "--- Testing CLI on ${f} ---"
    "${BIN}" inspect "${f}" > "${BUILD_DIR}/cli_inspect.txt"
    "${BIN}" validate "${f}" > "${BUILD_DIR}/cli_validate.txt"
    "${BIN}" inspect --json "${f}" > "${BUILD_DIR}/cli_inspect.json"
    "${BIN}" inspect "${f}" >/dev/null
    if [[ "${f}" != "${BUILD_DIR}/real_rel.o" ]]; then
        "${BUILD_DIR}/example_inspect" "${f}"
    fi

    grep -q '"valid": true' "${BUILD_DIR}/cli_inspect.json"
    grep -q '"sections":' "${BUILD_DIR}/cli_inspect.json"
    grep -q '"symbols":' "${BUILD_DIR}/cli_inspect.json"
    grep -q '"relocations":' "${BUILD_DIR}/cli_inspect.json"
    grep -q '"symbol_summary":' "${BUILD_DIR}/cli_inspect.json"

    if command -v readelf >/dev/null 2>&1; then
        re_entry=$(readelf -h "${f}" | awk '/Entry point address:/ {print $4}')
        re_phnum=$(readelf -h "${f}" | awk '/Number of program headers:/ {print $5}')
        re_shnum=$(readelf -h "${f}" | awk '/Number of section headers:/ {print $5}')
        re_syms=$(readelf -sW "${f}" | awk '/^Symbol table / {for(i=1;i<=NF;i++) if($i=="contains") sum+=$(i+1)} END {print sum+0}')
        re_rels=$(readelf -rW "${f}" | awk '/^Relocation section / {for(i=1;i<=NF;i++) if($i=="contains") sum+=$(i+1)} END {print sum+0}')
        elfo_entry=$(awk '/Entry point/ {print $4}' "${BUILD_DIR}/cli_inspect.txt")
        elfo_phdrs=$(awk '/^Program Headers \(/ {gsub(/[^0-9]/, "", $3); print $3}' "${BUILD_DIR}/cli_inspect.txt")
        elfo_shdrs=$(awk '/^Section Headers \(/ {gsub(/[^0-9]/, "", $3); print $3}' "${BUILD_DIR}/cli_inspect.txt")
        read -r elfo_syms elfo_rels < <(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); s=d['symbol_summary']; assert len(d['symbols'])==s['symtab_count']+s['dynsym_count']; assert len(d['relocations'])==s['rela_count']+s['rel_count']; print(len(d['symbols']), len(d['relocations']))" "${BUILD_DIR}/cli_inspect.json")
        if [[ "${re_entry}" != "${elfo_entry}" ]]; then
            echo "[FAIL] Entry mismatch vs readelf on ${f}: readelf=${re_entry}, elfoscope=${elfo_entry}"
            exit 1
        fi
        if [[ "${re_phnum}" != "${elfo_phdrs}" ]]; then
            echo "[FAIL] Phdr count mismatch vs readelf on ${f}: readelf=${re_phnum}, elfoscope=${elfo_phdrs}"
            exit 1
        fi
        if [[ "${re_shnum}" != "${elfo_shdrs}" ]]; then
            echo "[FAIL] Shdr count mismatch vs readelf on ${f}: readelf=${re_shnum}, elfoscope=${elfo_shdrs}"
            exit 1
        fi
        if [[ "${re_syms}" != "${elfo_syms}" ]]; then
            echo "[FAIL] Symbol count mismatch vs readelf on ${f}: readelf=${re_syms}, elfoscope=${elfo_syms}"
            exit 1
        fi
        if [[ "${re_rels}" != "${elfo_rels}" ]]; then
            echo "[FAIL] Relocation count mismatch vs readelf on ${f}: readelf=${re_rels}, elfoscope=${elfo_rels}"
            exit 1
        fi
        echo "  [OK] Matched readelf entry=${re_entry}, phdrs=${re_phnum}, shdrs=${re_shnum}, syms=${re_syms}, relocs=${re_rels}"
    fi
done

echo "=== Testing malformed ELF fixtures via CLI ==="
python3 - <<'PY'
import struct

with open("tests/fixtures/malformed_trunc.elf", "wb") as f:
    f.write(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)

with open("tests/fixtures/malformed_magic.elf", "wb") as f:
    f.write(b"NOPE" + b"\x00" * 60)

ehdr = bytearray(64)
ehdr[0:4] = b"\x7fELF"
ehdr[4] = 2
ehdr[5] = 1
ehdr[6] = 1
struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 2000, 64, 0, 0)
with open("tests/fixtures/malformed_oversized_phnum.elf", "wb") as f:
    f.write(ehdr)
PY

for mf in tests/fixtures/malformed_trunc.elf tests/fixtures/malformed_magic.elf tests/fixtures/malformed_oversized_phnum.elf; do
    set +e
    "${BIN}" validate "${mf}" > "${BUILD_DIR}/malformed_out.txt"
    rc=$?
    set -e
    if [[ ${rc} -ne 1 ]]; then
        echo "[FAIL] Expected exit code 1 on malformed fixture ${mf}, got ${rc}"
        exit 1
    fi
    echo "  [OK] Rejected ${mf} cleanly (rc=1)"
done

echo "=== Testing TUI plain-text fallback ==="
"${BIN}" tui --text tests/fixtures/real_pie.elf > "${BUILD_DIR}/tui_text_fallback.txt"
grep -q "plain-text fallback" "${BUILD_DIR}/tui_text_fallback.txt"
grep -q "ELF64" "${BUILD_DIR}/tui_text_fallback.txt"
echo "  [OK] Plain-text fallback succeeded on real_pie.elf"

echo "=== Testing TUI interactive PTY navigation, resize & clean exit ==="
python3 - "${BIN}" "${BUILD_DIR}" <<'PY'
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time

bin_path, build_dir = sys.argv[1], sys.argv[2]

def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

def drain(fd, timeout_s=0.4):
    out = []
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.08)
        if r:
            try:
                chunk = os.read(fd, 8192)
            except OSError:
                break
            if not chunk:
                break
            out.append(chunk)
        else:
            if out:
                break
    return b"".join(out)

# Scenario 1: Open real PIE ELF, navigate views 1..6, resize pane '+', resize PTY, quit with 'q'
master, slave = pty.openpty()
set_winsize(master, 30, 100)
env = dict(os.environ, TERM="xterm-256color")
proc = subprocess.Popen(
    [bin_path, "tui", "tests/fixtures/real_pie.elf"],
    stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True
)
os.close(slave)

chunks = [drain(master, 0.8)]
os.write(master, b"2")
chunks.append(drain(master, 0.3))
os.write(master, b"3")
chunks.append(drain(master, 0.3))
os.write(master, b"4")
chunks.append(drain(master, 0.3))
os.write(master, b"s")
chunks.append(drain(master, 0.3))
os.write(master, b"s")
chunks.append(drain(master, 0.3))
os.write(master, b"6")
chunks.append(drain(master, 0.3))
os.write(master, b"+")
chunks.append(drain(master, 0.3))
set_winsize(master, 24, 90)
os.kill(proc.pid, signal.SIGWINCH)
chunks.append(drain(master, 0.4))
os.write(master, b"1")
chunks.append(drain(master, 0.3))
os.write(master, b"q")
rc = proc.wait(timeout=3.0)
chunks.append(drain(master, 0.2))
os.close(master)

raw = b"".join(chunks).decode("utf-8", errors="replace")
assert rc == 0, f"expected rc=0 on 'q' exit, got {rc}"
assert "\x1b[?1049h" in raw, "missing alt-screen enter"
assert "\x1b[?1049l" in raw, "missing alt-screen restore on exit"
assert "7f 45 4c 46" in raw, "missing real ELF hex bytes in view 6"
assert "Sections Explorer" in raw and "PROGBITS" in raw, "missing decoded sections in view 3"
assert "Symbols & Relocations" in raw and "R_X86_64_" in raw, "missing decoded symbols/relocs in view 4"
with open(os.path.join(build_dir, "tui_demo_pty.raw"), "w", encoding="utf-8") as f:
    f.write(raw)
print("  [OK] PTY navigation (views 1/2/3/4/6, resize '+', SIGWINCH 90x24, clean 'q' exit)")

# Scenario 2: Interrupt via SIGINT restores terminal cleanly
master2, slave2 = pty.openpty()
set_winsize(master2, 26, 92)
proc2 = subprocess.Popen(
    [bin_path, "tui", "tests/fixtures/real_exec.elf"],
    stdin=slave2, stdout=slave2, stderr=slave2, env=env, close_fds=True
)
os.close(slave2)
chunks2 = [drain(master2, 0.6)]
os.kill(proc2.pid, signal.SIGINT)
rc2 = proc2.wait(timeout=3.0)
chunks2.append(drain(master2, 0.3))
os.close(master2)
raw2 = b"".join(chunks2).decode("utf-8", errors="replace")
assert rc2 == 0, f"expected clean exit rc=0 on SIGINT, got {rc2}"
assert "\x1b[?1049l" in raw2, "missing terminal restore after SIGINT"
print("  [OK] PTY SIGINT exits cleanly and emits terminal restore sequence")
PY

echo "=== All ELFoscope checks PASSED (${CC}) ==="
