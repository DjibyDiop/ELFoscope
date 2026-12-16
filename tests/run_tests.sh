#!/usr/bin/env bash
set -euo pipefail

CC="${1:-gcc}"
BUILD_DIR="${2:-build}"
BIN="${BUILD_DIR}/elfoscope"

echo "=== Running ELFoscope C unit tests (${CC}) ==="
"${BUILD_DIR}/test_header"
"${BUILD_DIR}/test_program"
"${BUILD_DIR}/test_validate"

echo "=== Building real ELF64 fixtures (${CC}) ==="
"${CC}" -O2 -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_pie.elf
"${CC}" -O2 -no-pie -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_exec.elf

for f in tests/fixtures/real_pie.elf tests/fixtures/real_exec.elf; do
    echo "--- Testing CLI on ${f} ---"
    "${BIN}" inspect "${f}" > "${BUILD_DIR}/cli_inspect.txt"
    "${BIN}" validate "${f}" > "${BUILD_DIR}/cli_validate.txt"
    "${BIN}" inspect --json "${f}" > "${BUILD_DIR}/cli_inspect.json"
    "${BUILD_DIR}/example_inspect" "${f}"

    grep -q '"valid": true' "${BUILD_DIR}/cli_inspect.json"

    if command -v readelf >/dev/null 2>&1; then
        re_entry=$(readelf -h "${f}" | awk '/Entry point address:/ {print $4}')
        re_phnum=$(readelf -h "${f}" | awk '/Number of program headers:/ {print $5}')
        elfo_entry=$(awk '/Entry point/ {print $4}' "${BUILD_DIR}/cli_inspect.txt")
        elfo_phdrs=$(awk '/^Program Headers \(/ {gsub(/[^0-9]/, "", $3); print $3}' "${BUILD_DIR}/cli_inspect.txt")
        if [[ "${re_entry}" != "${elfo_entry}" ]]; then
            echo "[FAIL] Entry mismatch vs readelf on ${f}: readelf=${re_entry}, elfoscope=${elfo_entry}"
            exit 1
        fi
        if [[ "${re_phnum}" != "${elfo_phdrs}" ]]; then
            echo "[FAIL] Phdr count mismatch vs readelf on ${f}: readelf=${re_phnum}, elfoscope=${elfo_phdrs}"
            exit 1
        fi
        echo "  [OK] Matched readelf entry=${re_entry}, phdrs=${re_phnum}"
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

echo "=== All ELFoscope checks PASSED (${CC}) ==="
