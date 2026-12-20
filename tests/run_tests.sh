#!/usr/bin/env bash
set -euo pipefail

CC="${1:-gcc}"
BUILD_DIR="${2:-build}"
BIN="${BUILD_DIR}/elfoscope"

echo "=== Building real ELF64 fixtures (${CC}) ==="
"${CC}" -O2 -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_pie.elf
"${CC}" -O2 -no-pie -Wall -Wextra tests/fixtures/hello_fixture.c -o tests/fixtures/real_exec.elf
"${CC}" -O2 -c -Wall -Wextra tests/fixtures/hello_fixture.c -o "${BUILD_DIR}/real_rel.o"
"${CC}" -O2 -fPIE -pie -Wl,-z,relro,-z,now -Wall -Wextra tests/fixtures/hello_fixture.c -o "${BUILD_DIR}/real_full_relro.elf"
"${CC}" -O2 -no-pie -Wl,-z,norelro -Wall -Wextra tests/fixtures/hello_fixture.c -o "${BUILD_DIR}/real_norelro.elf"
"${CC}" -O2 -Wl,-z,execstack -Wall -Wextra tests/fixtures/hello_fixture.c -o "${BUILD_DIR}/real_execstack.elf"

echo "=== Building Linker Intelligence real .o / ar .a fixtures (${CC}) ==="
LFIX="${BUILD_DIR}/link_fixtures"
mkdir -p "${LFIX}"
cat > "${LFIX}/start_main.c" <<'EOF'
extern int compute_total(int a, int b);
int _start(void) { return compute_total(3, 4); }
EOF
cat > "${LFIX}/mid_logic.c" <<'EOF'
extern int add_fast(int a, int b);
extern int mul_fast(int a, int b);
int compute_total(int a, int b) { return add_fast(a, b) + mul_fast(a, b); }
EOF
cat > "${LFIX}/leaf_add_very_long_member_name.c" <<'EOF'
int add_fast(int a, int b) { return a + b; }
EOF
cat > "${LFIX}/leaf_mul.c" <<'EOF'
int mul_fast(int a, int b) { return a * b; }
EOF
cat > "${LFIX}/unused_dead.c" <<'EOF'
int unused_dead_fn(int x) { return x * 7; }
EOF
cat > "${LFIX}/weak_base.c" <<'EOF'
int common_buf[4];
__attribute__((weak)) int weak_hook(void) { return 1; }
__attribute__((weak)) int only_weak(void) { return 2; }
EOF
cat > "${LFIX}/weak_over.c" <<'EOF'
int common_buf[8];
int weak_hook(void) { return 99; }
EOF
cat > "${LFIX}/weak_caller.c" <<'EOF'
extern int weak_hook(void);
extern int only_weak(void);
extern int common_buf[];
int call_weak(void) { return weak_hook() + only_weak() + common_buf[0]; }
EOF
cat > "${LFIX}/undef_caller.c" <<'EOF'
extern int missing_external_sym(int x);
int undef_entry(void) { return missing_external_sym(5); }
EOF
cat > "${LFIX}/dup_a.c" <<'EOF'
int collide_fn(void) { return 1; }
EOF
cat > "${LFIX}/dup_b.c" <<'EOF'
int collide_fn(void) { return 2; }
EOF
cat > "${LFIX}/cyc_entry.c" <<'EOF'
extern int cyc_a1(int n);
int cyc_entry(void) { return cyc_a1(3); }
EOF
cat > "${LFIX}/cyc_a1.c" <<'EOF'
extern int cyc_b1(int n);
int cyc_a1(int n) { return (n <= 0) ? 0 : cyc_b1(n - 1); }
EOF
cat > "${LFIX}/cyc_a2.c" <<'EOF'
extern int cyc_b1(int n);
int cyc_a2(int n) { return (n <= 0) ? 1 : cyc_b1(n - 1); }
EOF
cat > "${LFIX}/cyc_b1.c" <<'EOF'
extern int cyc_a2(int n);
int cyc_b1(int n) { return (n <= 0) ? 2 : cyc_a2(n - 1); }
EOF
cat > "${LFIX}/obj_cyc_a.c" <<'EOF'
extern int obj_cyc_b(int n);
int obj_cyc_a(int n) { return (n <= 0) ? 0 : obj_cyc_b(n - 1); }
EOF
cat > "${LFIX}/obj_cyc_b.c" <<'EOF'
extern int obj_cyc_a(int n);
int obj_cyc_b(int n) { return (n <= 0) ? 1 : obj_cyc_a(n - 1); }
EOF
cat > "${LFIX}/nopic_test.c" <<'EOF'
extern int ext_data;
extern int ext_fn(int);
int call_ext(int x) { return ext_fn(x) + ext_data; }
void *addr_ext(void) { return (void *)&ext_fn; }
EOF

"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/start_main.c" -o "${LFIX}/start_main.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/mid_logic.c" -o "${LFIX}/mid_logic.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/leaf_add_very_long_member_name.c" -o "${LFIX}/leaf_add_very_long_member_name.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/leaf_mul.c" -o "${LFIX}/leaf_mul.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/unused_dead.c" -o "${LFIX}/unused_dead.o"
rm -f "${LFIX}/libmath.a"
ar rcs "${LFIX}/libmath.a" "${LFIX}/leaf_add_very_long_member_name.o" "${LFIX}/leaf_mul.o" "${LFIX}/unused_dead.o"

"${CC}" -O2 -fPIC -fcommon -Wall -Wextra -c "${LFIX}/weak_base.c" -o "${LFIX}/weak_base.o"
"${CC}" -O2 -fPIC -fcommon -Wall -Wextra -c "${LFIX}/weak_over.c" -o "${LFIX}/weak_over.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/weak_caller.c" -o "${LFIX}/weak_caller.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/undef_caller.c" -o "${LFIX}/undef_caller.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/dup_a.c" -o "${LFIX}/dup_a.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/dup_b.c" -o "${LFIX}/dup_b.o"

"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/cyc_entry.c" -o "${LFIX}/cyc_entry.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/cyc_a1.c" -o "${LFIX}/cyc_a1.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/cyc_a2.c" -o "${LFIX}/cyc_a2.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/cyc_b1.c" -o "${LFIX}/cyc_b1.o"
rm -f "${LFIX}/libcyc_a.a" "${LFIX}/libcyc_b.a"
ar rcs "${LFIX}/libcyc_a.a" "${LFIX}/cyc_a1.o" "${LFIX}/cyc_a2.o"
ar rcs "${LFIX}/libcyc_b.a" "${LFIX}/cyc_b1.o"

"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/obj_cyc_a.c" -o "${LFIX}/obj_cyc_a.o"
"${CC}" -O2 -fPIC -Wall -Wextra -c "${LFIX}/obj_cyc_b.c" -o "${LFIX}/obj_cyc_b.o"
"${CC}" -O2 -fno-pic -Wall -Wextra -c "${LFIX}/nopic_test.c" -o "${LFIX}/nopic_test.o"

echo "=== Running ELFoscope C unit tests (${CC}) ==="
"${BUILD_DIR}/test_header"
"${BUILD_DIR}/test_program"
"${BUILD_DIR}/test_section"
"${BUILD_DIR}/test_symbol"
"${BUILD_DIR}/test_validate"
"${BUILD_DIR}/test_audit"
"${BUILD_DIR}/test_link" "${LFIX}"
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

echo "=== Testing Security Audit CLI & JSON on real hardened/insecure binaries ==="
"${BIN}" audit --strict --json "${BUILD_DIR}/real_full_relro.elf" > "${BUILD_DIR}/audit_full_relro.json"
python3 - "${BUILD_DIR}/audit_full_relro.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["tool"] == "ELFoscope" and d["version"] == "0.5.0"
assert d["verdict"] == "PASS", f"expected PASS on full RELRO PIE, got {d['verdict']}: {d['findings']}"
assert d["risk_score"] == 0
assert d["mitigations"]["pie_or_dyn"] is True
assert d["mitigations"]["relro"] == "full"
assert d["mitigations"]["bind_now"] is True
assert d["mitigations"]["gnu_stack_executable"] is False
print("  [OK] audit --strict --json PASS on real_full_relro.elf")
PY

set +e
"${BIN}" audit --json "${BUILD_DIR}/real_norelro.elf" > "${BUILD_DIR}/audit_norelro.json"
rc_norelro=$?
set -e
if [[ ${rc_norelro} -ne 1 ]]; then
    echo "[FAIL] Expected rc=1 on real_norelro.elf, got ${rc_norelro}"
    exit 1
fi
python3 - "${BUILD_DIR}/audit_norelro.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "FAIL"
rules = {f["rule_id"] for f in d["findings"]}
assert "AUD-SEG-NO-RELRO" in rules, f"missing AUD-SEG-NO-RELRO in {rules}"
assert "AUD-REL-NO-PIE" in rules, f"missing AUD-REL-NO-PIE in {rules}"
for f in d["findings"]:
    assert f["rule_id"] and f["severity"] and f["remediation"]
print("  [OK] audit --json detected NO-RELRO + NO-PIE on real_norelro.elf (rc=1)")
PY

"${BIN}" audit --disable-rule AUD-SEG-NO-RELRO --disable-rule AUD-SEG-RW-SENSITIVE --min-severity high --json "${BUILD_DIR}/real_norelro.elf" > "${BUILD_DIR}/audit_filtered.json"
python3 - "${BUILD_DIR}/audit_filtered.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "PASS" and d["summary"]["total_findings"] == 0 and d["summary"]["suppressed"] > 0
print("  [OK] audit --disable-rule + --min-severity filtered cleanly")
PY

set +e
"${BIN}" audit --json "${BUILD_DIR}/real_execstack.elf" > "${BUILD_DIR}/audit_execstack.json"
rc_execstack=$?
set -e
if [[ ${rc_execstack} -ne 1 ]]; then
    echo "[FAIL] Expected rc=1 on real_execstack.elf, got ${rc_execstack}"
    exit 1
fi
python3 - "${BUILD_DIR}/audit_execstack.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "FAIL"
assert d["mitigations"]["gnu_stack_executable"] is True
rules = {f["rule_id"] for f in d["findings"]}
assert "AUD-SEG-EXEC-STACK" in rules, f"missing AUD-SEG-EXEC-STACK in {rules}"
print("  [OK] audit --json detected AUD-SEG-EXEC-STACK (CRITICAL) on real_execstack.elf")
PY

"${BIN}" inspect --audit --json "${BUILD_DIR}/real_full_relro.elf" > "${BUILD_DIR}/inspect_audit.json"
python3 - "${BUILD_DIR}/inspect_audit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["valid"] is True
assert "symbols" in d and "relocations" in d and "audit" in d
assert d["audit"]["verdict"] == "PASS"
print("  [OK] inspect --audit --json preserved contract and included audit object")
PY

echo "=== Testing Linker Intelligence CLI & JSON on real .o and ar .a fixtures ==="
"${BIN}" link --json "${LFIX}/start_main.o" "${LFIX}/mid_logic.o" "${LFIX}/libmath.a" > "${BUILD_DIR}/link_ready.json"
"${BIN}" link "${LFIX}/start_main.o" "${LFIX}/mid_logic.o" "${LFIX}/libmath.a" > "${BUILD_DIR}/link_ready.txt"
python3 - "${BUILD_DIR}/link_ready.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["tool"] == "ELFoscope" and d["version"] == "0.5.0" and d["command"] == "link"
assert d["verdict"] == "READY"
assert d["entry"]["found"] is True and d["entry"]["symbol"] == "_start"
assert d["summary"]["archive_members_needed"] == 2
assert d["summary"]["archive_members_unused"] == 1
assert len(d["topological_order"]) == 4
print("  [OK] link --json READY on real .o + libmath.a (SVR4 // longname + archive pruning)")
PY

set +e
"${BIN}" link --json "${LFIX}/libmath.a" "${LFIX}/start_main.o" "${LFIX}/mid_logic.o" > "${BUILD_DIR}/link_bad_order.json"
rc_order=$?
set -e
if [[ ${rc_order} -ne 1 ]]; then
    echo "[FAIL] Expected rc=1 on bad archive link order, got ${rc_order}"
    exit 1
fi
python3 - "${BUILD_DIR}/link_bad_order.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "FAIL"
codes = {diag["code"] for diag in d["diagnostics"]}
assert "ELFO-LNK-ARCHIVE-ORDER" in codes
assert d["recommended_input_order"][-1].endswith("libmath.a")
print("  [OK] link --json detected ELFO-LNK-ARCHIVE-ORDER and recommended corrected order (rc=1)")
PY

set +e
"${BIN}" link --json --entry cyc_entry "${LFIX}/cyc_entry.o" "${LFIX}/libcyc_a.a" "${LFIX}/libcyc_b.a" > "${BUILD_DIR}/link_cycle.json"
rc_cyc=$?
set -e
if [[ ${rc_cyc} -ne 1 ]]; then
    echo "[FAIL] Expected rc=1 on archive dependency cycle, got ${rc_cyc}"
    exit 1
fi
python3 - "${BUILD_DIR}/link_cycle.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "FAIL"
assert d["summary"]["cycles"] >= 1
assert any(c["crosses_archive_boundary"] for c in d["cycles"])
codes = {diag["code"] for diag in d["diagnostics"]}
assert "ELFO-LNK-CYCLE" in codes
print("  [OK] link --json detected circular static archive cycle (rc=1)")
PY

set +e
"${BIN}" link --strict --json --entry addr_ext "${LFIX}/nopic_test.o" > "${BUILD_DIR}/link_nopic.json"
rc_np=$?
set -e
if [[ ${rc_np} -ne 1 ]]; then
    echo "[FAIL] Expected rc=1 on -fno-pic --strict check, got ${rc_np}"
    exit 1
fi
python3 - "${BUILD_DIR}/link_nopic.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["verdict"] == "FAIL"
assert d["relocation_intelligence"]["non_pic"] > 0
assert d["relocation_intelligence"]["textrel_risk"] > 0
codes = {diag["code"] for diag in d["diagnostics"]}
assert "ELFO-LNK-RELOC-NONPIC" in codes and "ELFO-LNK-TEXTREL-RISK" in codes
print("  [OK] link --strict --json flagged -fno-pic R_X86_64_32 / PC32 / TEXTREL risks (rc=1)")
PY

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
os.write(master, b"5")
chunks.append(drain(master, 0.3))
os.write(master, b"f")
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
assert "Security Audit" in raw and "Mitigations:" in raw, "missing Security Audit view 5 output"
with open(os.path.join(build_dir, "tui_demo_pty.raw"), "w", encoding="utf-8") as f:
    f.write(raw)
print("  [OK] PTY navigation (views 1/2/3/4/5/6, s/f filters, resize '+', SIGWINCH 90x24, clean 'q' exit)")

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
