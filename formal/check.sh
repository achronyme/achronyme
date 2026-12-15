#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${HOME}/.elan/bin:${PATH}"

if ! command -v lake >/dev/null 2>&1; then
    echo "ERROR: 'lake' not found in PATH (expected under ~/.elan/bin)." >&2
    exit 1
fi

cd "$SCRIPT_DIR"

echo "==> [1/3] Static scan: forbidding sorry/admit/custom axioms/unsafe..."
python3 - <<'PY'
import pathlib, re, sys

root = pathlib.Path(".")
lean_files = sorted(
    p for p in root.rglob("*.lean")
    if ".lake" not in p.parts
)
if not lean_files:
    print("ERROR: no .lean files found", file=sys.stderr)
    sys.exit(1)

def strip_comments(src: str) -> str:
    # Remove nested /- ... -/ block comments and -- line comments,
    # keeping string literals intact.
    out = []
    i, n = 0, len(src)
    depth = 0
    in_str = False
    while i < n:
        if depth > 0:
            if src[i:i+2] == "/-":
                depth += 1
                i += 2
            elif src[i:i+2] == "-/":
                depth -= 1
                i += 2
            else:
                if src[i] == "\n":
                    out.append("\n")
                i += 1
        elif in_str:
            if src[i] == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
            elif src[i] == '"':
                in_str = False
                out.append('"')
                i += 1
            else:
                out.append(" ")
                i += 1
        else:
            if src[i:i+2] == "/-":
                depth = 1
                i += 2
            elif src[i:i+2] == "--":
                while i < n and src[i] != "\n":
                    i += 1
            elif src[i] == '"':
                in_str = True
                out.append('"')
                i += 1
            else:
                out.append(src[i])
                i += 1
    return "".join(out)

forbidden = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("axiom", re.compile(r"(?m)^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable)\s+)*axiom\b")),
    ("unsafe", re.compile(r"(?m)^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable)\s+)*unsafe\b")),
    ("implemented_by", re.compile(r"@\[[^\]]*implemented_by\b")),
    ("extern", re.compile(r"@\[[^\]]*extern\b")),
]

errors = []
for path in lean_files:
    text = strip_comments(path.read_text(encoding="utf-8"))
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pat in forbidden:
            if pat.search(line):
                errors.append(f"{path}:{lineno}: forbidden construct '{label}': {line.strip()}")

if errors:
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(1)

print(f"OK: scanned {len(lean_files)} Lean files — 0 sorry/admit/axiom/unsafe.")
PY

echo "==> [2/3] Building Lean 4 library (warningAsError=true)..."
lake build

echo "==> [3/3] Auditing #print axioms via AxiomAudit.lean..."
AUDIT_OUT="$(lake env lean AxiomAudit.lean 2>&1)"
printf '%s\n' "$AUDIT_OUT"

# The report is handed over through a file: as a single argv string it exceeds the kernel
# limit (MAX_ARG_STRLEN, 128 KiB) once enough theorems are audited.
AUDIT_FILE="$(mktemp)"
trap 'rm -f "$AUDIT_FILE"' EXIT
printf '%s\n' "$AUDIT_OUT" > "$AUDIT_FILE"

python3 - "$AUDIT_FILE" <<'PY'
import pathlib, re, sys

out = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
allowed = {"propext", "Classical.choice", "Quot.sound"}
checked = 0
bad = []

# Lean wraps a report at 120 columns when the theorem name is long; the continuation
# lines are indented. Join them back so each report is parsed (and checked) as one line.
joined = []
for raw in out.splitlines():
    if raw.startswith(" ") and joined:
        joined[-1] = joined[-1] + " " + raw.strip()
    else:
        joined.append(raw)

for line in joined:
    line = line.strip()
    if not line:
        continue
    if "error:" in line or "warning:" in line:
        bad.append(f"unexpected diagnostic: {line}")
        continue
    m_none = re.match(r"^'(.+)' does not depend on any axioms$", line)
    if m_none:
        checked += 1
        continue
    m_dep = re.match(r"^'(.+)' depends on axioms: \[([^\]]*)\]$", line)
    if m_dep:
        thm = m_dep.group(1)
        axioms = {a.strip() for a in m_dep.group(2).split(",") if a.strip()}
        disallowed = sorted(axioms - allowed)
        if disallowed:
            bad.append(f"theorem '{thm}' uses disallowed axioms: {disallowed}")
        checked += 1
        continue
    bad.append(f"unrecognized audit output line: {line}")

if checked == 0:
    print("ERROR: AxiomAudit.lean checked 0 theorems!", file=sys.stderr)
    sys.exit(1)
if bad:
    for b in bad:
        print(f"ERROR: {b}", file=sys.stderr)
    sys.exit(1)

print(f"OK: audited {checked} theorem(s) — only standard Lean axioms used.")
PY

if [[ "${1:-}" == "--with-rust" ]]; then
    echo "==> [4/4] Running Rust <-> Lean translation validation harnesses..."
    export PATH="${HOME}/.cargo/bin:${PATH}"
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p zkc --test formal_translation_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p zkc --test formal_poseidon_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p proving --test formal_plonkish_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p constraints --test formal_optimizer_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p circom --test formal_circomlib_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p ir --test formal_ir_validation)
    (cd "$SCRIPT_DIR/.." && ACH_VERIFY_LEAN=1 cargo test -p circom --test formal_circom_ir_validation)
fi
