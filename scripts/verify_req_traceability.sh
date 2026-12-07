#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

PYTHONDONTWRITEBYTECODE=1 python3 -B - <<'PY'
import ast
import pathlib
import re
import sys

root = pathlib.Path(".")

# 1. Extract all active REQ-\d{3} identifiers from docs/specs/FEATURES.md (respecting heading depth for REMOVED)
features_path = root / "docs" / "specs" / "FEATURES.md"
features_text = features_path.read_text(encoding="utf-8")
active_reqs: set[str] = set()
removed_level: int | None = None
for line in features_text.splitlines():
    headings = re.findall(r"^(#{1,6})\s+(.*)$", line)
    if headings:
        hashes, title = headings[0]
        level = len(hashes)
        if re.findall(r"\bREMOVED\b", title, re.IGNORECASE):
            removed_level = level if removed_level is None else min(removed_level, level)
        elif removed_level is not None and level <= removed_level:
            removed_level = None
    if removed_level is not None:
        continue
    req_matches = re.findall(r"^###\s+(REQ-\d{3})\b", line)
    if req_matches:
        active_reqs.add(req_matches[0])

if not active_reqs:
    print("ERROR: No active REQ-XXX identifiers found in docs/specs/FEATURES.md", file=sys.stderr)
    sys.exit(1)

# 2. AST-parse tests_blackbox/test_*.py for @req(...) decorators on def test_* and check skips
blackbox_dir = root / "tests_blackbox"
mapped_reqs: dict[str, list[str]] = {req: [] for req in sorted(active_reqs)}
unknown_test_reqs: dict[str, list[str]] = {}
untagged_tests: list[str] = []
skipped_hits: list[str] = []

for py_file in sorted(blackbox_dir.glob("*.py")):
    content = py_file.read_text(encoding="utf-8")
    for lineno, line in enumerate(content.splitlines(), start=1):
        if re.search(r"^\s*@(?:unittest\.)?skip(?:If|Unless)?\b|skipTest\(|raise\s+unittest\.SkipTest\b|raise\s+SkipTest\b", line):
            skipped_hits.append(f"{py_file}:{lineno}: {line.strip()}")

    if not py_file.name.startswith("test_"):
        continue

    tree = ast.parse(content, filename=str(py_file))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        fn_reqs: list[str] = []
        for dec in node.decorator_list:
            if (
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Name)
                and dec.func.id == "req"
            ):
                for arg in dec.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        fn_reqs.append(arg.value)
        fn_ref = f"{py_file}:{node.lineno}:{node.name}"
        if not fn_reqs:
            untagged_tests.append(fn_ref)
            continue
        for req_id in fn_reqs:
            if req_id in mapped_reqs:
                mapped_reqs[req_id].append(fn_ref)
            else:
                unknown_test_reqs.setdefault(req_id, []).append(fn_ref)

missing_reqs = [req for req, refs in mapped_reqs.items() if not refs]
orphan_reqs = sorted(unknown_test_reqs.keys())

# 3. Scan src/ and tests/ for #[ignore] attributes (masking raw string fixtures)
for rust_dir in ("src", "tests"):
    for rs_file in sorted((root / rust_dir).rglob("*.rs")):
        content = rs_file.read_text(encoding="utf-8")
        masked = re.sub(
            r'r(#*)"[\s\S]*?"\1',
            lambda m: "\n" * m.group(0).count("\n"),
            content,
        )
        for lineno, line in enumerate(masked.splitlines(), start=1):
            if re.findall(r"^\s*#\[\s*ignore\b", line):
                skipped_hits.append(f"{rs_file}:{lineno}: {line.strip()}")

# 4. Scan CI workflows for bypasses (quote-aware comment stripping) and required 4-stage gates
def _strip_yaml_comment(raw: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx]
    return raw


ci_files: list[pathlib.Path] = []
gh_dir = root / ".github" / "workflows"
gh_ci = gh_dir / "ci.yml"
if gh_dir.is_dir():
    ci_files.extend(sorted(gh_dir.glob("*.yml")))
forgejo_dir = root / ".forgejo" / "workflows"
if forgejo_dir.is_dir():
    for wf in sorted(forgejo_dir.glob("*.yml")):
        text = wf.read_text(encoding="utf-8")
        if any(tok in text for tok in ("cargo test", "pre_push.sh", "test_e2e.sh")):
            ci_files.append(wf)

ci_bypasses: list[str] = []
required_gates = [
    "verify_req_traceability.sh",
    "pre_push.sh",
    "tests_blackbox/run_blackbox.py",
    "test_e2e.sh",
]
missing_gates: list[str] = []
if not ci_files:
    missing_gates.append("No primary CI workflow file found")

for wf in ci_files:
    text = wf.read_text(encoding="utf-8")
    active_lines: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        active_lines.append((lineno, cleaned))

    logical_lines: list[tuple[int, str]] = []
    cur_start: int | None = None
    cur_buf: list[str] = []
    for lineno, line in active_lines:
        if cur_start is None:
            cur_start = lineno
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            cur_buf.append(stripped[:-1])
            continue
        cur_buf.append(line)
        logical_lines.append((cur_start, " ".join(cur_buf)))
        cur_start = None
        cur_buf = []
    if cur_start is not None and cur_buf:
        logical_lines.append((cur_start, " ".join(cur_buf)))

    for lineno, line in logical_lines:
        if (
            re.findall(r"continue-on-error:\s*true\b", line)
            or re.findall(r"\bset\s+\+e\b", line)
            or re.match(r"^\s*(?:-\s*)?if:\s*false\b", line)
        ):
            ci_bypasses.append(f"{wf}:{lineno}: {line.strip()}")
        if re.search(r"\|\|\s*(?:true\b|:(?:\s|$|;|&|\)))", line) and any(
            cmd in line
            for cmd in ("cargo ", "verify_", "pre_push.sh", "test_e2e.sh", "run_blackbox.py", "pytest", "unittest")
        ):
            ci_bypasses.append(f"{wf}:{lineno}: {line.strip()}")

    if wf == gh_ci or not gh_ci.is_file():
        active_text = "\n".join(line for _, line in logical_lines)
        for gate in required_gates:
            if gate not in active_text:
                missing_gates.append(f"{wf}: missing {gate}")

failed = False
if missing_reqs:
    print(f"ERROR: Unmapped REQ-XXX in docs/specs/FEATURES.md missing @req test: {', '.join(missing_reqs)}", file=sys.stderr)
    failed = True
if orphan_reqs:
    details = ", ".join(f"{r} ({'; '.join(unknown_test_reqs[r])})" for r in orphan_reqs)
    print(f"ERROR: Orphan/unknown @req in tests_blackbox/ absent from docs/specs/FEATURES.md: {details}", file=sys.stderr)
    failed = True
if untagged_tests:
    print(f"ERROR: Black-box test functions missing @req decorator: {', '.join(untagged_tests)}", file=sys.stderr)
    failed = True
if skipped_hits:
    print("ERROR: Skipped or ignored tests detected:", file=sys.stderr)
    for hit in skipped_hits:
        print(f"  {hit}", file=sys.stderr)
    failed = True
if ci_bypasses:
    print("ERROR: CI bypasses detected:", file=sys.stderr)
    for hit in ci_bypasses:
        print(f"  {hit}", file=sys.stderr)
    failed = True
if missing_gates:
    print("ERROR: Missing required CI gates:", file=sys.stderr)
    for hit in missing_gates:
        print(f"  {hit}", file=sys.stderr)
    failed = True

total = len(active_reqs)
covered = total - len(missing_reqs)
pct = int((covered / total) * 100) if total else 0
print(f"REQ coverage: {covered}/{total} ({pct}%)")
print(f"Orphan/untagged tests: {len(orphan_reqs) + len(untagged_tests)}")
print(f"Skipped/ignored: {len(skipped_hits)}")
print(f"CI bypasses: {len(ci_bypasses)}")
print(f"CI 4-stage checks: {'OK' if not missing_gates else 'FAILED'}")

sys.exit(1 if failed else 0)
PY
