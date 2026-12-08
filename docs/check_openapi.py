#!/usr/bin/env python3
"""Fails when docs/openapi.yaml and the router in crates/orchestrator/src/api.rs list different
method+path pairs. No dependencies: both files are scanned with regexes, so it checks coverage,
not schemas."""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
METHODS = r"(get|post|put|delete|patch)"

code = set()
for path, handlers in re.findall(r'\.route\("([^"]+)",\s*(.+?)\)\s*$', (root / "crates/orchestrator/src/api.rs").read_text(encoding="utf-8"), re.M):
    code |= {(m, path) for m in re.findall(rf"\b{METHODS}\(", handlers)}

spec, path = set(), None
for line in (root / "docs/openapi.yaml").read_text(encoding="utf-8").splitlines():
    if m := re.match(r"  (/\S*):$", line):
        path = m[1]
    elif path and (m := re.match(rf"    {METHODS}:$", line)):
        spec.add((m[1], path))
    elif line and not line.startswith(" ") and not line.startswith("paths:"):
        path = None  # left the paths section

for label, items in (("in the router but not the spec", code - spec), ("in the spec but not the router", spec - code)):
    for method, p in sorted(items):
        print(f"{label}: {method.upper()} {p}")
if not code or code != spec:
    sys.exit(1)
print(f"openapi.yaml covers all {len(code)} operations")
