#!/usr/bin/env python3
"""Check packaged walzer32 module artifacts for leaked build-host home paths."""

from __future__ import annotations

import pathlib
import re
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_ZIP = ROOT / "target" / "walzer32-module.zip"
DEFAULT_SO = ROOT / "target" / "aarch64-linux-android" / "module-android" / "libwalzer32_android.so"

PATTERNS = [
    ("windows_users_path", re.compile(rb"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")),
    ("windows_users_slash", re.compile(rb"[A-Za-z]:/Users/[A-Za-z0-9._-]+")),
    ("unix_home_path", re.compile(rb"/home/[A-Za-z0-9._-]+/")),
    ("macos_users_path", re.compile(rb"/Users/[A-Za-z0-9._-]+/")),
]

# Known harmless paths (e.g. generic docs/comments/Rust dep crates) can be filtered only if explicit.
ALLOWLIST = {
    b"C:\\Users\\runner",
    b"/home/runner/",
}


def scan_bytes(label: str, data: bytes) -> list[str]:
    hits: list[str] = []
    for name, regex in PATTERNS:
        for match in regex.finditer(data):
            raw = match.group(0)
            if raw in ALLOWLIST:
                continue
            snippet = raw.decode("utf-8", errors="replace")
            hits.append(f"{label}: [{name}] {snippet}")
            if len(hits) >= 20:
                return hits
    return hits


def main(argv: list[str]) -> int:
    zip_path = pathlib.Path(argv[1]) if len(argv) > 1 else DEFAULT_ZIP
    so_path = pathlib.Path(argv[2]) if len(argv) > 2 else DEFAULT_SO
    findings: list[str] = []
    checked = 0

    if so_path.is_file():
        findings.extend(scan_bytes(str(so_path.name), so_path.read_bytes()))
        checked += 1

    if zip_path.is_file():
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                findings.extend(scan_bytes(f"{zip_path.name}:{info.filename}", zf.read(info.filename)))
                checked += 1

    if checked == 0:
        print(f"ERROR: no artifacts found at {zip_path} or {so_path}", file=sys.stderr)
        return 2

    if findings:
        print(f"FAIL: found {len(findings)} potential host-path leak(s):", file=sys.stderr)
        for line in findings:
            print("  " + line, file=sys.stderr)
        return 1

    print(f"OK: scanned {checked} artifact item(s); no build-host home paths detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
