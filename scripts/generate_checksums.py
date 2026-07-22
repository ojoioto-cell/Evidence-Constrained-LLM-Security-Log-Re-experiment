#!/usr/bin/env python3
"""Regenerate checksums.sha256 for distributed, non-result package files."""
from __future__ import annotations

from pathlib import Path

from common import PACKAGE_ROOT, sha256_file

EXCLUDED_NAMES = {"checksums.sha256", "package_validation_report.json", "runtime_validation_report.json", ".env"}
EXCLUDED_PARTS = {".venv", "venv", "__pycache__", ".pytest_cache", ".git", "logs"}


def included(path: Path) -> bool:
    rel = path.relative_to(PACKAGE_ROOT)
    if path.name in EXCLUDED_NAMES:
        return False
    if any(part in EXCLUDED_PARTS for part in rel.parts):
        return False
    if rel.parts and rel.parts[0] == "results" and path.name != ".gitkeep":
        return False
    return path.is_file()


def main() -> None:
    paths = sorted((p for p in PACKAGE_ROOT.rglob("*") if included(p)), key=lambda p: p.relative_to(PACKAGE_ROOT).as_posix())
    lines = [f"{sha256_file(path)}  {path.relative_to(PACKAGE_ROOT).as_posix()}" for path in paths]
    out = PACKAGE_ROOT / "checksums.sha256"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Checksums written: {out}")
    print(f"Files: {len(paths)}")


if __name__ == "__main__":
    main()
