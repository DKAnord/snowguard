"""Check UTF-8 encoding, <400-line file limit, and basic secret patterns."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_LINES = 400
SKIP_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache",
    ".mypy_cache", "dist", "build", "output", ".snowguard",
}
CHECK_SUFFIXES = {
    ".py", ".md", ".toml", ".json", ".yml", ".yaml", ".example", ".svg", ".sh", ".ps1", ".bat",
}

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile("-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----")),
    ("rfc1918_192_168", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    ("rfc1918_10_0", re.compile(r"\b10\.0\.\d{1,3}\.\d{1,3}\b")),
)


def _iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in CHECK_SUFFIXES or path.name == "Makefile":
            files.append(path)
    return files


def check_repository(root: Path = ROOT) -> list[str]:
    """Return a list of check failures (empty means pass)."""
    issues: list[str] = []
    self_path = Path(__file__).resolve()
    for path in _iter_repo_files(root):
        rel = path.relative_to(root)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            issues.append(f"non-utf8 file: {rel}")
            continue
        line_count = len(text.splitlines())
        if line_count >= MAX_LINES:
            issues.append(f"line limit (>= {MAX_LINES}): {rel} has {line_count} lines")
        if path.resolve() == self_path:
            continue
        for rule_name, pattern in _PATTERNS:
            match = pattern.search(text)
            if match:
                issues.append(f"forbidden pattern ({rule_name}) in {rel}: {match.group(0)!r}")
    return issues


def main() -> int:
    files = _iter_repo_files(ROOT)
    issues = check_repository(ROOT)
    if issues:
        for msg in issues:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1
    print(f"OK: checked {len(files)} files (all <{MAX_LINES} lines, no secret patterns).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
