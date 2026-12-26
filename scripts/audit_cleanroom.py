"""Clean-room hygiene, secret leak, and <400-line modularity auditor for snowguard."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_LINES = 400
SKIP_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache",
    ".mypy_cache", "dist", "build", "output",
}
CHECK_SUFFIXES = {".py", ".md", ".toml", ".json", ".yml", ".yaml", ".example"}

_FORBIDDEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile("-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----")),
    ("rfc1918_192_168", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    ("rfc1918_10_0", re.compile(r"\b10\.0\.\d{1,3}\.\d{1,3}\b")),
    ("local_config_path", re.compile("/" + "config/")),
    (
        "homelab_token",
        re.compile(
            r"\b(?:" + "|".join(["vm" + "105", "vm" + "100", "prox" + "mox", "home" + "assistant", "au" + "la", "n8" + "n"]) + r")\b",
            re.IGNORECASE,
        ),
    ),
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


def audit_repository(root: Path = ROOT) -> list[str]:
    """Return a list of audit violation messages (empty list means clean)."""
    violations: list[str] = []
    self_path = Path(__file__).resolve()
    for path in _iter_repo_files(root):
        rel = path.relative_to(root)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            violations.append(f"NON-UTF8 FILE: {rel}")
            continue
        line_count = len(text.splitlines())
        if line_count >= MAX_LINES:
            violations.append(f"LINE LIMIT (>= {MAX_LINES}): {rel} has {line_count} lines")
        if path.resolve() == self_path:
            continue
        for rule_name, pattern in _FORBIDDEN_RULES:
            match = pattern.search(text)
            if match:
                violations.append(f"CLEAN-ROOM VIOLATION ({rule_name}) in {rel}: {match.group(0)!r}")
    return violations


def main() -> int:
    files = _iter_repo_files(ROOT)
    violations = audit_repository(ROOT)
    if violations:
        for msg in violations:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1
    print(f"PASS: Audited {len(files)} files (all <{MAX_LINES} lines, 0 clean-room leaks).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
