#!/usr/bin/env python3
"""Verify all relative Markdown links across README.md, lessons/*.md, and deployment/**/*.md.

100% Python 3.12+ standard library only. Exits non-zero if any relative link
target does not exist on disk.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote

# Matches standard Markdown links [text](target), excluding image links handled identically
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
SKIP_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:", "javascript:")


def strip_fenced_code_blocks(markdown_text: str) -> list[tuple[int, str]]:
    """Return (1-based line_number, line_text) pairs outside fenced code blocks."""
    lines_out: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for lineno, line in enumerate(markdown_text.splitlines(), start=1):
        stripped = line.lstrip()
        if not in_fence:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence_char = stripped[0]
                fence_len = len(stripped) - len(stripped.lstrip(fence_char))
                in_fence = True
                continue
            lines_out.append((lineno, line))
        else:
            if stripped.startswith(fence_char * fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
    return lines_out


def extract_relative_targets(markdown_text: str) -> list[tuple[int, str]]:
    """Extract (line_number, raw_target) for relative Markdown links."""
    targets: list[tuple[int, str]] = []
    for lineno, line in strip_fenced_code_blocks(markdown_text):
        # Remove inline code spans so `[foo](bar)` inside backticks is ignored
        cleaned = re.sub(r"`[^`]*`", "", line)
        for match in LINK_RE.finditer(cleaned):
            raw = match.group(1).strip()
            if not raw:
                continue
            # Handle optional title in [text](path "title")
            if raw.startswith("<") and ">" in raw:
                target = raw[1 : raw.index(">")].strip()
            else:
                target = raw.split()[0].strip()
            if not target or target.startswith("#"):
                continue
            if target.lower().startswith(SKIP_SCHEMES):
                continue
            targets.append((lineno, target))
    return targets


def collect_markdown_files(repo_root: Path) -> list[Path]:
    """Collect README.md, lessons/*.md, and deployment/**/*.md."""
    files: list[Path] = []
    readme = repo_root / "README.md"
    if readme.is_file():
        files.append(readme)

    lessons_dir = repo_root / "lessons"
    if lessons_dir.is_dir():
        files.extend(sorted(lessons_dir.glob("*.md")))

    deployment_dir = repo_root / "deployment"
    if deployment_dir.is_dir():
        files.extend(sorted(deployment_dir.rglob("*.md")))

    return files


def check_links(repo_root: Path) -> tuple[int, list[str]]:
    """Check all relative links under repo_root.

    Returns (checked_link_count, list_of_error_messages).
    """
    md_files = collect_markdown_files(repo_root)
    checked = 0
    errors: list[str] = []

    for md_file in md_files:
        text = md_file.read_text(encoding="utf-8")
        for lineno, raw_target in extract_relative_targets(text):
            checked += 1
            path_part = raw_target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            decoded = unquote(path_part)
            resolved = (md_file.parent / decoded).resolve()
            if not resolved.exists():
                rel_src = md_file.relative_to(repo_root)
                errors.append(f"{rel_src}:{lineno}: broken link -> {raw_target}")

    return checked, errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check relative Markdown links in README.md, lessons/*.md, and deployment/**/*.md."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("."),
        help="Repository root directory (default: current directory)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.root.resolve()
    checked, errors = check_links(repo_root)
    if errors:
        print(f"Link check FAILED ({len(errors)} broken out of {checked} checked):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"Link check PASSED ({checked} relative links verified across repo).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
