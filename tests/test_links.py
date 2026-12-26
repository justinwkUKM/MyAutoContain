"""Pure-Python tests for scripts/check_links.py."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_links as cl  # noqa: E402


def test_check_links_passes_on_valid_fixtures_and_ignores_code_fences(tmp_path: Path) -> None:
    (tmp_path / "lessons").mkdir()
    (tmp_path / "lessons" / "01-demo.md").write_text("# Demo\n[Back](../README.md#top)\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "# Home\n"
        "[Lesson 1](lessons/01-demo.md)\n"
        "[External](https://example.com/nonexistent)\n"
        "[Anchor](#section)\n"
        "```markdown\n"
        "[Ignored Inside Fence](does/not/exist.md)\n"
        "```\n",
        encoding="utf-8",
    )

    checked, errors = cl.check_links(tmp_path)
    assert checked == 2
    assert errors == []
    assert cl.main(["--root", str(tmp_path)]) == 0


def test_check_links_fails_on_broken_relative_link(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "# Home\n[Broken](lessons/missing-lesson.md)\n", encoding="utf-8"
    )
    checked, errors = cl.check_links(tmp_path)
    assert checked == 1
    assert len(errors) == 1
    assert "missing-lesson.md" in errors[0]
    assert cl.main(["--root", str(tmp_path)]) == 1
