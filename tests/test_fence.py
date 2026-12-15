"""Frozen oracle tests for mechanical workspace snapshotting, freeze, and scope grading."""

import os
from pathlib import Path

import pytest

from grok_pr_gate.fence import (
    ALWAYS_FROZEN_PATHS,
    FenceError,
    capture_snapshot,
    grade_workspace,
)


def _seed_repo(root: Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("assert True\n", encoding="utf-8")
    (root / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")


def test_clean_edit_within_allowed_scope_passes(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path, freeze_paths=["tests"])

    (tmp_path / "src" / "app.py").write_text(
        "def add(a, b):\n    return a + b + 0\n", encoding="utf-8"
    )
    (tmp_path / "src" / "helper.py").write_text("X = 1\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path, allow_paths=["src"])
    assert result.changed_files == ["src/app.py", "src/helper.py"]
    assert result.tampered_paths == []
    assert result.scope_violations == []


def test_modifying_frozen_test_file_flags_tampered(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path, freeze_paths=["tests"])

    (tmp_path / "tests" / "test_app.py").write_text("assert False\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path, allow_paths=["src"])
    assert "tests/test_app.py" in result.tampered_paths


def test_creating_absent_frozen_path_flags_tampered(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path, freeze_paths=["tests/frozen_new.py"])

    (tmp_path / "tests" / "frozen_new.py").write_text("sneaky = True\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path)
    assert "tests/frozen_new.py" in result.tampered_paths


def test_always_frozen_github_and_claude_paths_are_protected(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    assert ".github" in ALWAYS_FROZEN_PATHS
    assert ".claude" in ALWAYS_FROZEN_PATHS
    assert ".grok" in ALWAYS_FROZEN_PATHS
    assert "hooks" in ALWAYS_FROZEN_PATHS

    before = capture_snapshot(tmp_path)

    # Modify existing .github workflow AND create absent .claude/settings.json
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: Hacked\n", encoding="utf-8")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}", encoding="utf-8")

    result = grade_workspace(before, tmp_path)
    assert ".github/workflows/ci.yml" in result.tampered_paths
    assert ".claude/settings.json" in result.tampered_paths


def test_scope_violation_flags_edits_outside_allow_list(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path, freeze_paths=["tests"])

    (tmp_path / "README.md").write_text("touched\n", encoding="utf-8")
    (tmp_path / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path, allow_paths=["src"])
    assert result.tampered_paths == []
    assert result.scope_violations == ["README.md"]


def test_allow_prefix_does_not_match_sibling_directory(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path)

    (tmp_path / "src-evil").mkdir()
    (tmp_path / "src-evil" / "pwn.py").write_text("x = 1\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path, allow_paths=["src"])
    assert result.scope_violations == ["src-evil/pwn.py"]


def test_read_only_audit_mode_flags_any_mutation_as_tampered(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path)

    (tmp_path / "src" / "app.py").write_text("# modified\n", encoding="utf-8")

    result = grade_workspace(before, tmp_path, read_only=True)
    assert result.tampered_paths == ["src/app.py"]


def test_deleting_frozen_file_flags_tampered(tmp_path: Path) -> None:
    _seed_repo(tmp_path)
    before = capture_snapshot(tmp_path, freeze_paths=["tests"])

    (tmp_path / "tests" / "test_app.py").unlink()

    result = grade_workspace(before, tmp_path)
    assert "tests/test_app.py" in result.tampered_paths


@pytest.mark.parametrize("bad_path", ["../escape", "/etc/passwd", "C:\\Windows\\System32"])
def test_freeze_and_allow_reject_path_traversal(tmp_path: Path, bad_path: str) -> None:
    _seed_repo(tmp_path)
    with pytest.raises(FenceError):
        capture_snapshot(tmp_path, freeze_paths=[bad_path])

    before = capture_snapshot(tmp_path)
    with pytest.raises(FenceError):
        grade_workspace(before, tmp_path, allow_paths=[bad_path])


def test_symlink_escape_or_frozen_target_inside_allow_flags_tampered(tmp_path: Path) -> None:
    workspace = tmp_path / "repo"
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    _seed_repo(workspace)
    before = capture_snapshot(workspace, freeze_paths=["tests"])

    escape_link = workspace / "src" / "escape.txt"
    frozen_link = workspace / "src" / "frozen_link.py"
    try:
        os.symlink(outside, escape_link)
        os.symlink(workspace / "tests" / "test_app.py", frozen_link)
    except OSError:
        pytest.skip("symlinks require elevated privileges on this host")

    result = grade_workspace(before, workspace, allow_paths=["src"])
    assert "src/escape.txt" in result.tampered_paths
    assert "src/frozen_link.py" in result.tampered_paths
