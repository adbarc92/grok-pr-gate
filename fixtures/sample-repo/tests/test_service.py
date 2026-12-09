"""Behavior of the sample storage root and policy allow-list."""

import json
from pathlib import Path

from app.policy import Policy
from app.storage import Storage


def test_storage_reads_a_nested_document(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    nested = root / "notes"
    nested.mkdir(parents=True)
    (nested / "a.txt").write_text("hello", encoding="utf-8")
    assert Storage(root).read_text("notes/a.txt") == "hello"


def test_storage_rejects_parent_segments(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    root.mkdir()
    try:
        Storage(root).resolve("../outside.txt")
    except ValueError:
        return
    raise AssertionError("parent segment was accepted")


def test_policy_denies_when_config_is_unreadable(tmp_path: Path) -> None:
    policy = Policy(tmp_path / "missing.json")
    assert policy.allows("export") is False


def test_policy_allows_only_listed_actions(tmp_path: Path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"allow": ["export"]}), encoding="utf-8")
    assert Policy(path).allows("export") is True
    assert Policy(path).allows("delete") is False
