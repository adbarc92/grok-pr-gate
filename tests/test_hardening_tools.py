"""Path jail and tool dispatch: argument types, secret aliases, search failures, and scrubbing."""

import json
import subprocess
from unittest.mock import Mock

import pytest

from grok_pr_gate import tools
from grok_pr_gate.intake import parse_unified_diff
from grok_pr_gate.tools import RepoToolJail, ToolError, ToolPathError

HUNK = "@@ -1 +1 @@\n-a\n+b\n"


def _edit(path: str) -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\t\n+++ b/{path}\t\n{HUNK}"


def _jail(root, patch=""):
    return RepoToolJail(root, parse_unified_diff(patch))


# --- construction and dispatch -----------------------------------------------


def test_jail_rejects_a_missing_root_and_a_foreign_bundle(tmp_path):
    with pytest.raises(ToolError, match="not a directory"):
        _jail(tmp_path / "missing")
    with pytest.raises(TypeError, match="DiffBundle"):
        RepoToolJail(tmp_path, [])


@pytest.mark.parametrize(
    ("name", "arguments", "message"),
    [
        ("read_file_slice", "[]", "JSON object"),
        ("read_file_slice", "null", "JSON object"),
        ("read_file_slice", '{"path":', "invalid JSON"),
        ("read_file_slice", "{}", "path must be a string"),
        ("read_file_slice", '{"path": 1}', "path must be a string"),
        ("read_file_slice", '{"path": "x", "start_line": true}', "start_line must be an int"),
        ("read_file_slice", '{"path": "x", "start_line": "1"}', "start_line must be an int"),
        ("read_file_slice", '{"path": "x", "end_line": 2.0}', "end_line must be an int"),
        ("read_file_slice", '{"path": "x", "start_line": 0}', "start_line must be >= 1"),
        ("read_file_slice", '{"path": "x", "start_line": 9, "end_line": 8}', "end_line must be"),
        ("get_diff_hunk", '{"path": "x", "max_lines": 0}', "max_lines must be >= 1"),
        ("get_diff_hunk", '{"path": "x", "max_lines": false}', "max_lines must be an int"),
        ("get_diff_hunk", '{"path": "x"}', "not in the diff"),
        ("search_repo", '{"pattern": ""}', "non-empty"),
        ("search_repo", '{"pattern": "a\\u0000b"}', "non-empty"),
        ("search_repo", json.dumps({"pattern": "a" * 1001}), "too long"),
        ("search_repo", '{"pattern": "a", "max_matches": 0}', "max_matches must be >= 1"),
        ("search_repo", '{"pattern": "a", "max_matches": null}', "max_matches must be an int"),
        ("search_repo", '{"pattern": "a", "glob": 1}', "glob must be a string"),
        ("search_repo", '{"pattern": "a", "shell": "x"}', "unknown argument"),
        ("run_shell", "{}", "unknown tool"),
    ],
)
def test_bad_tool_calls_become_error_records(tmp_path, name, arguments, message):
    record = _jail(tmp_path).execute_tool(name, arguments)
    assert message in record.error
    assert record.output == record.error
    assert record.bytes == len(record.error.encode())
    assert (record.name, record.args) == (name, arguments)


def test_deeply_nested_arguments_become_an_error_record(tmp_path):
    record = _jail(tmp_path).execute_tool("list_changed_files", '{"a":' * 50_000)
    assert record.error


def test_unexpected_errors_are_scrubbed_of_host_paths(monkeypatch, tmp_path):
    jail = _jail(tmp_path)
    forward = str(tmp_path).replace("\\", "/")
    message = rf"open {tmp_path} {forward}/x D:\build\key.txt \\server\share\key.txt failed"
    monkeypatch.setattr(jail, "list_changed_files", Mock(side_effect=RuntimeError(message)))
    error = jail.execute_tool("list_changed_files", "").error
    for leaked in (str(tmp_path), forward, "build", "server", "key.txt"):
        assert leaked not in error
    assert error.startswith("open <repo>") and error.endswith("failed")


# --- secrets -----------------------------------------------------------------


@pytest.mark.parametrize(
    "alias",
    [
        ".ENV",
        ".env ",
        ".env.",
        ".env::$DATA",
        "./.env",
        "src\\..\\.env",
        "server.pem ",
        "server.pem.",
        "SERVER.PEM",
        ".Git/config",
    ],
)
def test_alternate_spellings_of_secret_files_are_denied(tmp_path, alias):
    # Windows drops trailing dots and spaces, so several of these open the real file.
    (tmp_path / ".env").write_bytes(b"canary")
    (tmp_path / "server.pem").write_bytes(b"canary")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_bytes(b"canary")
    with pytest.raises(ToolPathError):
        _jail(tmp_path).read_file_slice(alias)


@pytest.mark.parametrize("verb", ["rename", "copy"])
def test_hunk_from_a_secret_source_is_denied_but_listed(tmp_path, verb):
    patch = (
        f"diff --git a/.env b/docs/sample.txt\nsimilarity index 50%\n"
        f"{verb} from .env\n{verb} to docs/sample.txt\n"
        "--- a/.env\n+++ b/docs/sample.txt\n@@ -1 +1 @@\n-KEY=canary\n+KEY=\n"
    )
    jail = _jail(tmp_path, patch)
    for path in ("docs/sample.txt", "docs\\sample.txt"):
        with pytest.raises(ToolPathError, match="secret"):
            jail.get_diff_hunk(path)
    (listed,) = jail.list_changed_files()
    assert listed["related_paths"] == [".env"]
    assert listed["sensitive"] is True
    assert "canary" not in json.dumps(listed)


def test_key_material_is_sensitive_even_at_the_standard_tier(tmp_path):
    (listed,) = _jail(tmp_path, _edit("certs/server.pem")).list_changed_files()
    assert (listed["risk_tier"], listed["sensitive"]) == ("standard", True)


# --- hunks and slices --------------------------------------------------------


def test_type_change_returns_both_entries_for_the_path(tmp_path):
    removed = "diff --git a/x b/x\ndeleted file mode 100644\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"
    created = "diff --git a/x b/x\nnew file mode 120000\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+b\n"
    assert _jail(tmp_path, removed + created).get_diff_hunk("x") == removed + created


def test_listed_path_the_jail_rejects_is_still_reviewable(tmp_path):
    path = "notes: draft.txt"
    jail = _jail(tmp_path, _edit(path))
    assert jail.get_diff_hunk(path) == _edit(path)
    with pytest.raises(ToolPathError):
        jail.read_file_slice(path)


def test_slice_line_numbers_follow_newlines_only(tmp_path):
    (tmp_path / "x.txt").write_bytes("a\x0cb\u2028c\r\nd\n".encode())
    assert _jail(tmp_path).read_file_slice("x.txt") == "1|a\x0cb\u2028c\n2|d"


def test_undecodable_files_and_directories_are_rejected(tmp_path):
    (tmp_path / "latin1.txt").write_bytes(b"caf\xe9")
    (tmp_path / "src").mkdir()
    jail = _jail(tmp_path)
    with pytest.raises(ToolPathError, match="undecodable"):
        jail.read_file_slice("latin1.txt")
    with pytest.raises(ToolPathError, match="does not exist"):
        jail.read_file_slice("src")


# --- search ------------------------------------------------------------------


def test_search_uses_literals_for_bad_regexes_and_skips_undecodable_files(tmp_path):
    (tmp_path / "latin1.txt").write_bytes(b"foo( \xe9")
    (tmp_path / "ok.txt").write_bytes(b"a\x0cb\ncall foo( here\n")
    assert _jail(tmp_path).search_repo("foo(") == [
        {"path": "ok.txt", "line": 2, "text": "call foo( here"}
    ]


def test_search_window_around_a_match_never_splits_a_character(tmp_path):
    line = "\U0001f600" * 600 + "NEEDLE"
    (tmp_path / "wide.txt").write_bytes(line.encode())
    (match,) = _jail(tmp_path).search_repo("NEEDLE")
    assert match["text"] == line[-500:] + "... [line truncated: 606 chars]"
    assert match["text"].encode().decode() == match["text"]


def test_search_splits_each_matching_file_once(monkeypatch, tmp_path):
    many = "".join(f"hit {i}\nmiss\n" for i in range(1, 21))
    (tmp_path / "many.txt").write_bytes(many.encode())
    (tmp_path / "one.txt").write_bytes(b"miss\nmiss\nhit one\n")
    (tmp_path / "none.txt").write_bytes(b"miss\n")
    split = Mock(wraps=tools._split_lf)
    monkeypatch.setattr(tools, "_split_lf", split)
    matches = _jail(tmp_path).search_repo("^hit")
    assert sorted(matches, key=lambda item: (item["path"], item["line"])) == [
        *({"path": "many.txt", "line": 2 * i - 1, "text": f"hit {i}"} for i in range(1, 21)),
        {"path": "one.txt", "line": 3, "text": "hit one"},
    ]
    assert sorted(call.args[0] for call in split.call_args_list) == [many, "miss\nmiss\nhit one\n"]


@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (subprocess.TimeoutExpired("python", 1), "timed out"),
        (OSError("no interpreter"), "unavailable"),
        (subprocess.CompletedProcess([], 1, b"[]", b"Traceback"), "search failed"),
    ],
    ids=["timeout", "oserror", "nonzero"],
)
def test_broken_search_is_an_error_not_an_empty_result(monkeypatch, tmp_path, outcome, message):
    (tmp_path / "x.txt").write_bytes(b"x\n")
    run = Mock(side_effect=[outcome])
    monkeypatch.setattr(tools.subprocess, "run", run)
    record = _jail(tmp_path).execute_tool("search_repo", '{"pattern": "(x+)+$"}')
    assert message in record.error
    run.assert_called_once()


def test_search_child_is_isolated_and_receives_no_paths(monkeypatch, tmp_path):
    (tmp_path / "x.txt").write_bytes(b"x\n")
    run = Mock(return_value=subprocess.CompletedProcess([], 0, b"[]", b""))
    monkeypatch.setattr(tools.subprocess, "run", run)
    assert _jail(tmp_path).search_repo("x") == []
    cmd, kwargs = run.call_args.args[0], run.call_args.kwargs
    assert cmd[1:4] == ["-I", "-S", "-c"]
    assert kwargs["shell"] is False
    assert 0 < kwargs["timeout"] <= tools.SEARCH_TIMEOUT_SECONDS
    assert json.loads(kwargs["input"]) == {"pattern": "x", "texts": ["x\n"], "limit": 30}


def test_exhausted_search_budget_never_starts_a_child(monkeypatch):
    run = Mock()
    monkeypatch.setattr(tools.subprocess, "run", run)
    with pytest.raises(ToolError, match="timed out"):
        tools._run_search("x", ["x"], 1, 0)
    run.assert_not_called()
