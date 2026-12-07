"""Path jail: traversal, secrets, binaries, symlinks, and search bounds."""

import json
import os
from pathlib import Path

import pytest

from grok_pr_gate.intake import ChangedFile, DiffBundle, parse_unified_diff
from grok_pr_gate.tools import (
    MAX_READ_LINES,
    RepoToolJail,
    ToolError,
    ToolExecutionRecord,
    ToolPathError,
    is_secret_relpath,
    path_is_inside,
    tool_schemas_responses_api,
)

MODIFIED = """\
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1,2 @@
 print(1)
+print(2)
"""


def _jail(root: Path, diff_text: str = MODIFIED) -> RepoToolJail:
    return RepoToolJail(root, parse_unified_diff(diff_text))


def _empty(root: Path) -> RepoToolJail:
    return RepoToolJail(root, DiffBundle(files=(), floor_risk_tier="standard"))


def test_secret_relpath_rules() -> None:
    assert is_secret_relpath(".env") is True
    assert is_secret_relpath("config/.env.local") is True
    assert is_secret_relpath(".env.example") is False
    assert is_secret_relpath("deploy/.env.example") is False
    assert is_secret_relpath(".git/config") is True
    assert is_secret_relpath("certs/server.pem") is True
    assert is_secret_relpath("certs/server.KEY") is True
    assert is_secret_relpath("id_rsa") is True
    assert is_secret_relpath("nested/id_rsa.pub") is True
    assert is_secret_relpath("src/app.py") is False


def test_rejects_escape_and_absolute_paths(tmp_path: Path) -> None:
    (tmp_path / "ok.txt").write_text("inside\n", encoding="utf-8")
    jail = _empty(tmp_path)
    attacks = [
        "",
        "   ",
        "foo\x00bar",
        "../outside.txt",
        "foo/../../outside.txt",
        "foo\\..\\..\\outside.txt",
        "/etc/passwd",
        "\\\\server\\share\\secret",
        "//server/share/secret",
        r"C:\Windows\win.ini",
        "C:/Windows/win.ini",
        "C:relative",
        str(tmp_path / "ok.txt"),
    ]
    for attack in attacks:
        with pytest.raises(ToolPathError):
            jail.read_file_slice(attack)


def test_sibling_prefix_is_not_inside(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    sibling = tmp_path / "repo-secret"
    root.mkdir()
    sibling.mkdir()
    secret = sibling / "secret.txt"
    secret.write_text("sibling-secret\n", encoding="utf-8")
    (root / "ok.txt").write_text("inside\n", encoding="utf-8")

    root_s = str(root.resolve())
    secret_s = str(secret.resolve())
    assert secret_s.startswith(root_s)
    assert not secret_s.startswith(root_s + os.sep)
    assert path_is_inside(root, secret) is False
    assert path_is_inside(root, root / "ok.txt") is True

    jail = _empty(root)
    with pytest.raises(ToolPathError):
        jail.read_file_slice("../repo-secret/secret.txt")
    with pytest.raises(ToolPathError):
        jail.read_file_slice(str(secret))
    assert "inside" in jail.read_file_slice("ok.txt")
    assert "sibling-secret" not in jail.read_file_slice("ok.txt")


def test_symlink_outside_root_is_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    root = tmp_path / "repo"
    outside.mkdir()
    root.mkdir()
    (outside / "secret.txt").write_text("outside-secret\n", encoding="utf-8")
    (root / "ok.txt").write_text("inside\n", encoding="utf-8")
    link = root / "escape.txt"
    try:
        link.symlink_to(outside / "secret.txt")
    except OSError as exc:
        pytest.skip(f"symlink not permitted: {exc}")

    jail = _empty(root)
    with pytest.raises(ToolPathError):
        jail.read_file_slice("escape.txt")

    try:
        (root / "sub").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlink not permitted: {exc}")
    with pytest.raises(ToolPathError):
        jail.read_file_slice("sub/secret.txt")

    matches = jail.search_repo("outside-secret")
    assert matches == []


def test_secret_binary_and_size_limits(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("XAI_API_KEY=supersecret\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("XAI_API_KEY=alsosecret\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("XAI_API_KEY=\n", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("secret-in-git\n", encoding="utf-8")
    (tmp_path / "server.pem").write_text("-----BEGIN pem-----\n", encoding="utf-8")
    (tmp_path / "server.key").write_text("key-material\n", encoding="utf-8")
    (tmp_path / "id_rsa").write_text("private-key\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"hello\x00world")
    (tmp_path / "notes.txt").write_text("visible\n", encoding="utf-8")
    huge = tmp_path / "huge.txt"
    huge.write_bytes(b"a" * (2 * 1024 * 1024 + 1))

    jail = _empty(tmp_path)
    for denied in (".env", ".env.local", ".git/config", "server.pem", "server.key", "id_rsa"):
        with pytest.raises(ToolPathError) as raised:
            jail.read_file_slice(denied)
        assert "supersecret" not in str(raised.value)
        assert "alsosecret" not in str(raised.value)
        assert "private-key" not in str(raised.value)

    example = jail.read_file_slice(".env.example")
    assert "XAI_API_KEY=" in example
    assert "1|" in example

    with pytest.raises(ToolPathError, match="binary"):
        jail.read_file_slice("blob.bin")
    with pytest.raises(ToolPathError, match="size"):
        jail.read_file_slice("huge.txt")
    assert "visible" in jail.read_file_slice("notes.txt")


def test_read_line_cap_is_200(tmp_path: Path) -> None:
    rows = [f"row-{index:04d}" for index in range(1, 401)]
    (tmp_path / "big.py").write_text("\n".join(rows) + "\n", encoding="utf-8")
    jail = _empty(tmp_path)
    output = jail.read_file_slice("big.py", 1, 400)
    lines = output.splitlines()
    assert len(lines) == MAX_READ_LINES
    assert lines[0] == "1|row-0001"
    assert lines[-1] == "200|row-0200"
    assert "row-0201" not in output

    middle = jail.read_file_slice("big.py", 10, 12)
    assert middle.splitlines() == ["10|row-0010", "11|row-0011", "12|row-0012"]


def test_search_skips_denied_and_vendored_trees(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("NEEDLE in source\n", encoding="utf-8")
    (tmp_path / ".env").write_text("NEEDLE in env\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("NEEDLE in local\n", encoding="utf-8")
    (tmp_path / "token.pem").write_text("NEEDLE in pem\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"NEEDLE\x00hidden")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("NEEDLE in git\n", encoding="utf-8")
    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "index.js").write_text("NEEDLE in modules\n", encoding="utf-8")
    venv = tmp_path / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "site.py").write_text("NEEDLE in venv\n", encoding="utf-8")

    jail = _empty(tmp_path)
    matches = jail.search_repo("NEEDLE")
    assert [match["path"] for match in matches] == ["ok.py"]
    assert matches[0]["line"] == 1
    assert "NEEDLE in source" in matches[0]["text"]

    py_only = jail.search_repo("NEEDLE", glob="*.py")
    assert [match["path"] for match in py_only] == ["ok.py"]
    assert jail.search_repo("NEEDLE", glob="*.md") == []
    limited = jail.search_repo("NEEDLE", max_matches=1)
    assert len(limited) == 1


def test_hunk_truncation_and_changed_file_flags(tmp_path: Path) -> None:
    long_lines = "\n".join(f"+line {index}" for index in range(10))
    diff = (
        "diff --git a/src/auth.py b/src/auth.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/auth.py\n"
        "+++ b/src/auth.py\n"
        "@@ -0,0 +1,10 @@\n"
        f"{long_lines}\n"
    )
    jail = _jail(tmp_path, diff)
    listed = jail.list_changed_files()
    assert listed[0]["path"] == "src/auth.py"
    assert listed[0]["status"] == "modified"
    assert listed[0]["additions"] == 10
    assert listed[0]["sensitive"] is True
    assert listed[0]["risk_tier"] == "security_sensitive"

    hunk = jail.get_diff_hunk("src/auth.py", max_lines=3)
    assert hunk.splitlines()[0].startswith("diff --git")
    assert "truncated" in hunk
    assert len([line for line in hunk.splitlines() if not line.startswith("... [truncated")]) == 3

    secret_diff = (
        "diff --git a/.env b/.env\n"
        "index 1111111..2222222 100644\n"
        "--- a/.env\n"
        "+++ b/.env\n"
        "@@ -0,0 +1 @@\n"
        "+XAI_API_KEY=supersecret\n"
    )
    secret_jail = _jail(tmp_path, secret_diff)
    with pytest.raises(ToolPathError):
        secret_jail.get_diff_hunk(".env")
    flags = secret_jail.list_changed_files()
    assert flags[0]["sensitive"] is True
    assert "supersecret" not in json.dumps(flags)


def test_tool_schemas_and_dispatch_do_not_leak_host_paths(tmp_path: Path) -> None:
    schemas = tool_schemas_responses_api()
    assert [item["name"] for item in schemas] == [
        "list_changed_files",
        "get_diff_hunk",
        "read_file_slice",
        "search_repo",
    ]
    for schema in schemas:
        assert schema["type"] == "function"
        assert schema["description"]
        parameters = schema["parameters"]
        assert parameters["type"] == "object"
        assert parameters["additionalProperties"] is False

    (tmp_path / "ok.txt").write_text("hello\n", encoding="utf-8")
    jail = _empty(tmp_path)
    ok = jail.execute_tool("read_file_slice", json.dumps({"path": "ok.txt"}))
    assert isinstance(ok, ToolExecutionRecord)
    assert ok.error is None
    assert "hello" in ok.output
    assert ok.bytes == len(ok.output.encode("utf-8"))
    assert ok.elapsed_ms >= 0
    assert ok.name == "read_file_slice"

    leaked = jail.execute_tool("read_file_slice", json.dumps({"path": "../secret"}))
    assert leaked.error is not None
    assert str(tmp_path) not in leaked.error
    assert str(tmp_path) not in leaked.output
    assert leaked.bytes == len(leaked.error.encode("utf-8"))

    missing = jail.execute_tool("read_file_slice", json.dumps({"path": "missing.txt"}))
    assert missing.error is not None
    assert str(tmp_path) not in missing.error

    broken = jail.execute_tool("search_repo", "{")
    assert broken.error is not None
    unknown = jail.execute_tool("write_file", "{}")
    assert unknown.error is not None
    assert "write" in (unknown.error or "")

    listed = jail.execute_tool("list_changed_files", "")
    assert listed.error is None
    assert listed.output.startswith("[")


def test_changed_file_helper_is_available() -> None:
    changed = ChangedFile(
        path="src/app.py",
        status="modified",
        additions=1,
        deletions=0,
        hunk_text="diff\n",
    )
    bundle = DiffBundle(files=(changed,), floor_risk_tier="standard")
    assert list(bundle) == [changed]
    assert bundle.changed_files == bundle.files


def test_execute_tool_rejects_unknown_arguments(tmp_path: Path) -> None:
    jail = _empty(tmp_path)
    record = jail.execute_tool("list_changed_files", json.dumps({"path": "x"}))
    assert isinstance(record.error, str)
    with pytest.raises(ToolError):
        jail.read_file_slice("ok.txt", start_line=5, end_line=1)
