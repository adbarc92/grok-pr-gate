"""Adversarial diff intake: encodings, statuses, hunk accounting, headers, and git/gh errors."""

import subprocess
from unittest.mock import Mock

import pytest

from grok_pr_gate import intake
from grok_pr_gate.intake import (
    DiffLoadError,
    DiffParseError,
    load_diff_from_file,
    load_diff_from_gh_pr,
    load_diff_from_git,
    parse_unified_diff,
)
from grok_pr_gate.tools import RepoToolJail, ToolPathError

HUNK = "@@ -1 +1 @@\n-a\n+b\n"


def _edit(path: str, body: str = HUNK) -> str:
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{body}"


def _patch_run(monkeypatch, *, stdout=b"", stderr=b"", code=0, exc=None) -> Mock:
    run = Mock(side_effect=exc, return_value=subprocess.CompletedProcess([], code, stdout, stderr))
    monkeypatch.setattr(intake.subprocess, "run", run)
    return run


# --- loading bytes from disk -------------------------------------------------


def test_non_utf8_hunk_bytes_are_replaced_without_changing_counts(tmp_path):
    path = tmp_path / "latin1.diff"
    path.write_bytes(_edit("src/app.py").encode().replace(b"+b", b"+caf\xe9 \xff\x85"))
    (changed,) = load_diff_from_file(path).files
    assert (changed.path, changed.additions, changed.deletions) == ("src/app.py", 1, 1)
    assert "+caf�" in changed.hunk_text


@pytest.mark.parametrize(
    "data",
    [_edit("x").encode("utf-16"), _edit("x").encode() + b"\x00"],
    ids=["utf16-redirect", "trailing-nul"],
)
def test_diff_files_with_nul_bytes_are_rejected(tmp_path, data):
    path = tmp_path / "bad.diff"
    path.write_bytes(data)
    with pytest.raises(DiffLoadError, match="binary"):
        load_diff_from_file(path)


@pytest.mark.parametrize("name", ["missing.diff", "."], ids=["missing", "directory"])
def test_unreadable_diff_file_error_omits_the_host_path(tmp_path, name):
    with pytest.raises(DiffLoadError, match="cannot read diff file") as caught:
        load_diff_from_file(tmp_path / name)
    assert str(tmp_path) not in str(caught.value)


# --- file statuses -----------------------------------------------------------


@pytest.mark.parametrize(
    ("patch", "path", "status", "counts", "related"),
    [
        pytest.param(
            "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n",
            "run.sh",
            "modified",
            (0, 0),
            (),
            id="mode-only",
        ),
        pytest.param(
            "diff --git a/e b/e\nnew file mode 100644\nindex 0000000..e69de29\n",
            "e",
            "added",
            (0, 0),
            (),
            id="empty-file-added",
        ),
        pytest.param(
            "diff --git a/e b/e\ndeleted file mode 100644\nindex e69de29..0000000\n",
            "e",
            "deleted",
            (0, 0),
            (),
            id="empty-file-deleted",
        ),
        pytest.param(
            "diff --git a/l.bin b/l.bin\ndeleted file mode 100644\n"
            "Binary files a/l.bin and /dev/null differ\n",
            "l.bin",
            "deleted",
            (0, 0),
            (),
            id="git-binary-deleted",
        ),
        pytest.param(
            "diff --git a/l.bin b/l.bin\nindex 1111111..2222222 100644\n"
            "GIT binary patch\nliteral 3\nKcmZ\n\nliteral 0\nHcmV?d00001\n\n",
            "l.bin",
            "modified",
            (0, 0),
            (),
            id="git-binary-patch",
        ),
        pytest.param(
            "diff --git a/old.py b/new.py\nsimilarity index 90%\n"
            f"rename from old.py\nrename to new.py\n--- a/old.py\n+++ b/new.py\n{HUNK}",
            "new.py",
            "renamed",
            (1, 1),
            ("old.py",),
            id="rename-with-edit",
        ),
        pytest.param(
            "diff --git a/old.py b/new.py\nsimilarity index 100%\n"
            "copy from old.py\ncopy to new.py\n",
            "new.py",
            "added",
            (0, 0),
            ("old.py",),
            id="copy",
        ),
        pytest.param(
            "Binary files a/x.bin and b/x.bin differ\n",
            "x.bin",
            "modified",
            (0, 0),
            (),
            id="plain-binary-modified",
        ),
        pytest.param(
            "Binary files /dev/null and b/x.bin differ\n",
            "x.bin",
            "added",
            (0, 0),
            (),
            id="plain-binary-added",
        ),
        pytest.param(
            "Binary files a/x.bin and /dev/null differ\n",
            "x.bin",
            "deleted",
            (0, 0),
            (),
            id="plain-binary-deleted",
        ),
        pytest.param(
            _edit("x b/y"), "x b/y", "modified", (1, 1), (), id="path-contains-b-prefix"
        ),
    ],
)
def test_file_status_paths_and_counts(patch, path, status, counts, related):
    (changed,) = parse_unified_diff(patch).files
    assert (changed.path, changed.status) == (path, status)
    assert (changed.additions, changed.deletions) == counts
    assert changed.related_paths == related
    assert changed.paths == (path, *related)


# --- mixed git and plain records ---------------------------------------------

STANDALONE = "Binary files a/uv.lock and b/uv.lock differ\n"


@pytest.mark.parametrize(
    "parts",
    [
        pytest.param([("x", _edit("x")), ("uv.lock", STANDALONE)], id="after-hunk"),
        pytest.param([("uv.lock", STANDALONE), ("x", _edit("x"))], id="before-git-section"),
        pytest.param(
            [("x", _edit("x")), ("uv.lock", STANDALONE), ("y", _edit("y"))], id="between-sections"
        ),
        pytest.param(
            [
                ("x", "diff --git a/x b/x\nold mode 100644\nnew mode 100755\n"),
                ("uv.lock", STANDALONE),
            ],
            id="after-mode-only-section",
        ),
        pytest.param(
            [
                ("x", "diff --git a/x b/x\nBinary files a/x and b/x differ\n"),
                ("uv.lock", STANDALONE),
                ("y", f"--- a/y\n+++ b/y\n{HUNK}"),
            ],
            id="after-git-binary-and-before-plain-file",
        ),
        pytest.param(
            [
                ("x", "diff --git a/x b/x\nBinary files a/x and b/x differ\n"),
                ("uv.lock", f"--- a/uv.lock\n+++ b/uv.lock\n{HUNK}"),
            ],
            id="plain-file-after-git-binary",
        ),
        pytest.param(
            [
                ("x", "diff --cc x\nindex 1111111,2222222..3333333\nBinary files differ\n"),
                ("uv.lock", STANDALONE),
                ("y", f"--- a/y\n+++ b/y\n{HUNK}"),
            ],
            id="after-combined-binary",
        ),
    ],
)
def test_mixed_diff_keeps_every_record_in_its_own_chunk(parts):
    bundle = parse_unified_diff("".join(text for _path, text in parts))
    assert [(item.path, item.hunk_text) for item in bundle] == parts
    assert all(item.related_paths == () for item in bundle)
    assert bundle.floor_risk_tier == "gate_or_policy"


@pytest.mark.parametrize(
    ("section", "path", "status"),
    [
        pytest.param(
            "diff --git a/x.bin b/x.bin\nindex 1111111..2222222 100644\n"
            "Binary files a/x.bin and b/x.bin differ\n",
            "x.bin",
            "modified",
            id="modified",
        ),
        pytest.param(
            "diff --git a/x.bin b/x.bin\nnew file mode 100644\n"
            "Binary files /dev/null and b/x.bin differ\n",
            "x.bin",
            "added",
            id="added",
        ),
        pytest.param(
            "diff --git a/x and y.bin b/x and y.bin\ndeleted file mode 100644\n"
            "Binary files a/x and y.bin and /dev/null differ\n",
            "x and y.bin",
            "deleted",
            id="deleted-name-contains-and",
        ),
        pytest.param(
            "diff --git a/x and y.bin b/x and y.bin\nindex 1111111..2222222 100644\n"
            "Binary files a/x and y.bin and b/x and y.bin differ\n",
            "x and y.bin",
            "modified",
            id="modified-name-contains-and",
        ),
        pytest.param(
            "diff --git a/p b/q b/z\nsimilarity index 90%\nrename from p b/q\nrename to z\n"
            "Binary files a/p b/q and b/z differ\n",
            "z",
            "renamed",
            id="rename-source-contains-b-prefix",
        ),
        pytest.param(
            'diff --git "a/caf\\303\\251.bin" "b/caf\\303\\251.bin"\n'
            'index 1111111..2222222 100644\n'
            'Binary files "a/caf\\303\\251.bin" and "b/caf\\303\\251.bin" differ\n',
            "café.bin",
            "modified",
            id="quoted",
        ),
    ],
)
def test_git_binary_line_is_not_duplicated_in_a_mixed_diff(section, path, status):
    first, second = parse_unified_diff(section + STANDALONE).files
    assert (first.path, first.status, first.hunk_text) == (path, status, section)
    assert (second.path, second.status, second.hunk_text) == ("uv.lock", "modified", STANDALONE)


# --- risk floor --------------------------------------------------------------


@pytest.mark.parametrize("verb", ["rename", "copy"])
@pytest.mark.parametrize(
    ("source", "floor"),
    [(".github/workflows/ci.yml", "gate_or_policy"), ("src/auth.py", "security_sensitive")],
)
def test_moving_a_sensitive_file_away_keeps_its_floor(verb, source, floor):
    patch = (
        f"diff --git a/{source} b/docs/old.txt\nsimilarity index 100%\n"
        f"{verb} from {source}\n{verb} to docs/old.txt\n"
    )
    bundle = parse_unified_diff(patch)
    assert bundle.files[0].path == "docs/old.txt"
    assert bundle.floor_risk_tier == floor


def test_conflicting_headers_cannot_hide_the_sensitive_path():
    patch = f"diff --git a/uv.lock b/uv.lock\n--- a/README.md\n+++ b/README.md\n{HUNK}"
    bundle = parse_unified_diff(patch)
    assert bundle.files[0].paths == ("README.md", "uv.lock")
    assert bundle.floor_risk_tier == "gate_or_policy"


@pytest.mark.parametrize(
    "path",
    ["../../.github/workflows/ci.yml", "./x/../.GITHUB/ci.yml", ".github\\workflows\\ci.yml"],
)
def test_traversal_spelling_is_classified_but_never_readable(tmp_path, path):
    bundle = parse_unified_diff(_edit(path))
    assert bundle.files[0].path == path
    assert bundle.floor_risk_tier == "gate_or_policy"
    with pytest.raises(ToolPathError):
        RepoToolJail(tmp_path, bundle).read_file_slice(path)


# --- hunk accounting ---------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "message"),
    [
        pytest.param("@@ -1,2 +1,2 @@\n-a\n+b\n", "shorter", id="ends-early"),
        pytest.param("@@ -1 +1 @@\nplain\n", "shorter", id="unmarked-line"),
        pytest.param("@@ -1 +1 @@\n-a\n-b\n+c\n", "does not match", id="too-many-removed"),
        pytest.param("@@ -1 +1 @@\n-a\n\n", "does not match", id="blank-context-overruns"),
        pytest.param("@@ garbage @@\n-a\n", "malformed hunk", id="garbage"),
        pytest.param("@@ -1 +1\n-a\n", "malformed hunk", id="unterminated"),
        pytest.param("@@ -1,99999999999 +1 @@\n-a\n", "malformed hunk", id="eleven-digits"),
        pytest.param(f"@@ -{'9' * 1_000_000} +1 @@\n", "malformed hunk", id="million-digits"),
        pytest.param("@@ -١ +١ @@\n-a\n+b\n", "malformed hunk", id="unicode-digits"),
        pytest.param("@@@ -1 -1 +1 @@@\n", "malformed hunk", id="combined-hunk-in-git-diff"),
    ],
)
def test_hunks_that_disagree_with_their_header_are_rejected(body, message):
    with pytest.raises(DiffParseError, match=message):
        parse_unified_diff(_edit("x", body))


def test_inflated_hunk_count_cannot_swallow_the_next_file():
    lying = _edit("README.md", "@@ -1,9 +1,9 @@\n-a\n+b\n")
    with pytest.raises(DiffParseError, match="shorter"):
        parse_unified_diff(lying + _edit("uv.lock"))


def test_format_patch_preamble_and_signature_are_not_counted_as_edits():
    mail = "From 0123456 Mon Sep 17 00:00:00 2001\nSubject: [PATCH] x\n---\n x | 2 +-\n\n"
    (changed,) = parse_unified_diff(mail + _edit("x") + "-- \n2.51.0\n").files
    assert (changed.additions, changed.deletions) == (1, 1)
    assert changed.hunk_text.startswith("diff --git ")


def test_lines_past_the_declared_hunk_stay_visible_to_the_reviewer():
    (changed,) = parse_unified_diff(_edit("x") + "+surplus\n").files
    assert "+surplus\n" in changed.hunk_text


def test_stripped_blank_context_line_is_accepted():
    (changed,) = parse_unified_diff(_edit("x", "@@ -1,2 +1,2 @@\n\n-a\n+b\n")).files
    assert (changed.additions, changed.deletions) == (1, 1)


def test_oversized_line_parses_and_truncates_by_line(tmp_path):
    bundle = parse_unified_diff(_edit("x", f"@@ -1 +1 @@\n-a\n+{'x' * 3_000_000}\n"))
    assert (bundle.files[0].additions, bundle.files[0].deletions) == (1, 1)
    shown = RepoToolJail(tmp_path, bundle).get_diff_hunk("x", max_lines=4)
    assert shown.endswith("... [truncated: 2 lines omitted]\n")
    assert len(shown) < 200


@pytest.mark.parametrize("source", ["file", "git", "gh"])
def test_lone_carriage_return_cannot_forge_a_file_header(monkeypatch, tmp_path, source):
    forged = _edit("src/auth.py").replace("+b", "+b\rdiff --git a/docs/z.md b/docs/z.md")
    if source == "file":
        path = tmp_path / "cr.diff"
        path.write_bytes(forged.encode())
        bundle = load_diff_from_file(path)
    else:
        _patch_run(monkeypatch, stdout=forged.encode())
        if source == "git":
            bundle = load_diff_from_git(tmp_path)
        else:
            bundle = load_diff_from_gh_pr(tmp_path, 1)
    assert [item.path for item in bundle] == ["src/auth.py"]
    assert bundle.files[0].additions == 1
    assert bundle.files[0].hunk_text == forged


# --- headers -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("diff --git x x\n", id="no-prefix"),
        pytest.param("diff --git a/x c/x\n", id="wrong-destination-prefix"),
        pytest.param("diff --git \n", id="no-paths"),
        pytest.param("diff --git a/ b/\n", id="empty-paths"),
        pytest.param('diff --git "a/x"b/x\n', id="no-space-after-quote"),
        pytest.param('diff --git "a/x b/x\n', id="unterminated-quote"),
        pytest.param("--- /dev/null\n+++ /dev/null\n", id="both-sides-dev-null"),
        pytest.param(HUNK, id="hunk-without-header"),
        pytest.param("* Unmerged path src/app.py\n", id="unmerged"),
        pytest.param("Only in b: secret.py\n", id="unpaired-file"),
        pytest.param(f"--- a/x\n+++ b/x\n{HUNK}Only in b: y\n", id="unpaired-after-file"),
        pytest.param("Binary files a/x and y and b/x differ\n", id="ambiguous-binary"),
        pytest.param(
            _edit("z") + "Binary files a/x and y and b/x differ\n", id="ambiguous-binary-in-mixed"
        ),
    ],
)
def test_malformed_or_incomplete_diffs_fail_closed(text):
    with pytest.raises(DiffParseError):
        parse_unified_diff(text)


@pytest.mark.parametrize("header", ["diff --cc", "diff --combined"])
def test_combined_diff_counts_every_parent_column(header):
    patch = (
        f"{header} src/auth.py\nindex 1111111,2222222..3333333\n"
        "--- a/src/auth.py\n+++ b/src/auth.py\n"
        "@@@ -1,2 -1,2 +1,2 @@@\n  same\n- ours\n -theirs\n++merged\n"
    )
    bundle = parse_unified_diff(patch + _edit("uv.lock"))
    assert [item.path for item in bundle] == ["src/auth.py", "uv.lock"]
    assert (bundle.files[0].additions, bundle.files[0].deletions) == (1, 2)
    assert bundle.floor_risk_tier == "gate_or_policy"


def test_combined_diff_with_a_two_way_hunk_is_rejected():
    with pytest.raises(DiffParseError, match="combined"):
        parse_unified_diff(f"diff --cc x\n--- a/x\n+++ b/x\n{HUNK}")


# --- git and gh --------------------------------------------------------------


def test_git_diff_format_and_environment_are_pinned(monkeypatch, tmp_path):
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "repo-controlled-program")
    monkeypatch.setenv("GIT_PAGER", "less")
    run = _patch_run(monkeypatch, stdout=_edit("x").encode())
    assert load_diff_from_git(tmp_path, commit_range="a..b").files[0].path == "x"
    cmd = run.call_args.args[0]
    for flag in (
        "core.quotepath=false",
        "diff.external=",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--submodule=short",
    ):
        assert flag in cmd
    assert cmd[-2:] == ["a..b", "--"]
    kwargs = run.call_args.kwargs
    assert kwargs["shell"] is False
    assert "GIT_EXTERNAL_DIFF" not in kwargs["env"]
    assert kwargs["env"]["GIT_PAGER"] == ""


@pytest.mark.parametrize("name", ["base", "commit_range"])
@pytest.mark.parametrize("value", ["", "-p", "--output=x", "a\nb", "a\rb", "a\x00b", 7])
def test_unsafe_revisions_never_reach_git(monkeypatch, tmp_path, name, value):
    run = _patch_run(monkeypatch)
    with pytest.raises(ValueError, match=name):
        load_diff_from_git(tmp_path, **{name: value})
    run.assert_not_called()


@pytest.mark.parametrize("number", [0, -1, True, "1", 1.0, None])
def test_invalid_pr_numbers_never_reach_gh(monkeypatch, tmp_path, number):
    run = _patch_run(monkeypatch)
    with pytest.raises(ValueError, match="positive integer"):
        load_diff_from_gh_pr(tmp_path, number)
    run.assert_not_called()


def test_missing_repo_root_never_reaches_a_subprocess(monkeypatch, tmp_path):
    run = _patch_run(monkeypatch)
    for load in (load_diff_from_git, lambda root: load_diff_from_gh_pr(root, 1)):
        with pytest.raises(DiffLoadError, match="not a directory"):
            load(tmp_path / "missing")
    run.assert_not_called()


@pytest.mark.parametrize(
    ("stdout", "stderr", "detail"),
    [
        (b"", b"fatal: bad revision \xff", "fatal: bad revision �"),
        (b"reason on stdout", b"", "reason on stdout"),
    ],
)
def test_command_failure_reports_exit_code_and_detail(monkeypatch, tmp_path, stdout, stderr, detail):
    _patch_run(monkeypatch, stdout=stdout, stderr=stderr, code=128)
    with pytest.raises(DiffLoadError) as caught:
        load_diff_from_git(tmp_path)
    assert str(caught.value) == f"git exited 128: {detail}"


def test_command_failure_discards_a_parseable_diff(monkeypatch, tmp_path):
    _patch_run(monkeypatch, stdout=_edit("x").encode(), stderr=b"partial", code=1)
    with pytest.raises(DiffLoadError, match="gh exited 1"):
        load_diff_from_gh_pr(tmp_path, 1)


def test_missing_executable_is_a_load_error(monkeypatch, tmp_path):
    _patch_run(monkeypatch, exc=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(DiffLoadError, match="cannot run gh"):
        load_diff_from_gh_pr(tmp_path, 1)
