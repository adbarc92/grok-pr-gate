"""Offline regressions and deterministic properties for the gate and worker."""

import json
import os
import subprocess
from difflib import unified_diff
from itertools import product
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from grok_pr_gate import backend_api, backend_cli, cli, worker
from grok_pr_gate.backend_api import BackendError, build_review_prompt, review_with_api
from grok_pr_gate.intake import ChangedFile, DiffParseError, load_diff_from_file, parse_unified_diff
from grok_pr_gate.schema import ReviewVerdict, enforce_verdict_invariants
from grok_pr_gate.tools import RepoToolJail

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.fixture
def clean():
    return json.loads((EXAMPLES / "clean-refactor.json").read_text(encoding="utf-8"))


@pytest.fixture
def blocker():
    example = json.loads((EXAMPLES / "planted-fail-open.json").read_text(encoding="utf-8"))
    return example["blocking_findings"][0]


@pytest.mark.parametrize("text", ["", " \t", "\n\r\n\r"])
def test_empty_diff_has_no_phantom_files(text, tmp_path):
    bundle = parse_unified_diff(text)
    assert bundle.files == ()
    assert bundle.floor_risk_tier == "standard"
    assert RepoToolJail(tmp_path, bundle).list_changed_files() == []


@pytest.mark.parametrize("text", ["plain text", "diff --git a/only", 'diff --git "a/unfinished'])
def test_invalid_diff_is_distinct_from_empty(text):
    with pytest.raises(DiffParseError):
        parse_unified_diff(text)


@pytest.mark.parametrize("eol", ["\n", "\r\n", "\r"])
def test_generated_edits_preserve_counts_and_hunk_boundaries(eol):
    # Generate two separated edits with independently known sizes. Some payloads
    # resemble file headers once prefixed with their +/- diff marker.
    path = "src/λ notes.txt"
    middle = [f"same {i}\n" for i in range(10)]
    for removed, added, context in product(range(4), range(4), (0, 1, 3)):
        old = [f"-- old {i}\n" for i in range(removed)] + middle + ["old end\n"]
        new = [f"++ new {i}\n" for i in range(added)] + middle + ["new end 🌍\n"]
        body = "".join(unified_diff(old, new, f"a/{path}", f"b/{path}", n=context))
        patch = f"diff --git a/{path} b/{path}\n{body}"
        bundle = parse_unified_diff(patch.rstrip("\n").replace("\n", eol))
        assert bundle.files == (ChangedFile(path, "modified", added + 1, removed + 1, patch),)


def test_binary_rename_and_unterminated_lines_stay_in_their_own_chunks(tmp_path):
    binary = "diff --git a/a.bin b/a.bin\nBinary files a/a.bin and b/a.bin differ\n"
    rename = (
        "diff --git a/old name b/new name\nsimilarity index 100%\n"
        "rename from old name\nrename to new name\n"
    )
    marker = "\\ No newline at end of file\n"
    edit = (
        "diff --git a/auth.py b/auth.py\n--- a/auth.py\n+++ b/auth.py\n"
        f"@@ -1 +1 @@\n-old\n{marker}+新\n{marker}"
    )
    path = tmp_path / "change.diff"
    path.write_bytes((binary + rename + edit).replace("\n", "\r\n").encode("utf-8-sig"))
    bundle = load_diff_from_file(path)
    assert bundle.files == (
        ChangedFile("a.bin", "modified", 0, 0, binary),
        ChangedFile("new name", "renamed", 0, 0, rename),
        ChangedFile("auth.py", "modified", 1, 1, edit),
    )
    assert bundle.floor_risk_tier == "security_sensitive"
    jail = RepoToolJail(tmp_path, bundle)
    assert jail.get_diff_hunk("auth.py") == edit


def test_plain_diff_addition_uses_dev_null_as_old_path():
    """# BUG_FOUND: /dev/null is ignored and a new file is classified as modified."""
    patch = "--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+new\n"
    assert parse_unified_diff(patch).files == (ChangedFile("new.txt", "added", 1, 0, patch),)


def test_plain_diff_partitions_files_without_splitting_header_like_content():
    """# BUG_FOUND: a later lockfile disappears from the file list and risk floor."""
    first = "--- a/a\n+++ b/a\n@@ -1 +1 @@\n--- old\n+++ new\n"
    second = "--- a/uv.lock\n+++ b/uv.lock\n@@ -1 +1 @@\n-1\n+2\n"
    bundle = parse_unified_diff(first + second)
    assert bundle.files == (
        ChangedFile("a", "modified", 1, 1, first),
        ChangedFile("uv.lock", "modified", 1, 1, second),
    )
    assert bundle.floor_risk_tier == "gate_or_policy"


def test_rename_metadata_decodes_git_quotes():
    """# BUG_FOUND: raw rename metadata overrides the decoded destination."""
    patch = (
        'diff --git "a/old \\"one\\"" "b/new \\"two\\""\n'
        'similarity index 100%\nrename from "old \\"one\\""\nrename to "new \\"two\\""\n'
    )
    assert parse_unified_diff(patch).files[0].path == 'new "two"'


def test_git_header_can_quote_only_the_destination():
    """# BUG_FOUND: the unquoted source branch only searches for a bare b/."""
    patch = (
        'diff --git a/old name "b/new \\"two\\""\n'
        '--- a/old name\t\n+++ "b/new \\"two\\""\t\n@@ -1 +1 @@\n-a\n+b\n'
    )
    assert parse_unified_diff(patch).files[0].path == 'new "two"'


def test_git_octal_path_escapes_represent_utf8_bytes():
    """# BUG_FOUND: escaped UTF-8 and literal UTF-8 produce different paths."""
    escaped = r"caf\303\251"
    patch = (
        f'diff --git "a/{escaped}" "b/{escaped}"\n'
        f'--- "a/{escaped}"\n+++ "b/{escaped}"\n@@ -1 +1 @@\n-a\n+b\n'
    )
    assert parse_unified_diff(patch).files[0].path == "café"


def test_unicode_line_separator_inside_source_does_not_add_a_diff_line():
    """# BUG_FOUND: splitlines counts a plus sign after U+2028 as another edit."""
    patch = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\u2028+c\n"
    assert parse_unified_diff(patch).files[0].additions == 1


def test_huge_hunk_returns_exact_prefix_and_omitted_count(tmp_path):
    size = 20_000
    lines = ["diff --git a/x b/x", "--- a/x", "+++ b/x", f"@@ -0,0 +1,{size} @@"]
    lines.extend(f"+λ {i}" for i in range(size))
    text = "\n".join(lines) + "\n"
    bundle = parse_unified_diff(text)
    jail = RepoToolJail(tmp_path, bundle)
    assert bundle.files[0].additions == size
    assert jail.get_diff_hunk("x") == jail.get_diff_hunk("x", 250)
    for limit in (1, 249, 250, 251, len(lines) - 1, len(lines), len(lines) + 1):
        expected = "\n".join(lines[:limit]) + "\n"
        if limit < len(lines):
            expected += f"... [truncated: {len(lines) - limit} lines omitted]\n"
        assert jail.get_diff_hunk("x", limit) == expected
    assert jail.get_diff_hunk("x", len(lines)) == text


@pytest.mark.parametrize("length", [11_999, 12_000, 12_001])
def test_prompt_inline_boundary_counts_joined_unicode_hunks(length):
    first = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-x\n+one\n"
    second = "diff --git a/y b/y\n--- a/y\n+++ b/y\n@@ -1 +1 @@\n-y\n+"
    text = (first + second).ljust(length, "λ")
    bundle = parse_unified_diff(text + "\n")
    api = build_review_prompt(bundle, None, channel="api")
    assert ("\nDiff:\n" + text + "\n" in api) == (length <= 12_000)
    assert ("get_diff_hunk(path)" in api) == (length > 12_000)
    if length > 12_000:
        assert "diff --git" not in api
    assert "\nDiff:\n" + text + "\n" in build_review_prompt(bundle, None, channel="cli")


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_search_positions_and_capped_slices_agree_across_pages(tmp_path, eol):
    rows = [f"行 {i}" if i % 3 else "" for i in range(1, 404)]
    (tmp_path / "rows.txt").write_bytes(eol.join(rows).encode())
    jail = RepoToolJail(tmp_path, parse_unified_diff(""))
    pages = [jail.read_file_slice("rows.txt", start, 999) for start in (1, 201, 401)]
    assert "\n".join(pages).splitlines() == [f"{i}|{row}" for i, row in enumerate(rows, 1)]
    assert jail.read_file_slice("rows.txt", 404, 405) == ""
    matches = jail.search_repo("行", max_matches=101)
    expected = [
        {"path": "rows.txt", "line": i, "text": row} for i, row in enumerate(rows, 1) if row
    ]
    assert matches == expected[:100]


def test_verdict_objects_require_every_key_and_forbid_extras(clean, blocker):
    clean["blocking_findings"] = [blocker]
    clean["non_blocking_notes"] = [{"file": "a", "line": None, "note": "optional"}]
    ReviewVerdict.model_validate(clean)
    for path in (
        (),
        ("blocking_findings", 0),
        ("non_blocking_notes", 0),
        ("usage_and_cost",),
        ("tool_trace_summary",),
    ):
        obj = clean
        for part in path:
            obj = obj[part]
        for key in list(obj):
            value = obj.pop(key)
            with pytest.raises(ValidationError) as missing:
                ReviewVerdict.model_validate_json(json.dumps(clean))
            assert missing.value.errors()[0]["loc"] == (*path, key)
            obj[key] = value
        obj["extra"] = True
        with pytest.raises(ValidationError) as extra:
            ReviewVerdict.model_validate_json(json.dumps(clean))
        assert extra.value.errors()[0]["loc"] == (*path, "extra")
        del obj["extra"]


@pytest.mark.parametrize(
    ("field", "wrong_type"),
    [("input_tokens", True), ("output_tokens", False), ("crossed_200k_tier", 1)],
)
def test_verdict_rejects_interchanged_integer_and_boolean(clean, field, wrong_type):
    """# BUG_FOUND: the verdict model accepts primitives excluded by its JSON schema."""
    clean["usage_and_cost"][field] = wrong_type
    with pytest.raises(ValidationError, match=field):
        ReviewVerdict.model_validate_json(json.dumps(clean))


@pytest.mark.parametrize("severity", ["HIGH", "Critical", " high ", "medium", None, 1])
def test_severity_requires_canonical_spelling(clean, blocker, severity):
    clean["blocking_findings"] = [dict(blocker, severity=severity)]
    with pytest.raises(ValidationError, match="severity"):
        ReviewVerdict.model_validate(clean)


@pytest.mark.parametrize("label", ["PASS", "NEEDS_HUMAN", "FAIL"])
@pytest.mark.parametrize("severity", [None, "high", "critical"])
def test_verdict_precedence_is_idempotent_for_all_tier_pairs(clean, blocker, label, severity):
    tiers = ["standard", "security_sensitive", "gate_or_policy"]
    clean["verdict"] = label
    clean["blocking_findings"] = [dict(blocker, severity=severity)] if severity else []
    expected_label = "FAIL" if severity and label == "PASS" else label
    expected_exit = 0 if label == "PASS" and severity is None else 1
    for reported, floor in product(tiers, repeat=2):
        original = ReviewVerdict.model_validate(dict(clean, risk_tier=reported))
        result, code = enforce_verdict_invariants(original, floor)
        assert (result.verdict, code) == (expected_label, expected_exit)
        assert result.risk_tier == max(reported, floor, key=tiers.index)
        assert result.model_dump()["blocking_findings"] == clean["blocking_findings"]
        repeated, repeated_code = enforce_verdict_invariants(result.model_copy(deep=True), floor)
        assert (repeated, repeated_code) == (result, code)


@pytest.fixture
def gate(monkeypatch):
    monkeypatch.setattr(cli, "load_dotenv", Mock())
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    monkeypatch.setenv("GROK_MODEL", "grok-4.7")

    def run(*args):
        with pytest.raises(SystemExit) as stopped:
            cli.main(list(args))
        return stopped.value.code

    return run


@pytest.mark.parametrize(
    "flags",
    [
        ["--max-turns", "0"],
        ["--timeout", "-1"],
        ["--max-input-tokens", "-1"],
        ["--pr", "1", "--staged"],
        ["--commit-range", "a..b", "--base", "a"],
    ],
)
def test_bad_review_flags_stop_before_intake(monkeypatch, gate, flags):
    dispatch = Mock(side_effect=AssertionError("unexpected dispatch"))
    monkeypatch.setattr(cli, "_dispatch", dispatch)
    assert gate("review", *flags) == 2
    dispatch.assert_not_called()


@pytest.mark.parametrize(
    ("backend", "key", "expected"),
    [("auto", "  ", "cli"), ("auto", "dummy", "api"), ("cli", "dummy", "cli"), ("api", "", "api")],
)
def test_review_routing_and_repeated_json_output(
    monkeypatch, gate, tmp_path, capsys, clean, blocker, backend, key, expected
):
    monkeypatch.setenv("XAI_API_KEY", key)
    monkeypatch.setenv("GROK_MODEL", "from-env")
    monkeypatch.setenv("XAI_BASE_URL", "https://offline.invalid")
    clean.update(summary="Δ", blocking_findings=[blocker])
    # Deliberately inconsistent backend PASS checks the CLI's independent enforcement.
    backends = {"api": Mock(), "cli": Mock()}
    for name, stub in backends.items():
        stub.side_effect = lambda *args, **kwargs: (ReviewVerdict.model_validate(clean), 0)
        monkeypatch.setattr(cli, f"review_with_{name}", stub)
    patch = tmp_path / "change.diff"
    patch.write_bytes(b"--- a/uv.lock\n+++ b/uv.lock\n@@ -1 +1 @@\n-a\n+b\n")
    report = tmp_path / "result.json"
    outputs = []
    for flags in ([], ["--model", "override"]):
        code = gate(
            "review",
            "--diff",
            str(patch),
            "--backend",
            backend,
            "--format",
            "json",
            "--out",
            str(report),
            "--max-input-tokens",
            "0",
            "--timeout",
            "7",
            *flags,
        )
        captured = capsys.readouterr()
        assert code == 1 and captured.err == ""
        assert captured.out == report.read_text(encoding="utf-8")
        assert json.loads(captured.out) == dict(clean, verdict="FAIL", risk_tier="gate_or_policy")
        outputs.append(captured.out)
    assert outputs[0] == outputs[1]
    calls = backends[expected].call_args_list
    backends["cli" if expected == "api" else "api"].assert_not_called()
    assert [call.kwargs["model"] for call in calls] == ["from-env", "override"]
    for call in calls:
        if expected == "api":
            assert call.kwargs["max_input_tokens"] == 0
            assert call.kwargs["base_url"] == "https://offline.invalid"
        else:
            assert call.kwargs["timeout"] == 7


@pytest.mark.parametrize(
    "response",
    [None, {}, {"output_text": " "}, {"output": []}, {"output_text": '{"verdict":"PASS"'}],
)
def test_api_rejects_missing_empty_and_truncated_results(tmp_path, response):
    client = Mock()
    client.responses.create.return_value = response
    with pytest.raises(BackendError, match="schema"):
        review_with_api(parse_unified_diff(""), repo_root=tmp_path, client=client, api_key="")
    client.responses.create.assert_called_once()


@pytest.mark.parametrize("status", ["failed", "incomplete"])
def test_api_error_status_overrides_parseable_text(tmp_path, clean, status):
    """# BUG_FOUND: an explicit failure or incomplete status can yield PASS."""
    client = Mock()
    client.responses.create.return_value = {"status": status, "output_text": json.dumps(clean)}
    with pytest.raises(BackendError):
        review_with_api(parse_unified_diff(""), repo_root=tmp_path, client=client, api_key="")


def test_api_falls_back_to_content_blocks_and_charges_observed_usage(tmp_path, clean):
    client = Mock()
    body = json.dumps(clean, indent=2)
    blocks = [{"text": line} for line in body.splitlines()]
    client.responses.create.return_value = {
        "output_text": " ",
        "output": [{"type": "message", "content": blocks}],
        "usage": {
            "prompt_tokens": 17,
            "completion_tokens": 5,
            "input_tokens_details": {"cached_tokens": 3},
        },
    }
    result, code = review_with_api(
        parse_unified_diff(""), repo_root=tmp_path, client=client, api_key="", max_input_tokens=17
    )
    assert (result.verdict, code) == ("PASS", 0)
    usage = result.usage_and_cost
    assert (usage.input_tokens, usage.cached_input_tokens, usage.output_tokens) == (17, 3, 5)
    assert result.tool_trace_summary.tool_calls_count == 0


@pytest.mark.parametrize(
    ("error_type", "message"),
    [(RuntimeError, "429 rate limit"), (TimeoutError, "request timed out")],
)
def test_api_transport_failure_is_a_scrubbed_gate_error(
    monkeypatch, tmp_path, capsys, gate, error_type, message
):
    patch = tmp_path / "empty.diff"
    patch.write_bytes(b"")
    monkeypatch.setenv("XAI_API_KEY", "dummy-value")
    client = Mock()
    client.responses.create.side_effect = error_type(message + " dummy-value")
    monkeypatch.setattr(backend_api, "OpenAI", Mock(return_value=client))
    assert gate("review", "--diff", str(patch), "--backend", "api", "--format", "json") == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == message + " [redacted]"
    client.responses.create.assert_called_once()


@pytest.mark.parametrize(
    "stdout",
    ["", "null", "[]", "{}", '{"result":null}', '{"result":" "}', '{"structured_output":{'],
)
def test_cli_rejects_incomplete_envelopes(monkeypatch, tmp_path, stdout):
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout, ""))
    monkeypatch.setattr(backend_cli.subprocess, "run", run)
    with pytest.raises(BackendError, match="invalid JSON|schema"):
        backend_cli.review_with_cli(
            parse_unified_diff(""), repo_root=tmp_path, grok_bin="fake-grok"
        )
    cmd = run.call_args.args[0]
    assert not Path(cmd[cmd.index("--prompt-file") + 1]).exists()


@pytest.mark.parametrize("failure", ["schema", "timeout"])
def test_cli_failure_exits_two_without_emitting_a_verdict(
    monkeypatch, tmp_path, capsys, gate, clean, failure
):
    patch = tmp_path / "empty.diff"
    patch.write_bytes(b"")
    report = tmp_path / "report.json"
    monkeypatch.setattr(backend_cli, "grok_executable", lambda: "fake-grok")
    if failure == "schema":
        # A valid text fallback must never mask an invalid structured verdict.
        stdout = json.dumps({"structured_output": {"verdict": "PASS"}, "result": json.dumps(clean)})
        run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout, ""))
        expected = "schema"
    else:
        run = Mock(side_effect=subprocess.TimeoutExpired("fake-grok", 1))
        expected = "timed out"
    monkeypatch.setattr(backend_cli.subprocess, "run", run)
    code = gate(
        "review",
        "--diff",
        str(patch),
        "--backend",
        "cli",
        "--timeout",
        "1",
        "--format",
        "json",
        "--out",
        str(report),
    )
    captured = capsys.readouterr()
    assert code == 2
    assert expected in captured.err
    assert captured.out == "" and not report.exists()
    assert run.call_args.kwargs["timeout"] == 1


def test_cli_noise_cannot_promote_nested_text_over_an_error(monkeypatch, tmp_path, clean):
    """# BUG_FOUND: a log prefix lets a nested object supersede an explicit provider error."""
    outer = {"is_error": True, "details": {"text": json.dumps(clean)}}
    stdout = "startup message\n" + json.dumps(outer) + "\n"
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout, ""))
    monkeypatch.setattr(backend_cli.subprocess, "run", run)
    with pytest.raises(BackendError):
        backend_cli.review_with_cli(
            parse_unified_diff(""), repo_root=tmp_path, grok_bin="fake-grok"
        )


@pytest.mark.parametrize(
    "schema",
    ['{"x":', "null", "true", "[]", '{"enum":[NaN]}', '{"x":-Infinity}', '{"min":1e309}'],
)
def test_bad_schema_exits_75_before_snapshot_or_launch(monkeypatch, tmp_path, gate, capsys, schema):
    path = tmp_path / "schema.json"
    path.write_bytes(schema.encode("utf-8-sig"))
    snapshot, launch = Mock(), Mock()
    monkeypatch.setattr(worker, "capture_snapshot", snapshot)
    monkeypatch.setattr(worker.subprocess, "run", launch)
    code = gate(
        "work",
        "--cwd",
        str(tmp_path),
        "--mode",
        "research",
        "--grok-bin",
        "fake-grok",
        "--prompt",
        "read",
        "--json-schema",
        str(path),
        "--format",
        "json",
    )
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert (code, report["exit_code"], report["status"]) == (75, 75, "COULD_NOT_RUN")
    assert "invalid --json-schema" in captured.err
    snapshot.assert_not_called()
    launch.assert_not_called()


@pytest.mark.parametrize("mutate", [False, True], ids=["clean", "changed"])
@pytest.mark.parametrize(
    ("outcome", "status", "code"),
    [
        ("ok", "PASS", 0),
        ("timeout", "TIMEOUT", 124),
        ("rate_limit", "COULD_NOT_RUN", 75),
        ("truncated", "COULD_NOT_RUN", 75),
        ("is_error", "COULD_NOT_RUN", 75),
    ],
)
def test_research_grades_every_change_before_provider_outcome(
    monkeypatch, tmp_path, mutate, outcome, status, code
):
    src = tmp_path / "src"
    src.mkdir()
    (src / "old").write_bytes(b"before")
    (src / "edit").write_bytes(b"1")

    def fake_run(cmd, **kwargs):
        if kwargs["shell"]:
            pytest.fail("checks must be skipped after tampering or provider failure")
        if mutate:
            (src / "old").unlink()
            (src / "edit").write_bytes(b"2")
            (tmp_path / "new").write_bytes(b"")
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=b"partial")
        if outcome == "rate_limit":
            return subprocess.CompletedProcess(cmd, 1, "", "429 rate limit")
        stdout = json.dumps({"result": "No changes", "is_error": outcome == "is_error"})
        if outcome == "truncated":
            stdout = stdout[:-1]
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    monkeypatch.setattr(worker.subprocess, "run", fake_run)
    report = worker.run_worker(
        cwd=tmp_path,
        prompt="read only",
        mode="research",
        grok_bin="fake-grok",
        allow=["src"],
        checks=["unused"] if mutate or code else [],
    )
    expected = ["new", "src/edit", "src/old"] if mutate else []
    assert report.changed_files == report.tampered_paths == expected
    assert report.scope_violations == report.check_results == []
    assert (report.status, report.exit_code) == (("TAMPERED", 2) if mutate else (status, code))
    if outcome == "timeout":
        assert report.worker_output == "partial"
    if outcome == "rate_limit":
        assert "429 rate limit" in report.error


def test_empty_worker_object_is_an_invalid_envelope(monkeypatch, tmp_path):
    """# BUG_FOUND: a JSON object containing no envelope fields yields PASS."""
    launch = Mock(return_value=subprocess.CompletedProcess([], 0, "{}", ""))
    monkeypatch.setattr(worker.subprocess, "run", launch)
    report = worker.run_worker(cwd=tmp_path, prompt="read", mode="research", grok_bin="fake-grok")
    assert (report.status, report.exit_code) == ("COULD_NOT_RUN", 75)


def test_research_cli_repeatable_scrubbed_report_and_schema_argv(
    monkeypatch, tmp_path, gate, capsys
):
    repo = tmp_path / "repo"
    repo.mkdir()
    path = tmp_path / "schema.json"
    schema = {"type": "object", "properties": {"λ": {"type": "boolean"}}}
    path.write_bytes(json.dumps(schema, ensure_ascii=False, indent=4).encode("utf-8-sig"))
    report = tmp_path / "report.json"
    monkeypatch.setenv("CUSTOM_TOKEN", "dummy-value")
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "https")
    monkeypatch.setattr(worker, "_elapsed_ms", lambda start: 12)
    body = "λ" * 20_001 + " dummy-value"
    stdout = json.dumps({"result": body, "structured_output": {"λ": False}})
    launch = Mock(return_value=subprocess.CompletedProcess([], 0, stdout, ""))
    monkeypatch.setattr(worker.subprocess, "run", launch)
    outputs = []
    for _ in range(2):
        code = gate(
            "work",
            "--cwd",
            str(repo),
            "--mode",
            "research",
            "--prompt",
            "read only",
            "--grok-bin",
            "fake-grok",
            "--json-schema",
            str(path),
            "--report",
            str(report),
            "--format",
            "json",
            "--effort",
            "high",
        )
        captured = capsys.readouterr()
        assert code == 0 and captured.err == ""
        assert report.read_text(encoding="utf-8") == captured.out
        outputs.append(captured.out)
    assert outputs[0] == outputs[1]
    payload = json.loads(outputs[0])
    assert (payload["status"], payload["duration_ms"]) == ("PASS", 12)
    assert payload["worker_output"] == body[-20_000:].replace("dummy-value", "[redacted]")
    assert "dummy-value" not in outputs[0]
    assert launch.call_count == 2
    for call in launch.call_args_list:
        cmd = call.args[0]
        assert cmd[0] == "fake-grok" and call.kwargs["shell"] is False
        assert cmd[cmd.index("--permission-mode") + 1] == "plan"
        assert cmd[cmd.index("--effort") + 1] == "high"
        assert "--disable-web-search" not in cmd
        compact = cmd[cmd.index("--json-schema") + 1]
        assert json.loads(compact) == schema
        assert worker.normalize_json_schema(compact) == compact
        assert not Path(cmd[cmd.index("--prompt-file") + 1]).exists()
        env = call.kwargs["env"]
        assert "CUSTOM_TOKEN" not in env
        assert env["GIT_ALLOW_PROTOCOL"] == "file"
        assert env["GH_CONFIG_DIR"] == os.devnull
    assert os.environ["CUSTOM_TOKEN"] == "dummy-value"
    assert os.environ["GIT_ALLOW_PROTOCOL"] == "https"
