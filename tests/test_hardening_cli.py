"""Fail-closed exits for ``grok-pr-gate review``, ``grok-pr-gate work``, and ``grok-worker``."""

import io
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from rich.console import Console

from grok_pr_gate import cli, intake, worker, worker_cli
from grok_pr_gate.backend_api import DEFAULT_BASE_URL, BackendError
from grok_pr_gate.schema import ReviewVerdict
from grok_pr_gate.worker import CheckResult, WorkerReport

PATCH = b"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"


def _verdict(**overrides):
    payload = {
        "verdict": "PASS",
        "risk_tier": "standard",
        "summary": "Summary.",
        "blocking_findings": [],
        "non_blocking_notes": [],
        "verified_checks": [],
        "tool_trace_summary": {"tool_calls_count": 0, "files_inspected": []},
        "usage_and_cost": {
            "model": "grok-4.7",
            "billing_mode": "api_payg",
            "input_tokens": 1,
            "cached_input_tokens": 0,
            "output_tokens": 1,
            "crossed_200k_tier": False,
            "estimated_cost_usd": None,
            "pricing_source_url": "https://example.invalid/pricing",
        },
    }
    return ReviewVerdict.model_validate(payload | overrides)


def _exit_code(main, args):
    with pytest.raises(SystemExit) as stopped:
        main([str(arg) for arg in args])
    return stopped.value.code


def _legacy_stdout(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    monkeypatch.setattr(sys, "stdout", stream)
    return stream


@pytest.fixture
def gate(monkeypatch, tmp_path):
    """The review CLI with both backends mocked and a one-file diff on disk."""
    monkeypatch.setattr(cli, "load_dotenv", Mock())
    for name in ("XAI_API_KEY", "XAI_BASE_URL", "GROK_MODEL"):
        monkeypatch.delenv(name, raising=False)
    backends = {name: Mock(return_value=(_verdict(), 0)) for name in ("api", "cli")}
    for name, stub in backends.items():
        monkeypatch.setattr(cli, f"review_with_{name}", stub)
    patch = tmp_path / "change.diff"
    patch.write_bytes(PATCH)
    return SimpleNamespace(
        patch=patch,
        run=lambda *args: _exit_code(cli.main, args),
        review=lambda *args: _exit_code(cli.main, ["review", "--diff", patch, *args]),
        **backends,
    )


# --- review: flags and intake ------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["bogus"],
        ["review", "--unknown"],
        ["review", "--backend", "grok"],
        ["review", "--format", "xml"],
        ["review", "--timeout", "1.5"],
        ["review", "--max-turns", "many"],
        ["review", "--max-input-tokens", ""],
        ["review", "--pr", "abc"],
        ["review", "--diff", "x", "--pr", "1"],
        ["demo", "--case", "missing"],
    ],
    ids=" ".join,
)
def test_invalid_arguments_exit_two_without_a_backend(gate, capsys, args):
    assert gate.run(*args) == 2
    assert capsys.readouterr().out == ""
    gate.api.assert_not_called()
    gate.cli.assert_not_called()


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--diff", "TMP/missing.diff"], "cannot read diff file"),
        (["--diff", "TMP"], "cannot read diff file"),
        (["--diff", "TMP/prose.txt"], "not a unified diff"),
        (["--repo-root", "TMP/missing"], "not a directory"),
        (["--repo-root", "TMP", "--pr", "0"], "positive integer"),
        (["--repo-root", "TMP", "--pr", "-1"], "positive integer"),
        (["--repo-root", "TMP", "--base="], "non-empty"),
        (["--repo-root", "TMP", "--base=--output=x"], "look like an option"),
        (["--repo-root", "TMP", "--commit-range=-p"], "look like an option"),
    ],
    ids=lambda value: " ".join(value) if isinstance(value, list) else "",
)
def test_unusable_intake_exits_two_without_a_backend(
    monkeypatch, gate, tmp_path, capsys, args, message
):
    (tmp_path / "prose.txt").write_bytes(b"hello\n")
    launch = Mock()
    monkeypatch.setattr(intake.subprocess, "run", launch)
    assert gate.run("review", *[arg.replace("TMP", str(tmp_path)) for arg in args]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err
    launch.assert_not_called()
    gate.cli.assert_not_called()


def test_blank_environment_values_use_the_defaults(monkeypatch, gate):
    monkeypatch.setenv("GROK_MODEL", "  ")
    monkeypatch.setenv("XAI_BASE_URL", "")
    assert gate.review("--backend", "api") == 0
    assert gate.api.call_args.kwargs["model"] == "grok-4.7"
    assert gate.api.call_args.kwargs["base_url"] == DEFAULT_BASE_URL


# --- review: spec file -------------------------------------------------------


@pytest.mark.parametrize(
    "name", [".env", ".env.production", "certs/server.pem", ".git/config", "id_ed25519"]
)
@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_secret_spec_files_are_refused(gate, tmp_path, capsys, name, absolute):
    repo = tmp_path / "repo"
    spec = repo / name
    spec.parent.mkdir(parents=True, exist_ok=True)
    spec.write_bytes(b"canary")
    assert gate.review("--repo-root", repo, "--spec", spec if absolute else name) == 2
    captured = capsys.readouterr()
    assert captured.err == "spec path is a secret file\n"
    assert captured.out == ""
    gate.cli.assert_not_called()


def test_secret_spec_outside_the_repo_is_refused(gate, tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "outside.key").write_bytes(b"canary")
    assert gate.review("--repo-root", repo, "--spec", tmp_path / "outside.key") == 2
    assert "secret file" in capsys.readouterr().err


def test_innocent_link_to_a_secret_spec_is_refused(gate, tmp_path, capsys):
    (tmp_path / ".env").write_bytes(b"canary")
    try:
        (tmp_path / "spec.md").symlink_to(tmp_path / ".env")
    except OSError as exc:
        pytest.skip(f"symlink not permitted: {exc}")
    assert gate.review("--repo-root", tmp_path, "--spec", "spec.md") == 2
    assert "secret file" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        ("missing.md", None, "spec file not found"),
        (".", None, "spec file not found"),
        ("nul.md", b"a\x00b", "spec file is binary"),
        ("latin1.md", b"caf\xe9", "decode"),
    ],
    ids=["missing", "directory", "nul", "non-utf8"],
)
def test_unreadable_spec_exits_two_instead_of_being_dropped(
    gate, tmp_path, capsys, name, data, message
):
    if data is not None:
        (tmp_path / name).write_bytes(data)
    assert gate.review("--repo-root", tmp_path, "--spec", name) == 2
    assert message in capsys.readouterr().err
    gate.cli.assert_not_called()


@pytest.mark.parametrize(("length", "truncated"), [(100_000, False), (100_001, True)])
def test_spec_truncation_boundary_counts_characters_and_is_marked(
    gate, tmp_path, length, truncated
):
    text = "\U0001f600" * length
    (tmp_path / "spec.md").write_bytes(text.encode("utf-8-sig"))
    assert gate.review("--repo-root", tmp_path, "--spec", "spec.md") == 0
    sent = gate.cli.call_args.kwargs["spec_text"]
    assert sent == text[:100_000] + ("\n# spec truncated\n" if truncated else "")


# --- review: backend and output failures -------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (BackendError("grok timed out"), "grok timed out"),
        (KeyError("usage"), "'usage'"),
        (RecursionError("too deep"), "too deep"),
        (ValueError(), "ValueError"),
    ],
    ids=["backend", "key", "recursion", "blank"],
)
def test_any_backend_exception_exits_two_without_output(gate, tmp_path, capsys, error, expected):
    out = tmp_path / "verdict.json"
    gate.cli.side_effect = error
    assert gate.review("--format", "json", "--out", out) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", expected + "\n")
    assert not out.exists()


def test_api_failure_does_not_fall_back_to_the_cli_backend(monkeypatch, gate):
    monkeypatch.setenv("XAI_API_KEY", "opaque-credential-0001")
    gate.api.side_effect = BackendError("model request failed")
    assert gate.review() == 2
    gate.api.assert_called_once()
    gate.cli.assert_not_called()


@pytest.mark.parametrize("secret", ["opaque-credential-0001", "xai-ABCDEF_123-456"])
def test_error_text_is_redacted_before_truncation(monkeypatch, gate, capsys, secret):
    if not secret.startswith("xai-"):
        monkeypatch.setenv("XAI_API_KEY", secret)
    error = RuntimeError("x" * 490 + secret + "\x00" + "y" * 100)
    gate.api.side_effect = gate.cli.side_effect = error
    assert gate.review() == 2
    assert capsys.readouterr().err == "x" * 490 + "[redacted]\n"


@pytest.mark.parametrize("target", ["change.diff/verdict.json", "."], ids=["file-parent", "directory"])
def test_unwritable_out_path_is_an_error_even_for_a_pass(gate, tmp_path, capsys, target):
    assert gate.review("--out", tmp_path / target) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "cannot write output file\n")
    assert gate.patch.read_bytes() == PATCH


@pytest.mark.parametrize("output_format", ["rich", "json", "markdown"])
def test_review_exit_code_survives_a_legacy_stdout(monkeypatch, gate, output_format):
    gate.cli.return_value = (_verdict(verdict="FAIL", summary="Δ 漢"), 1)
    stream = _legacy_stdout(monkeypatch)
    assert gate.review("--format", output_format) == 1
    stream.flush()
    written = stream.buffer.getvalue().decode("cp1252")
    assert "FAIL" in written
    if output_format == "json":
        assert json.loads(written)["summary"] == "Δ 漢"
    else:
        assert "\\u0394 \\u6f22" in written


# --- worker: exit codes and reports ------------------------------------------


STATUSES = [
    ("PASS", 0),
    ("CHECKS_FAILED", 1),
    ("TAMPERED", 2),
    ("SCOPE_VIOLATION", 3),
    ("COULD_NOT_RUN", 75),
    ("TIMEOUT", 124),
]


def _report(**overrides):
    fields = {
        "status": "PASS",
        "exit_code": 0,
        "mode": "restricted",
        "model": "grok-4.7",
        "effort": None,
        "cwd": ".",
        "changed_files": [],
        "tampered_paths": [],
        "scope_violations": [],
        "check_results": [],
        "worker_output": "",
        "usage_and_cost": None,
        "duration_ms": 1,
        "error": None,
        "review_verdict": None,
    }
    return WorkerReport(**(fields | overrides))


@pytest.fixture(params=["grok-worker", "grok-pr-gate"])
def work(request, monkeypatch):
    """Run the worker through either entry point."""
    monkeypatch.setattr(cli, "load_dotenv", Mock())
    monkeypatch.delenv("GROK_MODEL", raising=False)
    if request.param == "grok-worker":
        return lambda *args: _exit_code(worker_cli.main, ["run", *args])
    return lambda *args: _exit_code(cli.main, ["work", *args])


@pytest.mark.parametrize(("status", "code"), STATUSES)
def test_worker_exit_codes_pass_through_both_entry_points(monkeypatch, work, capsys, status, code):
    run = Mock(return_value=_report(status=status, exit_code=code))
    monkeypatch.setattr(worker_cli, "run_worker", run)
    assert work("--prompt", "go", "--format", "json") == code
    assert json.loads(capsys.readouterr().out)["status"] == status


@pytest.mark.parametrize(("status", "code"), STATUSES)
def test_unwritable_worker_report_only_downgrades_a_pass(
    monkeypatch, tmp_path, capsys, work, status, code
):
    blocker = tmp_path / "file"
    blocker.write_bytes(b"")
    run = Mock(return_value=_report(status=status, exit_code=code))
    monkeypatch.setattr(worker_cli, "run_worker", run)
    observed = work("--prompt", "go", "--format", "json", "--report", blocker / "report.json")
    assert observed == (code or 75)
    captured = capsys.readouterr()
    assert captured.err == "grok-worker: cannot write report file\n"
    assert json.loads(captured.out)["status"] == status


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--prompt", "x", "--prompt-file", "y"],
        ["--prompt", "x", "--mode", "yolo"],
        ["--prompt", "x", "--timeout", "0"],
        ["--prompt", "x", "--check-timeout", "-1"],
        ["--prompt", "x", "--max-turns", "x"],
        ["--prompt", "x", "--format", "markdown"],
    ],
    ids=lambda args: " ".join(args) or "no-prompt",
)
def test_invalid_worker_flags_stop_before_the_worker(monkeypatch, work, args):
    run = Mock()
    monkeypatch.setattr(worker_cli, "run_worker", run)
    assert work(*args) == 2
    run.assert_not_called()


def test_worker_without_a_command_could_not_run(capsys):
    assert _exit_code(worker_cli.main, []) == 75
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: grok-worker" in captured.err


@pytest.mark.parametrize(
    "args",
    [
        ["--cwd", "TMP/missing", "--prompt", "go"],
        ["--cwd", "TMP", "--prompt", "  "],
        ["--cwd", "TMP", "--prompt-file", "TMP/missing.md"],
        ["--cwd", "TMP", "--prompt", "go", "--freeze", "../x"],
        ["--cwd", "TMP", "--prompt", "go", "--allow", "/etc"],
        ["--cwd", "TMP", "--prompt", "go", "--check", " "],
    ],
    ids=["cwd", "blank-prompt", "prompt-file", "freeze-escape", "allow-absolute", "blank-check"],
)
def test_invalid_worker_inputs_exit_75_without_launching(monkeypatch, tmp_path, capsys, work, args):
    launch = Mock()
    monkeypatch.setattr(worker.subprocess, "run", launch)
    args = [arg.replace("TMP", str(tmp_path)) for arg in args]
    assert work(*args, "--grok-bin", "fake-grok", "--format", "json") == 75
    report = json.loads(capsys.readouterr().out)
    assert (report["status"], report["exit_code"]) == ("COULD_NOT_RUN", 75)
    assert report["error"]
    launch.assert_not_called()


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("-schema.json", "invalid --json-schema path"),
        (" ", "invalid --json-schema path"),
        ("TMP/missing.json", "cannot read --json-schema file"),
        ("TMP", "cannot read --json-schema file"),
        ("TMP/latin1.json", "cannot read --json-schema file"),
    ],
    ids=["option-like", "blank", "missing", "directory", "non-utf8"],
)
def test_unreadable_worker_schema_is_never_dropped(
    monkeypatch, tmp_path, capsys, work, value, message
):
    (tmp_path / "latin1.json").write_bytes(b'{"title": "caf\xe9"}')
    run = Mock()
    monkeypatch.setattr(worker_cli, "run_worker", run)
    schema = value.replace("TMP", str(tmp_path))
    assert work("--prompt", "go", f"--json-schema={schema}") == 75
    assert capsys.readouterr().err == f"grok-worker: {message}\n"
    run.assert_not_called()


def test_worker_crash_report_is_scrubbed_and_bounded(monkeypatch, tmp_path, capsys, work):
    monkeypatch.setenv("CUSTOM_TOKEN", "opaque-credential-0001")
    message = "opaque-credential-0001 xai-ABCDEF_123-456 " + "x" * 1_000
    monkeypatch.setattr(worker_cli, "run_worker", Mock(side_effect=RuntimeError(message)))
    saved = tmp_path / "report.json"
    assert work("--prompt", "go", "--format", "json", "--report", saved) == 75
    captured = capsys.readouterr()
    assert saved.read_text(encoding="utf-8") == captured.out
    error = json.loads(captured.out)["error"]
    assert error == ("[redacted] [redacted] " + "x" * 1_000)[:500]
    assert captured.err == f"grok-worker: {error}\n"


# --- worker: terminal output -------------------------------------------------


def _render(report):
    buffer = io.StringIO()
    console = Console(file=buffer, width=200, highlight=False, color_system=None)
    worker_cli.render_worker_rich(report, console)
    return buffer.getvalue()


def _check(command, code, timed_out=False):
    return CheckResult(
        command=command,
        exit_code=code,
        stdout_tail="",
        stderr_tail="",
        duration_ms=1,
        timed_out=timed_out,
    )


def test_worker_rich_output_escapes_controls_and_markup_in_every_field():
    hostile = "\x1b[2J\r‮[/red]"
    text = _render(
        _report(
            status="TAMPERED",
            exit_code=2,
            error=hostile,
            worker_output=hostile,
            changed_files=[hostile],
            tampered_paths=[hostile],
            scope_violations=[hostile],
            check_results=[_check(hostile, 1)],
        )
    )
    assert not set("\x1b\r‮") & set(text)
    assert text.count("\\x1b[2J\\r\\u202e[/red]") == 6
    assert "TAMPERED  (exit 2)" in text


def test_worker_rich_output_labels_checks_and_keeps_the_output_tail():
    text = _render(
        _report(
            check_results=[_check("one", 0), _check("two", 3), _check("three", 124, True)],
            worker_output="HEAD" + "Q" * 1_500,
        )
    )
    for label in ("[ok] one", "[exit 3] two", "[TIMEOUT] three"):
        assert label in text
    assert "HEAD" not in text
    assert text.count("Q") == 1_500


@pytest.mark.parametrize("output_format", ["json", "rich"])
def test_worker_exit_code_survives_a_legacy_stdout(monkeypatch, output_format):
    report = _report(status="TAMPERED", exit_code=2, worker_output="Δ")
    monkeypatch.setattr(worker_cli, "run_worker", Mock(return_value=report))
    stream = _legacy_stdout(monkeypatch)
    args = ["run", "--prompt", "go", "--format", output_format]
    assert _exit_code(worker_cli.main, args) == 2
    stream.flush()
    written = stream.buffer.getvalue().decode("cp1252")
    assert "TAMPERED" in written
    if output_format == "json":
        assert json.loads(written)["worker_output"] == "Δ"
    else:
        assert "\\u0394" in written
