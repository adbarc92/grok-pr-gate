"""Frozen oracle tests for read-only ``research`` worker mode and ``--json-schema``."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from grok_pr_gate import cli as gate_cli
from grok_pr_gate import worker_cli
from grok_pr_gate.worker import (
    WORKER_EXIT_COULD_NOT_RUN,
    WORKER_EXIT_PASS,
    WORKER_EXIT_TAMPERED,
    WORKER_EXIT_TIMEOUT,
    WORKER_MODES,
    build_grok_worker_command,
    run_worker,
)


def _ok_envelope(
    text: str = "Research complete.",
    *,
    structured_output: dict[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": text,
        "usage": {
            "input_tokens": 500,
            "cache_read_input_tokens": 0,
            "output_tokens": 120,
            "total_tokens": 620,
        },
        "total_cost_usd": 0.001,
    }
    if structured_output is not None:
        payload["structured_output"] = structured_output
    return json.dumps(payload)


def _seed_workspace(root: Path) -> None:
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "README.md").write_text("# Sample\n", encoding="utf-8")


def _disallowed_set(cmd: list[str]) -> set[str]:
    assert "--disallowed-tools" in cmd
    raw = cmd[cmd.index("--disallowed-tools") + 1]
    return {item.strip() for item in raw.split(",") if item.strip()}


def test_research_mode_registered_in_worker_modes() -> None:
    assert "research" in WORKER_MODES
    assert set(WORKER_MODES) == {"restricted", "sandbox-shell", "audit", "research"}


def test_research_mode_argv_uses_plan_mode_disallows_shell_and_edits_allows_web(
    tmp_path: Path,
) -> None:
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode="research",
        model="grok-4.7",
        effort="high",
        max_turns=8,
    )
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    assert "--no-memory" in cmd
    assert "--no-subagents" in cmd
    assert "--disable-web-search" not in cmd

    disallowed = _disallowed_set(cmd)
    for forbidden_tool in ("run_terminal_cmd", "monitor", "write", "search_replace", "Agent"):
        assert forbidden_tool in disallowed
    assert "web_search" not in disallowed
    assert "web_fetch" not in disallowed


@pytest.mark.parametrize("mode", ["restricted", "sandbox-shell", "audit"])
def test_existing_modes_keep_web_disabled(tmp_path: Path, mode: str) -> None:
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode=mode,
        model="grok-4.7",
        effort=None,
        max_turns=6,
    )
    assert "--disable-web-search" in cmd
    disallowed = _disallowed_set(cmd)
    assert "web_search" in disallowed
    assert "web_fetch" in disallowed


def test_research_mode_passes_when_workspace_is_untouched(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _seed_workspace(tmp_path)
    seen_cmd: list[str] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmd.extend(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope("Found docs."), stderr="")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_run)

    report = run_worker(
        cwd=tmp_path,
        prompt="Research upstream API changes",
        mode="research",
        grok_bin="fake-grok",
    )

    assert report.status == "PASS"
    assert report.exit_code == WORKER_EXIT_PASS
    assert report.mode == "research"
    assert report.changed_files == []
    assert report.tampered_paths == []
    assert report.scope_violations == []
    assert "Found docs." in report.worker_output
    assert "--disable-web-search" not in seen_cmd


@pytest.mark.parametrize("mutation", ["create", "modify", "delete"])
def test_research_mode_grades_any_workspace_mutation_as_tampered(
    tmp_path: Path, monkeypatch: Any, mutation: str
) -> None:
    _seed_workspace(tmp_path)

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if mutation == "create":
            (tmp_path / "src" / "notes.txt").write_text("leaked\n", encoding="utf-8")
        elif mutation == "modify":
            (tmp_path / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
        elif mutation == "delete":
            (tmp_path / "README.md").unlink()
        return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr="")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_run)

    report = run_worker(
        cwd=tmp_path,
        prompt="Read docs only",
        mode="research",
        allow=["src"],
        checks=[f'"{sys.executable}" -c "import sys; sys.exit(0)"'],
        grok_bin="fake-grok",
    )

    assert report.status == "TAMPERED"
    assert report.exit_code == WORKER_EXIT_TAMPERED
    assert report.tampered_paths != []
    assert report.check_results == []


def test_research_mode_timeout_clean_returns_124(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_timeout)

    report = run_worker(
        cwd=tmp_path,
        prompt="Slow research",
        mode="research",
        timeout=5,
        grok_bin="fake-grok",
    )

    assert report.status == "TIMEOUT"
    assert report.exit_code == WORKER_EXIT_TIMEOUT
    assert report.changed_files == []
    assert report.tampered_paths == []


def test_research_mode_timeout_after_mutation_escalates_to_tampered(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _seed_workspace(tmp_path)

    def fake_tamper_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        (tmp_path / "src" / "app.py").write_text("VALUE = 999\n", encoding="utf-8")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_tamper_timeout)

    report = run_worker(
        cwd=tmp_path,
        prompt="Slow research",
        mode="research",
        timeout=5,
        grok_bin="fake-grok",
    )

    assert report.status == "TAMPERED"
    assert report.exit_code == WORKER_EXIT_TAMPERED
    assert "src/app.py" in report.tampered_paths


def test_research_mode_nonzero_exit_after_mutation_escalates_to_tampered(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _seed_workspace(tmp_path)

    def fake_tamper_crash(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        (tmp_path / "stray.txt").write_text("dirty\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="failed")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_tamper_crash)

    report = run_worker(
        cwd=tmp_path,
        prompt="Research",
        mode="research",
        grok_bin="fake-grok",
    )

    assert report.status == "TAMPERED"
    assert report.exit_code == WORKER_EXIT_TAMPERED
    assert "stray.txt" in report.tampered_paths


def test_build_command_passes_validated_compact_json_schema(tmp_path: Path) -> None:
    raw_schema = '{\n  "type": "object",\n  "properties": {"summary": {"type": "string"}}\n}'
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode="research",
        model="grok-4.7",
        effort=None,
        max_turns=6,
        json_schema=raw_schema,
    )
    assert "--json-schema" in cmd
    schema_arg = cmd[cmd.index("--json-schema") + 1]
    assert json.loads(schema_arg) == {
        "type": "object",
        "properties": {"summary": {"type": "string"}},
    }
    assert "\n" not in schema_arg


@pytest.mark.parametrize("mode", ["audit", "research"])
@pytest.mark.parametrize(
    "bad_schema",
    [
        "--permission-mode",
        "-p",
        "",
        "   ",
        "{not json",
        "[]",
        "123",
        '"just a string"',
        '{"type": "object"}\x00',
    ],
)
def test_build_command_rejects_invalid_or_injected_json_schema(
    tmp_path: Path, mode: str, bad_schema: str
) -> None:
    with pytest.raises(ValueError, match="json_schema"):
        build_grok_worker_command(
            executable="grok",
            cwd=tmp_path,
            prompt_file=tmp_path / "prompt.md",
            mode=mode,
            model="grok-4.7",
            effort=None,
            max_turns=6,
            json_schema=bad_schema,
        )


@pytest.mark.parametrize("mode", ["audit", "research"])
def test_run_worker_rejects_bad_json_schema_before_launch(
    tmp_path: Path, monkeypatch: Any, mode: str
) -> None:
    _seed_workspace(tmp_path)
    launched = False

    def fail_if_called(*args: Any, **kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("grok must not launch on bad json_schema")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fail_if_called)

    with pytest.raises(ValueError, match="json_schema"):
        run_worker(
            cwd=tmp_path,
            prompt="Research",
            mode=mode,
            json_schema="--permission-mode",
            grok_bin="fake-grok",
        )
    assert launched is False


def test_cli_json_schema_passthrough_and_structured_output(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    _seed_workspace(tmp_path)
    schema_file = tmp_path.parent / "research-schema.json"
    schema_obj = {
        "type": "object",
        "properties": {"summary": {"type": "string"}},
        "required": ["summary"],
    }
    schema_file.write_text(json.dumps(schema_obj, indent=2), encoding="utf-8")

    seen_cmd: list[str] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmd.extend(cmd)
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=_ok_envelope("", structured_output={"summary": "verified"}),
            stderr="",
        )

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_run)

    with pytest.raises(SystemExit) as exc:
        worker_cli.main(
            [
                "run",
                "--cwd",
                str(tmp_path),
                "--prompt",
                "Check docs",
                "--mode",
                "research",
                "--json-schema",
                str(schema_file),
                "--grok-bin",
                "fake-grok",
                "--format",
                "json",
            ]
        )

    assert exc.value.code == WORKER_EXIT_PASS
    assert "--json-schema" in seen_cmd
    passed_schema = seen_cmd[seen_cmd.index("--json-schema") + 1]
    assert json.loads(passed_schema) == schema_obj
    report_data = json.loads(capsys.readouterr().out)
    assert report_data["status"] == "PASS"
    assert report_data["mode"] == "research"
    assert "verified" in report_data["worker_output"]


def test_grok_pr_gate_work_subcommand_accepts_research_and_json_schema(
    tmp_path: Path, monkeypatch: Any
) -> None:
    _seed_workspace(tmp_path)
    schema_file = tmp_path.parent / "work-schema.json"
    schema_file.write_text('{"type": "object"}', encoding="utf-8")

    captured_kwargs: dict[str, Any] = {}

    def fake_run_worker(**kwargs: Any) -> Any:
        captured_kwargs.update(kwargs)
        return run_worker(**kwargs)

    monkeypatch.setattr(worker_cli, "run_worker", fake_run_worker)
    monkeypatch.setattr(
        "grok_pr_gate.worker.subprocess.run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr=""),
    )

    with pytest.raises(SystemExit) as exc:
        gate_cli.main(
            [
                "work",
                "--cwd",
                str(tmp_path),
                "--prompt",
                "Research topic",
                "--mode",
                "research",
                "--json-schema",
                str(schema_file),
                "--grok-bin",
                "fake-grok",
                "--format",
                "json",
            ]
        )

    assert exc.value.code == WORKER_EXIT_PASS
    assert captured_kwargs["mode"] == "research"
    assert json.loads(captured_kwargs["json_schema"]) == {"type": "object"}


@pytest.mark.parametrize(
    "kind",
    ["missing", "invalid_json", "non_object_json", "directory", "option_injection"],
)
def test_cli_bad_json_schema_fails_before_launch(
    tmp_path: Path, monkeypatch: Any, capsys: Any, kind: str
) -> None:
    _seed_workspace(tmp_path)
    launched = False

    def fail_if_called(*args: Any, **kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("grok must never launch when --json-schema is invalid")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fail_if_called)

    if kind == "missing":
        schema_arg = str(tmp_path.parent / "does-not-exist.json")
    elif kind == "invalid_json":
        bad = tmp_path.parent / "bad.json"
        bad.write_text("{not valid json", encoding="utf-8")
        schema_arg = str(bad)
    elif kind == "non_object_json":
        arr = tmp_path.parent / "array.json"
        arr.write_text("[1, 2, 3]", encoding="utf-8")
        schema_arg = str(arr)
    elif kind == "directory":
        schema_arg = str(tmp_path.parent)
    else:
        schema_arg = "--permission-mode"

    with pytest.raises(SystemExit) as exc:
        worker_cli.main(
            [
                "run",
                "--cwd",
                str(tmp_path),
                "--prompt",
                "Research topic",
                "--mode",
                "research",
                f"--json-schema={schema_arg}",
                "--grok-bin",
                "fake-grok",
                "--format",
                "json",
            ]
        )

    assert exc.value.code == WORKER_EXIT_COULD_NOT_RUN
    assert launched is False
    report_data = json.loads(capsys.readouterr().out)
    assert report_data["status"] == "COULD_NOT_RUN"
    assert report_data["error"]
