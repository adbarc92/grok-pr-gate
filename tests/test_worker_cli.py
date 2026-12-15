"""Frozen oracle tests for the grok-worker CLI and grok-pr-gate work subcommand."""

import json
from pathlib import Path
from typing import Any

import pytest

from grok_pr_gate import cli as gate_cli
from grok_pr_gate import worker_cli
from grok_pr_gate.worker import WORKER_EXIT_PASS, WORKER_EXIT_TAMPERED, WorkerReport


def _sample_report(cwd: Path, *, status: str = "PASS", exit_code: int = WORKER_EXIT_PASS) -> WorkerReport:
    return WorkerReport(
        status=status,  # type: ignore[arg-type]
        exit_code=exit_code,
        mode="restricted",
        model="grok-4.7",
        effort="high",
        cwd=str(cwd),
        changed_files=["src/app.py"],
        tampered_paths=["tests/test_app.py"] if status == "TAMPERED" else [],
        scope_violations=[],
        check_results=[],
        worker_output="Done.",
        usage_and_cost=None,
        duration_ms=420,
        error=None,
        review_verdict=None,
    )


def test_grok_worker_cli_writes_json_report_and_exits_zero(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    prompt_file = tmp_path / "task.md"
    prompt_file.write_text("Implement feature X", encoding="utf-8")
    report_path = tmp_path / "out" / "report.json"

    monkeypatch.setattr(
        worker_cli,
        "run_worker",
        lambda **kwargs: _sample_report(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        worker_cli.main(
            [
                "run",
                "--cwd",
                str(tmp_path),
                "--prompt-file",
                str(prompt_file),
                "--freeze",
                "tests",
                "--allow",
                "src",
                "--report",
                str(report_path),
                "--format",
                "json",
            ]
        )

    assert exc.value.code == WORKER_EXIT_PASS
    assert report_path.is_file()
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["status"] == "PASS"
    assert saved["changed_files"] == ["src/app.py"]
    stdout_data = json.loads(capsys.readouterr().out)
    assert stdout_data["status"] == "PASS"


def test_grok_worker_cli_propagates_tampered_exit_code(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setattr(
        worker_cli,
        "run_worker",
        lambda **kwargs: _sample_report(
            tmp_path, status="TAMPERED", exit_code=WORKER_EXIT_TAMPERED
        ),
    )

    with pytest.raises(SystemExit) as exc:
        worker_cli.main(
            [
                "run",
                "--cwd",
                str(tmp_path),
                "--prompt",
                "Do work",
                "--format",
                "rich",
            ]
        )

    assert exc.value.code == WORKER_EXIT_TAMPERED


def test_grok_pr_gate_work_subcommand_delegates_to_worker(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setattr(
        worker_cli,
        "run_worker",
        lambda **kwargs: _sample_report(tmp_path),
    )

    with pytest.raises(SystemExit) as exc:
        gate_cli.main(
            [
                "work",
                "--cwd",
                str(tmp_path),
                "--prompt",
                "Implement feature Y",
                "--format",
                "json",
            ]
        )

    assert exc.value.code == WORKER_EXIT_PASS
