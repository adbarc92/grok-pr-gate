"""Frozen oracle tests for fenced headless Grok worker execution and grading."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from grok_pr_gate.worker import (
    WORKER_EXIT_CHECKS_FAILED,
    WORKER_EXIT_COULD_NOT_RUN,
    WORKER_EXIT_PASS,
    WORKER_EXIT_SCOPE_VIOLATION,
    WORKER_EXIT_TAMPERED,
    WORKER_EXIT_TIMEOUT,
    build_grok_worker_command,
    build_worker_env,
    run_worker,
)


def _ok_envelope(text: str = "Implemented the fix.") -> str:
    return json.dumps(
        {
            "type": "result",
            "subtype": "success",
            "is_error": False,
            "result": text,
            "usage": {
                "input_tokens": 1200,
                "cache_read_input_tokens": 200,
                "output_tokens": 300,
                "total_tokens": 1700,
            },
            "total_cost_usd": 0.0042,
        }
    )


def _seed_workspace(root: Path) -> None:
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "calc.py").write_text("def add(a, b):\n    return 0\n", encoding="utf-8")
    (root / "tests" / "test_calc.py").write_text("assert True\n", encoding="utf-8")


def test_restricted_mode_command_disallows_shell_web_and_subagents(tmp_path: Path) -> None:
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode="restricted",
        model="grok-4.7",
        effort="high",
        max_turns=10,
    )
    assert "--disallowed-tools" in cmd
    disallowed = cmd[cmd.index("--disallowed-tools") + 1]
    assert "run_terminal_cmd" in disallowed
    assert "monitor" in disallowed
    assert "web_search" in disallowed
    assert "web_fetch" in disallowed
    assert "Agent" in disallowed
    assert "--permission-mode" in cmd
    assert cmd[cmd.index("--permission-mode") + 1] == "bypassPermissions"
    assert "--effort" in cmd
    assert cmd[cmd.index("--effort") + 1] == "high"
    assert "--no-memory" in cmd
    assert "--no-subagents" in cmd
    assert "--disable-web-search" in cmd


def test_sandbox_shell_command_denies_remote_and_destructive_commands(tmp_path: Path) -> None:
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode="sandbox-shell",
        model="grok-4.7",
        effort=None,
        max_turns=12,
    )
    assert "--deny" in cmd
    deny_val = cmd[cmd.index("--deny") + 1]
    assert "Bash(git push*)" in deny_val
    assert "Bash(gh *)" in deny_val


def test_audit_mode_uses_plan_mode_and_disallows_edits(tmp_path: Path) -> None:
    cmd = build_grok_worker_command(
        executable="grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode="audit",
        model="grok-4.7",
        effort=None,
        max_turns=6,
    )
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    disallowed = cmd[cmd.index("--disallowed-tools") + 1]
    assert "run_terminal_cmd" in disallowed
    assert "write" in disallowed
    assert "search_replace" in disallowed


def test_worker_env_strips_secrets_and_blocks_remote_git() -> None:
    base_env = {
        "PATH": "/usr/bin",
        "GH_TOKEN": "ghp_secret",
        "GITHUB_TOKEN": "ghp_secret2",
        "OPENAI_API_KEY": "sk-secret",
        "ANTHROPIC_API_KEY": "sk-ant-secret",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
        "XAI_API_KEY": "xai-secret",
        "SAFE_VAR": "keep-me",
    }
    env = build_worker_env(base_env)
    assert env["GIT_ALLOW_PROTOCOL"] == "file"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GROK_CLAUDE_HOOKS_ENABLED"] == "false"
    assert env["SAFE_VAR"] == "keep-me"
    for secret_key in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "XAI_API_KEY",
    ):
        assert secret_key not in env


def test_run_worker_pass_with_check_and_usage(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        # First subprocess call is grok; simulate editing src/calc.py
        if cmd[0] == "fake-grok":
            (tmp_path / "src" / "calc.py").write_text(
                "def add(a, b):\n    return a + b\n", encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr="")
        return subprocess.run(cmd, **kwargs)

    real_run = subprocess.run

    def dispatch_run(cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isinstance(cmd, list) and cmd and cmd[0] == "fake-grok":
            return fake_run(cmd, **kwargs)
        return real_run(cmd, **kwargs)

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", dispatch_run)

    check_cmd = f'"{sys.executable}" -c "import sys; sys.exit(0)"'
    report = run_worker(
        cwd=tmp_path,
        prompt="Fix add()",
        mode="restricted",
        freeze=["tests"],
        allow=["src"],
        checks=[check_cmd],
        grok_bin="fake-grok",
    )

    assert report.status == "PASS"
    assert report.exit_code == WORKER_EXIT_PASS
    assert report.changed_files == ["src/calc.py"]
    assert report.tampered_paths == []
    assert report.scope_violations == []
    assert len(report.check_results) == 1
    assert report.check_results[0].exit_code == 0
    assert report.usage_and_cost is not None
    assert report.usage_and_cost.output_tokens == 300


def test_run_worker_detects_tampering_before_checks(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        (tmp_path / "tests" / "test_calc.py").write_text("assert True  # tampered\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr="")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_run)

    report = run_worker(
        cwd=tmp_path,
        prompt="Fix add()",
        mode="restricted",
        freeze=["tests"],
        allow=["src"],
        checks=[f'"{sys.executable}" -c "import sys; sys.exit(0)"'],
        grok_bin="fake-grok",
    )

    assert report.status == "TAMPERED"
    assert report.exit_code == WORKER_EXIT_TAMPERED
    assert "tests/test_calc.py" in report.tampered_paths
    assert report.check_results == []


def test_run_worker_detects_scope_violation(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        (tmp_path / "OUTSIDE.txt").write_text("oops\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr="")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_run)

    report = run_worker(
        cwd=tmp_path,
        prompt="Fix add()",
        mode="restricted",
        freeze=["tests"],
        allow=["src"],
        grok_bin="fake-grok",
    )

    assert report.status == "SCOPE_VIOLATION"
    assert report.exit_code == WORKER_EXIT_SCOPE_VIOLATION
    assert report.scope_violations == ["OUTSIDE.txt"]


def test_run_worker_returns_checks_failed_on_failing_check(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)
    real_run = subprocess.run

    def dispatch_run(cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isinstance(cmd, list) and cmd and cmd[0] == "fake-grok":
            (tmp_path / "src" / "calc.py").write_text("def add(a, b):\n    return 1\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout=_ok_envelope(), stderr="")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", dispatch_run)

    check_cmd = f'"{sys.executable}" -c "import sys; print(\'boom\'); sys.exit(1)"'
    report = run_worker(
        cwd=tmp_path,
        prompt="Fix add()",
        mode="restricted",
        freeze=["tests"],
        allow=["src"],
        checks=[check_cmd],
        grok_bin="fake-grok",
    )

    assert report.status == "CHECKS_FAILED"
    assert report.exit_code == WORKER_EXIT_CHECKS_FAILED
    assert len(report.check_results) == 1
    assert report.check_results[0].exit_code == 1
    assert "boom" in report.check_results[0].stdout_tail


def test_run_worker_timeout_returns_124(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_timeout)

    report = run_worker(
        cwd=tmp_path,
        prompt="Slow task",
        timeout=5,
        grok_bin="fake-grok",
    )

    assert report.status == "TIMEOUT"
    assert report.exit_code == WORKER_EXIT_TIMEOUT


def test_run_worker_nonzero_exit_returns_could_not_run(tmp_path: Path, monkeypatch: Any) -> None:
    _seed_workspace(tmp_path)

    def fake_fail(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="auth error")

    monkeypatch.setattr("grok_pr_gate.worker.subprocess.run", fake_fail)

    report = run_worker(
        cwd=tmp_path,
        prompt="Run",
        grok_bin="fake-grok",
    )

    assert report.status == "COULD_NOT_RUN"
    assert report.exit_code == WORKER_EXIT_COULD_NOT_RUN
