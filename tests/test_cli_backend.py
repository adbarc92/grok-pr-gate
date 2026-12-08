"""Mocked headless Grok CLI backend."""

import json
import subprocess
from pathlib import Path

import pytest

from grok_pr_gate.backend_cli import BackendError, review_with_cli
from grok_pr_gate.intake import parse_unified_diff
from grok_pr_gate.pricing import PRICING_SOURCE_URL

DIFF = """\
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1 @@
-old
+new
"""

SECRET_DIFF = """\
diff --git a/.env b/.env
index 1111111..2222222 100644
--- a/.env
+++ b/.env
@@ -1 +1 @@
-OLD=1
+SUPER_SECRET_TOKEN=do-not-send
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1 @@
-old
+new
"""


def _verdict_body() -> str:
    return json.dumps(
        {
            "verdict": "PASS",
            "risk_tier": "standard",
            "summary": "No blocking findings.",
            "blocking_findings": [],
            "non_blocking_notes": [],
            "verified_checks": ["diff parsed"],
            "tool_trace_summary": {"tool_calls_count": 0, "files_inspected": []},
            "usage_and_cost": {
                "model": "other",
                "billing_mode": "api_payg",
                "input_tokens": 999,
                "cached_input_tokens": 0,
                "output_tokens": 999,
                "crossed_200k_tier": False,
                "estimated_cost_usd": 9,
                "pricing_source_url": "https://example.invalid/pricing",
            },
        }
    )


def _envelope(result: str, *, is_error: bool = False) -> str:
    return json.dumps(
        {
            "is_error": is_error,
            "result": result,
            "usage": {
                "input_tokens": 3,
                "cache_read_input_tokens": 1,
                "output_tokens": 4,
            },
            "total_cost_usd": 0.01,
        }
    )


class _Calls(list[tuple[list[str], dict[str, object]]]):
    def __init__(self) -> None:
        super().__init__()
        self.prompts: list[str] = []
        self.prompt_paths: list[Path] = []


def _patch_run(
    monkeypatch: pytest.MonkeyPatch,
    stdout: str,
    *,
    code: int = 0,
    exc: BaseException | None = None,
) -> _Calls:
    calls = _Calls()

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        cmd_list = list(cmd)
        if "--prompt-file" in cmd_list:
            path = Path(cmd_list[cmd_list.index("--prompt-file") + 1])
            calls.prompt_paths.append(path)
            calls.prompts.append(path.read_text(encoding="utf-8"))
        calls.append((cmd_list, kwargs))
        if exc is not None:
            raise exc
        return subprocess.CompletedProcess(cmd, code, stdout=stdout, stderr="")

    monkeypatch.setattr("grok_pr_gate.backend_cli.subprocess.run", fake_run)
    return calls


def _review(tmp_path: Path, diff: str = DIFF, **kwargs: object):
    return review_with_cli(
        parse_unified_diff(diff),
        repo_root=tmp_path,
        grok_bin="grok",
        **kwargs,
    )


def test_subprocess_is_shell_false_and_disables_hooks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls = _patch_run(monkeypatch, _envelope(_verdict_body()))
    verdict, code = _review(tmp_path)
    assert code == 0
    assert verdict.verdict == "PASS"
    assert verdict.usage_and_cost.billing_mode == "subscription_cli"
    assert verdict.usage_and_cost.input_tokens == 3
    assert verdict.usage_and_cost.cached_input_tokens == 1
    assert verdict.usage_and_cost.output_tokens == 4
    assert verdict.usage_and_cost.estimated_cost_usd == pytest.approx(0.01)
    assert verdict.usage_and_cost.pricing_source_url == PRICING_SOURCE_URL
    assert verdict.usage_and_cost.model == "grok-4.7"

    cmd, kwargs = calls[0]
    assert isinstance(cmd, list)
    assert kwargs["shell"] is False
    assert "--prompt-file" in cmd
    assert "-p" not in cmd
    assert not calls.prompt_paths[0].exists()
    assert cmd[cmd.index("--output-format") + 1] == "json"
    assert cmd[cmd.index("--permission-mode") + 1] == "plan"
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert env["GROK_CLAUDE_HOOKS_ENABLED"] == "false"
    assert env["GROK_CLAUDE_MCPS_ENABLED"] == "false"
    assert env["GROK_CURSOR_HOOKS_ENABLED"] == "false"


def test_fenced_json_and_structured_output(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fenced = "```json\n" + _verdict_body() + "\n```"
    _patch_run(monkeypatch, _envelope(fenced))
    verdict, code = _review(tmp_path)
    assert code == 0
    assert verdict.verdict == "PASS"

    structured = {
        "is_error": False,
        "result": "",
        "structured_output": json.loads(_verdict_body()),
        "usage": {"input_tokens": 8, "output_tokens": 2, "cached_input_tokens": 0},
        "total_cost_usd": 0.0,
    }
    _patch_run(monkeypatch, json.dumps(structured))
    verdict, code = _review(tmp_path)
    assert code == 0
    assert verdict.usage_and_cost.input_tokens == 8
    assert verdict.usage_and_cost.billing_mode == "subscription_cli"


def test_secret_hunks_are_redacted_before_the_prompt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls = _patch_run(monkeypatch, _envelope(_verdict_body()))
    _review(tmp_path, SECRET_DIFF)
    cmd, _kwargs = calls[0]
    assert cmd[cmd.index("--prompt-file") + 1] == str(calls.prompt_paths[0])
    prompt = calls.prompts[0]
    assert "SUPER_SECRET_TOKEN" not in prompt
    assert "redacted" in prompt
    assert "src/app.py" in prompt
    assert not calls.prompt_paths[0].exists()


def test_is_error_nonzero_timeout_and_malformed_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    errored = _patch_run(monkeypatch, _envelope("nope", is_error=True))
    with pytest.raises(BackendError, match="error"):
        _review(tmp_path)
    assert errored.prompt_paths and not errored.prompt_paths[0].exists()

    exited = _patch_run(monkeypatch, _envelope(_verdict_body()), code=3)
    with pytest.raises(BackendError, match="exited 3"):
        _review(tmp_path)
    assert exited.prompt_paths and not exited.prompt_paths[0].exists()

    timed_out = _patch_run(
        monkeypatch,
        "",
        exc=subprocess.TimeoutExpired(cmd=["grok"], timeout=1),
    )
    with pytest.raises(BackendError, match="timed out"):
        _review(tmp_path)
    assert timed_out.prompt_paths and not timed_out.prompt_paths[0].exists()

    malformed = _patch_run(monkeypatch, "{not json")
    with pytest.raises(BackendError, match="invalid JSON"):
        _review(tmp_path)
    assert malformed.prompt_paths and not malformed.prompt_paths[0].exists()


def test_cli_usage_adds_cached_reads_to_input_tokens(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    envelope = {
        "is_error": False,
        "result": _verdict_body(),
        "usage": {
            "input_tokens": 26800,
            "cache_read_input_tokens": 52992,
            "output_tokens": 11270,
            "total_tokens": 91062,
        },
        "total_cost_usd": 0.2,
    }
    _patch_run(monkeypatch, json.dumps(envelope))
    verdict, code = _review(tmp_path)
    assert code == 0
    assert verdict.usage_and_cost.input_tokens == 79792
    assert verdict.usage_and_cost.cached_input_tokens == 52992
    assert verdict.usage_and_cost.output_tokens == 11270
    assert verdict.usage_and_cost.input_tokens >= verdict.usage_and_cost.cached_input_tokens
    assert verdict.usage_and_cost.crossed_200k_tier is False


def test_missing_binary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("grok_pr_gate.backend_cli.shutil.which", lambda _name: None)
    monkeypatch.setattr("grok_pr_gate.backend_cli.Path.home", lambda: tmp_path)
    with pytest.raises(BackendError, match="not found"):
        review_with_cli(parse_unified_diff(DIFF), repo_root=tmp_path)
