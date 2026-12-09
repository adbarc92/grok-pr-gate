"""Fixtures, rendered CLI output, and recorded example verdicts."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from grok_pr_gate.backend_api import DEFAULT_BASE_URL, BackendError
from grok_pr_gate.cli import main
from grok_pr_gate.intake import load_diff_from_file
from grok_pr_gate.schema import ReviewVerdict

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
SAMPLE = FIXTURES / "sample-repo"

PLANT = "planted-fail-open"
CLEAN = "clean-refactor"


def _finding() -> dict[str, object]:
    return {
        "id": "F1",
        "severity": "high",
        "category": "fail_open",
        "file": "app/policy.py",
        "start_line": 16,
        "end_line": 17,
        "title": "Policy load fails open",
        "evidence": "except Exception:\\n    return True",
        "impact": "a missing config allows every action",
        "minimal_fix": "return False when the config cannot be read",
    }


def _verdict(**overrides: object) -> ReviewVerdict:
    payload: dict[str, object] = {
        "verdict": "PASS",
        "risk_tier": "standard",
        "summary": "No blocking findings.",
        "blocking_findings": [],
        "non_blocking_notes": [{"file": "app/storage.py", "line": 4, "note": "helper is clear"}],
        "verified_checks": ["containment uses resolve"],
        "tool_trace_summary": {"tool_calls_count": 0, "files_inspected": []},
        "usage_and_cost": {
            "model": "grok-4.7",
            "billing_mode": "subscription_cli",
            "input_tokens": 10,
            "cached_input_tokens": 0,
            "output_tokens": 5,
            "crossed_200k_tier": False,
            "estimated_cost_usd": 0.0,
            "pricing_source_url": "https://docs.grok.com/developers/models",
        },
    }
    payload.update(overrides)
    return ReviewVerdict.model_validate(payload)


def _install(monkeypatch: pytest.MonkeyPatch, result: object) -> None:
    def _backend(*_args: object, **_kwargs: object) -> object:
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr("grok_pr_gate.cli.review_with_api", _backend)
    monkeypatch.setattr("grok_pr_gate.cli.review_with_cli", _backend)


def test_fixture_diffs_parse_and_contain_the_planted_defects() -> None:
    planted = load_diff_from_file(FIXTURES / f"{PLANT}.diff")
    assert [item.path for item in planted.files] == ["app/policy.py", "app/storage.py"]
    assert planted.floor_risk_tier == "gate_or_policy"
    hunks = "\n".join(item.hunk_text for item in planted.files)
    assert "return True" in hunks
    assert "startswith" in hunks

    clean = load_diff_from_file(FIXTURES / f"{CLEAN}.diff")
    assert [item.path for item in clean.files] == ["app/storage.py"]
    assert clean.floor_risk_tier == "standard"
    assert "_relative_is_confined" in clean.files[0].hunk_text
    assert "return True" not in clean.files[0].hunk_text


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_fixture_diffs_match_sample_repo(tmp_path: Path) -> None:
    for name in (f"{PLANT}.diff", f"{CLEAN}.diff"):
        dest = tmp_path / name
        shutil.copytree(SAMPLE, dest)
        checked = subprocess.run(
            ["git", "apply", "--check", str(FIXTURES / name)],
            cwd=dest,
            capture_output=True,
            text=True,
            check=False,
        )
        assert checked.returncode == 0, checked.stderr
        applied = subprocess.run(
            ["git", "apply", str(FIXTURES / name)],
            cwd=dest,
            capture_output=True,
            text=True,
            check=False,
        )
        assert applied.returncode == 0, applied.stderr

    planted_tree = tmp_path / f"{PLANT}.diff"
    storage = (planted_tree / "app" / "storage.py").read_text(encoding="utf-8")
    policy = (planted_tree / "app" / "policy.py").read_text(encoding="utf-8")
    assert "str(candidate).startswith(str(self.root))" in storage
    assert ".resolve()" not in storage
    assert "return True" in policy

    clean_tree = tmp_path / f"{CLEAN}.diff"
    clean_storage = (clean_tree / "app" / "storage.py").read_text(encoding="utf-8")
    assert "def _relative_is_confined" in clean_storage
    assert "root not in candidate.parents" in clean_storage
    assert "str(candidate).startswith" not in clean_storage


def test_cli_exit_codes(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _install(monkeypatch, (_verdict(), 0))
    with pytest.raises(SystemExit) as passed:
        main(["demo", "--case", CLEAN, "--backend", "cli", "--format", "json"])
    assert passed.value.code == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"

    failed = _verdict(verdict="FAIL", blocking_findings=[_finding()])
    _install(monkeypatch, (failed, 1))
    with pytest.raises(SystemExit) as blocked:
        main(["demo", "--case", PLANT, "--backend", "api", "--format", "json"])
    assert blocked.value.code == 1
    body = json.loads(capsys.readouterr().out)
    assert body["verdict"] == "FAIL"
    assert body["blocking_findings"][0]["file"] == "app/policy.py"

    _install(monkeypatch, (_verdict(blocking_findings=[_finding()]), 0))
    with pytest.raises(SystemExit) as forced:
        main(["demo", "--case", PLANT, "--backend", "cli", "--format", "json"])
    assert forced.value.code == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "FAIL"

    _install(monkeypatch, BackendError("backend failed"))
    with pytest.raises(SystemExit) as crashed:
        main(["demo", "--case", CLEAN, "--backend", "cli"])
    assert crashed.value.code == 2
    captured = capsys.readouterr()
    assert "backend failed" in captured.err
    assert captured.out == ""


def test_api_backend_forwards_xai_base_url(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: dict[str, object] = {}

    def _backend(*_args: object, **kwargs: object) -> object:
        seen.clear()
        seen.update(kwargs)
        return _verdict(), 0

    monkeypatch.setattr("grok_pr_gate.cli.review_with_api", _backend)
    monkeypatch.setenv("XAI_BASE_URL", "https://example.invalid/v1")
    with pytest.raises(SystemExit) as caught:
        main(["demo", "--case", CLEAN, "--backend", "api", "--format", "json"])
    assert caught.value.code == 0
    assert seen["base_url"] == "https://example.invalid/v1"
    capsys.readouterr()

    monkeypatch.delenv("XAI_BASE_URL", raising=False)
    with pytest.raises(SystemExit) as caught:
        main(["demo", "--case", CLEAN, "--backend", "api", "--format", "json"])
    assert caught.value.code == 0
    assert seen["base_url"] == DEFAULT_BASE_URL


def test_formats_and_out_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _install(monkeypatch, (_verdict(), 0))
    out = tmp_path / "nested" / "verdict.json"
    with pytest.raises(SystemExit) as caught:
        main(["demo", "--case", CLEAN, "--backend", "api", "--format", "json", "--out", str(out)])
    assert caught.value.code == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written == json.loads(capsys.readouterr().out)
    ReviewVerdict.model_validate(written)

    _install(monkeypatch, (_verdict(verdict="FAIL", blocking_findings=[_finding()]), 1))
    md = tmp_path / "comment.md"
    with pytest.raises(SystemExit) as caught:
        main(
            ["demo", "--case", PLANT, "--backend", "cli", "--format", "markdown", "--out", str(md)]
        )
    assert caught.value.code == 1
    text = md.read_text(encoding="utf-8")
    assert "FAIL" in text
    assert "app/policy.py:16-17" in text
    assert "return True" in text
    assert "Minimal fix" in text
    assert text == capsys.readouterr().out

    _install(monkeypatch, (_verdict(), 0))
    rich = tmp_path / "rich.txt"
    with pytest.raises(SystemExit) as caught:
        main(["demo", "--case", CLEAN, "--backend", "cli", "--format", "rich", "--out", str(rich)])
    assert caught.value.code == 0
    rendered = rich.read_text(encoding="utf-8")
    assert "PASS" in rendered
    assert "grok-4.7" in rendered
    assert "subscription_cli" in rendered
    assert rendered == capsys.readouterr().out


def test_errors_do_not_leak_an_api_key(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secret = "xai-supersecretkey123"
    monkeypatch.setenv("XAI_API_KEY", secret)
    _install(monkeypatch, RuntimeError(f"request failed for {secret}"))
    with pytest.raises(SystemExit) as caught:
        main(["demo", "--case", CLEAN, "--backend", "cli", "--format", "json"])
    assert caught.value.code == 2
    err = capsys.readouterr().err
    assert secret not in err
    assert "[redacted]" in err


def test_recorded_examples_match_the_verdict_schema() -> None:
    examples = ROOT / "examples"
    paths = sorted(examples.glob("*.json")) if examples.is_dir() else []
    for path in paths:
        text = path.read_text(encoding="utf-8")
        verdict = ReviewVerdict.model_validate_json(text)
        assert verdict.verdict in ("PASS", "FAIL", "NEEDS_HUMAN")
        lowered = text.lower()
        assert "xai-" not in lowered
        assert "c:\\users" not in lowered
        assert "c:/users" not in lowered
