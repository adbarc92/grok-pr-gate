"""Verdict invariants, JSON schema, diff parsing, and the risk pre-classifier."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from grok_pr_gate.cli import main
from grok_pr_gate.intake import (
    DiffLoadError,
    DiffParseError,
    classify_risk_tier,
    load_diff_from_file,
    load_diff_from_gh_pr,
    load_diff_from_git,
    parse_unified_diff,
)
from grok_pr_gate.schema import (
    EXIT_ERROR,
    EXIT_FAIL,
    EXIT_PASS,
    BlockingFinding,
    ReviewVerdict,
    enforce_verdict_invariants,
    verdict_json_schema,
)


def _finding() -> dict[str, object]:
    return {
        "id": "F1",
        "severity": "high",
        "category": "security",
        "file": "src/app.py",
        "start_line": 10,
        "end_line": 12,
        "title": "Fail-open check",
        "evidence": "the guard returns true on error",
        "impact": "a bad change can merge",
        "minimal_fix": "return false when the check errors",
    }


def _verdict(**overrides: object) -> ReviewVerdict:
    payload: dict[str, object] = {
        "verdict": "PASS",
        "risk_tier": "standard",
        "summary": "No blocking findings.",
        "blocking_findings": [],
        "non_blocking_notes": [],
        "verified_checks": ["diff parsed"],
        "tool_trace_summary": {"tool_calls_count": 0, "files_inspected": []},
        "usage_and_cost": {
            "model": "grok-4.7",
            "billing_mode": "api_payg",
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


def test_exit_constants() -> None:
    assert (EXIT_PASS, EXIT_FAIL, EXIT_ERROR) == (0, 1, 2)


def test_pass_with_no_findings_exits_zero() -> None:
    verdict, code = enforce_verdict_invariants(_verdict(), "standard")
    assert verdict.verdict == "PASS"
    assert code == EXIT_PASS


def test_pass_with_findings_is_forced_to_fail() -> None:
    original = _verdict(blocking_findings=[_finding()])
    verdict, code = enforce_verdict_invariants(original, "standard")
    assert verdict is original
    assert verdict.verdict == "FAIL"
    assert len(verdict.blocking_findings) == 1
    assert code == EXIT_FAIL


def test_needs_human_and_fail_exit_one() -> None:
    needs_human, code = enforce_verdict_invariants(_verdict(verdict="NEEDS_HUMAN"), "standard")
    assert needs_human.verdict == "NEEDS_HUMAN"
    assert code == EXIT_FAIL

    failed, fail_code = enforce_verdict_invariants(
        _verdict(verdict="FAIL", blocking_findings=[_finding()]),
        "standard",
    )
    assert failed.verdict == "FAIL"
    assert fail_code == EXIT_FAIL

    failed_empty, empty_code = enforce_verdict_invariants(_verdict(verdict="FAIL"), "standard")
    assert failed_empty.verdict == "FAIL"
    assert empty_code == EXIT_FAIL


def test_floor_risk_tier_cannot_be_downgraded() -> None:
    upgraded, code = enforce_verdict_invariants(_verdict(risk_tier="standard"), "security_sensitive")
    assert upgraded.risk_tier == "security_sensitive"
    assert upgraded.verdict == "PASS"
    assert code == EXIT_PASS

    held, held_code = enforce_verdict_invariants(
        _verdict(risk_tier="gate_or_policy"),
        "standard",
    )
    assert held.risk_tier == "gate_or_policy"
    assert held_code == EXIT_PASS

    to_gate, gate_code = enforce_verdict_invariants(
        _verdict(risk_tier="security_sensitive"),
        "gate_or_policy",
    )
    assert to_gate.risk_tier == "gate_or_policy"
    assert gate_code == EXIT_PASS

    with pytest.raises(ValueError):
        enforce_verdict_invariants(_verdict(), "low")


def test_models_reject_unknown_fields() -> None:
    payload = _finding()
    payload["extra"] = True
    with pytest.raises(ValidationError):
        BlockingFinding.model_validate(payload)


def test_verdict_json_schema_is_strict() -> None:
    schema = verdict_json_schema()
    json.dumps(schema)
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert "$defs" in schema
    assert "$schema" not in schema
    required = set(schema["required"])
    assert required == set(schema["properties"])
    for name in (
        "verdict",
        "risk_tier",
        "summary",
        "blocking_findings",
        "non_blocking_notes",
        "verified_checks",
        "tool_trace_summary",
        "usage_and_cost",
    ):
        assert name in schema["properties"]
    for definition in schema["$defs"].values():
        if definition.get("type") == "object":
            assert definition["additionalProperties"] is False
            assert set(definition["required"]) == set(definition["properties"])
    encoded = json.dumps(schema)
    assert "PASS" in encoded
    assert "NEEDS_HUMAN" in encoded
    assert "gate_or_policy" in encoded
    round_trip = ReviewVerdict.model_validate(_verdict().model_dump())
    assert round_trip.verdict == "PASS"


def test_classify_risk_tier_orders_gate_above_security_above_standard() -> None:
    assert classify_risk_tier([]) == "standard"
    assert classify_risk_tier(["README.md", "src/app.py"]) == "standard"
    assert classify_risk_tier(["src/auth/login.py"]) == "security_sensitive"
    assert classify_risk_tier(["src/crypto.py"]) == "security_sensitive"
    assert classify_risk_tier(["src/tokens.py"]) == "security_sensitive"
    assert classify_risk_tier(["pkg/secrets.py"]) == "security_sensitive"
    assert classify_risk_tier(["src/permissions.py"]) == "security_sensitive"
    assert classify_risk_tier(["sandbox/run.py"]) == "security_sensitive"
    assert classify_risk_tier(["src/jail/escape.py"]) == "security_sensitive"
    assert classify_risk_tier([".env.example"]) == "security_sensitive"
    assert classify_risk_tier(["Auth/Login.py"]) == "security_sensitive"

    for path in (
        ".github/workflows/ci.yml",
        "services/api/.github/CODEOWNERS",
        "CODEOWNERS",
        "uv.lock",
        "web/package-lock.json",
        "Cargo.lock",
        "pnpm-lock.yaml",
        "Dockerfile",
        "deploy/Dockerfile",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "docs/policy.md",
        "ops/guardrails.yml",
    ):
        assert classify_risk_tier([path]) == "gate_or_policy", path

    assert classify_risk_tier(["src/auth.py", "Dockerfile"]) == "gate_or_policy"
    assert classify_risk_tier(["README.md", "src/secret.py"]) == "security_sensitive"


MODIFIED = """\
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1,2 +1,3 @@
 a
-b
+c
+d
"""

ADDED_AUTH = """\
diff --git a/src/auth/login.py b/src/auth/login.py
new file mode 100644
index 0000000..aaaaaaa
--- /dev/null
+++ b/src/auth/login.py
@@ -0,0 +1,2 @@
+token = 1
+print(token)
"""

DELETED = """\
diff --git a/src/old.py b/src/old.py
deleted file mode 100644
index aaaaaaa..0000000
--- a/src/old.py
+++ /dev/null
@@ -1 +0,0 @@
-print(1)
"""

RENAMED = """\
diff --git a/src/a.py b/src/b.py
similarity index 100%
rename from src/a.py
rename to src/b.py
"""

QUOTED = """\
diff --git "a/my file.py" "b/my file.py"
index 1111111..2222222 100644
--- "a/my file.py"
+++ "b/my file.py"
@@ -1 +1 @@
-a
+b
"""


def test_parse_unified_diff_files_counts_and_floor() -> None:
    modified = parse_unified_diff(MODIFIED)
    assert len(modified.files) == 1
    changed = modified.files[0]
    assert changed.path == "src/app.py"
    assert changed.status == "modified"
    assert changed.additions == 2
    assert changed.deletions == 1
    assert "diff --git a/src/app.py b/src/app.py" in changed.hunk_text
    assert modified.floor_risk_tier == "standard"

    added = parse_unified_diff(ADDED_AUTH)
    assert added.files[0].status == "added"
    assert added.files[0].path == "src/auth/login.py"
    assert added.files[0].additions == 2
    assert added.files[0].deletions == 0
    assert added.floor_risk_tier == "security_sensitive"

    deleted = parse_unified_diff(DELETED)
    assert deleted.files[0].status == "deleted"
    assert deleted.files[0].path == "src/old.py"
    assert deleted.files[0].deletions == 1

    renamed = parse_unified_diff(RENAMED)
    assert renamed.files[0].status == "renamed"
    assert renamed.files[0].path == "src/b.py"
    assert renamed.files[0].additions == 0

    quoted = parse_unified_diff(QUOTED)
    assert quoted.files[0].path == "my file.py"
    assert quoted.files[0].status == "modified"
    assert quoted.files[0].additions == 1
    assert quoted.files[0].deletions == 1

    combined = parse_unified_diff(MODIFIED + ADDED_AUTH)
    assert len(combined.files) == 2
    assert combined.floor_risk_tier == "security_sensitive"
    with pytest.raises(DiffParseError):
        parse_unified_diff("hello from a log file\n")
    assert parse_unified_diff("").floor_risk_tier == "standard"
    assert parse_unified_diff("").files == ()


def test_dockerfile_diff_sets_gate_floor() -> None:
    text = """\
diff --git a/Dockerfile b/Dockerfile
new file mode 100644
index 0000000..aaaaaaa
--- /dev/null
+++ b/Dockerfile
@@ -0,0 +1 @@
+FROM scratch
"""
    bundle = parse_unified_diff(text)
    assert bundle.files[0].path == "Dockerfile"
    assert bundle.files[0].status == "added"
    assert bundle.floor_risk_tier == "gate_or_policy"


def test_plain_unified_diff_without_git_header() -> None:
    text = """\
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1 @@
-old
+new
"""
    bundle = parse_unified_diff(text)
    assert bundle.files[0].path == "src/app.py"
    assert bundle.files[0].status == "modified"
    assert bundle.files[0].additions == 1
    assert bundle.files[0].deletions == 1


def test_load_diff_from_file(tmp_path: Path) -> None:
    diff_path = tmp_path / "change.diff"
    diff_path.write_text(MODIFIED, encoding="utf-8")
    bundle = load_diff_from_file(diff_path)
    assert bundle.files[0].path == "src/app.py"
    binary = tmp_path / "bad.diff"
    binary.write_bytes(b"diff --git a/a b/a\n\x00")
    with pytest.raises(DiffLoadError):
        load_diff_from_file(binary)


def test_git_and_gh_use_list_args_without_shell(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((list(cmd), kwargs))
        stdout = ""
        if cmd and cmd[0] == "gh":
            stdout = MODIFIED
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr("grok_pr_gate.intake.subprocess.run", fake_run)
    git_bundle = load_diff_from_git(tmp_path, base="main", staged=True)
    gh_bundle = load_diff_from_gh_pr(tmp_path, 12)
    assert git_bundle.files == ()
    assert gh_bundle.files[0].path == "src/app.py"

    git_cmd, git_kwargs = calls[0]
    gh_cmd, gh_kwargs = calls[1]
    assert git_kwargs["shell"] is False
    assert gh_kwargs["shell"] is False
    assert isinstance(git_cmd, list)
    assert git_cmd[0] == "git"
    assert "--cached" in git_cmd
    assert "main" in git_cmd
    assert git_cmd[-1] == "--"
    assert all("git diff" not in part for part in git_cmd)
    assert gh_cmd == ["gh", "pr", "diff", "12"]


def test_revision_args_reject_option_injection(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_diff_from_git(tmp_path, base="--output=somewhere")
    with pytest.raises(ValueError):
        load_diff_from_git(tmp_path, commit_range="-p")
    with pytest.raises(ValueError):
        load_diff_from_git(tmp_path, base="main", commit_range="HEAD~1..HEAD")
    with pytest.raises(ValueError):
        load_diff_from_gh_pr(tmp_path, 0)
    with pytest.raises(ValueError):
        load_diff_from_gh_pr(tmp_path, True)  # type: ignore[arg-type]


def test_git_failure_is_a_diff_load_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="fatal: not a repository")

    monkeypatch.setattr("grok_pr_gate.intake.subprocess.run", fake_run)
    with pytest.raises(DiffLoadError):
        load_diff_from_git(tmp_path)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_load_diff_from_a_real_worktree(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        )

    git("init", "-b", "main")
    git("config", "user.email", "dev@example.com")
    git("config", "user.name", "Dev Example")
    git("config", "commit.gpgsign", "false")
    git("config", "core.autocrlf", "false")
    target = tmp_path / "src" / "auth.py"
    target.parent.mkdir()
    target.write_text("print(1)\n", encoding="utf-8")
    git("add", "src/auth.py")
    git("commit", "-m", "init")
    target.write_text("print(1)\nprint(2)\n", encoding="utf-8")

    bundle = load_diff_from_git(tmp_path)
    assert len(bundle.files) == 1
    assert bundle.files[0].path.replace("\\", "/") == "src/auth.py"
    assert bundle.files[0].additions >= 1
    assert bundle.floor_risk_tier == "security_sensitive"

    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM scratch\n", encoding="utf-8")
    git("add", "Dockerfile")
    staged = load_diff_from_git(tmp_path, staged=True)
    assert any(item.path == "Dockerfile" for item in staged.files)
    assert staged.floor_risk_tier == "gate_or_policy"


def test_cli_prints_help_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    main([])
    help_text = capsys.readouterr().out
    assert "grok-pr-gate" in help_text
    assert "fail-closed" in help_text

    with pytest.raises(SystemExit) as version_exit:
        main(["--version"])
    assert version_exit.value.code == 0
    assert "grok-pr-gate" in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_exit:
        main(["--help"])
    assert help_exit.value.code == 0
    assert "grok-pr-gate" in capsys.readouterr().out
