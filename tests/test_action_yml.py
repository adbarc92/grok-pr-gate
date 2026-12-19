"""Frozen contract and security tests for the GitHub Marketplace composite action.yml."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTION_PATH = REPO_ROOT / "action.yml"

VALID_BRANDING_COLORS = {
    "white",
    "yellow",
    "blue",
    "green",
    "orange",
    "red",
    "purple",
    "gray-dark",
}

EXPECTED_INPUTS = (
    "pr",
    "base",
    "backend",
    "model",
    "max-input-tokens",
    "format",
    "spec",
    "out",
    "xai-api-key",
)

EXPECTED_OUTPUTS = (
    "verdict",
    "exit-code",
    "report-path",
)


def _read_action() -> str:
    assert ACTION_PATH.is_file(), "action.yml must exist at repository root"
    return ACTION_PATH.read_text(encoding="utf-8")


def test_action_metadata_and_marketplace_branding() -> None:
    text = _read_action()
    assert re.search(r"^name:\s*['\"]?grok-pr-gate['\"]?\s*$", text, re.MULTILINE)
    desc_match = re.search(r"^description:\s*(.+)$", text, re.MULTILINE)
    assert desc_match is not None
    desc = desc_match.group(1).strip().strip("'\"")
    assert 10 <= len(desc) <= 125

    assert re.search(r"^branding:\s*$", text, re.MULTILINE)
    icon_match = re.search(r"^\s{2}icon:\s*['\"]?([a-z0-9-]+)['\"]?\s*$", text, re.MULTILINE)
    color_match = re.search(r"^\s{2}color:\s*['\"]?([a-z-]+)['\"]?\s*$", text, re.MULTILINE)
    assert icon_match is not None, "branding.icon is required for GitHub Marketplace"
    assert color_match is not None, "branding.color is required for GitHub Marketplace"
    assert color_match.group(1) in VALID_BRANDING_COLORS


def test_action_is_composite_with_expected_inputs_and_outputs() -> None:
    text = _read_action()
    assert re.search(r"^runs:\s*$", text, re.MULTILINE)
    assert re.search(r"^\s{2}using:\s*['\"]?composite['\"]?\s*$", text, re.MULTILINE)

    for name in EXPECTED_INPUTS:
        assert re.search(rf"^\s{{2}}{re.escape(name)}:\s*$", text, re.MULTILINE), (
            f"Missing input {name!r} in action.yml"
        )

    for name in EXPECTED_OUTPUTS:
        assert re.search(rf"^\s{{2}}{re.escape(name)}:\s*$", text, re.MULTILINE), (
            f"Missing output {name!r} in action.yml"
        )

    # Every composite run step must declare an explicit shell.
    run_blocks = re.findall(r"^\s+- .*?(?=^\s+- |\Z)", text, re.MULTILINE | re.DOTALL)
    for block in run_blocks:
        if re.search(r"^\s+run:\s*", block, re.MULTILINE):
            assert re.search(r"^\s+shell:\s*bash\s*$", block, re.MULTILINE), (
                f"Composite run step missing `shell: bash`: {block[:120]!r}"
            )


def test_action_avoids_shell_interpolation_of_inputs_and_pins_setup_uv() -> None:
    text = _read_action()
    # Never interpolate untrusted inputs.* directly inside shell `run:` scripts.
    for match in re.finditer(r"^\s+run:\s*\|?\s*\n((?:\s{8,}.*\n?)+)", text, re.MULTILINE):
        body = match.group(1)
        assert "${{ inputs." not in body, (
            f"Direct input interpolation in shell run block: {body!r}"
        )

    # Third-party actions must be pinned to a full 40-char commit SHA.
    for uses_match in re.finditer(r"^\s+uses:\s*([^\s#]+)", text, re.MULTILINE):
        ref = uses_match.group(1)
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", ref), (
            f"Action reference must be pinned to a 40-hex commit SHA: {ref!r}"
        )


def test_action_fails_closed_and_propagates_cli_exit_code() -> None:
    text = _read_action()
    assert "grok-pr-gate" in text
    assert "review" in text
    assert "exit-code=" in text
    assert "verdict=" in text
    assert "report-path=" in text
    # Action must return the CLI's real exit code (0/1/2), never swallow failures.
    assert 'exit "$EXIT_CODE"' in text or "exit $EXIT_CODE" in text
    # Rejects shell-injection style flags and requires bash strict mode.
    assert "set -euo pipefail" in text
    # No secrets printed or committed.
    assert "echo \"$XAI_API_KEY\"" not in text
    assert "echo $XAI_API_KEY" not in text
    # Stage 2 audit regression guards: isolated invocation, canonical out/spec containment, dotenv disabled, strict exit/verdict parity.
    assert "PYTHON_DOTENV_DISABLED=1" in text
    assert "dotenv.load_dotenv = lambda *a, **k: False" in text
    assert '"$VENV_PY" -I -c' in text
    assert "uv run --project" not in text
    assert "validate_rel_workspace_path" in text
    assert 'validate_rel_workspace_path "$INPUT_OUT"' in text
    assert 'validate_rel_workspace_path "$INPUT_SPEC"' in text
    assert "is_symlink()" in text
    assert "os.path.commonpath" in text
    assert 'elif [[ "$EXIT_CODE" == "1" && "$VERDICT" != "FAIL" && "$VERDICT" != "NEEDS_HUMAN" ]]; then' in text
    # K1: no absolute local paths or private repo names.
    lower = text.lower()
    for forbidden in ("c:\\users", "e:\\", "majorprojects", "nexus", "privatevault"):
        assert forbidden not in lower
