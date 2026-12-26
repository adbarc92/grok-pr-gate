"""Headless Grok Build CLI backend (subscription billing).

The child process is read-only and non-interactive. Third-party Claude and
Cursor hooks are turned off so a headless run cannot hang on a local hook.

``--sandbox read-only`` is not used: on Windows this build warns that sandbox
enforcement is absent and the profile is not applied. ``--permission-mode plan``
returns JSON and does not wait for approval.
"""

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from grok_pr_gate.backend_api import (
    SYSTEM_PROMPT,
    BackendError,
    _parse_verdict_text,
    build_review_prompt,
)
from grok_pr_gate.intake import DiffBundle
from grok_pr_gate.pricing import PRICING_SOURCE_URL, SUPPORTED_MODEL, estimate_cost_usd
from grok_pr_gate.schema import (
    ReviewVerdict,
    UsageAndCost,
    enforce_verdict_invariants,
    verdict_json_schema,
)

DEFAULT_TIMEOUT_SECONDS = 180
_OBJECT_START = re.compile(r'\{\s*"')
_HOOK_ENV = {
    "GROK_CLAUDE_HOOKS_ENABLED": "false",
    "GROK_CLAUDE_MCPS_ENABLED": "false",
    "GROK_CURSOR_HOOKS_ENABLED": "false",
}
_SAFE_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")
_STRIPPED_ENV_NAMES = frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "SSH_AUTH_SOCK",
    }
)


def review_with_cli(
    diff_bundle: DiffBundle,
    *,
    repo_root: Path,
    model: str = "grok-4.7",
    spec_text: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    max_turns: int = 8,
    grok_bin: str | None = None,
) -> tuple[ReviewVerdict, int]:
    """Run ``grok --prompt-file`` in plan mode and parse the JSON verdict envelope."""
    root = Path(repo_root)
    if not root.is_dir():
        raise BackendError("repo_root is not a directory")
    if timeout < 1:
        raise BackendError("timeout must be >= 1")
    if max_turns < 1:
        raise BackendError("max_turns must be >= 1")
    if not isinstance(model, str) or not _SAFE_MODEL_RE.fullmatch(model):
        raise BackendError("invalid model identifier")

    executable = grok_bin if grok_bin else grok_executable()
    prompt = SYSTEM_PROMPT + "\n\n" + build_review_prompt(diff_bundle, spec_text, channel="cli")
    schema_arg = json.dumps(verdict_json_schema(), separators=(",", ":"))
    # A large diff passed with -p exceeds the Windows 32,767-character command line.
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".md",
        delete=False,
        encoding="utf-8",
    )
    temp_path = handle.name
    try:
        handle.write(prompt)
        handle.close()
        cmd = [
            executable,
            "--cwd",
            str(root),
            "--model",
            model,
            "--no-memory",
            "--no-subagents",
            "--disable-web-search",
            "--permission-mode",
            "plan",
            "--output-format",
            "json",
            "--max-turns",
            str(max_turns),
            "--json-schema",
            schema_arg,
            "--prompt-file",
            temp_path,
        ]
        env = {k: v for k, v in os.environ.items() if k.upper() not in _STRIPPED_ENV_NAMES}
        env.update(_HOOK_ENV)
        try:
            completed = subprocess.run(
                cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                check=False,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired:
            raise BackendError("grok timed out") from None
        except OSError:
            raise BackendError("cannot run grok") from None

        if completed.returncode != 0:
            raise BackendError(f"grok exited {completed.returncode}")

        envelope = _load_envelope(completed.stdout or "")
        if _reports_error(envelope):
            raise BackendError("grok reported an error")
        verdict = _verdict_from_envelope(envelope)
        verdict.usage_and_cost = _usage_from_envelope(envelope, model)
        return enforce_verdict_invariants(verdict, diff_bundle.floor_risk_tier)
    finally:
        if not handle.closed:
            handle.close()
        try:
            os.remove(temp_path)
        except OSError:
            pass


def grok_executable() -> str:
    """Return the ``grok`` binary path, or raise ``BackendError``."""
    found = shutil.which("grok")
    if found:
        return found
    name = "grok.exe" if os.name == "nt" else "grok"
    fallback = Path.home() / ".grok" / "bin" / name
    if fallback.is_file():
        return str(fallback)
    raise BackendError("grok binary not found")


def _verdict_from_envelope(envelope: dict[str, Any]) -> ReviewVerdict:
    structured = envelope.get("structured_output")
    if isinstance(structured, dict):
        try:
            return ReviewVerdict.model_validate(structured)
        except Exception:
            raise BackendError("verdict JSON did not match the schema") from None
    if structured is not None:
        # A text fallback must not mask an invalid structured verdict of any type.
        raise BackendError("verdict JSON did not match the schema")
    text = envelope.get("result")
    if not isinstance(text, str) or not text.strip():
        alt = envelope.get("text")
        text = alt if isinstance(alt, str) else ""
    if not text.strip():
        raise BackendError("verdict JSON did not match the schema")
    return _parse_verdict_text(text)


def _usage_from_envelope(envelope: dict[str, Any], model: str) -> UsageAndCost:
    usage = envelope.get("usage")
    if not isinstance(usage, dict):
        usage = {}
    raw_input = _int_field(usage, "input_tokens", "inputTokens", "prompt_tokens")
    outgoing = _int_field(usage, "output_tokens", "outputTokens", "completion_tokens")
    cached = _int_field(usage, "cached_input_tokens", "cache_read_input_tokens", "cacheReadTokens")
    details = usage.get("input_tokens_details")
    if cached == 0 and isinstance(details, dict):
        cached = _int_field(details, "cached_tokens", "cached_input_tokens")
    # CLI usage.input_tokens is uncached. Total input is uncached plus cache reads
    # when total_tokens is that sum, or when the cache count already exceeds it.
    total_tokens = _optional_int(usage, "total_tokens", "totalTokens")
    if total_tokens is None:
        total_tokens = _optional_int(envelope, "total_tokens", "totalTokens")
    incoming = raw_input
    if (
        total_tokens is not None and total_tokens == raw_input + cached + outgoing
    ) or cached > raw_input:
        incoming = raw_input + cached
    cost = _finite_cost(envelope.get("total_cost_usd"))
    crossed = incoming >= 200_000
    if model == SUPPORTED_MODEL:
        try:
            estimated, flag = estimate_cost_usd(model, incoming, cached, outgoing)
        except ValueError:
            raise BackendError("invalid usage counts") from None
        crossed = flag
        if cost is None:
            cost = estimated
    return UsageAndCost(
        model=model,
        billing_mode="subscription_cli",
        input_tokens=incoming,
        cached_input_tokens=cached,
        output_tokens=outgoing,
        crossed_200k_tier=crossed,
        estimated_cost_usd=cost,
        pricing_source_url=PRICING_SOURCE_URL,
    )


def _load_envelope(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    if not text:
        raise BackendError("grok returned invalid JSON")
    # ValueError covers integers past the digit limit, RecursionError deep nesting.
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = _extract_json_object(text)
    if not isinstance(data, dict):
        raise BackendError("grok returned invalid JSON")
    return data


def _extract_json_object(text: str) -> dict[str, Any]:
    decoder = json.JSONDecoder()
    found: dict[str, Any] | None = None
    index = 0
    length = len(text)
    while index < length:
        pos = text.find("{", index)
        if pos == -1:
            break
        # Valid JSON objects begin with a quoted key or immediate '}' after optional whitespace.
        look = pos + 1
        # isspace matches the \s in _OBJECT_START, so no candidate object is skipped here.
        while look < length and text[look].isspace():
            look += 1
        if look >= length or text[look] not in '"}':
            index = pos + 1
            continue
        try:
            parsed, end = decoder.raw_decode(text, pos)
        except (ValueError, RecursionError):
            if _OBJECT_START.match(text, pos):
                # A truncated or corrupt object. Scanning on would accept an object
                # nested inside it as the envelope and lose its is_error flag.
                raise BackendError("grok returned invalid JSON") from None
            index = pos + 1
            continue
        if isinstance(parsed, dict) and _looks_like_envelope(parsed):
            # The last envelope wins, but never over one that reported an error.
            if found is None or not _reports_error(found):
                found = parsed
        # Resume after the decoded value so nested objects cannot stand in for it.
        index = end
    if found is None:
        raise BackendError("grok returned invalid JSON")
    return found


def _looks_like_envelope(parsed: dict[str, Any]) -> bool:
    return any(
        key in parsed for key in ("is_error", "result", "structured_output", "text")
    )


def _reports_error(envelope: dict[str, Any]) -> bool:
    """Only an absent, null, or false ``is_error`` counts as success.

    Identity, not equality: ``0 == False``, so a malformed numeric flag would pass.
    """
    flag = envelope.get("is_error")
    return not (flag is None or flag is False)


def _finite_cost(value: Any) -> float | None:
    """Return a usable reported cost. ``json`` accepts NaN, Infinity, and huge ints."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        cost = float(value)
    except OverflowError:
        return None
    return cost if math.isfinite(cost) and cost >= 0 else None


def _optional_int(mapping: dict[str, Any], *names: str) -> int | None:
    for name in names:
        value = mapping.get(name)
        if isinstance(value, bool) or not isinstance(value, int | float):
            continue
        if value < 0 or (isinstance(value, float) and not math.isfinite(value)):
            raise BackendError("invalid usage counts")
        return int(value)
    return None


def _int_field(mapping: dict[str, Any], *names: str) -> int:
    return _optional_int(mapping, *names) or 0
