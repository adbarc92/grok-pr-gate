"""Mocked Grok Responses API loop."""

import json
from pathlib import Path

import pytest

from grok_pr_gate.backend_api import BackendError, build_review_prompt, review_with_api
from grok_pr_gate.intake import ChangedFile, DiffBundle, parse_unified_diff
from grok_pr_gate.pricing import PRICING_SOURCE_URL

SECRET = "xai-supersecretkey123"

DIFF = """\
diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1 @@
-old
+new
"""


class _NS:
    def __init__(self, **kwargs: object) -> None:
        self.__dict__.update(kwargs)


class _Responses:
    def __init__(self, script: list[object]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, object]] = []

    def create(self, **kwargs: object) -> object:
        self.calls.append(kwargs)
        if not self.script:
            raise RuntimeError("no scripted response")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _Client:
    def __init__(self, responses: _Responses) -> None:
        self.responses = responses


def _verdict_json(**overrides: object) -> str:
    payload: dict[str, object] = {
        "verdict": "PASS",
        "risk_tier": "standard",
        "summary": "No blocking findings.",
        "blocking_findings": [],
        "non_blocking_notes": [],
        "verified_checks": ["diff parsed"],
        "tool_trace_summary": {"tool_calls_count": 99, "files_inspected": ["fake.py"]},
        "usage_and_cost": {
            "model": "grok-4.7",
            "billing_mode": "api_payg",
            "input_tokens": 999,
            "cached_input_tokens": 999,
            "output_tokens": 999,
            "crossed_200k_tier": True,
            "estimated_cost_usd": 12.0,
            "pricing_source_url": "https://example.invalid/pricing",
        },
    }
    payload.update(overrides)
    return json.dumps(payload)


def _usage(incoming: int, outgoing: int = 5, cached: int = 0) -> _NS:
    return _NS(
        input_tokens=incoming,
        output_tokens=outgoing,
        input_tokens_details=_NS(cached_tokens=cached),
    )


def _function_call(response_id: str = "resp_1") -> _NS:
    call = _NS(type="function_call", name="list_changed_files", arguments="{}", call_id="call_1")
    return _NS(id=response_id, output=[call], usage=_usage(10, 4, 0))


def _verdict_response(response_id: str = "resp_2", text: str | None = None) -> _NS:
    body = text if text is not None else _verdict_json()
    message = _NS(type="message", content=[_NS(type="output_text", text=body)])
    return _NS(id=response_id, output=[message], output_text=body, usage=_usage(12, 6, 1))


def _review(client: _Client, tmp_path: Path, **kwargs: object):
    bundle = parse_unified_diff(DIFF)
    return review_with_api(
        bundle,
        repo_root=tmp_path,
        client=client,
        api_key=SECRET,
        **kwargs,
    )


def test_multi_turn_function_call_then_schema_verdict(tmp_path: Path) -> None:
    responses = _Responses([_function_call(), _verdict_response()])
    verdict, code = _review(_Client(responses), tmp_path)
    assert code == 0
    assert verdict.verdict == "PASS"
    assert verdict.tool_trace_summary.tool_calls_count == 1
    assert verdict.tool_trace_summary.files_inspected == ["src/app.py"]
    assert verdict.usage_and_cost.billing_mode == "api_payg"
    assert verdict.usage_and_cost.model == "grok-4.7"
    assert verdict.usage_and_cost.input_tokens == 22
    assert verdict.usage_and_cost.cached_input_tokens == 1
    assert verdict.usage_and_cost.output_tokens == 10
    assert verdict.usage_and_cost.pricing_source_url == PRICING_SOURCE_URL
    assert verdict.usage_and_cost.crossed_200k_tier is False
    assert SECRET not in verdict.model_dump_json()

    first, second = responses.calls
    assert "previous_response_id" not in first
    assert first["tool_choice"] == "auto"
    tools = first["tools"]
    assert isinstance(tools, list)
    assert any(tool.get("name") == "list_changed_files" for tool in tools)
    assert second["previous_response_id"] == "resp_1"
    assert second["tool_choice"] == "auto"
    sent = second["input"]
    assert isinstance(sent, list)
    assert sent[0]["type"] == "function_call_output"
    assert sent[0]["call_id"] == "call_1"
    assert "src/app.py" in sent[0]["output"]
    text_format = second["text"]["format"]
    assert text_format["type"] == "json_schema"
    assert text_format["name"] == "review_verdict"
    assert text_format["strict"] is True
    assert text_format["schema"]["type"] == "object"


def test_turn_one_direct_verdict_sends_json_schema(tmp_path: Path) -> None:
    responses = _Responses([_verdict_response()])
    verdict, code = _review(_Client(responses), tmp_path)
    assert code == 0
    assert verdict.verdict == "PASS"
    assert verdict.tool_trace_summary.tool_calls_count == 0
    assert len(responses.calls) == 1
    text_format = responses.calls[0]["text"]["format"]
    assert text_format["type"] == "json_schema"
    assert text_format["name"] == "review_verdict"
    assert text_format["strict"] is True


def _bundle(hunk: str) -> DiffBundle:
    return DiffBundle(
        files=(
            ChangedFile(
                path="src/app.py",
                status="modified",
                additions=1,
                deletions=0,
                hunk_text=hunk,
            ),
        ),
        floor_risk_tier="standard",
    )


def test_api_prompt_inlines_small_diffs_and_omits_large_ones() -> None:
    small = build_review_prompt(_bundle("+ok\n"), None, channel="api")
    assert "+ok" in small
    assert "get_diff_hunk(path)" not in small
    assert "starts with the root directory" not in small
    assert "exception handler that grants access" not in small
    assert "path-containment bypasses" in small
    assert "fail-open error handling" in small

    exact = "y" * 12_000
    assert exact in build_review_prompt(_bundle(exact), None, channel="api")

    big = "x" * 12_001
    large = build_review_prompt(_bundle(big), None, channel="api")
    assert big not in large
    assert "Diff:" not in large
    assert "get_diff_hunk(path)" in large
    assert big in build_review_prompt(_bundle(big), None, channel="cli")


def test_budget_exceeded_is_backend_error(tmp_path: Path) -> None:
    responses = _Responses([_function_call()])
    with pytest.raises(BackendError, match="budget") as caught:
        _review(_Client(responses), tmp_path, max_input_tokens=5)
    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None
    assert len(responses.calls) == 1


def test_max_turns_exhausted_without_a_verdict(tmp_path: Path) -> None:
    responses = _Responses([_function_call("resp_1"), _function_call("resp_2")])
    with pytest.raises(BackendError, match="max turns") as caught:
        _review(_Client(responses), tmp_path, max_turns=2)
    assert SECRET not in str(caught.value)
    assert len(responses.calls) == 2
    assert responses.calls[1]["tool_choice"] == "none"
    assert responses.calls[1]["previous_response_id"] == "resp_1"
    assert responses.calls[1]["text"]["format"]["name"] == "review_verdict"


def test_missing_api_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)

    def _fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("OpenAI client should not be constructed")

    monkeypatch.setattr("grok_pr_gate.backend_api.OpenAI", _fail)
    bundle = parse_unified_diff(DIFF)
    with pytest.raises(BackendError, match="XAI_API_KEY") as caught:
        review_with_api(bundle, repo_root=tmp_path)
    assert SECRET not in str(caught.value)


def test_invalid_json_and_schema_failure(tmp_path: Path) -> None:
    malformed = _Responses([_verdict_response(text="not-json")])
    with pytest.raises(BackendError, match="schema") as caught:
        _review(_Client(malformed), tmp_path)
    assert "not-json" not in str(caught.value)
    assert SECRET not in str(caught.value)

    incomplete = _Responses([_verdict_response(text='{"verdict":"PASS"}')])
    with pytest.raises(BackendError, match="schema"):
        _review(_Client(incomplete), tmp_path)


def test_sdk_errors_do_not_leak_the_api_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class _Boom:
        def __init__(self, *_args: object, **kwargs: object) -> None:
            raise RuntimeError(f"rejected {kwargs.get('api_key')}")

    monkeypatch.setattr("grok_pr_gate.backend_api.OpenAI", _Boom)
    monkeypatch.setenv("XAI_API_KEY", SECRET)
    bundle = parse_unified_diff(DIFF)
    with pytest.raises(BackendError) as caught:
        review_with_api(bundle, repo_root=tmp_path)
    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None

    responses = _Responses([RuntimeError(f"HTTP 401 {SECRET}")])
    with pytest.raises(BackendError) as caught:
        _review(_Client(responses), tmp_path)
    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None
