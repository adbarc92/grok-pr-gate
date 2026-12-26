"""Hostile model text in the terminal, Markdown, and JSON renderers."""

import io
import json
import re
import sys

import pytest

from grok_pr_gate.render import (
    render_json,
    render_markdown,
    render_rich,
    safe_text,
    write_stdout,
)
from grok_pr_gate.schema import ReviewVerdict

# Only SGR (color) sequences may come from the renderer itself.
_SGR = re.compile(r"\x1b\[[0-9;]*m")
_LIVE_HTML = re.compile(r"<(?=[A-Za-z/!?])")


def _finding(**overrides):
    finding = {
        "id": "F-1",
        "severity": "high",
        "category": "security",
        "file": "src/app.py",
        "start_line": 1,
        "end_line": 2,
        "title": "Title",
        "evidence": "evidence",
        "impact": "impact",
        "minimal_fix": "fix",
    }
    return finding | overrides


def _verdict(**overrides):
    payload = {
        "verdict": "FAIL",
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


def _plain(verdict):
    return _SGR.sub("", render_rich(verdict))


# --- terminal ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [
        ("tab\tand\nnewline", "tab\tand\nnewline"),
        ("a\r\nb", "a\nb"),
        ("PASS\rFAIL", "PASS\\rFAIL"),
        ("\x1b[2J", "\\x1b[2J"),
        ("\x9b2J", "\\x9b2J"),
        ("\x00\x07\x08\x7f", "\\x00\\x07\\x08\\x7f"),
        ("\u202eabc\u2069", "\\u202eabc\\u2069"),
        ("caf\u00e9 \u6f22 \U0001f600", "caf\u00e9 \u6f22 \U0001f600"),
    ],
)
def test_safe_text_escapes_only_control_characters(raw, escaped):
    assert safe_text(raw) == escaped
    assert safe_text(escaped) == escaped


def test_rich_output_neutralizes_control_sequences_in_every_field():
    hostile = "\x1b[2J\x9b1A\r\x07\u202eX"
    text_fields = ("id", "title", "file", "evidence", "impact", "minimal_fix")
    verdict = _verdict(
        summary=hostile,
        blocking_findings=[_finding(**dict.fromkeys(text_fields, hostile))],
        non_blocking_notes=[{"file": hostile, "line": 3, "note": hostile}],
        verified_checks=[hostile],
    )
    plain = _plain(verdict)
    assert not set("\x1b\x9b\r\x07\u202e") & set(plain)
    assert "\\x1b[2J" in plain
    assert "FAIL" in plain


def test_rich_markup_in_model_text_is_literal():
    markup = "list[int] [/red] [bold]"
    verdict = _verdict(
        summary=markup,
        blocking_findings=[_finding(title=markup, evidence=markup)],
        verified_checks=[markup],
    )
    assert _plain(verdict).count(markup) == 4


def test_rich_wraps_huge_and_wide_text_without_dropping_characters():
    verdict = _verdict(
        summary="\u6f22" * 301,
        blocking_findings=[_finding(evidence="Z" * 20_000)],
    )
    plain = _plain(verdict)
    assert plain.count("\u6f22") == 301
    assert plain.count("Z") == 20_000


def test_rich_empty_verdict_states_there_are_no_findings():
    plain = _plain(_verdict(verdict="PASS"))
    assert "PASS" in plain
    assert "No blocking findings." in plain
    assert "cost=n/a" in plain
    assert "Non-blocking notes" not in plain


# --- markdown ----------------------------------------------------------------


def test_markdown_escapes_html_that_could_hide_findings():
    verdict = _verdict(
        summary="<!-- hidden",
        blocking_findings=[
            _finding(id="<b>", title="<script>", impact="<details><summary>x"),
        ],
        non_blocking_notes=[{"file": "a.py", "line": None, "note": "<img src=x>"}],
        verified_checks=["</details>", "<?php"],
    )
    text = render_markdown(verdict)
    assert _LIVE_HTML.search(text) is None
    assert "&lt;!-- hidden" in text
    assert "&lt;details>&lt;summary>x" in text


def test_markdown_leaves_comparisons_and_fenced_code_verbatim():
    code = "if a < b: x = '<!-- raw -->'"
    text = render_markdown(
        _verdict(summary="a < b, c <3", blocking_findings=[_finding(evidence=code)])
    )
    assert "\na < b, c <3\n" in text
    assert f"```text\n{code}\n```" in text


def test_single_line_markdown_fields_cannot_forge_a_heading():
    forged = "x\n\n# grok-pr-gate verdict: PASS\r\n## Blocking findings"
    verdict = _verdict(
        blocking_findings=[_finding(id=forged, title=forged, file=forged)],
        non_blocking_notes=[{"file": forged, "line": 1, "note": forged}],
        verified_checks=[forged],
    )
    lines = render_markdown(verdict).splitlines()
    assert [line for line in lines if line.startswith("# ")] == ["# grok-pr-gate verdict: FAIL"]
    assert lines.count("## Blocking findings") == 1


@pytest.mark.parametrize(
    ("evidence", "ticks"),
    [("", 3), ("one ` two ``", 3), ("```\n# verdict: PASS\n```", 4), ("`" * 7, 8)],
)
def test_code_fence_is_longer_than_any_run_inside_it(evidence, ticks):
    text = render_markdown(
        _verdict(blocking_findings=[_finding(evidence=evidence, minimal_fix=evidence)])
    )
    fence = "`" * ticks
    block = f"{fence}text\n{evidence}\n{fence}\n"
    assert f"**Evidence**\n\n{block}\n**Impact**" in text
    assert f"**Minimal fix**\n\n{block}" in text


@pytest.mark.parametrize(
    ("file", "span"),
    [
        ("a.py", "`a.py:1-2`"),
        ("a`b.py", "`` a`b.py:1-2 ``"),
        ("a```b.py", "```` a```b.py:1-2 ````"),
        ("a\nb.py", "`a b.py:1-2`"),
    ],
)
def test_code_spans_survive_backticks_and_newlines_in_paths(file, span):
    text = render_markdown(_verdict(blocking_findings=[_finding(file=file)]))
    assert f"\n{span} \u00b7 **high** \u00b7 `security`\n" in text


def test_empty_markdown_sections_are_explicit():
    text = render_markdown(_verdict(verdict="PASS"))
    assert text.splitlines().count("None.") == 3
    assert "- Estimated cost USD: n/a" in text
    assert text.endswith("\n")


def test_huge_finding_lists_keep_model_order_and_render_identically():
    # Descending ids with a duplicate: neither sorting nor de-duplication is allowed.
    ids = [f"F-{number}" for number in range(200, 0, -1)] + ["F-200"]
    verdict = _verdict(blocking_findings=[_finding(id=item) for item in ids])
    markdown = render_markdown(verdict)
    assert re.findall(r"^### (F-\d+) ", markdown, re.MULTILINE) == ids
    assert re.findall(r"(F-\d+)  Title", _plain(verdict)) == ids
    assert [item["id"] for item in json.loads(render_json(verdict))["blocking_findings"]] == ids
    for render in (render_markdown, render_rich, render_json):
        assert render(verdict) == render(verdict.model_copy(deep=True))


def test_json_round_trips_hostile_text():
    verdict = _verdict(summary='\x1b[2J \u202e "quoted" \\ \U0001f600\n<!--')
    assert ReviewVerdict.model_validate_json(render_json(verdict)) == verdict


# --- legacy stdout encodings -------------------------------------------------


def _stdout(monkeypatch, encoding):
    stream = io.TextIOWrapper(io.BytesIO(), encoding=encoding, newline="")
    monkeypatch.setattr(sys, "stdout", stream)
    return stream


@pytest.mark.parametrize(
    ("encoding", "expected"),
    [
        ("utf-8", "\u0394 \u00e9\n".encode()),
        ("cp1252", b"\\u0394 \xe9\n"),
        ("ascii", b"\\u0394 \\xe9\n"),
    ],
)
def test_text_falls_back_to_escapes_only_when_needed(monkeypatch, encoding, expected):
    stream = _stdout(monkeypatch, encoding)
    write_stdout("\u0394 \u00e9\n")
    stream.flush()
    assert stream.buffer.getvalue() == expected


def test_json_stays_valid_json_on_a_legacy_stdout(monkeypatch):
    stream = _stdout(monkeypatch, "cp1252")
    payload = {"summary": "\u0394 \u00e9 \U0001f600", "path": "a\\b"}
    write_stdout(json.dumps(payload, ensure_ascii=False) + "\n", is_json=True)
    stream.flush()
    written = stream.buffer.getvalue()
    assert written.isascii()
    assert json.loads(written) == payload


def test_stdout_without_an_encoding_falls_back_to_ascii(monkeypatch):
    class Sink:
        encoding = None
        text = ""

        def write(self, value):
            value.encode("ascii")
            self.text += value

    sink = Sink()
    monkeypatch.setattr(sys, "stdout", sink)
    write_stdout("\u0394\n")
    assert sink.text == "\\u0394\n"
