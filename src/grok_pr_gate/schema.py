"""Fail-closed merge-gate verdicts and the strict JSON schema sent to Grok."""

from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2

RiskTier = Literal["standard", "security_sensitive", "gate_or_policy"]
VerdictLabel = Literal["PASS", "FAIL", "NEEDS_HUMAN"]

# standard < security_sensitive < gate_or_policy. A floor can only move up.
RISK_TIER_ORDER: tuple[RiskTier, ...] = (
    "standard",
    "security_sensitive",
    "gate_or_policy",
)


def risk_rank(tier: str) -> int:
    """Return the ordinal of a risk tier. Unknown tiers raise ``ValueError``."""
    try:
        return RISK_TIER_ORDER.index(cast(RiskTier, tier))
    except ValueError as exc:
        raise ValueError(f"unknown risk tier: {tier}") from exc


class _StrictModel(BaseModel):
    # strict: no bool<->int coercion, matching the JSON schema sent to Grok.
    model_config = ConfigDict(extra="forbid", strict=True)


class BlockingFinding(_StrictModel):
    id: str
    severity: Literal["critical", "high"]
    category: Literal["security", "correctness", "fail_open", "spec_drift", "data_loss"]
    file: str
    start_line: int
    end_line: int
    title: str
    evidence: str
    impact: str
    minimal_fix: str


class NonBlockingNote(_StrictModel):
    file: str
    line: int | None
    note: str


class ToolTraceSummary(_StrictModel):
    tool_calls_count: int
    files_inspected: list[str]


class UsageAndCost(_StrictModel):
    model: str
    billing_mode: Literal["api_payg", "subscription_cli"]
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    crossed_200k_tier: bool
    estimated_cost_usd: float | None
    pricing_source_url: str


class ReviewVerdict(_StrictModel):
    verdict: VerdictLabel
    risk_tier: RiskTier
    summary: str
    blocking_findings: list[BlockingFinding]
    non_blocking_notes: list[NonBlockingNote]
    verified_checks: list[str]
    tool_trace_summary: ToolTraceSummary
    usage_and_cost: UsageAndCost


def enforce_verdict_invariants(
    verdict: ReviewVerdict,
    floor_risk_tier: str,
) -> tuple[ReviewVerdict, int]:
    """Apply fail-closed rules and return ``(verdict, exit_code)``.

    The risk tier is raised to ``floor_risk_tier`` when the model returned a
    lower tier. It is never lowered. A ``PASS`` that still carries blocking
    findings is rewritten to ``FAIL``.

    Exit code is ``EXIT_PASS`` (0) only when the resulting verdict is ``PASS``
    and there are no blocking findings. ``FAIL`` and ``NEEDS_HUMAN``, and any
    verdict that still has blocking findings, return ``EXIT_FAIL`` (1).
    ``EXIT_ERROR`` (2) is reserved for execution, config, and schema failures
    raised by callers; this function raises ``ValueError`` for an unknown floor.
    """
    floor_rank = risk_rank(floor_risk_tier)
    if risk_rank(verdict.risk_tier) < floor_rank:
        verdict.risk_tier = cast(RiskTier, floor_risk_tier)
    if verdict.blocking_findings and verdict.verdict == "PASS":
        verdict.verdict = "FAIL"

    findings = len(verdict.blocking_findings)
    if verdict.verdict == "PASS" and findings == 0:
        return verdict, EXIT_PASS
    if verdict.verdict in ("FAIL", "NEEDS_HUMAN") or findings > 0:
        return verdict, EXIT_FAIL
    return verdict, EXIT_ERROR


def verdict_json_schema() -> dict[str, Any]:
    """JSON Schema for Grok structured outputs (``text.format`` ``json_schema``).

    Nested models are emitted under ``$defs``. Every object node sets
    ``additionalProperties`` to false and lists every property in ``required``,
    which is what strict JSON Schema mode demands.
    """
    schema = ReviewVerdict.model_json_schema()
    schema.pop("$schema", None)
    _tighten_strict_schema(schema)
    return schema


def _tighten_strict_schema(node: Any) -> None:
    if isinstance(node, dict):
        is_object = node.get("type") == "object" or "properties" in node
        if is_object and "$ref" not in node:
            node["additionalProperties"] = False
            properties = node.get("properties")
            if isinstance(properties, dict):
                node["required"] = list(properties)
        for value in node.values():
            _tighten_strict_schema(value)
    elif isinstance(node, list):
        for item in node:
            _tighten_strict_schema(item)
