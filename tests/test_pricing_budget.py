"""Pricing math for grok-4.7 and the input-token ceiling."""

import pytest

from grok_pr_gate.pricing import (
    PRICING_SOURCE_URL,
    BudgetExceededError,
    TokenBudgetGuard,
    estimate_cost_usd,
)


def test_pricing_source_is_the_official_models_page() -> None:
    assert PRICING_SOURCE_URL == "https://docs.grok.com/developers/models"


def test_under_200k_uses_base_rates() -> None:
    cost, crossed = estimate_cost_usd("grok-4.7", 100_000, 0, 50_000)
    assert crossed is False
    # 100_000 * $2 input + 50_000 * $6 output, per 1M tokens.
    assert cost == pytest.approx(0.5)

    # Output volume does not flip the tier. Only the prompt size does.
    cost, crossed = estimate_cost_usd("grok-4.7", 1_000, 0, 500_000)
    assert crossed is False
    assert cost == pytest.approx(1_000 * 2 / 1_000_000 + 500_000 * 6 / 1_000_000)

    cost, crossed = estimate_cost_usd("grok-4.7", 199_999, 0, 0)
    assert crossed is False
    assert cost == pytest.approx(199_999 * 2 / 1_000_000)


def test_at_200k_doubles_the_whole_request() -> None:
    cost, crossed = estimate_cost_usd("grok-4.7", 200_000, 0, 0)
    assert crossed is True
    # 200_000 * $4 / 1M, not the under-tier $2 rate.
    assert cost == pytest.approx(0.8)

    cost, crossed = estimate_cost_usd("grok-4.7", 200_000, 50_000, 1_000)
    assert crossed is True
    # Uncached 150_000 * $4 + cached 50_000 * $1 + output 1_000 * $12.
    assert cost == pytest.approx(0.662)


def test_cached_tokens_are_not_double_charged() -> None:
    cost, crossed = estimate_cost_usd("grok-4.7", 10_000, 4_000, 2_000)
    assert crossed is False
    # Uncached 6_000 * $2 + cached 4_000 * $0.50 + output 2_000 * $6.
    assert cost == pytest.approx(0.026)
    double_charged = (10_000 * 2 + 4_000 * 0.50 + 2_000 * 6) / 1_000_000
    assert cost != pytest.approx(double_charged)

    # input_tokens is the total prompt. Excess cached counts are not billed.
    cost, crossed = estimate_cost_usd("grok-4.7", 100, 150, 0)
    assert crossed is False
    assert cost == pytest.approx(100 * 0.50 / 1_000_000)


def test_zero_usage_is_free_and_under_the_tier() -> None:
    cost, crossed = estimate_cost_usd("grok-4.7", 0, 0, 0)
    assert cost == 0.0
    assert crossed is False


def test_invalid_usage_is_rejected() -> None:
    with pytest.raises(ValueError):
        estimate_cost_usd("grok-4", 1, 0, 0)
    with pytest.raises(ValueError):
        estimate_cost_usd("grok-4.7", -1, 0, 0)
    with pytest.raises(ValueError):
        estimate_cost_usd("grok-4.7", 1, -1, 0)
    with pytest.raises(ValueError):
        estimate_cost_usd("grok-4.7", 1, 0, -1)
    with pytest.raises(TypeError):
        estimate_cost_usd("grok-4.7", True, 0, 0)  # type: ignore[arg-type]


def test_budget_guard_raises_before_crossing_the_ceiling() -> None:
    guard = TokenBudgetGuard()
    assert guard.max_input_tokens == 150_000
    guard.add(150_000)
    assert guard.used == 150_000
    assert guard.remaining == 0
    with pytest.raises(BudgetExceededError) as raised:
        guard.add(1)
    assert guard.used_input_tokens == 150_000
    assert raised.value.used == 150_000
    assert raised.value.requested == 1
    assert raised.value.ceiling == 150_000

    fresh = TokenBudgetGuard(max_input_tokens=1_000)
    with pytest.raises(BudgetExceededError):
        fresh.reserve(1_001)
    assert fresh.used == 0
    fresh.consume(600)
    with pytest.raises(BudgetExceededError):
        fresh.add(500)
    assert fresh.used == 600
    fresh.add(400)
    assert fresh.used == 1_000
    fresh.add(0)
    assert fresh.remaining == 0


def test_budget_guard_rejects_negative_ceiling() -> None:
    with pytest.raises(ValueError):
        TokenBudgetGuard(max_input_tokens=-1)
