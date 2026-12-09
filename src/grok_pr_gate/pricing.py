"""Token pricing for grok-4.7 and a hard ceiling on cumulative input tokens.

Rates were taken from https://docs.grok.com/developers/models on 2026-12-06.

``input_tokens`` is the total prompt size and already includes cached tokens.
Uncached tokens are ``max(0, input_tokens - cached_input_tokens)``. Cached
tokens are billed at the cached rate and are never also billed as uncached
input. If ``cached_input_tokens`` is larger than ``input_tokens``, only
``input_tokens`` cached tokens are billed.

A prompt of 200_000 tokens or more uses the doubled rate for every token in
that request, not only the tokens above the threshold.
"""

from decimal import Decimal

PRICING_SOURCE_URL = "https://docs.grok.com/developers/models"
SUPPORTED_MODEL = "grok-4.7"
PROMPT_TIER_THRESHOLD = 200_000

_MILLION = Decimal(1_000_000)
_RATE_UNDER = {
    "input": Decimal("2.00"),
    "cached": Decimal("0.50"),
    "output": Decimal("6.00"),
}
_RATE_200K = {
    "input": Decimal("4.00"),
    "cached": Decimal("1.00"),
    "output": Decimal("12.00"),
}


class BudgetExceededError(Exception):
    """Raised when a reservation would pass the input-token ceiling."""

    def __init__(self, *, used: int, requested: int, ceiling: int) -> None:
        self.used = used
        self.requested = requested
        self.ceiling = ceiling
        super().__init__(
            "input token budget exceeded: "
            f"used={used} requested={requested} ceiling={ceiling}"
        )


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    cached_input_tokens: int,
    output_tokens: int,
) -> tuple[float, bool]:
    """Return ``(cost_usd, crossed_200k_tier)`` for one grok-4.7 request.

    ``crossed_200k_tier`` is true when ``input_tokens >= 200_000``. The doubled
    rates then apply to uncached input, cached input, and output for the whole
    request.
    """
    if model != SUPPORTED_MODEL:
        raise ValueError(f"unsupported model: {model}")
    _require_non_negative("input_tokens", input_tokens)
    _require_non_negative("cached_input_tokens", cached_input_tokens)
    _require_non_negative("output_tokens", output_tokens)

    crossed = input_tokens >= PROMPT_TIER_THRESHOLD
    rates = _RATE_200K if crossed else _RATE_UNDER
    cached_billed = min(cached_input_tokens, input_tokens)
    uncached = input_tokens - cached_billed
    cost = (
        Decimal(uncached) * rates["input"]
        + Decimal(cached_billed) * rates["cached"]
        + Decimal(output_tokens) * rates["output"]
    ) / _MILLION
    return float(cost), crossed


class TokenBudgetGuard:
    """Cumulative input-token ceiling. The reservation is refused before the add."""

    def __init__(self, max_input_tokens: int = 150_000) -> None:
        _require_non_negative("max_input_tokens", max_input_tokens)
        self.max_input_tokens = max_input_tokens
        self.used_input_tokens = 0

    @property
    def used(self) -> int:
        return self.used_input_tokens

    @property
    def remaining(self) -> int:
        return self.max_input_tokens - self.used_input_tokens

    def add(self, input_tokens: int) -> None:
        """Count ``input_tokens`` or raise ``BudgetExceededError`` without counting them."""
        _require_non_negative("input_tokens", input_tokens)
        if self.used_input_tokens + input_tokens > self.max_input_tokens:
            raise BudgetExceededError(
                used=self.used_input_tokens,
                requested=input_tokens,
                ceiling=self.max_input_tokens,
            )
        self.used_input_tokens += input_tokens

    # Aliases so callers can say reserve/consume and mean the same check.
    reserve = add
    consume = add


def _require_non_negative(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if value < 0:
        raise ValueError(f"{name} must be >= 0")
