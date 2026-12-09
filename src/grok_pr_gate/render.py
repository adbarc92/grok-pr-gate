"""Render a review verdict for the terminal, JSON, or a GitHub comment."""

import io

from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from grok_pr_gate.schema import BlockingFinding, ReviewVerdict

_VERDICT_STYLE = {
    "PASS": "green",
    "FAIL": "red",
    "NEEDS_HUMAN": "yellow",
}


def render_rich(verdict: ReviewVerdict, console: Console | None = None) -> str:
    """Return colored terminal text. Also print it when ``console`` is set."""
    buffer = io.StringIO()
    capture = Console(
        file=buffer,
        force_terminal=True,
        color_system="standard",
        width=88,
        highlight=False,
    )
    _write_rich(verdict, capture)
    text = buffer.getvalue()
    if console is not None:
        _write_rich(verdict, console)
    return text


def render_json(verdict: ReviewVerdict) -> str:
    """Canonical JSON. Callers that print it may add a trailing newline."""
    return verdict.model_dump_json(indent=2)


def render_markdown(verdict: ReviewVerdict) -> str:
    """GitHub pull-request comment body."""
    usage = verdict.usage_and_cost
    cost = "n/a" if usage.estimated_cost_usd is None else f"{usage.estimated_cost_usd:.6f}"
    lines = [
        f"# grok-pr-gate verdict: {verdict.verdict}",
        "",
        f"**Risk tier:** `{verdict.risk_tier}`  ",
        f"**Model:** `{usage.model}`  ",
        f"**Billing:** `{usage.billing_mode}`",
        "",
        verdict.summary,
        "",
        "## Blocking findings",
        "",
    ]
    if not verdict.blocking_findings:
        lines.append("None.")
        lines.append("")
    for finding in verdict.blocking_findings:
        lines.extend(_finding_markdown(finding))
    lines.append("## Non-blocking notes")
    lines.append("")
    if not verdict.non_blocking_notes:
        lines.append("None.")
    for note in verdict.non_blocking_notes:
        where = note.file if note.line is None else f"{note.file}:{note.line}"
        lines.append(f"- `{where}` — {note.note}")
    lines.append("")
    lines.append("## Verified checks")
    lines.append("")
    if not verdict.verified_checks:
        lines.append("None.")
    for check in verdict.verified_checks:
        lines.append(f"- {check}")
    lines.extend(
        [
            "",
            "## Usage",
            "",
            f"- Input tokens: {usage.input_tokens}",
            f"- Cached input tokens: {usage.cached_input_tokens}",
            f"- Output tokens: {usage.output_tokens}",
            f"- Crossed 200k tier: {str(usage.crossed_200k_tier).lower()}",
            f"- Estimated cost USD: {cost}",
            f"- Pricing: {usage.pricing_source_url}",
            "",
        ]
    )
    return "\n".join(lines)


def _finding_markdown(finding: BlockingFinding) -> list[str]:
    location = f"{finding.file}:{finding.start_line}-{finding.end_line}"
    return [
        f"### {finding.id} — {finding.title}",
        "",
        f"`{location}` · **{finding.severity}** · `{finding.category}`",
        "",
        "**Evidence**",
        "",
        _fence(finding.evidence),
        "",
        "**Impact**",
        "",
        finding.impact,
        "",
        "**Minimal fix**",
        "",
        _fence(finding.minimal_fix),
        "",
    ]


def _fence(text: str) -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}text\n{text}\n{fence}"


def _write_rich(verdict: ReviewVerdict, console: Console) -> None:
    style = _VERDICT_STYLE[verdict.verdict]
    usage = verdict.usage_and_cost
    cost = "n/a" if usage.estimated_cost_usd is None else f"${usage.estimated_cost_usd:.6f}"
    header = Group(
        Text(verdict.verdict, style=f"bold {style}"),
        Text(verdict.summary),
        Text(f"Risk tier  {verdict.risk_tier}"),
        Text(f"Model      {usage.model}  ({usage.billing_mode})"),
        Text(
            "Tokens     "
            f"in={usage.input_tokens} cached={usage.cached_input_tokens} "
            f"out={usage.output_tokens}  cost={cost}"
        ),
        Text(
            "Tools      "
            f"{verdict.tool_trace_summary.tool_calls_count} calls  "
            f"200k tier={'yes' if usage.crossed_200k_tier else 'no'}"
        ),
    )
    console.print(Panel(header, title="grok-pr-gate", border_style=style))
    if not verdict.blocking_findings:
        console.print(Text("No blocking findings.", style="green"))
    for finding in verdict.blocking_findings:
        location = f"{finding.file}:{finding.start_line}-{finding.end_line}"
        body = Group(
            Text(f"{finding.severity}  {finding.category}  {location}", style="bold"),
            Text("Evidence", style="bold"),
            Text(finding.evidence),
            Text("Impact", style="bold"),
            Text(finding.impact),
            Text("Minimal fix", style="bold"),
            Text(finding.minimal_fix),
        )
        console.print(Panel(body, title=f"{finding.id}  {finding.title}", border_style="red"))
    if verdict.non_blocking_notes:
        console.print(Text("Non-blocking notes", style="bold"))
        for note in verdict.non_blocking_notes:
            where = note.file if note.line is None else f"{note.file}:{note.line}"
            console.print(Text(f"  {where}  {note.note}"))
    if verdict.verified_checks:
        console.print(Text("Verified checks", style="bold"))
        for check in verdict.verified_checks:
            console.print(Text(f"  {check}"))
