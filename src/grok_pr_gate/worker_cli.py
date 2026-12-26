"""Command-line entry point for the fenced headless Grok worker.

``grok-worker run ...`` and ``grok-pr-gate work ...`` share the arguments and
execution defined here. The process exit code is the report's exit code.
"""

import argparse
import os
import sys
import time
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.text import Text

from grok_pr_gate import __version__
from grok_pr_gate.render import safe_text, write_stdout
from grok_pr_gate.worker import (
    WORKER_EXIT_COULD_NOT_RUN,
    WORKER_MODES,
    WorkerReport,
    normalize_json_schema,
    run_worker,
    scrub_secrets,
)

_STATUS_STYLE = {
    "PASS": "green",
    "CHECKS_FAILED": "red",
    "TAMPERED": "red",
    "SCOPE_VIOLATION": "red",
    "TIMEOUT": "yellow",
    "COULD_NOT_RUN": "yellow",
}
_RICH_OUTPUT_CHARS = 1_500


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grok-worker",
        description="Run headless Grok inside a mechanical fence and grade the result.",
    )
    parser.add_argument("--version", action="version", version=f"grok-worker {__version__}")
    sub = parser.add_subparsers(dest="command")
    run = sub.add_parser("run", help="Run a fenced Grok worker and grade its edits")
    add_worker_arguments(run)
    return parser


def add_worker_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach worker options to ``parser`` (shared with ``grok-pr-gate work``)."""
    parser.add_argument(
        "--cwd", type=Path, default=Path("."), help="Workspace directory (default: .)"
    )
    prompt = parser.add_mutually_exclusive_group(required=True)
    prompt.add_argument("--prompt", help="Task prompt text")
    prompt.add_argument("--prompt-file", type=Path, help="File containing the task prompt")
    parser.add_argument("--mode", choices=WORKER_MODES, default="restricted")
    parser.add_argument("--model", default=None, help="Model id (default: GROK_MODEL or grok-4.7)")
    parser.add_argument("--effort", default=None, help="Reasoning effort passed to grok")
    parser.add_argument(
        "--freeze",
        action="append",
        default=None,
        metavar="PATH",
        help="Repo-relative path the worker must not touch (repeatable)",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=None,
        metavar="PATH",
        help="Repo-relative path the worker may edit (repeatable)",
    )
    parser.add_argument(
        "--check",
        action="append",
        default=None,
        metavar="COMMAND",
        help="Shell command that must exit 0 after a clean fence (repeatable)",
    )
    parser.add_argument("--timeout", type=_at_least_one, default=300, help="grok timeout (s)")
    parser.add_argument(
        "--check-timeout", type=_at_least_one, default=120, help="Per-check timeout (s)"
    )
    parser.add_argument("--max-turns", type=_at_least_one, default=12)
    parser.add_argument("--grok-bin", default=None, help="Path to the grok executable")
    parser.add_argument(
        "--json-schema",
        type=Path,
        default=None,
        metavar="PATH",
        help="JSON Schema file (a JSON object) passed to grok --json-schema",
    )
    parser.add_argument("--report", type=Path, default=None, help="Write the JSON report here")
    parser.add_argument(
        "--format", choices=("rich", "json"), default="rich", dest="output_format"
    )


def execute_worker_args(args: argparse.Namespace) -> int:
    """Run the worker for parsed ``args``, emit the report, and return the exit code."""
    model = args.model or os.getenv("GROK_MODEL", "").strip() or "grok-4.7"
    started = time.monotonic()
    try:
        json_schema = _load_json_schema_file(getattr(args, "json_schema", None))
        report = run_worker(
            cwd=args.cwd,
            prompt=args.prompt,
            prompt_file=args.prompt_file,
            mode=args.mode,
            model=model,
            effort=args.effort,
            freeze=args.freeze,
            allow=args.allow,
            checks=args.check,
            timeout=args.timeout,
            check_timeout=args.check_timeout,
            max_turns=args.max_turns,
            grok_bin=args.grok_bin,
            json_schema=json_schema,
        )
    except Exception as exc:
        message = scrub_secrets(str(exc) or exc.__class__.__name__)[:500]
        print(f"grok-worker: {message}", file=sys.stderr)
        report = WorkerReport(
            status="COULD_NOT_RUN",
            exit_code=WORKER_EXIT_COULD_NOT_RUN,
            mode=args.mode,
            model=model,
            effort=args.effort,
            cwd=str(args.cwd),
            changed_files=[],
            tampered_paths=[],
            scope_violations=[],
            check_results=[],
            worker_output="",
            usage_and_cost=None,
            duration_ms=int((time.monotonic() - started) * 1000),
            error=message,
            review_verdict=None,
        )
    return _emit(report, args.output_format, args.report)


def main(argv: list[str] | None = None) -> None:
    """Run the CLI. The worker result exits through ``SystemExit``."""
    parser = build_parser()
    raw = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(raw)
    if getattr(args, "command", None) != "run":
        parser.print_help(sys.stderr)
        raise SystemExit(WORKER_EXIT_COULD_NOT_RUN)
    raise SystemExit(execute_worker_args(args))


def render_worker_rich(report: WorkerReport, console: Console) -> None:
    style = _STATUS_STYLE.get(report.status, "yellow")
    lines = [
        Text(f"{report.status}  (exit {report.exit_code})", style=f"bold {style}"),
        Text(f"Mode       {report.mode}"),
        Text(f"Model      {report.model}  effort={report.effort or 'default'}"),
        Text(f"Workspace  {report.cwd}"),
        Text(f"Duration   {report.duration_ms} ms"),
    ]
    usage = report.usage_and_cost
    if usage is not None:
        cost = "n/a" if usage.estimated_cost_usd is None else f"${usage.estimated_cost_usd:.6f}"
        lines.append(
            Text(
                f"Tokens     in={usage.input_tokens} cached={usage.cached_input_tokens} "
                f"out={usage.output_tokens}  cost={cost}"
            )
        )
    if report.error:
        lines.append(Text(safe_text(f"Error      {report.error}"), style="red"))
    console.print(Panel(Group(*lines), title="grok-worker", border_style=style))

    _print_paths(console, "Changed files", report.changed_files, "")
    _print_paths(console, "Tampered paths", report.tampered_paths, "red")
    _print_paths(console, "Scope violations", report.scope_violations, "red")
    if report.check_results:
        console.print(Text("Checks", style="bold"))
        for check in report.check_results:
            if check.timed_out:
                label, check_style = "TIMEOUT", "yellow"
            elif check.exit_code == 0:
                label, check_style = "ok", "green"
            else:
                label, check_style = f"exit {check.exit_code}", "red"
            console.print(Text(safe_text(f"  [{label}] {check.command}"), style=check_style))
    if report.worker_output.strip():
        output = report.worker_output
        if len(output) > _RICH_OUTPUT_CHARS:
            output = "..." + output[-_RICH_OUTPUT_CHARS:]
        console.print(Panel(Text(safe_text(output)), title="Worker output", border_style="dim"))


def _print_paths(console: Console, title: str, paths: list[str], style: str) -> None:
    if not paths:
        return
    console.print(Text(title, style=f"bold {style}".strip()))
    for path in paths:
        console.print(Text(safe_text(f"  {path}"), style=style))


def _emit(report: WorkerReport, output_format: str, report_path: Path | None) -> int:
    exit_code = report.exit_code
    payload = report.model_dump_json(indent=2) + "\n"
    if report_path is not None:
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(payload, encoding="utf-8")
        except OSError:
            print("grok-worker: cannot write report file", file=sys.stderr)
            if exit_code == 0:
                exit_code = WORKER_EXIT_COULD_NOT_RUN
    if output_format == "json":
        write_stdout(payload, is_json=True)
    else:
        console = Console(highlight=False)
        if console.legacy_windows:
            # Captured text cannot use the Win32 color calls; raw ANSI would show as garbage.
            console = Console(highlight=False, color_system=None)
        with console.capture() as captured:
            render_worker_rich(report, console)
        write_stdout(captured.get())
    return exit_code


def _load_json_schema_file(path: Path | None) -> str | None:
    """Read and validate a ``--json-schema`` file, returning compact JSON.

    Raises ``ValueError`` (reported as ``COULD_NOT_RUN``) before ``grok`` can
    launch, so a bad ``--json-schema`` is never silently dropped. Messages omit
    the path and file contents.
    """
    if path is None:
        return None
    raw = str(path)
    if not raw.strip() or "\x00" in raw or raw.lstrip().startswith("-"):
        raise ValueError("invalid --json-schema path")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("cannot read --json-schema file") from exc
    try:
        return normalize_json_schema(text)
    except ValueError as exc:
        raise ValueError(f"invalid --json-schema file: {exc}") from exc


def _at_least_one(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return number


if __name__ == "__main__":
    main()
