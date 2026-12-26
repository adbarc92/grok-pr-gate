"""Command-line entry point for fail-closed Grok pull-request review."""

import argparse
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

from grok_pr_gate import __version__, worker_cli
from grok_pr_gate.backend_api import DEFAULT_BASE_URL, BackendError, review_with_api
from grok_pr_gate.backend_cli import review_with_cli
from grok_pr_gate.intake import (
    DiffBundle,
    DiffLoadError,
    load_diff_from_file,
    load_diff_from_gh_pr,
    load_diff_from_git,
)
from grok_pr_gate.render import render_json, render_markdown, render_rich, write_stdout
from grok_pr_gate.schema import EXIT_ERROR, ReviewVerdict, enforce_verdict_invariants
from grok_pr_gate.tools import MAX_FILE_BYTES, is_secret_relpath, path_is_inside

_KEY_RE_SOURCE = (
    r"(?:xai-[A-Za-z0-9_\-]{6,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16})"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grok-pr-gate",
        description=(
            "Cross-family adversarial PR review and fail-closed merge gating "
            "powered by Grok."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"grok-pr-gate {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    review = sub.add_parser("review", help="Review a diff and emit a fail-closed verdict")
    review.add_argument("--repo-root", default=".", help="Repository root (default: .)")
    intake = review.add_mutually_exclusive_group()
    intake.add_argument("--base", help="Git ref to diff against")
    intake.add_argument("--staged", action="store_true", help="Review the staged diff")
    intake.add_argument("--commit-range", help="Commit range A..B")
    intake.add_argument("--diff", type=Path, help="Unified diff file")
    intake.add_argument("--pr", type=int, help="GitHub pull request number")
    review.add_argument("--spec", type=Path, help="Optional spec, ADR, or standards file")
    _add_common(review)

    demo = sub.add_parser("demo", help="Review a bundled fixture diff")
    demo.add_argument(
        "--case",
        choices=("planted-fail-open", "clean-refactor"),
        default="planted-fail-open",
    )
    _add_common(demo)

    work = sub.add_parser(
        "work",
        help="Run a fenced headless Grok worker and grade its workspace edits",
    )
    worker_cli.add_worker_arguments(work)
    return parser


def main(argv: list[str] | None = None) -> None:
    """Run the CLI. Review results exit through ``SystemExit``."""
    load_dotenv(override=False)
    parser = build_parser()
    raw = sys.argv[1:] if argv is None else argv
    if not raw:
        parser.print_help()
        return
    args = parser.parse_args(raw)
    if getattr(args, "command", None) is None:
        parser.print_help()
        return
    if args.command == "work":
        # Worker exit codes (0/1/2/3/75/124) pass through untouched; the generic
        # handler below would collapse errors to EXIT_ERROR (2), i.e. TAMPERED.
        raise SystemExit(worker_cli.execute_worker_args(args))
    try:
        code = _dispatch(args)
    except Exception as exc:
        print(_safe_error(exc), file=sys.stderr)
        raise SystemExit(EXIT_ERROR) from None
    raise SystemExit(code)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--backend",
        choices=("auto", "cli", "api"),
        default="auto",
        help="auto uses api when XAI_API_KEY is set, otherwise cli",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Model id (default: GROK_MODEL or grok-4.7)",
    )
    parser.add_argument(
        "--format",
        choices=("rich", "json", "markdown"),
        default="rich",
        dest="output_format",
    )
    parser.add_argument("--out", type=Path, help="Also write the rendered verdict to this path")
    parser.add_argument("--max-turns", type=_at_least_one, default=8)
    parser.add_argument("--max-input-tokens", type=_non_negative, default=150_000)
    parser.add_argument("--timeout", type=_at_least_one, default=180)


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "review":
        root = Path(args.repo_root)
        bundle = _load_review_diff(root, args)
        spec = _read_spec(root, args.spec) if args.spec is not None else None
    elif args.command == "demo":
        fixtures = _fixtures_dir()
        root = fixtures / "sample-repo"
        bundle = load_diff_from_file(fixtures / f"{args.case}.diff")
        spec = None
    else:
        raise BackendError("unknown command")
    verdict, _backend_code = _run_backend(args, root, bundle, spec)
    verdict, code = enforce_verdict_invariants(verdict, bundle.floor_risk_tier)
    _emit(verdict, args.output_format, args.out)
    return code


def _run_backend(
    args: argparse.Namespace,
    root: Path,
    bundle: DiffBundle,
    spec: str | None,
) -> tuple[ReviewVerdict, int]:
    backend = _select_backend(args.backend)
    # CI often exports unset inputs as empty strings. Treat those as unset.
    model = args.model or os.getenv("GROK_MODEL", "").strip() or "grok-4.7"
    if backend == "api":
        return review_with_api(
            bundle,
            repo_root=root,
            model=model,
            spec_text=spec,
            max_turns=args.max_turns,
            max_input_tokens=args.max_input_tokens,
            base_url=os.getenv("XAI_BASE_URL", "").strip() or DEFAULT_BASE_URL,
        )
    return review_with_cli(
        bundle,
        repo_root=root,
        model=model,
        spec_text=spec,
        timeout=args.timeout,
        max_turns=args.max_turns,
    )


def _select_backend(choice: str) -> str:
    if choice == "auto":
        if os.getenv("XAI_API_KEY", "").strip():
            return "api"
        return "cli"
    return choice


def _load_review_diff(root: Path, args: argparse.Namespace) -> DiffBundle:
    if args.diff is not None:
        return load_diff_from_file(args.diff)
    if args.pr is not None:
        return load_diff_from_gh_pr(root, args.pr)
    if args.commit_range is not None:
        return load_diff_from_git(root, commit_range=args.commit_range)
    if args.base is not None:
        return load_diff_from_git(root, base=args.base)
    if args.staged:
        return load_diff_from_git(root, staged=True)
    return load_diff_from_git(root)


def _read_spec(repo_root: Path, spec: Path) -> str:
    root = repo_root.resolve()
    path = spec if spec.is_absolute() else root / spec
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError, ValueError):
        raise BackendError("cannot resolve spec file") from None
    # Judge the link target, not only the link name, even when it is outside the repo.
    try:
        rel = resolved.relative_to(root).as_posix()
    except ValueError:
        rel = resolved.as_posix()
    if is_secret_relpath(rel) or path.name.casefold() == ".env":
        raise BackendError("spec path is a secret file")
    if not path_is_inside(root, resolved):
        raise BackendError("spec path escapes repository root")
    if not resolved.is_file():
        raise BackendError("spec file not found")
    try:
        if resolved.stat().st_size > MAX_FILE_BYTES:
            raise BackendError("spec file exceeds size limit")
        data = resolved.read_bytes()
    except OSError:
        raise BackendError("cannot read spec file") from None
    if b"\x00" in data:
        raise BackendError("spec file is binary")
    text = data.decode("utf-8-sig")
    if len(text) > 100_000:
        text = text[:100_000] + "\n# spec truncated\n"
    return text


def _fixtures_dir() -> Path:
    candidates = [
        Path.cwd() / "fixtures",
        Path(__file__).resolve().parents[2] / "fixtures",
    ]
    for candidate in candidates:
        marker = candidate / "sample-repo" / "app" / "storage.py"
        if marker.is_file():
            return candidate
    raise BackendError("bundled fixtures are not available")


def _emit(verdict: ReviewVerdict, output_format: str, out_path: Path | None) -> None:
    if output_format == "json":
        text = render_json(verdict)
    elif output_format == "markdown":
        text = render_markdown(verdict)
    else:
        text = render_rich(verdict)
    payload = text if text.endswith("\n") else text + "\n"
    if out_path is not None:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
        except OSError:
            raise BackendError("cannot write output file") from None
    write_stdout(payload, is_json=output_format == "json")


def _safe_error(exc: BaseException) -> str:
    text = str(exc) or exc.__class__.__name__
    env_key = os.environ.get("XAI_API_KEY", "").strip()
    if env_key and len(env_key) >= 8:
        text = text.replace(env_key, "[redacted]")
    text = re.sub(_KEY_RE_SOURCE, "[redacted]", text)
    text = text.replace("\x00", "")
    if isinstance(exc, DiffLoadError) and len(text) > 500:
        text = text[:500]
    elif len(text) > 500:
        text = text[:500]
    return text or "review failed"


def _at_least_one(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return number


def _non_negative(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return number


if __name__ == "__main__":
    main()
