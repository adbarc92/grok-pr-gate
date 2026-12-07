"""Command-line entry point. Milestone 1 prints help and version only."""

import argparse
import sys

from grok_pr_gate import __version__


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
    return parser


def main(argv: list[str] | None = None) -> None:
    """Print help, or the version when ``--version`` is passed."""
    parser = build_parser()
    raw = sys.argv[1:] if argv is None else argv
    if not raw:
        parser.print_help()
        return
    parser.parse_args(raw)


if __name__ == "__main__":
    main()
