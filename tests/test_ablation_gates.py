"""Deterministic gates for rules that used to live only as prose in AGENTS.md.

Each failure message names the rule it enforces so a red run says what broke.
"""

import ast
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

import grok_pr_gate
from grok_pr_gate import backend_cli, schema, worker

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "grok_pr_gate"


def _tracked(*pathspecs: str) -> list[Path]:
    """Tracked files for ``pathspecs``; falls back to the filesystem without git."""
    git = shutil.which("git")
    if git and (ROOT / ".git").exists():
        out = subprocess.run(
            [git, "ls-files", "-z", "--", *pathspecs],
            cwd=ROOT,
            capture_output=True,
            check=True,
            shell=False,
        ).stdout.decode("utf-8")
        return [ROOT / p for p in out.split("\0") if p]
    found: list[Path] = []
    for spec in pathspecs:
        target = ROOT / spec
        found += [p for p in target.rglob("*") if p.is_file()] if target.is_dir() else [target]
    return [p for p in found if p.is_file()]


# Gate 1: __version__ is kept in sync with pyproject.toml.
def test_version_matches_pyproject() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert grok_pr_gate.__version__ == project["version"], (
        "version-sync rule: src/grok_pr_gate/__init__.py __version__ "
        f"({grok_pr_gate.__version__}) must equal pyproject.toml [project].version "
        f"({project['version']}); bump both together."
    )


# Gate 2: no shell=True except the user --check runner in worker.py.
_SHELL_ALLOWLIST = {
    # User --check commands are the only shell-interpreted strings.
    ("worker.py", "_run_check", "True"),
    # Pass-through of the caller's shell flag; callers are gated by this scan.
    ("worker.py", "_run_with_hard_timeout", "shell"),
}


def _shell_kwargs(path: Path) -> list[tuple[str, str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[tuple[str, str, int]] = []

    def visit(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            name = (
                child.name
                if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef)
                else func
            )
            if isinstance(child, ast.Call):
                for kw in child.keywords:
                    if kw.arg == "shell":
                        if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                            continue
                        hits.append((name, ast.unparse(kw.value), child.lineno))
            visit(child, name)

    visit(tree, "<module>")
    return hits


def test_no_shell_true_outside_worker_check_runner() -> None:
    violations = []
    for path in sorted(PKG.glob("*.py")):
        for func, value, line in _shell_kwargs(path):
            if (path.name, func, value) not in _SHELL_ALLOWLIST:
                violations.append(f"{path.name}:{line} in {func}(): shell={value}")
    assert not violations, (
        "no-shell rule: git/gh/grok must run with a list argv and shell=False; only the "
        "user --check runner (worker._run_check) may use shell=True. Violations: "
        + "; ".join(violations)
    )


def test_no_os_system_or_popen_in_package() -> None:
    offenders = []
    for path in sorted(PKG.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in {"system", "popen"}
            ):
                offenders.append(f"{path.name}:{node.lineno} os.{node.attr}")
    assert not offenders, (
        "no-shell rule: os.system/os.popen always use a shell; use subprocess with a "
        "list argv. Offenders: " + "; ".join(offenders)
    )


# Gate 3: K1 public-repo hygiene (no absolute local paths).
_ABS_PATH = re.compile(r"\b[A-Za-z]:\\{1,2}[A-Za-z]|/Users/[A-Za-z]|/home/[A-Za-z]")


def test_k1_no_absolute_local_paths_in_public_files() -> None:
    files = _tracked("src", "examples", "AGENTS.md", "README.md", "CLAUDE.md")
    assert files, "K1 gate found no files to scan"
    hits = []
    for path in files:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _ABS_PATH.search(line):
                hits.append(f"{path.relative_to(ROOT).as_posix()}:{n}")
    assert not hits, (
        "K1 public MITNC-1.0 repo rule: no absolute local paths (drive paths, /Users/, /home/) "
        "in src/, examples/, or root agent/user docs; use repo-relative paths. Hits: "
        + ", ".join(hits)
    )


# Gate 4: CLAUDE.md is only an import shim, and AGENTS.md doc pointers resolve.
def test_claude_md_is_only_agents_import() -> None:
    text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert text.strip() == "@AGENTS.md", (
        "single-source rule: CLAUDE.md must contain exactly '@AGENTS.md'; put agent "
        "rules in AGENTS.md."
    )


_DOC_REF = re.compile(
    r"`([A-Za-z0-9_.][A-Za-z0-9_./-]*\.(?:md|json|toml|py|yml|yaml))`"
    r"|\]\(([^)#\s]+)\)"
)


def test_agents_md_relative_doc_paths_exist() -> None:
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    refs = {a or b for a, b in _DOC_REF.findall(text)}
    refs = {r for r in refs if "://" not in r and "*" not in r}
    assert refs, "AGENTS.md should point at the human docs (README.md, docs/...)"
    missing = sorted(r for r in refs if not (ROOT / r).exists())
    assert not missing, (
        "doc-pointer rule: every relative path referenced in AGENTS.md must exist; "
        f"fix or remove: {missing}"
    )


# Gate 5: exit-code contracts and hardened grok flags.
def test_review_and_worker_exit_code_constants() -> None:
    assert (schema.EXIT_PASS, schema.EXIT_FAIL, schema.EXIT_ERROR) == (0, 1, 2), (
        "review exit-code contract: PASS=0, FAIL/NEEDS_HUMAN=1, ERROR=2"
    )
    observed = (
        worker.WORKER_EXIT_PASS,
        worker.WORKER_EXIT_CHECKS_FAILED,
        worker.WORKER_EXIT_TAMPERED,
        worker.WORKER_EXIT_SCOPE_VIOLATION,
        worker.WORKER_EXIT_COULD_NOT_RUN,
        worker.WORKER_EXIT_TIMEOUT,
    )
    assert observed == (0, 1, 2, 3, 75, 124), (
        "worker exit-code contract: PASS=0, CHECKS_FAILED=1, TAMPERED=2, "
        f"SCOPE_VIOLATION=3, COULD_NOT_RUN=75, TIMEOUT=124; got {observed}"
    )


_SANDBOX_DENY = (
    "Bash(git push*)",
    "Bash(gh *)",
    "Bash(curl *)",
    "Bash(wget *)",
    "Bash(pwsh *)",
    "Bash(powershell *)",
)


@pytest.mark.parametrize("mode", sorted(worker._MODE_FLAGS))
def test_worker_modes_keep_hardened_flags(mode: str, tmp_path: Path) -> None:
    cmd = worker.build_grok_worker_command(
        executable="fake-grok",
        cwd=tmp_path,
        prompt_file=tmp_path / "prompt.md",
        mode=mode,
        model="grok-4.7",
        effort=None,
        max_turns=4,
    )
    for flag in ("--no-memory", "--no-subagents"):
        assert flag in cmd, f"worker hardening rule: mode {mode!r} must pass {flag}"
    if mode != "research":
        assert "--disable-web-search" in cmd, (
            f"worker hardening rule: mode {mode!r} must pass --disable-web-search "
            "(only research keeps web tools)"
        )
    if mode == "sandbox-shell":
        assert "--deny" in cmd, "sandbox-shell rule: --deny list is required"
        deny = cmd[cmd.index("--deny") + 1].split(",")
        missing = [d for d in _SANDBOX_DENY if d not in deny]
        assert not missing, f"sandbox-shell rule: --deny must block {missing}"


class _Captured(BaseException):
    def __init__(self, cmd: list[str], kwargs: dict[str, object]) -> None:
        super().__init__()
        self.cmd = cmd
        self.kwargs = kwargs


def test_cli_review_backend_keeps_hardened_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from grok_pr_gate.intake import parse_unified_diff

    def fake_run(cmd: list[str], **kwargs: object) -> None:
        raise _Captured(list(cmd), kwargs)

    monkeypatch.setattr("grok_pr_gate.backend_cli.subprocess.run", fake_run)
    diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n"
    with pytest.raises(_Captured) as info:
        backend_cli.review_with_cli(
            parse_unified_diff(diff), repo_root=tmp_path, grok_bin="fake-grok"
        )
    cmd = info.value.cmd
    for flag in ("--no-memory", "--no-subagents", "--disable-web-search"):
        assert flag in cmd, f"review CLI hardening rule: grok review argv must pass {flag}"
    assert cmd[cmd.index("--permission-mode") + 1] == "plan", (
        "review CLI hardening rule: reviewer runs in --permission-mode plan"
    )
    assert info.value.kwargs.get("shell") is False, "no-shell rule: review grok call"
