"""Fenced headless Grok worker.

``grok`` runs non-interactively inside one workspace with a stripped
environment. Afterwards the workspace is graded mechanically against a
snapshot taken before launch; the model's own account of its work is never
trusted. Precedence is fail-closed::

    TAMPERED (2) > SCOPE_VIOLATION (3) > CHECKS_FAILED (1) > PASS (0)

Checks only run when the fence is intact, and run with secrets stripped. In the
read-only modes (``audit``, ``research``) every workspace mutation counts as
tampering. Tampering always escalates to ``TAMPERED`` (2), even on timeout or
non-zero exit; clean ``TIMEOUT`` (124) and ``COULD_NOT_RUN`` (75) reports still
list any observed workspace mutations.

Every real child process runs in its own process group or session with stdin
closed. On timeout the whole tree is killed and reaped with a bounded wait, so
an orphaned grandchild that still holds a pipe cannot hang the gate.
"""

import ctypes
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict

from grok_pr_gate.backend_api import BackendError
from grok_pr_gate.backend_cli import (
    _load_envelope,
    _looks_like_envelope,
    _reports_error,
    _usage_from_envelope,
    _verdict_from_envelope,
    grok_executable,
)
from grok_pr_gate.fence import (
    FenceError,
    GradeResult,
    WorkspaceSnapshot,
    capture_snapshot,
    grade_workspace,
    normalize_fence_path,
)
from grok_pr_gate.schema import ReviewVerdict, UsageAndCost

WORKER_EXIT_PASS = 0
WORKER_EXIT_CHECKS_FAILED = 1
WORKER_EXIT_TAMPERED = 2
WORKER_EXIT_SCOPE_VIOLATION = 3
WORKER_EXIT_COULD_NOT_RUN = 75
WORKER_EXIT_TIMEOUT = 124

WorkerStatus = Literal[
    "PASS", "CHECKS_FAILED", "TAMPERED", "SCOPE_VIOLATION", "TIMEOUT", "COULD_NOT_RUN"
]
WorkerMode = Literal["restricted", "sandbox-shell", "audit", "research"]
WORKER_MODES: tuple[WorkerMode, ...] = ("restricted", "sandbox-shell", "audit", "research")
# Modes in which ANY workspace mutation grades as TAMPERED.
_READ_ONLY_MODES: frozenset[str] = frozenset({"audit", "research"})
# Modes that keep grok's web tools available (no ``--disable-web-search``).
_WEB_ENABLED_MODES: frozenset[str] = frozenset({"research"})

_REAL_SUBPROCESS_RUN = subprocess.run
_REAP_TIMEOUT_SECONDS = 5
_TASKKILL_TIMEOUT_SECONDS = 10
_TAIL_CHARS = 4_000
_OUTPUT_CHARS = 20_000
_ERROR_CHARS = 500
_CHECK_NOT_RUNNABLE = 127

_SECRET_ENV_NAMES = frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SESSION_TOKEN",
        "XAI_API_KEY",
        "SSH_AUTH_SOCK",
    }
)
_SECRET_ENV_SUFFIXES = (
    "_TOKEN",
    "_API_KEY",
    "_SECRET",
    "_SECRET_KEY",
    "_PASSWORD",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PRIVATE_KEY",
    "_ACCESS_KEY",
    "_AUTH_KEY",
    "_PAT",
)
_SAFE_CLI_VALUE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9_-])xai-[A-Za-z0-9_\-]{6,}"),
    re.compile(r"(?<![A-Za-z0-9_-])gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{16}"),
)
_WORKER_ENV_OVERRIDES = {
    "GH_CONFIG_DIR": os.devnull,
    "GIT_ALLOW_PROTOCOL": "file",
    "GIT_TERMINAL_PROMPT": "0",
    "GROK_CLAUDE_HOOKS_ENABLED": "false",
    "GROK_CLAUDE_MCPS_ENABLED": "false",
    "GROK_CURSOR_HOOKS_ENABLED": "false",
}
_MODE_FLAGS: dict[str, tuple[str, ...]] = {
    "restricted": (
        "--permission-mode",
        "bypassPermissions",
        "--disallowed-tools",
        "run_terminal_cmd,monitor,web_search,web_fetch,Agent",
    ),
    "sandbox-shell": (
        "--permission-mode",
        "bypassPermissions",
        "--disallowed-tools",
        "monitor,web_search,web_fetch,Agent",
        "--deny",
        "Bash(git push*),Bash(gh *),Bash(curl *),Bash(wget *),Bash(pwsh *),Bash(powershell *)",
    ),
    "audit": (
        "--permission-mode",
        "plan",
        "--disallowed-tools",
        "run_terminal_cmd,monitor,write,search_replace,web_search,web_fetch,Agent",
    ),
    # Read-only like ``audit`` but web_search / web_fetch stay available. The
    # fence, not the tool list, is the guarantee: any mutation is TAMPERED.
    "research": (
        "--permission-mode",
        "plan",
        "--disallowed-tools",
        "run_terminal_cmd,monitor,write,search_replace,Agent",
    ),
}


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CheckResult(_StrictModel):
    command: str
    exit_code: int
    stdout_tail: str
    stderr_tail: str
    duration_ms: int
    timed_out: bool = False


class WorkerReport(_StrictModel):
    status: WorkerStatus
    exit_code: int
    mode: WorkerMode
    model: str
    effort: str | None
    cwd: str
    changed_files: list[str]
    tampered_paths: list[str]
    scope_violations: list[str]
    check_results: list[CheckResult]
    worker_output: str
    usage_and_cost: UsageAndCost | None
    duration_ms: int
    error: str | None
    review_verdict: ReviewVerdict | None


def build_grok_worker_command(
    *,
    executable: str,
    cwd: Path,
    prompt_file: Path,
    mode: str,
    model: str,
    effort: str | None,
    max_turns: int,
    json_schema: str | None = None,
) -> list[str]:
    """Build the headless ``grok`` argv for one worker mode."""
    flags = _MODE_FLAGS.get(mode)
    if flags is None:
        raise ValueError(f"unknown worker mode: {mode}")
    if max_turns < 1:
        raise ValueError("max_turns must be >= 1")
    _require_safe_cli_value(model, "model")
    if effort is not None and effort != "":
        _require_safe_cli_value(effort, "effort")
    schema_arg = normalize_json_schema(json_schema) if json_schema is not None else None
    cmd = [executable, "--cwd", str(cwd), "--model", model]
    if effort:
        cmd += ["--effort", effort]
    cmd += ["--no-memory", "--no-subagents"]
    if mode not in _WEB_ENABLED_MODES:
        cmd.append("--disable-web-search")
    cmd += [
        *flags,
        "--output-format",
        "json",
        "--max-turns",
        str(max_turns),
    ]
    if schema_arg is not None:
        cmd += ["--json-schema", schema_arg]
    cmd += ["--prompt-file", str(prompt_file)]
    return cmd


def normalize_json_schema(json_schema: str) -> str:
    """Validate a JSON Schema document and return it as compact JSON.

    The value must be a JSON object. Anything else, including option-like
    strings such as ``--permission-mode``, raises ``ValueError`` so it can never
    reach ``grok`` as an argv flag.
    """
    if not isinstance(json_schema, str):
        raise ValueError("json_schema must be a string containing a JSON object")
    if "\x00" in json_schema:
        raise ValueError("json_schema contains a NUL byte")
    text = json_schema.strip()
    if not text:
        raise ValueError("json_schema is empty")
    if text.startswith("-"):
        raise ValueError("json_schema must be a JSON object, not an option")
    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as exc:
        raise ValueError("json_schema is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("json_schema must be a JSON object")
    try:
        return json.dumps(parsed, separators=(",", ":"), allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise ValueError("json_schema is not valid JSON") from exc


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {name}")


def build_worker_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy the environment without credentials and with remote git and hooks off."""
    source = dict(os.environ) if base_env is None else dict(base_env)
    env = {key: value for key, value in source.items() if not _is_secret_env_name(key)}
    env.update(_WORKER_ENV_OVERRIDES)
    return env


def run_worker(
    *,
    cwd: Path | str,
    prompt: str | None = None,
    prompt_file: Path | str | None = None,
    mode: str = "restricted",
    model: str = "grok-4.7",
    effort: str | None = None,
    freeze: Sequence[str] | None = None,
    allow: Sequence[str] | None = None,
    checks: Sequence[str] | None = None,
    timeout: int = 300,
    check_timeout: int = 120,
    max_turns: int = 12,
    grok_bin: str | None = None,
    json_schema: str | None = None,
) -> WorkerReport:
    """Run ``grok`` in ``cwd``, grade the workspace, then run ``checks``.

    Invalid arguments (unknown mode, bad fence paths, missing prompt, invalid
    ``json_schema``) raise ``ValueError`` or ``FenceError`` before ``grok`` is
    launched. In read-only modes (``audit``, ``research``) any workspace
    mutation grades as ``TAMPERED``.
    """
    started = time.monotonic()
    worker_mode = _require_mode(mode)
    _require_positive(timeout, "timeout")
    _require_positive(check_timeout, "check_timeout")
    _require_positive(max_turns, "max_turns")
    if json_schema is not None:
        json_schema = normalize_json_schema(json_schema)
    root = _require_workspace(cwd)
    check_list = _require_checks(checks)
    allow_list = [normalize_fence_path(path) for path in allow] if allow else None
    prompt_text = _resolve_prompt(prompt, prompt_file)
    read_only = worker_mode in _READ_ONLY_MODES

    def finish(
        status: WorkerStatus,
        exit_code: int,
        *,
        grade: GradeResult | None = None,
        check_results: list[CheckResult] | None = None,
        output: str = "",
        usage: UsageAndCost | None = None,
        error: str | None = None,
        verdict: ReviewVerdict | None = None,
    ) -> WorkerReport:
        return WorkerReport(
            status=status,
            exit_code=exit_code,
            mode=worker_mode,
            model=model,
            effort=effort,
            cwd=str(root),
            changed_files=list(grade.changed_files) if grade else [],
            tampered_paths=list(grade.tampered_paths) if grade else [],
            scope_violations=list(grade.scope_violations) if grade else [],
            check_results=check_results or [],
            worker_output=output,
            usage_and_cost=usage,
            duration_ms=_elapsed_ms(started),
            error=error,
            review_verdict=verdict,
        )

    if grok_bin:
        executable = grok_bin
    else:
        try:
            executable = grok_executable()
        except BackendError:
            return finish("COULD_NOT_RUN", WORKER_EXIT_COULD_NOT_RUN, error="grok binary not found")

    # The prompt lives outside the workspace and is written before the snapshot,
    # so it can never register as a worker edit.
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        prefix="grok-worker-",
        suffix=".md",
        delete=False,
        encoding="utf-8",
    )
    prompt_path = Path(handle.name)
    try:
        with handle:
            handle.write(prompt_text)
        before = capture_snapshot(root, freeze_paths=freeze)
        cmd = build_grok_worker_command(
            executable=executable,
            cwd=root,
            prompt_file=prompt_path,
            mode=worker_mode,
            model=model,
            effort=effort,
            max_turns=max_turns,
            json_schema=json_schema,
        )
        try:
            completed = _run_with_hard_timeout(
                cmd, cwd=root, env=build_worker_env(), timeout=timeout, shell=False
            )
        except subprocess.TimeoutExpired as exc:
            grade, grade_error = _grade_safely(before, root, allow_list, read_only)
            timeout_output = scrub_secrets(_tail(exc.output, _OUTPUT_CHARS))
            timeout_error = (
                scrub_secrets(_join_errors(f"grok timed out after {timeout}s", grade_error) or "")
                or None
            )
            if grade is not None and grade.tampered_paths:
                return finish(
                    "TAMPERED",
                    WORKER_EXIT_TAMPERED,
                    grade=grade,
                    output=timeout_output,
                    error=timeout_error,
                )
            return finish(
                "TIMEOUT",
                WORKER_EXIT_TIMEOUT,
                grade=grade,
                output=timeout_output,
                error=timeout_error,
            )
        except OSError:
            return finish("COULD_NOT_RUN", WORKER_EXIT_COULD_NOT_RUN, error="cannot run grok")

        grade, grade_error = _grade_safely(before, root, allow_list, read_only)
        envelope, run_error = _parse_completed(completed)
        output = scrub_secrets(
            _worker_output(envelope) if envelope else _tail(completed.stdout, _OUTPUT_CHARS)
        )
        usage = _safe_usage(envelope, model) if envelope else None

        if run_error is not None or grade is None or envelope is None:
            combined_error = _join_errors(run_error, grade_error)
            safe_error = scrub_secrets(combined_error) if combined_error else None
            if grade is not None and grade.tampered_paths:
                return finish(
                    "TAMPERED",
                    WORKER_EXIT_TAMPERED,
                    grade=grade,
                    output=output,
                    usage=usage,
                    error=safe_error,
                )
            return finish(
                "COULD_NOT_RUN",
                WORKER_EXIT_COULD_NOT_RUN,
                grade=grade,
                output=output,
                usage=usage,
                error=safe_error,
            )

        verdict = _review_verdict(envelope, usage) if json_schema is not None else None
        common: dict[str, Any] = {
            "grade": grade,
            "output": output,
            "usage": usage,
            "verdict": verdict,
        }
        if grade.tampered_paths:
            return finish("TAMPERED", WORKER_EXIT_TAMPERED, **common)
        if grade.scope_violations:
            return finish("SCOPE_VIOLATION", WORKER_EXIT_SCOPE_VIOLATION, **common)

        results = _run_checks(check_list, root, check_timeout)
        if check_list:
            # Re-grade after checks so edits inside --allow cannot mutate frozen
            # paths (such as .github/, tests/, or .git/hooks) during check execution.
            post_grade, post_error = _grade_safely(before, root, allow_list, read_only)
            if post_grade is None:
                return finish(
                    "COULD_NOT_RUN",
                    WORKER_EXIT_COULD_NOT_RUN,
                    grade=grade,
                    check_results=results,
                    output=output,
                    usage=usage,
                    error=scrub_secrets(post_error) if post_error else "post-check grading failed",
                    verdict=verdict,
                )
            if post_grade.tampered_paths:
                return finish(
                    "TAMPERED",
                    WORKER_EXIT_TAMPERED,
                    grade=post_grade,
                    check_results=results,
                    output=output,
                    usage=usage,
                    error="frozen path modified during check execution",
                    verdict=verdict,
                )
        if any(result.exit_code != 0 or result.timed_out for result in results):
            return finish(
                "CHECKS_FAILED", WORKER_EXIT_CHECKS_FAILED, check_results=results, **common
            )
        return finish("PASS", WORKER_EXIT_PASS, check_results=results, **common)
    finally:
        try:
            os.remove(prompt_path)
        except OSError:
            pass


def _run_with_hard_timeout(
    cmd: Sequence[str] | str,
    *,
    cwd: Path | str,
    env: Mapping[str, str] | None,
    timeout: float,
    shell: bool,
) -> subprocess.CompletedProcess[str]:
    """Run ``cmd`` and kill its whole process tree if ``timeout`` expires.

    When ``subprocess.run`` has been replaced (tests), delegate to it so the
    replacement sees an ordinary ``run`` call.
    """
    env_arg = None if env is None else dict(env)
    if subprocess.run is not _REAL_SUBPROCESS_RUN:
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env_arg,
            timeout=timeout,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=shell,
            check=False,
        )

    isolation: dict[str, Any] = {}
    if os.name == "nt":
        isolation["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        isolation["start_new_session"] = True
    job = _WindowsJobObject() if os.name == "nt" else None
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env_arg,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=shell,
        **isolation,
    )
    job_assigned = job.assign(proc) if job is not None else False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc, job=job, job_assigned=job_assigned)
        out, err = _reap(proc)
        raise subprocess.TimeoutExpired(
            cmd=cmd, timeout=timeout, output=out, stderr=err
        ) from None
    except BaseException:
        _kill_process_tree(proc, job=job, job_assigned=job_assigned)
        _reap(proc)
        raise
    finally:
        if job is not None:
            job.close()
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout=out or "", stderr=err or "")


class _WindowsJobObject:
    """Kernel-enforced process-tree container on Windows.

    ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` ensures every child and grandchild is
    terminated atomically by the Windows kernel on ``terminate()`` or handle
    close, even if an intermediate process already exited or ``taskkill`` is
    blocked by a sandbox.
    """

    _LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _EXTENDED_LIMIT_INFO_CLASS = 9

    def __init__(self) -> None:
        self._handle: int | None = None
        self._kernel32: Any = None
        if os.name != "nt":
            return
        try:
            from ctypes import wintypes

            class _IoCounters(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class _BasicLimitInfo(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class _ExtendedLimitInfo(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _BasicLimitInfo),
                    ("IoInfo", _IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.LPVOID,
                wintypes.DWORD,
            ]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
            kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _ExtendedLimitInfo()
            info.BasicLimitInformation.LimitFlags = self._LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                handle,
                self._EXTENDED_LIMIT_INFO_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                kernel32.CloseHandle(handle)
                return
            self._kernel32 = kernel32
            self._handle = int(handle)
        except Exception:
            self._handle = None
            self._kernel32 = None

    def assign(self, proc: subprocess.Popen[str]) -> bool:
        if self._handle is None or self._kernel32 is None:
            return False
        raw_handle = getattr(proc, "_handle", None)
        if raw_handle is None:
            return False
        try:
            return bool(self._kernel32.AssignProcessToJobObject(self._handle, int(raw_handle)))
        except Exception:
            return False

    def terminate(self) -> bool:
        if self._handle is None or self._kernel32 is None:
            return False
        try:
            return bool(self._kernel32.TerminateJobObject(self._handle, 1))
        except Exception:
            return False

    def close(self) -> None:
        if self._handle is None or self._kernel32 is None:
            return
        handle = self._handle
        self._handle = None
        try:
            self._kernel32.CloseHandle(handle)
        except Exception:
            pass


def _kill_process_tree(
    proc: subprocess.Popen[str],
    *,
    job: _WindowsJobObject | None = None,
    job_assigned: bool = False,
) -> None:
    if os.name == "nt":
        killed_by_job = job_assigned and job is not None and job.terminate()
        if not killed_by_job:
            try:
                _REAL_SUBPROCESS_RUN(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                    timeout=_TASKKILL_TIMEOUT_SECONDS,
                )
            except (OSError, subprocess.SubprocessError):
                pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:  # includes ProcessLookupError
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _reap(proc: subprocess.Popen[str]) -> tuple[str | None, str | None]:
    """Collect output after a kill, waiting at most a few seconds.

    Never call an unbounded ``communicate()`` here: a grandchild that escaped
    the kill can hold the pipes open forever.
    """
    try:
        return proc.communicate(timeout=_REAP_TIMEOUT_SECONDS)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass
    # On Windows, communicate() reads through daemon threads that hold the
    # stream locks; closing the streams there would block on those locks. The
    # threads are abandoned instead. POSIX reads in-thread, so closing is safe.
    if os.name != "nt":
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    try:
        proc.wait(timeout=_REAP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    return None, None


def _run_checks(checks: list[str], root: Path, timeout: int) -> list[CheckResult]:
    """Run checks in order with secrets stripped, stopping at the first failure."""
    results: list[CheckResult] = []
    for command in checks:
        result = _run_check(command, root, timeout)
        results.append(result)
        if result.exit_code != 0 or result.timed_out:
            break
    return results


def _run_check(command: str, root: Path, timeout: int) -> CheckResult:
    started = time.monotonic()
    try:
        completed = _run_with_hard_timeout(
            command, cwd=root, env=build_worker_env(), timeout=timeout, shell=True
        )
    except subprocess.TimeoutExpired as exc:
        return CheckResult(
            command=command,
            exit_code=WORKER_EXIT_TIMEOUT,
            stdout_tail=scrub_secrets(_tail(exc.output)),
            stderr_tail=scrub_secrets(_tail(exc.stderr)),
            duration_ms=_elapsed_ms(started),
            timed_out=True,
        )
    except OSError as exc:
        return CheckResult(
            command=command,
            exit_code=_CHECK_NOT_RUNNABLE,
            stdout_tail="",
            stderr_tail=scrub_secrets(_tail(str(exc) or exc.__class__.__name__, _ERROR_CHARS)),
            duration_ms=_elapsed_ms(started),
        )
    return CheckResult(
        command=command,
        exit_code=completed.returncode,
        stdout_tail=scrub_secrets(_tail(completed.stdout)),
        stderr_tail=scrub_secrets(_tail(completed.stderr)),
        duration_ms=_elapsed_ms(started),
    )


def _grade_safely(
    before: WorkspaceSnapshot,
    root: Path,
    allow: list[str] | None,
    read_only: bool,
) -> tuple[GradeResult | None, str | None]:
    try:
        return grade_workspace(before, root, allow_paths=allow, read_only=read_only), None
    except FenceError as exc:
        return None, f"workspace could not be graded: {exc}"


def _parse_completed(
    completed: subprocess.CompletedProcess[str],
) -> tuple[dict[str, Any] | None, str | None]:
    if completed.returncode != 0:
        detail = _tail(completed.stderr, _ERROR_CHARS).strip()
        message = f"grok exited {completed.returncode}"
        return None, f"{message}: {detail}" if detail else message
    try:
        envelope = _load_envelope(completed.stdout or "")
    except BackendError:
        return None, "grok returned invalid JSON"
    if not _looks_like_envelope(envelope):
        return None, "grok returned an unrecognized JSON envelope"
    if _reports_error(envelope):
        return envelope, "grok reported an error"
    return envelope, None


def _worker_output(envelope: dict[str, Any]) -> str:
    for key in ("result", "text"):
        value = envelope.get(key)
        if isinstance(value, str) and value.strip():
            return _tail(value, _OUTPUT_CHARS)
    structured = envelope.get("structured_output")
    if isinstance(structured, dict):
        try:
            serialized = json.dumps(structured, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            return ""
        return serialized[:_OUTPUT_CHARS]
    return ""


def _safe_usage(envelope: dict[str, Any], model: str) -> UsageAndCost | None:
    try:
        return _usage_from_envelope(envelope, model)
    except BackendError:
        return None


def _review_verdict(
    envelope: dict[str, Any], usage: UsageAndCost | None
) -> ReviewVerdict | None:
    try:
        verdict = _verdict_from_envelope(envelope)
    except Exception:
        return None
    if usage is not None:
        verdict.usage_and_cost = usage
    return verdict


def _resolve_prompt(prompt: str | None, prompt_file: Path | str | None) -> str:
    if prompt is not None and prompt_file is not None:
        raise ValueError("pass prompt or prompt_file, not both")
    if prompt_file is not None:
        text = Path(prompt_file).read_text(encoding="utf-8-sig")
    elif prompt is not None:
        text = prompt
    else:
        raise ValueError("a prompt or prompt_file is required")
    if not text.strip():
        raise ValueError("prompt is empty")
    if "\x00" in text:
        raise ValueError("prompt contains a NUL byte")
    return text


def _require_mode(mode: str) -> WorkerMode:
    if mode not in WORKER_MODES:
        raise ValueError(f"unknown worker mode: {mode}")
    return cast(WorkerMode, mode)


def _require_positive(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1")


def _require_workspace(cwd: Path | str) -> Path:
    root = Path(cwd)
    if not root.is_dir():
        raise FenceError("cwd is not a directory")
    return root.resolve()


def _require_checks(checks: Sequence[str] | None) -> list[str]:
    if checks is None:
        return []
    if isinstance(checks, str):
        raise ValueError("checks must be a sequence of command strings")
    for command in checks:
        if not isinstance(command, str) or not command.strip() or "\x00" in command:
            raise ValueError("each check must be a non-empty command string")
    return list(checks)


def _is_secret_env_name(name: str) -> bool:
    upper = name.upper()
    return upper in _SECRET_ENV_NAMES or upper.endswith(_SECRET_ENV_SUFFIXES)


def _require_safe_cli_value(value: str, name: str) -> None:
    if not isinstance(value, str) or not _SAFE_CLI_VALUE_RE.fullmatch(value):
        raise ValueError(f"invalid {name}: {value!r}")


def scrub_secrets(text: str) -> str:
    """Redact active secret env values and common API token patterns."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    for key, value in os.environ.items():
        if _is_secret_env_name(key) and len(value) >= 8:
            cleaned = cleaned.replace(value, "[redacted]")
    for pattern in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub("[redacted]", cleaned)
    return cleaned


def _tail(value: str | bytes | None, limit: int = _TAIL_CHARS) -> str:
    if value is None:
        return ""
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
    return text if len(text) <= limit else text[-limit:]


def _join_errors(*messages: str | None) -> str | None:
    parts = [message for message in messages if message]
    return "; ".join(parts) if parts else None


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
