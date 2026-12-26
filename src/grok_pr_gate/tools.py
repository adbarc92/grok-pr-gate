"""Read-only, path-jailed tools for a review model.

No shell, no writes, no network. Every caller path is rejected unless it is a
relative path that resolves inside ``repo_root``. Containment uses a
separator-bounded prefix after ``resolve()``, so a sibling such as
``repo-secret`` is not treated as inside ``repo``.
"""

import fnmatch
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from grok_pr_gate.intake import ChangedFile, DiffBundle, _split_lf, classify_risk_tier

MAX_READ_LINES = 200
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SEARCH_LINE_CHARS = 500
SEARCH_TIMEOUT_SECONDS = 10.0
_SKIP_DIRS = frozenset({".git", ".venv", "node_modules"})
_SEARCH_MATCH_CAP = 100
_SEARCH_BATCH_CHARS = 4_000_000
_SECRET_NAME_PREFIXES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
_SECRET_NAME_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
# ``re`` cannot be interrupted in-process, and the pattern is untrusted. The match
# runs in a child that can be killed. It sees text only, never paths, and uses only
# the standard library in isolated mode so the reviewed repo cannot shadow a module.
_SEARCH_SCRIPT = """
import json, re, sys

job = json.loads(sys.stdin.buffer.read())
regex = re.compile(job["pattern"])
limit = job["limit"]
hits = []
for index, text in enumerate(job["texts"]):
    lines = text.split("\\n")
    if not lines[-1]:
        lines.pop()
    for number, line in enumerate(lines, 1):
        found = regex.search(line)
        if found:
            hits.append([index, number, found.start()])
            if len(hits) >= limit:
                break
    if len(hits) >= limit:
        break
sys.stdout.write(json.dumps(hits))
"""


class ToolError(Exception):
    """A tool call failed. The message must not contain a host path."""


class ToolPathError(ToolError):
    """The path is empty, escaping, secret, binary, or otherwise unreadable."""


@dataclass(frozen=True)
class ToolExecutionRecord:
    name: str
    args: str
    bytes: int
    elapsed_ms: float
    output: str
    error: str | None = None


def path_is_inside(root: Path, candidate: Path) -> bool:
    """True when ``candidate`` resolves to ``root`` or a descendant of it.

    A string ``startswith`` check is not used: ``repo-secret`` starts with
    ``repo`` but is not inside it. Symlinks are followed by ``resolve`` and
    must still land inside ``root``.
    """
    try:
        root_real = os.path.normpath(str(root.resolve()))
        cand_real = os.path.normpath(str(candidate.resolve()))
    except (OSError, RuntimeError):  # RuntimeError: symlink loop
        return False
    root_cmp = os.path.normcase(root_real)
    cand_cmp = os.path.normcase(cand_real)
    if cand_cmp == root_cmp:
        return True
    return cand_cmp.startswith(root_cmp + os.sep)


def is_secret_relpath(rel_posix: str) -> bool:
    """Deny ``.env`` (except ``.env.example``), key files, SSH ``id_*`` keys, and ``.git``."""
    parts = [part for part in rel_posix.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts:
        return False
    if any(part.casefold() == ".git" for part in parts):
        return True
    name = parts[-1].casefold()
    if name == ".env":
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    return name.endswith(_SECRET_NAME_SUFFIXES) or name.startswith(_SECRET_NAME_PREFIXES)


def is_secret_change(changed: ChangedFile) -> bool:
    """True when any path of the change is secret, including a rename or copy source."""
    return any(is_secret_relpath(path) for path in changed.paths)


def tool_schemas_responses_api() -> list[dict[str, Any]]:
    """Four function tools in the Grok Responses API shape."""
    return [
        _function_tool(
            "list_changed_files",
            "List files in the diff with status, additions, deletions, risk tier, and sensitive flag.",
            {},
            [],
        ),
        _function_tool(
            "get_diff_hunk",
            "Return the unified diff for one changed file, truncated with a marker past max_lines.",
            {
                "path": _string_prop("Repository-relative path of a changed file."),
                "max_lines": _int_prop("Maximum hunk lines to return before truncation. Default 250."),
            },
            ["path"],
        ),
        _function_tool(
            "read_file_slice",
            "Read a bounded slice of a repository file with line numbers. At most 200 lines.",
            {
                "path": _string_prop("Repository-relative path."),
                "start_line": _int_prop("First line to return, 1-based. Default 1."),
                "end_line": _int_prop("Last line to return, inclusive. Default 120."),
            },
            ["path"],
        ),
        _function_tool(
            "search_repo",
            "Search repository text for a regex (or a literal if the regex is invalid). Skips secrets, VCS, and binary files.",
            {
                "pattern": _string_prop("Python regex. Invalid patterns are matched literally."),
                "glob": _string_prop("Optional fnmatch glob against the relative path or file name."),
                "max_matches": _int_prop("Maximum matches to return. Default 30."),
            },
            ["pattern"],
        ),
    ]


class RepoToolJail:
    """Filesystem tools confined to one repository root and one diff."""

    def __init__(self, repo_root: Path, diff_bundle: DiffBundle) -> None:
        root = Path(repo_root)
        if not root.is_dir():
            raise ToolError("repo_root is not a directory")
        if not isinstance(diff_bundle, DiffBundle):
            raise TypeError("diff_bundle must be a DiffBundle")
        self.repo_root = root
        self._root = root.resolve()
        self.diff_bundle = diff_bundle

    def list_changed_files(self) -> list[dict[str, Any]]:
        listed: list[dict[str, Any]] = []
        for changed in self.diff_bundle.files:
            tier = classify_risk_tier(list(changed.paths))
            entry: dict[str, Any] = {
                "path": changed.path,
                "status": changed.status,
                "additions": changed.additions,
                "deletions": changed.deletions,
                "risk_tier": tier,
                "sensitive": is_secret_change(changed) or tier != "standard",
            }
            if changed.related_paths:
                entry["related_paths"] = list(changed.related_paths)
            listed.append(entry)
        return listed

    def get_diff_hunk(self, path: str, max_lines: int = 250) -> str:
        _require_int(max_lines, "max_lines")
        if max_lines < 1:
            raise ToolError("max_lines must be >= 1")
        # This never touches the filesystem, so a listed path is accepted verbatim even
        # if it has characters the path jail rejects. Otherwise it could not be reviewed.
        found = [item for item in self.diff_bundle.files if item.path == path]
        if not found:
            rel = _user_relpath(path)
            if is_secret_relpath(rel):
                raise ToolPathError("secret file denied")
            found = _find_changed(self.diff_bundle.files, rel)
        if not found:
            raise ToolError("path is not in the diff")
        if any(is_secret_change(item) for item in found):
            raise ToolPathError("secret file denied")
        # Git emits two entries for one path when its type changes. Return them all.
        hunk_text = "".join(item.hunk_text for item in found)
        lines = _split_lf(hunk_text)
        if len(lines) <= max_lines:
            return hunk_text
        kept = "\n".join(lines[:max_lines])
        omitted = len(lines) - max_lines
        return f"{kept}\n... [truncated: {omitted} lines omitted]\n"

    def read_file_slice(self, path: str, start_line: int = 1, end_line: int = 120) -> str:
        _require_int(start_line, "start_line")
        _require_int(end_line, "end_line")
        if start_line < 1:
            raise ToolError("start_line must be >= 1")
        if end_line < start_line:
            raise ToolError("end_line must be >= start_line")
        if end_line - start_line + 1 > MAX_READ_LINES:
            end_line = start_line + MAX_READ_LINES - 1
        resolved = self._resolve_readable(path)
        text = _decode_text(_read_capped(resolved))
        # str.splitlines also breaks on form feeds and U+2028, which shifts every line
        # number after them away from the numbering git uses.
        lines = _split_lf(text)
        selected = lines[start_line - 1 : end_line]
        return "\n".join(f"{start_line + offset}|{line}" for offset, line in enumerate(selected))

    def search_repo(
        self,
        pattern: str,
        glob: str | None = None,
        max_matches: int = 30,
    ) -> list[dict[str, Any]]:
        if not isinstance(pattern, str) or pattern == "" or "\x00" in pattern:
            raise ToolError("pattern must be a non-empty string")
        if len(pattern) > 1000:
            raise ToolError("pattern is too long")
        _require_int(max_matches, "max_matches")
        if max_matches < 1:
            raise ToolError("max_matches must be >= 1")
        limit = min(max_matches, _SEARCH_MATCH_CAP)
        if glob is not None and (not isinstance(glob, str) or "\x00" in glob):
            raise ToolError("glob must be a string")
        regex = _compile_pattern(pattern)
        matches: list[dict[str, Any]] = []
        remaining = SEARCH_TIMEOUT_SECONDS
        for batch in self._search_batches(glob):
            started = time.monotonic()
            texts = [text for _rel, text in batch]
            hits = _run_search(regex.pattern, texts, limit - len(matches), remaining)
            remaining -= time.monotonic() - started
            # Hits arrive grouped by file, so one file's lines are held at a time.
            split_index = -1
            lines: list[str] = []
            for index, number, column in hits:
                rel, text = batch[index]
                if index != split_index:
                    lines = _split_lf(text)
                    split_index = index
                snippet = _snippet(lines[number - 1], column)
                matches.append({"path": rel, "line": number, "text": snippet})
            if len(matches) >= limit:
                break
        return matches

    def _search_batches(self, glob: str | None) -> Iterator[list[tuple[str, str]]]:
        """Yield ``(relative path, text)`` groups of readable, non-secret files."""
        batch: list[tuple[str, str]] = []
        size = 0
        for dirpath, dirnames, filenames in os.walk(self._root, followlinks=False):
            dirnames[:] = [name for name in dirnames if name.casefold() not in _SKIP_DIRS]
            for filename in filenames:
                file_path = Path(dirpath) / filename
                rel = self._search_rel(file_path)
                if rel is None:
                    continue
                if glob is not None and not _glob_matches(rel, glob):
                    continue
                target = self._search_target(file_path, rel)
                if target is None:
                    continue
                text = _try_read_text(target)
                if text is None:
                    continue
                batch.append((rel, text))
                size += len(text)
                if size >= _SEARCH_BATCH_CHARS:
                    yield batch
                    batch = []
                    size = 0
        if batch:
            yield batch

    def execute_tool(self, name: str, arguments_json: str) -> ToolExecutionRecord:
        """Dispatch one tool call. Errors are caught and scrubbed of host paths."""
        started = time.perf_counter()
        args_text = arguments_json if isinstance(arguments_json, str) else ""
        output = ""
        error: str | None = None
        try:
            parsed = _parse_arguments(args_text)
            result = self._dispatch(name, parsed)
            output = result if isinstance(result, str) else json.dumps(result, indent=2, sort_keys=True)
        except Exception as exc:
            error = self._sanitize(str(exc) or exc.__class__.__name__)
            output = ""
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        payload = output if error is None else error
        return ToolExecutionRecord(
            name=name if isinstance(name, str) else "",
            args=args_text,
            bytes=len(payload.encode("utf-8")),
            elapsed_ms=elapsed_ms,
            output=output if error is None else error,
            error=error,
        )

    def _dispatch(self, name: str, arguments: dict[str, Any]) -> Any:
        if name == "list_changed_files":
            _reject_unknown(arguments, set())
            return self.list_changed_files()
        if name == "get_diff_hunk":
            _reject_unknown(arguments, {"path", "max_lines"})
            path = _required_str(arguments, "path")
            max_lines = arguments.get("max_lines", 250)
            return self.get_diff_hunk(path, max_lines)
        if name == "read_file_slice":
            _reject_unknown(arguments, {"path", "start_line", "end_line"})
            path = _required_str(arguments, "path")
            return self.read_file_slice(
                path,
                arguments.get("start_line", 1),
                arguments.get("end_line", 120),
            )
        if name == "search_repo":
            _reject_unknown(arguments, {"pattern", "glob", "max_matches"})
            pattern = _required_str(arguments, "pattern")
            return self.search_repo(
                pattern,
                arguments.get("glob"),
                arguments.get("max_matches", 30),
            )
        raise ToolError(f"unknown tool: {name}")

    def _resolve_readable(self, path: str) -> Path:
        rel = _user_relpath(path)
        if is_secret_relpath(rel):
            raise ToolPathError("secret file denied")
        candidate = self._root.joinpath(*rel.split("/"))
        if not path_is_inside(self._root, candidate):
            raise ToolPathError("path escapes repository root")
        resolved = candidate.resolve()
        resolved_rel = _relative_posix(self._root, resolved)
        if is_secret_relpath(resolved_rel):
            raise ToolPathError("secret file denied")
        if not resolved.is_file():
            raise ToolPathError("path does not exist")
        _assert_regular_file(resolved)
        return resolved

    def _search_rel(self, file_path: Path) -> str | None:
        try:
            rel = file_path.relative_to(self._root).as_posix()
        except ValueError:
            return None
        if is_secret_relpath(rel):
            return None
        return rel

    def _search_target(self, file_path: Path, rel: str) -> Path | None:
        del rel
        if not path_is_inside(self._root, file_path):
            return None
        try:
            resolved = file_path.resolve()
        except (OSError, RuntimeError):
            return None
        if not path_is_inside(self._root, resolved):
            return None
        try:
            if is_secret_relpath(_relative_posix(self._root, resolved)):
                return None
        except ToolPathError:
            return None
        if not resolved.is_file():
            return None
        try:
            _assert_regular_file(resolved)
        except ToolPathError:
            return None
        return resolved

    def _sanitize(self, message: str) -> str:
        variants: set[str] = set()
        for base in (self._root, self.repo_root):
            text = str(base)
            variants.add(text)
            variants.add(text.replace("\\", "/"))
            try:
                resolved = str(base.resolve())
            except OSError:
                resolved = text
            variants.add(resolved)
            variants.add(resolved.replace("\\", "/"))
        for variant in sorted(variants, key=len, reverse=True):
            if len(variant) >= 2:
                message = message.replace(variant, "<repo>")
        message = re.sub(r"[A-Za-z]:[\\/][^\s'\"<>]+", "<path>", message)
        message = re.sub(r"\\\\[^\s'\"]+", "<path>", message)
        return message


def _function_tool(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: list[str],
) -> dict[str, Any]:
    return {
        "type": "function",
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


def _string_prop(description: str) -> dict[str, str]:
    return {"type": "string", "description": description}


def _int_prop(description: str) -> dict[str, str]:
    return {"type": "integer", "description": description}


def _user_relpath(path: str) -> str:
    """Validate a caller path and return its forward-slash relative form."""
    if not isinstance(path, str):
        raise ToolPathError("path must be a string")
    if path == "" or path.strip() == "":
        raise ToolPathError("empty path")
    if "\x00" in path or "\n" in path or "\r" in path:
        raise ToolPathError("path contains a forbidden character")
    if ":" in path:
        raise ToolPathError("windows drive path rejected")
    normalized = path.replace("\\", "/")
    if normalized.startswith("//"):
        raise ToolPathError("UNC path rejected")
    if normalized.startswith("/"):
        raise ToolPathError("absolute path rejected")
    parts = [part for part in normalized.split("/") if part != ""]
    if not parts:
        raise ToolPathError("empty path")
    if any(part in (".", "..") for part in parts):
        raise ToolPathError("path traversal rejected")
    return "/".join(parts)


def _relative_posix(root: Path, resolved: Path) -> str:
    root_real = os.path.normpath(str(root.resolve()))
    cand_real = os.path.normpath(str(resolved))
    root_cmp = os.path.normcase(root_real)
    cand_cmp = os.path.normcase(cand_real)
    prefix = root_cmp + os.sep
    if not cand_cmp.startswith(prefix):
        raise ToolPathError("path escapes repository root")
    sliced = cand_real[len(root_real) :].lstrip("\\/")
    return sliced.replace("\\", "/")


def _find_changed(files: tuple[ChangedFile, ...], rel: str) -> list[ChangedFile]:
    return [changed for changed in files if changed.path.replace("\\", "/") == rel]


def _read_capped(path: Path) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ToolPathError("unable to read file") from exc
    if size > MAX_FILE_BYTES:
        raise ToolPathError("file exceeds size limit")
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ToolPathError("unable to read file") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ToolPathError("file exceeds size limit")
    if b"\x00" in data:
        raise ToolPathError("binary file rejected")
    return data


def _try_read_text(path: Path) -> str | None:
    try:
        return _decode_text(_read_capped(path))
    except ToolError:
        return None


def _decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError as exc:
        raise ToolPathError("undecodable file rejected") from exc


def _assert_regular_file(path: Path) -> None:
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise ToolPathError("unable to read file") from exc
    if not stat.S_ISREG(mode):
        raise ToolPathError("not a regular file")


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except (re.error, OverflowError, RecursionError):
        return re.compile(re.escape(pattern))


def _run_search(
    pattern: str, texts: list[str], limit: int, timeout: float
) -> list[tuple[int, int, int]]:
    """Match ``pattern`` in a killable child. Return ``(text, line, column)`` hits.

    A slow or broken search raises ``ToolError``. An empty result would read as
    proof that nothing matched.
    """
    # Prefer the base interpreter: a venv launcher adds a process that a kill can miss.
    executable = getattr(sys, "_base_executable", None) or sys.executable
    if not executable:
        raise ToolError("search is unavailable")
    if timeout <= 0:
        raise ToolError("search timed out; use a simpler pattern or a glob")
    job = json.dumps({"pattern": pattern, "texts": texts, "limit": limit})
    try:
        completed = subprocess.run(
            [executable, "-I", "-S", "-c", _SEARCH_SCRIPT],
            input=job.encode("ascii"),
            capture_output=True,
            shell=False,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ToolError("search timed out; use a simpler pattern or a glob") from None
    except OSError:
        raise ToolError("search is unavailable") from None
    if completed.returncode != 0:
        raise ToolError("search failed")
    return [(index, number, column) for index, number, column in json.loads(completed.stdout)]


def _snippet(line: str, column: int) -> str:
    """Return ``line``, or a marked window around the match when it is very long."""
    if len(line) <= MAX_SEARCH_LINE_CHARS:
        return line
    begin = max(0, min(column - 80, len(line) - MAX_SEARCH_LINE_CHARS))
    window = line[begin : begin + MAX_SEARCH_LINE_CHARS]
    return f"{window}... [line truncated: {len(line)} chars]"


def _glob_matches(rel: str, pattern: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
        return True
    if "**" in pattern:
        return PurePosixPath(rel).match(pattern)
    return False


def _parse_arguments(arguments_json: str) -> dict[str, Any]:
    if arguments_json.strip() == "":
        return {}
    try:
        parsed = json.loads(arguments_json)
    except json.JSONDecodeError as exc:
        raise ToolError("invalid JSON arguments") from exc
    if not isinstance(parsed, dict):
        raise ToolError("arguments must be a JSON object")
    return parsed


def _reject_unknown(arguments: dict[str, Any], allowed: set[str]) -> None:
    unknown = set(arguments) - allowed
    if unknown:
        raise ToolError("unknown argument")


def _required_str(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str):
        raise ToolError(f"{key} must be a string")
    return value


def _require_int(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"{name} must be an int")
