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
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from grok_pr_gate.intake import ChangedFile, DiffBundle, classify_risk_tier

MAX_READ_LINES = 200
MAX_FILE_BYTES = 2 * 1024 * 1024
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".nox",
    }
)
_SEARCH_MATCH_CAP = 100
_SECRET_EXACT_NAMES = frozenset({".env", ".envrc", ".npmrc", ".pypirc", ".netrc"})
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_SECRET_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
# Regex syntax that can see or cross the line breaks ``splitlines`` removes: ``^``
# and ``$``, every ``(?`` group except ``(?:`` and ``(?i`` (lookarounds, atomic
# groups, flags), possessive repeats, and every letter or digit escape except
# ``\b \d \t \w``. Without it, a match depends only on the characters it consumes,
# so any match within a line is also a match in the whole file. ``\b`` qualifies
# because every line break is a non-word character, just like the end of a string.
_LINE_SENSITIVE_SYNTAX = re.compile(r"[\^$]|\(\?(?!i?[:)])|[*+?}]\+|\\(?![bdtw])\w")


def _is_unsafe_regex(pattern: str) -> bool:
    """Detect nested quantifiers or repeated alternations (ReDoS) in O(len(pattern))."""
    in_class = False
    stack: list[list[bool]] = []  # per open group: [has_quantifier_or_alt]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            stack.append([False])
            i += 1
            continue
        if ch == "|" and stack:
            stack[-1][0] = True
            i += 1
            continue
        if ch in "+*":
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        if ch == "{":
            close = pattern.find("}", i + 1)
            if close != -1 and "," in pattern[i + 1 : close]:
                if stack:
                    stack[-1][0] = True
                i = close + 1
                continue
        if ch == ")" and stack:
            group_complex = stack.pop()[0]
            j = i + 1
            while j < n and pattern[j] in " \t":
                j += 1
            group_quantified = False
            if j < n and pattern[j] in "+*":
                group_quantified = True
            elif j < n and pattern[j] == "{":
                close = pattern.find("}", j + 1)
                if close != -1 and "," in pattern[j + 1 : close]:
                    group_quantified = True
            if group_complex and group_quantified:
                return True
            if stack and (group_complex or group_quantified):
                stack[-1][0] = True
            i += 1
            continue
        i += 1
    return False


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
    except (OSError, RuntimeError, ValueError):
        return False
    root_cmp = os.path.normcase(root_real)
    cand_cmp = os.path.normcase(cand_real)
    if cand_cmp == root_cmp:
        return True
    prefix = root_cmp if root_cmp.endswith(os.sep) else root_cmp + os.sep
    return cand_cmp.startswith(prefix)


def is_secret_relpath(rel_posix: str) -> bool:
    """Deny ``.env`` (except ``.env.example``), keys, SSH private keys, rc creds, and ``.git``."""
    parts = [part for part in rel_posix.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts:
        return False
    if any(part.casefold() == ".git" for part in parts):
        return True
    name = parts[-1].casefold()
    if name in _SECRET_EXACT_NAMES:
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    if name.endswith(_SECRET_SUFFIXES):
        return True
    if name.startswith(_SECRET_PREFIXES):
        return True
    return False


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
        self._root_real = os.path.normpath(str(self._root))
        self._root_cmp = os.path.normcase(self._root_real)
        self._root_prefix = (
            self._root_cmp if self._root_cmp.endswith(os.sep) else self._root_cmp + os.sep
        )
        self.diff_bundle = diff_bundle
        self._changed_by_path: dict[str, ChangedFile] = {}
        for changed in diff_bundle.files:
            key = changed.path.replace("\\", "/")
            if key not in self._changed_by_path:
                self._changed_by_path[key] = changed

    def list_changed_files(self) -> list[dict[str, Any]]:
        listed: list[dict[str, Any]] = []
        for changed in self.diff_bundle.files:
            tier_paths = [changed.path]
            if changed.previous_path and changed.previous_path != changed.path:
                tier_paths.append(changed.previous_path)
            tier = classify_risk_tier(tier_paths)
            secret = is_secret_relpath(changed.path) or (
                bool(changed.previous_path) and is_secret_relpath(changed.previous_path)
            )
            listed.append(
                {
                    "path": changed.path,
                    "status": changed.status,
                    "additions": changed.additions,
                    "deletions": changed.deletions,
                    "risk_tier": tier,
                    "sensitive": secret or tier != "standard",
                }
            )
        return listed

    def get_diff_hunk(self, path: str, max_lines: int = 250) -> str:
        _require_int(max_lines, "max_lines")
        if max_lines < 1:
            raise ToolError("max_lines must be >= 1")
        rel = _user_relpath(path)
        if is_secret_relpath(rel):
            raise ToolPathError("secret file denied")
        match = self._changed_by_path.get(rel)
        if match is None:
            raise ToolError("path is not in the diff")
        if match.previous_path and is_secret_relpath(match.previous_path):
            raise ToolPathError("secret file denied")
        lines = match.hunk_text.splitlines()
        if len(lines) <= max_lines:
            return match.hunk_text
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
        lines = text.splitlines()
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
        # Fast whole-file pre-filter skips line-splitting on non-matching files. It
        # runs only when it cannot miss a match that the line scan would find.
        fast_prefilter = _LINE_SENSITIVE_SYNTAX.search(regex.pattern) is None
        matches: list[dict[str, Any]] = []
        stack: list[tuple[str, str]] = [(self._root_real, "")]
        while stack:
            dir_path, rel_dir = stack.pop()
            try:
                with os.scandir(dir_path) as iterator:
                    for entry in iterator:
                        name = entry.name
                        rel = f"{rel_dir}/{name}" if rel_dir else name
                        if _entry_is_link(entry):
                            # Never recurse into symlinked directories; resolve
                            # symlinked files strictly through the jail.
                            if is_secret_relpath(rel):
                                continue
                            if glob is not None and not _glob_matches(rel, glob):
                                continue
                            target = self._resolve_symlink_target(Path(entry.path))
                            if target is None:
                                continue
                            text = _try_read_text_fd(str(target), follow_symlinks=True)
                        else:
                            try:
                                is_dir = entry.is_dir(follow_symlinks=False)
                            except OSError:
                                continue
                            if is_dir:
                                if name.casefold() not in _SKIP_DIRS:
                                    stack.append((entry.path, rel))
                                continue
                            if is_secret_relpath(rel):
                                continue
                            if glob is not None and not _glob_matches(rel, glob):
                                continue
                            text = _try_read_text_fd(entry.path, follow_symlinks=False)
                        if text is None:
                            continue
                        if fast_prefilter and regex.search(text) is None:
                            continue
                        for line_number, line in enumerate(text.splitlines(), start=1):
                            if regex.search(line):
                                matches.append({"path": rel, "line": line_number, "text": line})
                                if len(matches) >= limit:
                                    return matches
            except OSError:
                continue
        return matches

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

    def _resolve_symlink_target(self, file_path: Path) -> Path | None:
        try:
            resolved = file_path.resolve()
        except (OSError, RuntimeError, ValueError):
            return None
        cand_real = os.path.normpath(str(resolved))
        cand_cmp = os.path.normcase(cand_real)
        if not cand_cmp.startswith(self._root_prefix):
            return None
        sliced = cand_real[len(self._root_real) :].lstrip("\\/").replace("\\", "/")
        if not sliced or is_secret_relpath(sliced):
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


def _find_changed(files: tuple[ChangedFile, ...], rel: str) -> ChangedFile | None:
    for changed in files:
        if changed.path.replace("\\", "/") == rel:
            return changed
    return None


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
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ToolPathError("undecodable file rejected") from exc


def _assert_regular_file(path: Path) -> None:
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise ToolPathError("unable to read file") from exc
    if not stat.S_ISREG(mode):
        raise ToolPathError("not a regular file")


def _try_read_text_fd(path: str, *, follow_symlinks: bool) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                return None
            chunks.append(chunk)
        data = b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _entry_is_link(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        is_junction = getattr(entry, "is_junction", None)
        return bool(is_junction()) if callable(is_junction) else False
    except OSError:
        return True


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    if _is_unsafe_regex(pattern):
        return re.compile(re.escape(pattern))
    try:
        return re.compile(pattern)
    except re.error:
        return re.compile(re.escape(pattern))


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
