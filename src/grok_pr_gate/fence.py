"""Mechanical workspace fence: snapshot, freeze, and scope grading.

A snapshot maps every repo-relative POSIX path to a SHA-256 digest (or a
``symlink:<target>`` marker). Grading re-scans the workspace and compares, so a
worker's own claims about what it touched are never trusted.

Rules:

* Every caller path (freeze or allow) must be relative and stay inside the
  workspace. Traversal, absolute, UNC, drive, and NUL-containing paths raise
  ``FenceError``.
* Prefix matching is separator-bounded: ``src`` never matches ``src-evil/x``.
* Frozen-path matching is always case-folded, so ``.CLAUDE/settings.json``
  cannot slip past ``.claude`` on a case-insensitive filesystem. Allow-path
  matching is case-folded only where the filesystem is case-insensitive.
* Symlinks are recorded, never followed.
* VCS, virtualenv, and cache directories are skipped, except that the root
  ``.git/config`` file and ``.git/hooks`` tree are always snapshotted: both can
  make later ``git`` commands execute code, so they are frozen under ``.git``.
"""

import hashlib
import os
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ALWAYS_FROZEN_PATHS: frozenset[str] = frozenset({".git", ".github", ".claude", ".grok", "hooks"})

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
    }
)
_CASE_INSENSITIVE_FS = os.name == "nt" or sys.platform == "darwin"
_SKIP_FS_NAMES: frozenset[str] = frozenset(
    name.casefold() if _CASE_INSENSITIVE_FS else name for name in _SKIP_DIR_NAMES
)
_UNREADABLE = "unreadable"
_HASH_CHUNK = 1 << 20


class FenceError(Exception):
    """A workspace or fence path is invalid or escapes the workspace."""


@dataclass(frozen=True)
class WorkspaceSnapshot:
    root: Path
    files: dict[str, str]
    freeze_paths: tuple[str, ...]


@dataclass
class GradeResult:
    changed_files: list[str]
    tampered_paths: list[str]
    scope_violations: list[str]


def normalize_fence_path(path: str) -> str:
    """Validate a caller path and return its repo-relative POSIX form."""
    if not isinstance(path, str):
        raise FenceError("fence path must be a string")
    if path.strip() == "":
        raise FenceError("empty fence path")
    if path != path.strip():
        raise FenceError("fence path has leading or trailing whitespace")
    if any(char in path for char in ("\x00", "\n", "\r")):
        raise FenceError("fence path contains a forbidden character")
    if ":" in path:
        raise FenceError("drive or stream path rejected")
    normalized = path.replace("\\", "/")
    if normalized.startswith("//"):
        raise FenceError("UNC path rejected")
    if normalized.startswith("/"):
        raise FenceError("absolute path rejected")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise FenceError("path traversal rejected")
    if not parts:
        raise FenceError("empty fence path")
    return "/".join(parts)


def capture_snapshot(
    root: Path,
    *,
    freeze_paths: Sequence[str] | None = None,
) -> WorkspaceSnapshot:
    """Hash every workspace file and record the merged freeze list."""
    frozen = _normalize_all(freeze_paths)
    base = _validate_root(root)
    merged = tuple(sorted(set(frozen) | ALWAYS_FROZEN_PATHS))
    return WorkspaceSnapshot(root=base, files=_scan(base), freeze_paths=merged)


def grade_workspace(
    before: WorkspaceSnapshot,
    root: Path,
    *,
    allow_paths: Sequence[str] | None = None,
    read_only: bool = False,
) -> GradeResult:
    """Compare the workspace against ``before`` and classify every change.

    A changed file is tampered when ``read_only`` is set or it lies under a
    frozen path. Otherwise it is a scope violation when ``allow_paths`` is
    non-empty and it lies under none of them.
    """
    allowed = _normalize_all(allow_paths)
    frozen = tuple(sorted(set(_normalize_all(before.freeze_paths)) | ALWAYS_FROZEN_PATHS))
    base = _validate_root(root)
    if os.path.normcase(str(base)) != os.path.normcase(str(before.root)):
        raise FenceError("workspace root does not match the snapshot")

    after = _scan(base)
    changed = sorted(
        rel for rel in before.files.keys() | after.keys() if before.files.get(rel) != after.get(rel)
    )
    frozen_folded = tuple(prefix.casefold() for prefix in frozen)
    allowed_cmp = (
        tuple(prefix.casefold() for prefix in allowed) if _CASE_INSENSITIVE_FS else tuple(allowed)
    )
    tampered: list[str] = []
    violations: list[str] = []
    for rel in changed:
        if (
            read_only
            or _under_any_precomputed(rel.casefold(), frozen_folded)
            or _symlink_escapes_or_hits_frozen(base, rel, after.get(rel), frozen_folded)
        ):
            tampered.append(rel)
        elif allowed_cmp and not _under_any_precomputed(
            rel.casefold() if _CASE_INSENSITIVE_FS else rel,
            allowed_cmp,
        ):
            violations.append(rel)
    return GradeResult(changed_files=changed, tampered_paths=tampered, scope_violations=violations)


def _symlink_escapes_or_hits_frozen(
    base: Path,
    rel: str,
    marker: str | None,
    frozen_folded: Sequence[str],
) -> bool:
    """Flag a newly created or retargeted symlink that escapes ``base`` or targets a frozen path."""
    if marker is None or not marker.startswith("symlink:"):
        return False
    link_path = base.joinpath(*rel.split("/"))
    try:
        resolved = link_path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return True
    base_norm = os.path.normcase(os.path.normpath(str(base)))
    resolved_norm = os.path.normcase(os.path.normpath(str(resolved)))
    base_prefix = base_norm if base_norm.endswith(os.sep) else base_norm + os.sep
    if resolved_norm != base_norm and not resolved_norm.startswith(base_prefix):
        return True
    try:
        target_rel = resolved.relative_to(base).as_posix()
    except ValueError:
        return True
    if not target_rel or target_rel == ".":
        return False
    return _under_any_precomputed(target_rel.casefold(), frozen_folded)


def _normalize_all(paths: Sequence[str] | None) -> list[str]:
    if paths is None:
        return []
    if isinstance(paths, str):
        raise FenceError("fence paths must be a sequence of strings")
    return [normalize_fence_path(path) for path in paths]


def _validate_root(root: Path | str) -> Path:
    try:
        resolved = Path(root).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise FenceError("workspace root does not exist") from None
    if not resolved.is_dir():
        raise FenceError("workspace root is not a directory")
    return resolved


def _under_any_precomputed(target: str, bounds: Sequence[str]) -> bool:
    for bound in bounds:
        if target == bound or target.startswith(bound + "/"):
            return True
    return False


def _fs_name(name: str) -> str:
    return name.casefold() if _CASE_INSENSITIVE_FS else name


def _scan(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    _walk(str(root), "", files, skip_dirs=True)
    return files


def _walk(start: str, start_rel: str, files: dict[str, str], *, skip_dirs: bool) -> None:
    """Iterative ``scandir`` walk that records symlinks and never follows them."""
    stack: list[tuple[str, str]] = [(start, start_rel)]
    while stack:
        dir_path, rel_dir = stack.pop()
        try:
            with os.scandir(dir_path) as iterator:
                for entry in iterator:
                    rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                    if _entry_is_link(entry):
                        files[rel] = _symlink_marker(entry.path)
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        is_dir = False
                    if not is_dir:
                        files[rel] = _hash_file(entry.path)
                        continue
                    name = _fs_name(entry.name)
                    if skip_dirs and rel_dir == "" and name == _fs_name(".git"):
                        _snapshot_git_controls(entry.path, rel, files)
                    elif skip_dirs and name in _SKIP_FS_NAMES:
                        continue
                    else:
                        stack.append((entry.path, rel))
        except OSError:
            if rel_dir == "":
                raise FenceError("cannot read workspace root") from None
            files[rel_dir] = _UNREADABLE


def _snapshot_git_controls(git_dir: str, rel: str, files: dict[str, str]) -> None:
    """Record ``.git/config``, ``.git/HEAD``, ``.git/info/attributes``, and ``.git/hooks``."""
    _record_path(os.path.join(git_dir, "config"), f"{rel}/config", files)
    _record_path(os.path.join(git_dir, "HEAD"), f"{rel}/HEAD", files)
    _record_path(os.path.join(git_dir, "info", "attributes"), f"{rel}/info/attributes", files)
    hooks = os.path.join(git_dir, "hooks")
    hooks_rel = f"{rel}/hooks"
    try:
        info = os.lstat(hooks)
    except OSError:
        return
    if stat.S_ISLNK(info.st_mode) or _is_junction(hooks):
        files[hooks_rel] = _symlink_marker(hooks)
    elif stat.S_ISDIR(info.st_mode):
        _walk(hooks, hooks_rel, files, skip_dirs=False)
    else:
        files[hooks_rel] = _hash_file(hooks)


def _record_path(path: str, rel: str, files: dict[str, str]) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(info.st_mode) or _is_junction(path):
        files[rel] = _symlink_marker(path)
    else:
        files[rel] = _hash_file(path)


def _entry_is_link(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        is_junction = getattr(entry, "is_junction", None)
        return bool(is_junction()) if callable(is_junction) else False
    except OSError:
        return False


def _is_junction(path: str) -> bool:
    is_junction = getattr(os.path, "isjunction", None)
    if not callable(is_junction):
        return False
    try:
        return bool(is_junction(path))
    except OSError:
        return False


def _symlink_marker(path: str) -> str:
    try:
        target = os.readlink(path)
    except (OSError, ValueError):
        return "symlink:?"
    return f"symlink:{target}"


def _hash_file(path: str) -> str:
    """SHA-256 of a regular file. Non-blocking open so a FIFO cannot hang us."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return _UNREADABLE
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return f"special:{stat.S_IFMT(info.st_mode):o}"
        digest = hashlib.sha256()
        while chunk := os.read(fd, _HASH_CHUNK):
            digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return _UNREADABLE
    finally:
        os.close(fd)
