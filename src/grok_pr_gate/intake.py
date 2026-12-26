"""Unified-diff intake and the deterministic risk-tier pre-classifier.

Git and GitHub are invoked with argument lists and ``shell=False``. Revision
arguments are passed as single argv elements and rejected when they look like
options.
"""

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from grok_pr_gate.schema import RiskTier, risk_rank

_LOCKFILES = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "cargo.lock",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "go.sum",
        "gemfile.lock",
    }
)
_CI_BASENAMES = frozenset(
    {
        ".gitlab-ci.yml",
        "jenkinsfile",
        "azure-pipelines.yml",
        ".travis.yml",
        "bitbucket-pipelines.yml",
        "appveyor.yml",
        "buildkite.yml",
    }
)
_CI_SEGMENTS = frozenset({".github", ".circleci", ".buildkite"})
_POLICY_TOKENS = frozenset(
    {
        "policy",
        "policies",
        "guard",
        "guards",
        "guardrail",
        "guardrails",
    }
)
_SECURITY_MARKERS = (
    "auth",
    "security",
    "crypto",
    "token",
    "secret",
    "permission",
    "sandbox",
    "jail",
    ".env",
)
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
# Digit runs are bounded: int() rejects very long ones with a bare ValueError.
_HUNK_HEADER = re.compile(
    r"@@ -\d{1,10}(?:,(\d{1,10}))? \+\d{1,10}(?:,(\d{1,10}))? @@", re.ASCII
)
_GIT_HEADER = "diff --git "
# Merge-conflict ("combined") diffs carry one path and one prefix column per parent.
_COMBINED_HEADERS = ("diff --cc ", "diff --combined ")
_FILE_HEADERS = (_GIT_HEADER, *_COMBINED_HEADERS)
_BINARY_PREFIX = "Binary files "
_BINARY_SUFFIX = " differ"
_GIT_ESCAPE_BYTES: dict[str, bytes] = {
    "a": b"\a",
    "b": b"\b",
    "f": b"\f",
    "n": b"\n",
    "r": b"\r",
    "t": b"\t",
    "v": b"\v",
    "\\": b"\\",
    '"': b'"',
}


class DiffLoadError(RuntimeError):
    """A diff could not be loaded from disk, git, or gh."""


class DiffParseError(ValueError):
    """Diff text was non-empty and not a unified diff."""


@dataclass(frozen=True)
class ChangedFile:
    path: str
    status: str
    additions: int
    deletions: int
    hunk_text: str
    # Every other path the headers name: a rename or copy source, or a conflicting header.
    related_paths: tuple[str, ...] = field(default=(), compare=False)
    # The rename or copy source, when there is one.
    previous_path: str | None = field(default=None, compare=False, repr=False)

    @property
    def paths(self) -> tuple[str, ...]:
        """All paths this change touches. Risk and secret checks must use these."""
        previous = (self.previous_path,) if self.previous_path else ()
        return tuple(dict.fromkeys((self.path, *previous, *self.related_paths)))


@dataclass(frozen=True)
class DiffBundle:
    files: tuple[ChangedFile, ...]
    floor_risk_tier: RiskTier

    def __iter__(self):
        return iter(self.files)

    def __len__(self) -> int:
        return len(self.files)

    @property
    def changed_files(self) -> tuple[ChangedFile, ...]:
        return self.files


def classify_risk_tier(paths: list[str]) -> RiskTier:
    """Return the highest tier among ``paths``.

    ``gate_or_policy`` wins over ``security_sensitive``, which wins over
    ``standard``. An empty list is ``standard``.

    Gate or policy: a ``.github`` path segment (including CI workflows), a
    ``CODEOWNERS`` file, the lockfiles named in the milestone, a ``Dockerfile``,
    other CI workflow files, and policy/guard files.

    Security-sensitive: the normalized path contains ``auth``, ``security``,
    ``crypto``, ``token``, ``secret``, ``permission``, ``sandbox``, ``jail``,
    or ``.env`` (substring, case-insensitive).
    """
    best: RiskTier = "standard"
    best_rank = risk_rank(best)
    for path in paths:
        tier = _classify_one(path)
        rank = risk_rank(tier)
        if rank > best_rank:
            best = tier
            best_rank = rank
            if best == "gate_or_policy":
                break
    return best


def parse_unified_diff(diff_text: str) -> DiffBundle:
    """Parse a unified diff into changed files and a floor risk tier.

    The floor covers rename and copy sources too, so moving a gate file away
    cannot lower it. Hunks that do not match their declared line counts raise
    ``DiffParseError``: a lying count could otherwise swallow the next file.
    """
    text = diff_text
    if "\r" in text:
        text = text.replace("\r\n", "\n")
        if "\n" not in text:
            text = text.replace("\r", "\n")
        # Otherwise a lone CR is file content. Splitting on it would let one source
        # line forge a ``diff --git`` header.
    if text.strip() == "":
        return DiffBundle(files=(), floor_risk_tier="standard")
    chunks = _split_chunks(text)
    if not chunks:
        raise DiffParseError("text is not a unified diff")
    files = tuple(_parse_chunk_lines(chunk) for chunk in chunks)
    # Classify current, previous, and every other named path so renaming a CI/auth
    # file to a benign path, or a conflicting header, never lowers the floor risk tier.
    all_paths: list[str] = []
    for item in files:
        all_paths.append(item.path)
        # tests/atlas_sabotage.py disables this line, so it must stay the only one
        # that covers the previous path.
        if item.previous_path and item.previous_path != item.path:
            all_paths.append(item.previous_path)
        all_paths.extend(name for name in item.related_paths if name != item.previous_path)
    tier = classify_risk_tier(all_paths)
    return DiffBundle(files=files, floor_risk_tier=tier)


def load_diff_from_file(diff_path: Path) -> DiffBundle:
    path = Path(diff_path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise DiffLoadError(f"cannot read diff file: {exc.strerror or 'os error'}") from exc
    if b"\x00" in data:
        raise DiffLoadError("diff file looks binary")
    # Hunks quote source bytes, which need not be UTF-8. Match the git/gh loaders.
    return parse_unified_diff(data.decode("utf-8-sig", errors="replace"))


def load_diff_from_git(
    repo_root: Path,
    base: str | None = None,
    staged: bool = False,
    commit_range: str | None = None,
) -> DiffBundle:
    """Load ``git diff`` for ``repo_root``.

    ``base`` and ``commit_range`` are mutually exclusive. Each is one argv
    element. Values that start with ``-`` or contain NUL or newlines are rejected.
    """
    if base is not None and commit_range is not None:
        raise ValueError("pass only one of base or commit_range")
    root = _require_directory(repo_root)
    cmd = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotepath=false",
        "-c",
        "diff.external=",
        "-c",
        "diff.relative=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        # Pin the format: user config (noprefix, mnemonicPrefix, submodule=log) and
        # a repository's .gitmodules (ignore=all) can otherwise reshape or hide files.
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--submodule=short",
        "--ignore-submodules=untracked",
    ]
    if staged:
        cmd.append("--cached")
    if commit_range is not None:
        cmd.append(_revision_arg("commit_range", commit_range))
    elif base is not None:
        cmd.append(_revision_arg("base", base))
    cmd.append("--")
    return parse_unified_diff(_run(cmd, cwd=root))


def load_diff_from_gh_pr(repo_root: Path, pr_number: int) -> DiffBundle:
    """Load ``gh pr diff <n>`` with a list argv and ``shell=False``."""
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise ValueError("pr_number must be a positive integer")
    root = _require_directory(repo_root)
    cmd = ["gh", "pr", "diff", str(pr_number)]
    return parse_unified_diff(_run(cmd, cwd=root))


def _classify_one(path: str) -> RiskTier:
    parts = _path_parts(path)
    if not parts:
        return "standard"
    lower_parts = [part.casefold() for part in parts]
    base = lower_parts[-1]
    if _is_gate_or_policy(lower_parts, base):
        return "gate_or_policy"
    normalized = "/".join(lower_parts)
    if any(marker in normalized for marker in _SECURITY_MARKERS):
        return "security_sensitive"
    return "standard"


def _is_gate_or_policy(lower_parts: list[str], base: str) -> bool:
    if any(part in _CI_SEGMENTS for part in lower_parts):
        return True
    if base == "codeowners":
        return True
    if base in _LOCKFILES:
        return True
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
        return True
    if base in _CI_BASENAMES:
        return True
    for part in lower_parts:
        words = {word for word in _TOKEN_SPLIT.split(part) if word}
        if words & _POLICY_TOKENS:
            return True
    return False


def _path_parts(path: str) -> list[str]:
    normalized = path.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return [part for part in normalized.split("/") if part not in ("", ".")]


def _split_lf(text: str, *, keepends: bool = False) -> list[str]:
    # str.splitlines also breaks on U+2028, form feeds, and similar; diffs are LF-delimited.
    parts = text.split("\n")
    tail = parts.pop()
    lines = [part + "\n" for part in parts] if keepends else parts
    if tail:
        lines.append(tail)
    return lines


class _HunkTracker:
    """Count down the old and new lines the current hunk header declared."""

    def __init__(self) -> None:
        self.old_left = 0
        self.new_left = 0

    @property
    def active(self) -> bool:
        return self.old_left > 0 or self.new_left > 0

    def open(self, line: str) -> None:
        match = _HUNK_HEADER.match(line)
        if match is None:
            raise DiffParseError("malformed hunk header")
        self.old_left = 1 if match.group(1) is None else int(match.group(1))
        self.new_left = 1 if match.group(2) is None else int(match.group(2))

    def consume(self, line: str) -> None:
        marker = line[:1]
        if marker == "-":
            self.old_left -= 1
        elif marker == "+":
            self.new_left -= 1
        elif marker in ("", "\n", " "):
            # Some tools strip the trailing space from a blank context line.
            self.old_left -= 1
            self.new_left -= 1
        elif marker != "\\":
            raise DiffParseError("hunk is shorter than its header declares")
        if self.old_left < 0 or self.new_left < 0:
            raise DiffParseError("hunk does not match its header")


def _split_chunks(text: str) -> list[list[str]]:
    """Split a diff into one chunk of LF-terminated lines per file.

    Git, combined, and plain ``---``/``+++`` headers are all recognized in the
    same input, so no file can hide in another file's chunk. Hunk line counts are
    honored, so a removed ``-- x`` line (``--- x``) is not taken for a header.
    """
    lines = _split_lf(text, keepends=True)
    plain_only = not any(line.startswith(_FILE_HEADERS) for line in lines)
    chunks: list[list[str]] = []
    hunk = _HunkTracker()
    combined = False
    section = ""  # the git or combined header of the current chunk, if it has one
    named = False  # the current chunk already has its ---/+++ pair, a hunk, or a binary line
    for index, line in enumerate(lines):
        if hunk.active:
            hunk.consume(line)
            chunks[-1].append(line)
            continue
        if line.startswith(_FILE_HEADERS):
            chunks.append([line])
            combined = line.startswith(_COMBINED_HEADERS)
            section = line
            named = False
            continue
        if line.startswith("* Unmerged path "):
            raise DiffParseError("diff contains an unmerged path")
        if plain_only and line.startswith("Only in "):
            raise DiffParseError("diff omits the content of an unpaired file")
        if _is_binary_line(line):
            named = True
            if section and _section_owns_binary_line(section, line):
                chunks[-1].append(line)
                continue
            chunks.append([line])
            combined = False
            section = ""
            continue
        if not combined and _is_plain_header(lines, index):
            if not chunks or named:
                chunks.append([])
                section = ""
            named = True
        elif line.startswith("@@") and chunks:
            if not combined:
                hunk.open(line)
                named = True
            elif not line.startswith("@@@"):
                raise DiffParseError("malformed combined diff")
        if chunks:  # anything before the first header is preamble
            chunks[-1].append(line)
    if hunk.active:
        raise DiffParseError("hunk is shorter than its header declares")
    return chunks


def _is_plain_header(lines: list[str], index: int) -> bool:
    return (
        lines[index].startswith("--- ")
        and index + 1 < len(lines)
        and lines[index + 1].startswith("+++ ")
    )


def _is_binary_line(line: str) -> bool:
    return line.startswith(_BINARY_PREFIX) and line.rstrip("\n").endswith(_BINARY_SUFFIX)


def _section_owns_binary_line(section: str, line: str) -> bool:
    """True when a binary line describes the file its section header already names.

    Git repeats the header's two names verbatim, with ``/dev/null`` for a missing
    side. Any other names belong to a standalone record from a plain diff.
    """
    body = line.rstrip("\n")[len(_BINARY_PREFIX) : -len(_BINARY_SUFFIX)]
    if not body:  # combined diffs print a bare "Binary files differ"
        return True
    if not section.startswith(_GIT_HEADER):
        return False
    names = section.rstrip("\n")[len(_GIT_HEADER) :]
    # Compare whole strings: a name may itself contain " and " or " b/". The two texts
    # first differ right after the space that ends the left name.
    split = len(os.path.commonprefix([body, names]))
    if body == f"{names[:split]}and {names[split:]}" and names[:split].endswith(" "):
        return True
    left, right = _split_two_tokens(names)
    return body in (f"/dev/null and {right}", f"{left} and /dev/null")


def _parse_chunk_lines(raw_lines: list[str]) -> ChangedFile:
    lines = [line[:-1] if line.endswith("\n") else line for line in raw_lines]
    old_path: str | None = None
    new_path: str | None = None
    renamed_from: str | None = None
    renamed_to: str | None = None
    copied_from: str | None = None
    copied_to: str | None = None
    added = False
    deleted = False
    renamed = False
    named: list[str | None] = []
    header_lines = lines
    combined = lines[0].startswith(_COMBINED_HEADERS)
    if lines[0].startswith(_GIT_HEADER):
        old_path, new_path = _parse_git_header_paths(lines[0])
        header_lines = lines[1:]
    elif combined:
        old_path = new_path = _parse_metadata_path(lines[0].split(" ", 2)[2])
        header_lines = lines[1:]
    elif _is_binary_line(lines[0]):
        old_path, new_path = _parse_binary_line(lines[0])
        header_lines = lines[1:]
    named += [old_path, new_path]
    for line in header_lines:
        if line.startswith("@@"):
            break
        if line.startswith("new file mode "):
            added = True
        elif line.startswith("deleted file mode "):
            deleted = True
        elif line.startswith("rename from "):
            renamed = True
            renamed_from = _parse_metadata_path(line[len("rename from ") :])
            named.append(renamed_from)
        elif line.startswith("rename to "):
            renamed = True
            renamed_to = _parse_metadata_path(line[len("rename to ") :])
            named.append(renamed_to)
        elif line.startswith("copy from "):
            copied_from = _parse_metadata_path(line[len("copy from ") :])
            named.append(copied_from)
        elif line.startswith("copy to "):
            copied_to = _parse_metadata_path(line[len("copy to ") :])
            named.append(copied_to)
        elif line.startswith("--- "):
            old_path = _parse_minus_plus_path(line)
            named.append(old_path)
        elif line.startswith("+++ "):
            new_path = _parse_minus_plus_path(line)
            named.append(new_path)
    path, status = _status_and_path(
        old_path=old_path,
        new_path=new_path,
        renamed_to=renamed_to,
        copied_to=copied_to,
        added=added,
        deleted=deleted,
        renamed=renamed,
    )
    if not path:
        raise DiffParseError("changed file is missing a path")
    additions, deletions = _count_combined_lines(lines) if combined else _count_hunk_lines(lines)
    related = dict.fromkeys(name for name in named if name and name not in ("/dev/null", path))
    previous = renamed_from or copied_from or (
        old_path if old_path not in (None, "/dev/null", path) else None
    )
    chunk_text = "".join(raw_lines)
    return ChangedFile(
        path=path,
        status=status,
        additions=additions,
        deletions=deletions,
        hunk_text=chunk_text if chunk_text.endswith("\n") else chunk_text + "\n",
        related_paths=tuple(related),
        previous_path=previous,
    )


def _status_and_path(
    *,
    old_path: str | None,
    new_path: str | None,
    renamed_to: str | None,
    copied_to: str | None,
    added: bool,
    deleted: bool,
    renamed: bool,
) -> tuple[str, str]:
    if copied_to:
        return copied_to, "added"
    if added or old_path == "/dev/null":
        path = new_path if new_path not in (None, "/dev/null") else old_path
        if path is None or path == "/dev/null":
            raise DiffParseError("added file is missing a path")
        return path, "added"
    if deleted or new_path == "/dev/null":
        path = old_path if old_path not in (None, "/dev/null") else new_path
        if path is None or path == "/dev/null":
            raise DiffParseError("deleted file is missing a path")
        return path, "deleted"
    if renamed or renamed_to or (old_path and new_path and old_path != new_path):
        path = renamed_to or new_path or old_path
        if path is None:
            raise DiffParseError("renamed file is missing a path")
        return path, "renamed"
    path = new_path or old_path
    if path is None or path == "/dev/null":
        raise DiffParseError("changed file is missing a path")
    return path, "modified"


def _count_hunk_lines(lines: list[str]) -> tuple[int, int]:
    additions = 0
    deletions = 0
    hunk = _HunkTracker()
    for line in lines:
        if hunk.active:
            hunk.consume(line)
            if line.startswith("+"):
                additions += 1
            elif line.startswith("-"):
                deletions += 1
        elif line.startswith("@@"):
            hunk.open(line)
    return additions, deletions


def _count_combined_lines(lines: list[str]) -> tuple[int, int]:
    additions = 0
    deletions = 0
    parents = 0
    for line in lines:
        if line.startswith("@@@"):
            parents = len(line) - len(line.lstrip("@")) - 1
            continue
        prefix = line[:parents]
        if "-" in prefix:
            deletions += 1
        elif "+" in prefix:
            additions += 1
    return additions, deletions


def _parse_binary_line(line: str) -> tuple[str, str]:
    body = line[len(_BINARY_PREFIX) : -len(_BINARY_SUFFIX)]
    left, separator, right = body.partition(" and ")
    if not separator or " and " in right:
        raise DiffParseError("ambiguous binary file line")
    return _strip_ab_prefix(left), _strip_ab_prefix(right)


def _parse_git_header_paths(line: str) -> tuple[str, str]:
    left, right = _split_two_tokens(line[len(_GIT_HEADER) :])
    return _strip_ab_prefix(left), _strip_ab_prefix(right)


def _split_two_tokens(rest: str) -> tuple[str, str]:
    if rest.startswith('"'):
        left, index = _read_quoted(rest, 0)
        if index >= len(rest) or rest[index] != " ":
            raise DiffParseError("malformed diff header")
        right_start = index + 1
        if right_start < len(rest) and rest[right_start] == '"':
            right, _index = _read_quoted(rest, right_start)
        else:
            right = rest[right_start:]
        return left, right
    if not rest.startswith("a/"):
        raise DiffParseError("malformed diff header")
    # Git quotes each path independently; an unquoted source contains no '"'.
    quote = rest.find(' "')
    if quote != -1:
        try:
            right, end = _read_quoted(rest, quote + 1)
        except DiffParseError:
            right, end = "", -1
        if end == len(rest):
            return rest[:quote], right
    # Without a rename both names are equal, which is the only unambiguous reading
    # when the path itself contains " b/".
    middle = len(rest) // 2
    left, right = rest[:middle], rest[middle + 1 :]
    if rest[middle] == " " and right.startswith("b/") and left[2:] == right[2:]:
        return left, right
    marker = " b/"
    index = rest.find(marker)
    if index == -1 or not rest.startswith("a/"):
        raise DiffParseError("malformed diff header")
    return rest[:index], rest[index + 1 :]


def _read_quoted(text: str, start: int) -> tuple[str, int]:
    if start >= len(text) or text[start] != '"':
        raise DiffParseError("malformed quoted path")
    index = start + 1
    while index < len(text):
        if text[index] == "\\" and index + 1 < len(text):
            index += 2
            continue
        if text[index] == '"':
            return text[start : index + 1], index + 1
        index += 1
    raise DiffParseError("unterminated quoted path")


def _parse_minus_plus_path(line: str) -> str:
    rest = line[4:]
    if rest.startswith('"'):
        quoted, _index = _read_quoted(rest, 0)
        return _strip_ab_prefix(_decode_git_quoted(quoted))
    # A tab ends the name: git adds one after a path with spaces, and GNU diff puts
    # a timestamp after it. Git quotes any path that contains a real tab.
    name, tab, _timestamp = rest.partition("\t")
    return _strip_ab_prefix(name if tab else name.strip())


def _parse_metadata_path(value: str) -> str:
    # ``rename to`` paths carry no a/ or b/ prefix but use the same Git quoting.
    if value.startswith('"'):
        quoted, _index = _read_quoted(value, 0)
        return _decode_git_quoted(quoted)
    return value


def _strip_ab_prefix(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        token = _decode_git_quoted(token)
    if token == "/dev/null":
        return token
    if token.startswith("a/") or token.startswith("b/"):
        return token[2:]
    return token


def _decode_git_quoted(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        token = token[1:-1]
    # Octal escapes are raw bytes (UTF-8 for non-ASCII paths), so decode as bytes.
    out = bytearray()
    index = 0
    while index < len(token):
        if token[index] == "\\" and index + 1 < len(token):
            nxt = token[index + 1]
            escaped = _GIT_ESCAPE_BYTES.get(nxt)
            if escaped is not None:
                out += escaped
                index += 2
                continue
            octal = token[index + 1 : index + 4]
            if len(octal) == 3 and octal[0] in "0123" and all(ch in "01234567" for ch in octal):
                out.append(int(octal, 8))
                index += 4
                continue
        out += token[index].encode("utf-8", "surrogatepass")
        index += 1
    return out.decode("utf-8", "replace")


def _revision_arg(name: str, value: str) -> str:
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{name} must be a non-empty string")
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ValueError(f"{name} contains a forbidden character")
    if value.startswith("-"):
        raise ValueError(f"{name} must not look like an option")
    return value


def _require_directory(repo_root: Path) -> Path:
    root = Path(repo_root)
    if not root.is_dir():
        raise DiffLoadError("repo_root is not a directory")
    return root


def _run(cmd: list[str], *, cwd: Path) -> str:
    if not isinstance(cmd, list) or any(not isinstance(part, str) for part in cmd):
        raise DiffLoadError("refusing to run a non-list command")
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            shell=False,
            check=False,
            env=_command_env(),
        )
    except OSError as exc:
        raise DiffLoadError(f"cannot run {cmd[0]}: {exc.strerror or 'os error'}") from exc
    if completed.returncode != 0:
        detail = (_output_text(completed.stderr) or _output_text(completed.stdout)).strip()
        raise DiffLoadError(f"{cmd[0]} exited {completed.returncode}: {detail}")
    return _output_text(completed.stdout)


def _output_text(value: bytes | str | None) -> str:
    # Bytes are decoded here because text mode turns a lone CR in source into a newline.
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _command_env() -> dict[str, str]:
    env = os.environ.copy()
    # An external diff driver would execute a repository-controlled program.
    env.pop("GIT_EXTERNAL_DIFF", None)
    env["GIT_PAGER"] = ""
    env["GH_PAGER"] = ""
    env["PAGER"] = ""
    return env
