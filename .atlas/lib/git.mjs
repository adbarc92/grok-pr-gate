// Git wrappers: the only place the Atlas CLI talks to git.
// execFileSync with no shell, NUL-separated (-z) output, UTF-8 decoding.
// Returned paths are repo-relative with forward slashes.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { toPosix } from './paths.mjs';

// -c core.quotePath=false keeps any non-z path output unquoted; i18n.logOutputEncoding pins log text to UTF-8.
const BASE_ARGS = ['-c', 'core.quotePath=false', '-c', 'i18n.logOutputEncoding=UTF-8'];

// Runs git and returns stdout decoded as UTF-8. Throws on a non-zero exit.
function run(cwd, args) {
  const out = execFileSync('git', [...BASE_ARGS, ...args], {
    cwd,
    encoding: 'buffer',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 512 * 1024 * 1024,
    windowsHide: true,
  });
  return out.toString('utf8');
}

// Like run, but null instead of throwing.
function tryRun(cwd, args) {
  try { return run(cwd, args); } catch { return null; }
}

const splitZ = (s) => s.split('\0').filter((x) => x !== '');

// Code-point order (same as UTF-8 byte order); never localeCompare.
function codePointCompare(a, b) {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

const sortPaths = (list) => list.sort(codePointCompare);

// Absolute repo root containing `cwd`, or null when `cwd` is not inside a git repo.
export function repoRoot(cwd) {
  const out = tryRun(cwd, ['rev-parse', '--show-toplevel']);
  if (out === null) return null;
  const top = out.replace(/\r?\n$/, '');
  return top === '' ? null : path.resolve(top);
}

// Full sha of HEAD, or null when the repo has no commits.
export function headSha(root) {
  const out = tryRun(root, ['rev-parse', '--verify', '-q', 'HEAD']);
  const sha = out === null ? '' : out.trim();
  return sha === '' ? null : sha;
}

// Tracked files of the working tree (index), or of the tree at `ref`; sorted by code point.
export function lsFiles(root, ref) {
  const args = ref ? ['ls-tree', '-r', '-z', '--name-only', ref] : ['ls-files', '-z'];
  return sortPaths(splitZ(run(root, args)).map(toPosix));
}

// File content at `ref` (git show ref:path), or from disk when `ref` is null. null when missing.
export function readAt(root, ref, p) {
  if (ref === null || ref === undefined) {
    try { return readFileSync(path.join(root, p), 'utf8'); } catch { return null; }
  }
  const out = tryRun(root, ['show', `${ref}:${toPosix(p)}`]);
  return out;
}

// Parses `git diff -z --name-status` output into [{path, status, oldPath?}], sorted by path.
function parseNameStatus(raw) {
  const tok = splitZ(raw);
  const out = [];
  for (let i = 0; i < tok.length;) {
    const letter = tok[i][0];
    if (letter === 'R' || letter === 'C') {
      const oldPath = toPosix(tok[i + 1]);
      const p = toPosix(tok[i + 2]);
      out.push(letter === 'R' ? { path: p, status: 'R', oldPath } : { path: p, status: 'A' });
      i += 3;
    } else {
      const p = toPosix(tok[i + 1]);
      out.push({ path: p, status: letter === 'A' || letter === 'D' ? letter : 'M' });
      i += 2;
    }
  }
  return out.sort((a, b) => codePointCompare(a.path, b.path));
}

// Files changed in the working tree versus `base`, plus untracked (non-ignored) files as A.
// A null base (no commits yet, or "everything") lists every file as A.
export function changedSince(root, base) {
  const untracked = splitZ(run(root, ['ls-files', '-z', '--others', '--exclude-standard'])).map(toPosix);
  if (base === null || base === undefined) {
    const tracked = splitZ(run(root, ['ls-files', '-z'])).map(toPosix).filter((p) => existsSync(path.join(root, p)));
    return sortPaths([...new Set([...tracked, ...untracked])]).map((p) => ({ path: p, status: 'A' }));
  }
  const changes = parseNameStatus(run(root, ['diff', '-z', '--name-status', '-M', base]));
  const seen = new Set(changes.map((c) => c.path));
  for (const p of untracked) if (!seen.has(p)) changes.push({ path: p, status: 'A' });
  return changes.sort((a, b) => codePointCompare(a.path, b.path));
}

// Files changed between base...head (committed history only); used by CI.
export function diffRange(root, base, head = 'HEAD') {
  return parseNameStatus(run(root, ['diff', '-z', '--name-status', '-M', `${base}...${head}`]));
}

// Merge-base sha of two refs, or null when there is none (unrelated histories, unknown ref).
export function mergeBase(root, a, b) {
  const out = tryRun(root, ['merge-base', a, b]);
  const sha = out === null ? '' : out.trim();
  return sha === '' ? null : sha;
}

// Up to `n` lines of "<short sha> <subject>" for commits touching `paths`, newest first.
export function logPaths(root, paths, n) {
  if (!paths.length || !(n > 0)) return [];
  const out = tryRun(root, ['log', '-n', String(Math.floor(n)), '--format=%h %s', '--', ...paths]);
  return out === null ? [] : out.split(/\r?\n/).filter((l) => l !== '');
}

// sha1 of the working-tree state: `git status --porcelain=v1 -z` (every untracked file listed, `.atlas/` excluded)
// plus the size and mtime of each listed file, so a second edit to an already-modified file changes it too.
// Used to stamp the map cache; the same tree always gives the same value.
export function statusFingerprint(root) {
  const hash = createHash('sha1');
  const raw = tryRun(root, ['status', '--porcelain=v1', '-z', '--untracked-files=all', '--', '.', ':(exclude).atlas']);
  hash.update(raw ?? '');
  const tok = splitZ(raw ?? '');
  for (let i = 0; i < tok.length; i++) {
    const [x, y] = tok[i];
    const p = tok[i].slice(3);
    if (x === 'R' || x === 'C' || y === 'R' || y === 'C') i++; // the next token is the rename source, a bare path
    try {
      const st = statSync(path.join(root, p));
      hash.update(`\0${p}\0${st.size}\0${st.mtimeMs}`);
    } catch { /* deleted or unreadable: the status line already says so */ }
  }
  return hash.digest('hex');
}
