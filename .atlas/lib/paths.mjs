// Path helpers. Internal paths are repo-relative with forward slashes; convert at every boundary.
import path from 'node:path';
import { realpathSync } from 'node:fs';

export function toPosix(p) {
  return String(p).replace(/\\/g, '/');
}

// Plain lexical check: the relative POSIX path, or null when `abs` lies outside `root`.
// path.relative is case-insensitive on win32 (drive letter included) and case-sensitive elsewhere.
function lexicalRelative(root, abs) {
  const rel = path.relative(root, abs);
  if (path.isAbsolute(rel)) return null; // different drive
  if (rel === '..' || rel.startsWith('..' + path.sep)) return null;
  return toPosix(rel);
}

// Resolve symlinks/junctions; falls back to realpathSync when realpathSync.native fails
// (e.g. EPERM in Windows sandboxes; fallback does not expand 8.3 short names).
export function safeRealpath(p) {
  if (realpathSync.native) {
    try { return realpathSync.native(p); } catch (e) {
      if (e?.code === 'ENOENT' || e?.code === 'ENOTDIR') throw e;
    }
  }
  return realpathSync(p);
}

// Canonical form of `p`: realpath of its nearest existing ancestor with the missing tail re-appended.
function canonical(p) {
  const tail = [];
  let cur = path.resolve(p);
  for (;;) {
    try {
      return path.join(safeRealpath(cur), ...tail.reverse());
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(p); // nothing on the path exists
      tail.push(path.basename(cur));
      cur = parent;
    }
  }
}

// Repo-relative POSIX path of `abs` under `root`, or null when it lies outside the root.
// When the lexical check says "outside", retry with both sides canonicalised so aliases of the same
// directory (8.3 short names, junctions, symlinks) still resolve.
export function repoRelative(root, abs) {
  return lexicalRelative(root, abs) ?? lexicalRelative(canonical(root), canonical(abs));
}
