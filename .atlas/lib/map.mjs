// Module map: build from config + git, render MAP.md, cache under .atlas/cache/.
// Deterministic: code-point ordering, LF only, no timestamps or SHAs.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { lsFiles, readAt, headSha, statusFingerprint } from './git.mjs';
import { globToRegExp } from './glob.mjs';
import { loadConfig } from './config.mjs';
import { extractSurface, extractImports } from './surface.mjs';
import { loadForms } from './forms.mjs';

const MAP_MD_MAX_LINES = 150;
const LIST_MAX = 20;
const RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.mjs', '.py', '.rs'];

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const matchesAny = (res, p) => res.some((re) => re.test(p));
const isRelative = (spec) => spec.startsWith('./') || spec.startsWith('../');

// Candidate repo-relative paths for a relative specifier written in `file`.
function relativeCandidates(file, spec) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(file), spec));
  if (base === '..' || base.startsWith('../')) return [];
  return [base, ...RESOLVE_EXTS.map((e) => base + e), ...RESOLVE_EXTS.map((e) => `${base}/index${e}`)];
}

// buildMap: modules with their files, public surface, and dependency edges, from the tracked files
// of the working tree (ref null) or of the tree at `ref`. `overlay` maps repo-relative paths to texts that
// replace the ref's content for those paths (a path the ref lacks is added).
export function buildMap({ root, ref = null, config, forms = [], overlay = {} }) {
  const sourceRes = config.sources.map(globToRegExp);
  const mods = config.modules.map((m) => ({
    name: m.name,
    globs: m.globs,
    packages: m.packages ?? [],
    res: m.globs.map(globToRegExp),
    files: [],
    surface: [],
    deps: new Set(),
  }));
  const onPurposeRes = (config.unmappedOnPurpose ?? []).map(globToRegExp);

  const unmapped = [];
  const texts = new Map();
  const listed = lsFiles(root, ref);
  const listedSet = new Set(listed);
  const extra = Object.keys(overlay).filter((p) => !listedSet.has(p));
  const all = extra.length ? [...listed, ...extra].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))) : listed;
  for (const file of all) {
    if (!matchesAny(sourceRes, file)) continue;
    const text = Object.hasOwn(overlay, file) ? overlay[file] : readAt(root, ref, file);
    if (text === null) continue; // listed but unreadable (deleted in the working tree, submodule)
    const owner = mods.find((m) => matchesAny(m.res, file));
    if (owner) {
      owner.files.push(file);
      texts.set(file, text);
      for (const symbol of extractSurface(file, text)) owner.surface.push({ file, symbol });
    } else if (!matchesAny(onPurposeRes, file)) {
      unmapped.push(file);
    }
  }

  const resolveRelative = (file, spec) => {
    for (const cand of relativeCandidates(file, spec)) {
      const hit = mods.find((m) => matchesAny(m.res, cand));
      if (hit) return hit;
    }
    return null;
  };
  const resolveBare = (file, spec) => {
    const py = file.endsWith('.py');
    return mods.find((m) => m.packages.some((p) => spec === p || spec.startsWith(p + '/') || (py && spec.startsWith(p + '.')))) ?? null;
  };

  for (const m of mods) {
    for (const file of m.files) {
      for (const spec of extractImports(file, texts.get(file))) {
        const target = isRelative(spec) ? resolveRelative(file, spec) : resolveBare(file, spec);
        if (target && target !== m) m.deps.add(target.name);
      }
    }
  }

  // A Form glob that globToRegExp refuses is skipped here; lint reports it.
  const safeRe = (g) => { try { return [globToRegExp(g)]; } catch { return []; } };
  const formRes = forms.map((f) => ({ name: f.name, res: f.globs.flatMap(safeRe) }));
  const modules = mods.map((m) => ({
    name: m.name,
    globs: m.globs,
    files: m.files,
    surface: m.surface.sort((a, b) => cmp(a.file, b.file) || cmp(a.symbol, b.symbol)),
    dependsOn: [...m.deps].sort(cmp),
    dependedOnBy: mods.filter((o) => o.deps.has(m.name)).map((o) => o.name).sort(cmp),
    form: formRes.find((f) => m.files.some((file) => matchesAny(f.res, file)))?.name ?? null,
  }));

  return {
    version: 1,
    modules,
    unmappedOnPurpose: [...(config.unmappedOnPurpose ?? [])].sort(cmp),
    unmapped,
  };
}

const cell = (s) => String(s).replace(/\|/g, '\\|');

// A bullet list capped at LIST_MAX entries plus a count of the rest.
function bullets(items) {
  if (items.length === 0) return ['- none'];
  const out = items.slice(0, LIST_MAX).map((i) => `- ${i}`);
  if (items.length > LIST_MAX) out.push(`… and ${items.length - LIST_MAX} more`);
  return out;
}

// MAP.md: at most MAP_MD_MAX_LINES lines; the modules table gives way first.
export function renderMapMd(map) {
  const rows = map.modules.map((m) => {
    const deps = m.dependsOn.length ? m.dependsOn.join(', ') : '-';
    return `| ${cell(m.name)} | ${m.files.length} | ${m.surface.length} | ${cell(m.form ?? '-')} | ${cell(deps)} |`;
  });
  const head = ['<!-- generated by atlas map; not committed; do not edit -->', '', '## Modules', '',
    '| module | files | surface | Form | depends on |', '|---|---|---|---|---|'];
  const tail = ['', '## Unmapped on purpose', '', ...bullets(map.unmappedOnPurpose),
    '', '## Unmapped', '', ...bullets(map.unmapped)];
  const room = MAP_MD_MAX_LINES - head.length - tail.length;
  let table = rows;
  if (rows.length > room) {
    const keep = Math.max(0, room - 2); // a blank line and the "more" line
    table = [...rows.slice(0, keep), '', `… and ${rows.length - keep} more modules`];
  }
  return [...head, ...table, ...tail].join('\n') + '\n';
}

// The stamp ties a cache to the tree it was built from: HEAD (or "none") plus a fingerprint of the working-tree
// state. It lives beside map.json, never in it, so map.json stays free of SHAs.
const stampOf = (root) => `${headSha(root) ?? 'none'} ${statusFingerprint(root)}`;
const isMap = (m) => m !== null && typeof m === 'object' && m.version === 1 && Array.isArray(m.modules);

export function writeCache(root, map) {
  const dir = path.join(root, '.atlas', 'cache');
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, 'map.json'), JSON.stringify(map, null, 2) + '\n');
  writeFileSync(path.join(dir, 'MAP.md'), renderMapMd(map));
  writeFileSync(path.join(dir, 'stamp'), stampOf(root) + '\n');
}

// The cached map when it is well-formed and its stamp matches the current tree; otherwise rebuild from the config,
// cache, and return it.
export function loadOrBuildMap(root) {
  try {
    const dir = path.join(root, '.atlas', 'cache');
    const stamp = readFileSync(path.join(dir, 'stamp'), 'utf8').trim();
    const map = JSON.parse(readFileSync(path.join(dir, 'map.json'), 'utf8'));
    if (isMap(map) && stamp === stampOf(root)) return map;
  } catch { /* absent or unreadable: rebuild */ }
  const { config, errors } = loadConfig(root);
  if (!config) throw new Error(errors.length ? errors.join('; ') : 'no docs/atlas/atlas.json');
  const map = buildMap({ root, config, forms: loadForms(root) });
  writeCache(root, map);
  return map;
}
