// atlas init and atlas vendor: seed a repo's Atlas files, and copy the CLI into .atlas/.
// init never overwrites an existing file; it only creates files and appends marked or deduplicated blocks.
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { globToRegExp } from './glob.mjs';
import { readVersion } from './config.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ATLAS_DIR = path.join(HERE, '..');
const TEMPLATES_DIR = path.join(ATLAS_DIR, 'templates');

const BEGIN = '<!-- atlas:begin -->';
const END = '<!-- atlas:end -->';
const DEFAULT_SETUP = '- uses: actions/setup-node@v4\n  with:\n    node-version: 20';
const SKIP_DIRS = new Set(['node_modules', '.git']);

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const lf = (s) => String(s).replace(/^﻿/, '').replace(/\r\n?/g, '\n');
// Template text as LF, whatever the checkout's line endings (core.autocrlf on Windows turns templates into CRLF).
export const readTemplate = (name, dir = TEMPLATES_DIR) => lf(readFileSync(path.join(dir, name), 'utf8'));
const readText = (file) => (existsSync(file) ? readFileSync(file, 'utf8') : null);
const isDir = (p) => { try { return statSync(p).isDirectory(); } catch { return false; } };

function readJson(file) {
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; }
}

// ---------------------------------------------------------------- seedModules

// Directory names under `dir` (repo-relative), without dot-directories and node_modules.
function subdirs(root, dir) {
  try {
    return readdirSync(path.join(root, dir), { withFileTypes: true })
      .filter((e) => e.isDirectory() && !e.name.startsWith('.') && !SKIP_DIRS.has(e.name))
      .map((e) => e.name)
      .sort(cmp);
  } catch { return []; }
}

// Existing directories matching a workspace pattern such as `packages/*`, `apps/**` or `tools/cli`.
function expandPattern(root, pattern) {
  const segs = pattern.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '').split('/').filter((s) => s !== '' && s !== '.');
  if (!segs.length) return [];
  const out = [];
  const walk = (i, base) => {
    if (i === segs.length) { if (base !== '' && isDir(path.join(root, base))) out.push(base); return; }
    const seg = segs[i];
    const join = (name) => (base ? `${base}/${name}` : name);
    if (seg === '**') {
      walk(i + 1, base);
      for (const d of subdirs(root, base)) walk(i, join(d));
    } else if (/[*?]/.test(seg)) {
      const re = globToRegExp(seg);
      for (const d of subdirs(root, base)) if (re.test(d)) walk(i + 1, join(d));
    } else if (isDir(path.join(root, join(seg)))) {
      walk(i + 1, join(seg));
    }
  };
  walk(0, '');
  return out;
}

// A list item or inline-array element value: a quoted string, or a bare word up to a comment.
function scalar(raw) {
  const q = /^(["'])(.*?)\1/.exec(raw.trim());
  return q ? q[2] : raw.replace(/\s#.*$/, '').trim();
}

// `packages:` of pnpm-workspace.yaml (block list or inline array).
function pnpmPatterns(text) {
  const lines = lf(text).split('\n');
  const at = lines.findIndex((l) => /^packages\s*:/.test(l));
  if (at < 0) return [];
  const inline = /^packages\s*:\s*\[(.*)\]/.exec(lines[at]);
  if (inline) return inline[1].split(',').map(scalar).filter(Boolean);
  const out = [];
  for (const line of lines.slice(at + 1)) {
    if (line.trim() === '' || line.trim().startsWith('#')) continue;
    const item = /^\s*-\s+(.*)$/.exec(line);
    if (item) out.push(scalar(item[1]));
    else if (!/^\s/.test(line)) break;
  }
  return out.filter(Boolean);
}

// The lines of a TOML `[name]` table, comments removed.
function tomlTable(text, name) {
  const lines = lf(text).split('\n').map((l) => l.replace(/^((?:[^"'#]|"[^"]*"|'[^']*')*)#.*$/, '$1'));
  const at = lines.findIndex((l) => l.trim() === `[${name}]`);
  if (at < 0) return '';
  const rest = lines.slice(at + 1);
  const next = rest.findIndex((l) => /^\s*\[/.test(l));
  return (next < 0 ? rest : rest.slice(0, next)).join('\n');
}

function cargoMembers(text) {
  const m = /^\s*members\s*=\s*\[([^\]]*)\]/m.exec(tomlTable(text, 'workspace'));
  return m ? [...m[1].matchAll(/["']([^"']+)["']/g)].map((x) => x[1]) : [];
}

function workspacePatterns(root) {
  const pats = [];
  const pnpm = readText(path.join(root, 'pnpm-workspace.yaml'));
  if (pnpm !== null) pats.push(...pnpmPatterns(pnpm));
  const ws = readJson(path.join(root, 'package.json'))?.workspaces;
  const list = Array.isArray(ws) ? ws : Array.isArray(ws?.packages) ? ws.packages : [];
  pats.push(...list.filter((p) => typeof p === 'string'));
  const cargo = readText(path.join(root, 'Cargo.toml'));
  if (cargo !== null) pats.push(...cargoMembers(cargo));
  return pats.filter((p) => !p.startsWith('!'));
}

function packageNames(root, dir) {
  const names = [];
  const pkg = readJson(path.join(root, dir, 'package.json'));
  if (typeof pkg?.name === 'string' && pkg.name) names.push(pkg.name);
  const cargo = readText(path.join(root, dir, 'Cargo.toml'));
  if (cargo !== null) {
    const m = /^\s*name\s*=\s*["']([^"']+)["']/m.exec(tomlTable(cargo, 'package'));
    if (m) names.push(m[1]);
  }
  if (existsSync(path.join(root, dir, 'pyproject.toml'))) {
    for (const d of subdirs(root, dir)) if (existsSync(path.join(root, dir, d, '__init__.py'))) names.push(d);
  }
  return names;
}

// One module per workspace member and per top-level directory with a pyproject.toml, sorted by directory.
export function seedModules(root) {
  const dirs = new Set();
  for (const p of workspacePatterns(root)) for (const d of expandPattern(root, p)) dirs.add(d);
  for (const d of subdirs(root, '')) if (existsSync(path.join(root, d, 'pyproject.toml'))) dirs.add(d);
  const sorted = [...dirs].sort(cmp);
  const count = new Map();
  for (const d of sorted) { const b = path.posix.basename(d); count.set(b, (count.get(b) ?? 0) + 1); }
  return sorted.map((d) => {
    const base = path.posix.basename(d);
    return { name: count.get(base) > 1 ? d.replace(/\//g, '-') : base, globs: [`${d}/**`], packages: packageNames(root, d) };
  });
}

// ---------------------------------------------------------------- vendor

// Every file under `dir`, as POSIX paths relative to it.
function listFiles(dir, prefix = '') {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const e of readdirSync(path.join(dir, prefix), { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...listFiles(dir, rel));
    else out.push(rel);
  }
  return out.sort(cmp);
}

// Makes `to` hold exactly the files of `from`; returns the destination-relative paths that changed.
function syncTree(from, to) {
  const changed = [];
  const want = new Set(listFiles(from));
  for (const rel of listFiles(to)) {
    if (!want.has(rel)) { rmSync(path.join(to, rel), { force: true }); changed.push(rel); }
  }
  for (const rel of want) changed.push(...syncFile(path.join(from, rel), path.join(to, rel), rel));
  return changed;
}

function syncFile(from, to, label) {
  const data = readFileSync(from);
  if (existsSync(to) && readFileSync(to).equals(data)) return [];
  mkdirSync(path.dirname(to), { recursive: true });
  writeFileSync(to, data);
  return [label];
}

// Copies atlas.mjs, VERSION, lib/ and templates/ (not test/) into root/.atlas/; returns the paths that changed.
function vendorSync(srcDir, root) {
  const dest = path.join(root, '.atlas');
  if (existsSync(dest) && realpathSync(srcDir) === realpathSync(dest)) return [];
  const changed = [];
  for (const f of ['atlas.mjs', 'VERSION']) changed.push(...syncFile(path.join(srcDir, f), path.join(dest, f), f));
  for (const d of ['lib', 'templates']) changed.push(...syncTree(path.join(srcDir, d), path.join(dest, d)).map((p) => `${d}/${p}`));
  return changed;
}

export function vendor(srcDir = ATLAS_DIR, root) {
  vendorSync(srcDir, root);
}

// ---------------------------------------------------------------- init

// Lowercase, runs of anything but [a-z0-9] become one '-', trimmed of '-'.
const slug = (name) => String(name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');

// Legacy .claude/commit-gates.json (an object with `gates`, or a bare array) as block-mode registry gates.
function migrateLegacyGates(root, today) {
  const legacy = readJson(path.join(root, '.claude', 'commit-gates.json'));
  const list = Array.isArray(legacy) ? legacy : Array.isArray(legacy?.gates) ? legacy.gates : [];
  const taken = new Set();
  const gates = [];
  list.forEach((g, i) => {
    if (g === null || typeof g !== 'object' || typeof g.check !== 'string' || !g.check) return;
    const base = `legacy.${slug(g.name ?? '') || `gate-${i + 1}`}`;
    let id = base;
    for (let n = 2; taken.has(id); n++) id = `${base}-${n}`;
    taken.add(id);
    const gate = { id, form: null, guards: [], check: g.check, where: ['commit', 'ci'], mode: 'block' };
    if (typeof g.fixHint === 'string') gate.fixHint = g.fixHint;
    gate.timeoutMs = typeof g.timeoutMs === 'number' && g.timeoutMs > 0 ? g.timeoutMs : 60000;
    gate.since = today;
    gates.push(gate);
  });
  return gates;
}

// Removes the common leading indentation and surrounding blank lines.
function dedent(text) {
  const lines = lf(text).split('\n');
  while (lines.length && lines[0].trim() === '') lines.shift();
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  const indents = lines.filter((l) => l.trim() !== '').map((l) => /^ */.exec(l)[0].length);
  const cut = indents.length ? Math.min(...indents) : 0;
  return lines.map((l) => l.slice(cut));
}

function renderWorkflow(template, ciSetup) {
  const setup = dedent(ciSetup && ciSetup.trim() ? ciSetup : DEFAULT_SETUP);
  return lf(template).replace(/^([ \t]*)\{\{SETUP\}\}[ \t]*$/m, (_, indent) => setup.map((l) => (l === '' ? l : indent + l)).join('\n'));
}

// The block between the markers replaces an existing one; otherwise it is appended. Line endings follow the file.
function renderClaudeMd(existing, block) {
  const eol = existing !== null && existing.includes('\r\n') ? '\r\n' : '\n';
  const marked = `${BEGIN}\n${block}\n${END}`.replace(/\n/g, eol);
  if (existing === null || existing === '') return marked + eol;
  const re = new RegExp(`${BEGIN}[\\s\\S]*?${END}`);
  if (re.test(existing)) return existing.replace(re, () => marked);
  const sep = existing.endsWith('\n') ? eol : eol + eol;
  return existing + sep + marked + eol;
}

export function init(root, { ciSetup, templatesDir = TEMPLATES_DIR } = {}) {
  const written = [];
  const today = new Date().toISOString().slice(0, 10);
  const abs = (rel) => path.join(root, rel);
  const write = (rel, content) => {
    mkdirSync(path.dirname(abs(rel)), { recursive: true });
    writeFileSync(abs(rel), content);
    written.push(rel);
  };
  const createOnce = (rel, content) => { if (!existsSync(abs(rel))) write(rel, content); };
  const json = (v) => JSON.stringify(v, null, 2) + '\n';

  createOnce('docs/atlas/atlas.json', json({
    version: 2,
    kitVersion: readVersion(),
    modules: seedModules(root),
    checks: { docs: 'shadow', formchange: 'shadow', lint: 'shadow', duty: 'shadow' },
  }));

  let migrated = [];
  if (!existsSync(abs('docs/atlas/gates.json'))) {
    const gates = migrateLegacyGates(root, today);
    migrated = gates.map((g) => g.id);
    write('docs/atlas/gates.json', json({ version: 1, gates }));
  }

  for (const d of ['forms', 'features', 'decisions']) createOnce(`docs/atlas/${d}/.gitkeep`, '');
  createOnce('docs/atlas/attestations.jsonl', '');

  for (const [rel, line, alts] of [
    ['.gitattributes', 'docs/atlas/attestations.jsonl merge=union', ['docs/atlas/attestations.jsonl merge=union']],
    ['.gitignore', '.atlas/cache/', ['.atlas/cache/', '.atlas/cache']],
  ]) {
    const text = readText(abs(rel));
    if (text !== null && lf(text).split('\n').some((l) => alts.includes(l.trim()))) continue;
    write(rel, text === null || text === '' ? line + '\n' : text + (text.endsWith('\n') ? '' : '\n') + line + '\n');
  }

  const block = readTemplate('claude-block.md', templatesDir).trimEnd();
  const claude = readText(abs('CLAUDE.md'));
  const nextClaude = renderClaudeMd(claude, block);
  if (nextClaude !== claude) write('CLAUDE.md', nextClaude);

  createOnce('.github/workflows/atlas.yml', renderWorkflow(readTemplate('atlas.yml', templatesDir), ciSetup));

  if (vendorSync(ATLAS_DIR, root).length) written.push('.atlas/');

  return { written, migrated };
}
