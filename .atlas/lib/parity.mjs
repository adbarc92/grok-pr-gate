// Parity: the registry, the Forms, the config and CI must agree. Failures always block; warnings do not.
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { lsFiles } from './git.mjs';
import { globToRegExp } from './glob.mjs';

const FEATURE_FILE = /^docs\/atlas\/features\/[^/]+\.md$/;
const DECISION_FILE = /^docs\/atlas\/decisions\/[^/]+\.md$/;
const STALE_DAYS = 30;
const MAX_RATIO = 1.5;

// [major, minor, patch] of a plain x.y.z version, else null.
const semver = (v) => {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(String(v).trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};
const olderThan = (a, b) => {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
};

// Each glob against the tracked files: an invalid glob is reported and matches nothing.
function deadGlobs(files, label, globs, failures) {
  for (const g of globs) {
    let re;
    try { re = globToRegExp(g); } catch (e) { failures.push(`${label}: glob "${g}" is invalid (${e.message})`); continue; }
    if (!files.some((f) => re.test(f))) failures.push(`${label}: glob "${g}" matches no tracked file`);
  }
}

export function parity({ root, config, gates, forms, outcomes = null, workflowsText, now = new Date() }) {
  const failures = [];
  const warnings = [];

  // (a) a block-mode gate that could not run
  const results = Array.isArray(outcomes) ? outcomes : (outcomes?.results ?? []);
  for (const r of results) {
    if (r.mode === 'block' && r.outcome === 'could-not-run') failures.push(`gate ${r.id}: could-not-run${r.reason ? ` (${r.reason})` : ''}`);
  }

  // (a1) every gate must run in CI, and CI must run them
  for (const g of gates) if (!g.where.includes('ci')) failures.push(`gate ${g.id}: "ci" is missing from where`);
  if (!workflowsText.some((t) => t.includes('gates run --where ci'))) failures.push('no workflow in .github/workflows runs "gates run --where ci"');

  // (a2) module and Form globs must match something
  const files = lsFiles(root, null);
  for (const m of config.modules) deadGlobs(files, `module ${m.name}`, m.globs, failures);
  for (const f of forms) deadGlobs(files, `form ${f.name}`, f.globs, failures);

  // (b) the Gates table and the registry list the same gates, and the table's Mode mirrors the registry mode;
  // (c) every invariant is guarded or unenforced; (e) every Form has a gate
  const registry = new Map(gates.map((g) => [g.id, g]));
  let guarded = 0;
  for (const f of forms) {
    const own = gates.filter((g) => g.form === f.name);
    for (const row of f.gates) {
      const g = registry.get(row.id);
      if (!g) failures.push(`form ${f.name}: gate ${row.id} is not in gates.json`);
      else if (row.mode.toLowerCase() !== g.mode) failures.push(`form ${f.name}: gate ${row.id} has mode ${row.mode || '(none)'} but gates.json says ${g.mode}`);
    }
    for (const g of own) if (!f.gates.some((row) => row.id === g.id)) failures.push(`gate ${g.id}: form ${f.name} does not list it in its Gates table`);
    for (const inv of f.invariants) {
      if (own.some((g) => g.guards.includes(inv.id))) guarded++;
      else if (!f.unenforced.some((u) => u.id === inv.id)) failures.push(`form ${f.name}: invariant ${inv.id} is neither guarded by a gate nor listed under Unenforced`);
    }
    if (!own.length) failures.push(`form ${f.name}: no gate in gates.json`);
  }
  for (const g of gates) {
    if (g.form !== null && !forms.some((f) => f.name === g.form)) failures.push(`gate ${g.id}: form ${g.form} does not exist`);
  }

  // warnings
  for (const f of forms) {
    for (const u of f.unenforced) {
      const days = u.date === null ? NaN : Math.floor((now.getTime() - Date.parse(`${u.date}T00:00:00Z`)) / 86400000);
      if (days > STALE_DAYS) warnings.push(`form ${f.name}: ${u.id} has been unenforced for ${days} days (since ${u.date})`);
    }
  }
  const docs = forms.length + files.filter((p) => FEATURE_FILE.test(p) || DECISION_FILE.test(p)).length;
  const ratio = guarded > 0 ? docs / guarded : null;
  if (ratio === null && docs > 0) warnings.push(`${docs} documents but no guarded invariants`);
  else if (ratio !== null && ratio > MAX_RATIO) warnings.push(`documents per guarded invariant is ${ratio.toFixed(2)} (above ${MAX_RATIO})`);
  const vendored = path.join(root, '.atlas', 'VERSION');
  if (existsSync(vendored)) {
    const have = semver(readFileSync(vendored, 'utf8'));
    const want = semver(config.kitVersion);
    if (have && want && olderThan(have, want)) warnings.push(`vendored CLI ${have.join('.')} is older than kitVersion ${want.join('.')} (run atlas vendor)`);
  }

  const block = (g) => g.mode === 'block';
  const eLevel = forms.length > 0 && forms.every((f) => gates.some((g) => g.form === f.name && block(g))) && failures.length === 0
    ? 'E2'
    : gates.some((g) => block(g) && g.where.includes('ci')) ? 'E1' : 'E0';
  return { failures, warnings, ratio, eLevel };
}
