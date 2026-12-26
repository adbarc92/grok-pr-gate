// Load and validate docs/atlas/atlas.json and docs/atlas/gates.json.
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { globToRegExp } from './glob.mjs';

export const DEFAULT_SOURCES = ['**/*.ts', '**/*.tsx', '**/*.js', '**/*.mjs', '**/*.cjs', '**/*.py', '**/*.rs'];
export const DEFAULT_CHECKS = { docs: 'shadow', formchange: 'shadow', lint: 'shadow', duty: 'shadow' };
const MODES = ['shadow', 'block'];
const WHERES = ['commit', 'ci', 'session-stop'];
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStrArray = (v) => Array.isArray(v) && v.every((s) => typeof s === 'string');

export function readVersion() {
  const file = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'VERSION');
  return readFileSync(file, 'utf8').trim();
}

function checkGlobs(errs, label, globs) {
  for (const g of globs) {
    try { globToRegExp(g); } catch (e) { errs.push(`${label}: ${e.message}`); }
  }
}

export function validateConfig(obj) {
  const errs = [];
  if (!isObj(obj)) return ['atlas.json must be an object'];
  if (obj.version !== 2) errs.push('version must be 2');
  if (typeof obj.kitVersion !== 'string' || !obj.kitVersion) errs.push('kitVersion must be a non-empty string');
  if (!Array.isArray(obj.modules)) {
    errs.push('modules must be an array');
  } else {
    obj.modules.forEach((m, i) => {
      const at = `modules[${i}]`;
      if (!isObj(m)) { errs.push(`${at} must be an object`); return; }
      if (typeof m.name !== 'string' || !m.name) errs.push(`${at}.name must be a non-empty string`);
      if (!Array.isArray(m.globs)) errs.push(`${at}.globs must be an array`);
      else if (!isStrArray(m.globs)) errs.push(`${at}.globs must contain only strings`);
      else checkGlobs(errs, `${at}.globs`, m.globs);
      if (m.packages !== undefined && !isStrArray(m.packages)) errs.push(`${at}.packages must be an array of strings`);
    });
  }
  for (const key of ['unmappedOnPurpose', 'sources']) {
    if (obj[key] === undefined) continue;
    if (!isStrArray(obj[key])) errs.push(`${key} must be an array of strings`);
    else checkGlobs(errs, key, obj[key]);
  }
  if (obj.budgets !== undefined) {
    if (!isObj(obj.budgets)) errs.push('budgets must be an object');
    else for (const [k, v] of Object.entries(obj.budgets)) {
      if (!['commit', 'session-stop', 'ci'].includes(k)) errs.push(`budgets.${k} is not a known budget`);
      else if (typeof v !== 'number' || !(v > 0)) errs.push(`budgets.${k} must be a positive number`);
    }
  }
  if (obj.checks !== undefined) {
    if (!isObj(obj.checks)) errs.push('checks must be an object');
    else for (const [k, v] of Object.entries(obj.checks)) {
      if (!Object.hasOwn(DEFAULT_CHECKS, k)) errs.push(`checks.${k} is not a known check`);
      else if (!MODES.includes(v)) errs.push(`checks.${k} must be "shadow" or "block"`);
    }
  }
  return errs;
}

export function validateGates(obj) {
  const errs = [];
  if (!isObj(obj)) return ['gates.json must be an object'];
  if (obj.version !== 1) errs.push('version must be 1');
  if (!Array.isArray(obj.gates)) { errs.push('gates must be an array'); return errs; }
  const seen = new Set();
  obj.gates.forEach((g, i) => {
    const at = `gates[${i}]`;
    if (!isObj(g)) { errs.push(`${at} must be an object`); return; }
    if (typeof g.id !== 'string' || !g.id) errs.push(`${at}.id must be a non-empty string`);
    else if (seen.has(g.id)) errs.push(`duplicate gate id ${g.id}`);
    else seen.add(g.id);
    if (g.form !== null && typeof g.form !== 'string') errs.push(`${at}.form must be a string or null`);
    // An empty guards array is valid: `init` writes such gates.
    if (!isStrArray(g.guards)) errs.push(`${at}.guards must be an array of strings`);
    if (typeof g.check !== 'string' || !g.check) errs.push(`${at}.check must be a non-empty string`);
    if (!Array.isArray(g.where) || g.where.length === 0) errs.push(`${at}.where must be a non-empty array`);
    else for (const w of g.where) if (!WHERES.includes(w)) errs.push(`${at}.where has unknown value ${JSON.stringify(w)}`);
    if (!MODES.includes(g.mode)) errs.push(`${at}.mode must be "shadow" or "block"`);
    if (g.fixHint !== undefined && typeof g.fixHint !== 'string') errs.push(`${at}.fixHint must be a string`);
    if (g.timeoutMs !== undefined && (typeof g.timeoutMs !== 'number' || !(g.timeoutMs > 0))) errs.push(`${at}.timeoutMs must be a positive number`);
    if (g.requires !== undefined && !isStrArray(g.requires)) errs.push(`${at}.requires must be an array of strings`);
    if (g.since !== undefined && typeof g.since !== 'string') errs.push(`${at}.since must be a string`);
    if (g.promoted !== undefined && !isObj(g.promoted)) errs.push(`${at}.promoted must be an object`);
  });
  return errs;
}

function readJson(file, errors) {
  if (!existsSync(file)) return undefined;
  try { return JSON.parse(readFileSync(file, 'utf8')); }
  catch (e) { errors.push(`${path.basename(file)}: invalid JSON (${e.message})`); return undefined; }
}

// Never throws. A repo without docs/atlas/atlas.json yields config null and no errors.
export function loadConfig(root) {
  const errors = [];
  const dir = path.join(root, 'docs', 'atlas');
  let config = null;
  let gates = [];
  const cfg = readJson(path.join(dir, 'atlas.json'), errors);
  if (cfg !== undefined) {
    const errs = validateConfig(cfg);
    if (errs.length) errors.push(...errs.map((e) => `atlas.json: ${e}`));
    else config = { ...cfg, sources: cfg.sources ?? DEFAULT_SOURCES, checks: { ...DEFAULT_CHECKS, ...(cfg.checks || {}) } };
  }
  const g = readJson(path.join(dir, 'gates.json'), errors);
  if (g !== undefined) {
    const errs = validateGates(g);
    if (errs.length) errors.push(...errs.map((e) => `gates.json: ${e}`));
    else gates = g.gates;
  }
  return { config, gates, errors };
}
