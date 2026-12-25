// Doc lint: structural limits on Forms, feature docs and decision records. Pure checks over text;
// lintRepo reads the working tree. Every message is prefixed with its path.
import { existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { lsFiles, readAt } from './git.mjs';
import { globToRegExp } from './glob.mjs';
import { parseForm } from './forms.mjs';

const FORM_SECTIONS = ['Purpose', 'Interface', 'Invariants', 'Hidden decisions', 'Hazards', 'Gates', 'Unenforced', 'Recipes', 'Decisions'];
const FORM_OPTIONAL = new Set(['Recipes']);
const FEATURE_SECTIONS = ['Intent', 'Behaviour promises', 'Non-obvious decisions'];
const DECISION_SECTIONS = ['Status', 'Context', 'Decision', 'Alternatives considered', 'Consequences'];

const MAX_FORM_TOKENS = 1200;
const MAX_INTERFACE_LINES = 2;
const MAX_RECIPES_LINES = 15;
const MAX_FEATURE_LINES = 60;
const MAX_FILE_LIST = 3;

const DIRECTIVES = ['run all tests', 'be thorough', 'always check', 'make sure to', 'double-check', 'be careful'];
const DIRECTIVE_RES = DIRECTIVES.map((p) => [p, new RegExp(`\\b${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')]);
const FILE_LIST_LINE = /^\s*[-*]\s+`[^`]*\/[^`]*`\s*$/;
const FENCE_LINE = /^\s*(```|~~~)/;

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const normalize = (text) => String(text).replace(/^﻿/, '').replace(/\r\n?/g, '\n');
const nonEmpty = (s) => (s ? s.split('\n').filter((l) => l.trim() !== '') : []);

// True when `y-m-d` is a real calendar date.
function isCalendarDate(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s ?? '');
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function missingSections(required, form) {
  return required.filter((s) => !form.order.includes(s)).map((s) => `missing section ${s}`);
}

// Lines of the Invariants section that are not an invariant (`In.`, `In:` or `In `), a continuation
// (indented), blank, or inside a fenced block.
function unparsedInvariantLines(text) {
  const out = [];
  let fence = false;
  for (const line of text ? text.split('\n') : []) {
    if (FENCE_LINE.test(line)) { fence = !fence; continue; }
    if (fence || line.trim() === '' || /^\s/.test(line)) continue;
    if (!/^I\d+[.:]?\s+\S/.test(line)) out.push(line.trim());
  }
  return out;
}

// Lints a parsed Form. `text` is the raw file (its frontmatter is excluded from the token count).
export function lintForm(form, text) {
  const msgs = [];
  const lines = normalize(text).split('\n');
  const body = lines.slice(form.frontmatterEnd);
  const bodyText = body.join('\n');

  const tokens = Math.ceil(bodyText.length / 4);
  if (tokens > MAX_FORM_TOKENS) msgs.push(`Form is ${tokens} tokens; the limit is ${MAX_FORM_TOKENS} (characters / 4, excluding frontmatter)`);

  if (body.filter((l) => FENCE_LINE.test(l)).length % 2 === 1) {
    msgs.push('unmatched code fence; the parser then hides every later heading');
  }

  const rank = new Map(FORM_SECTIONS.map((s, i) => [s, i]));
  let maxRank = -1;
  let misplaced = null;
  for (const name of form.order) {
    if (!rank.has(name)) { msgs.push(`unknown section ${name}`); continue; }
    const r = rank.get(name);
    if (r < maxRank && misplaced === null) misplaced = name;
    maxRank = Math.max(maxRank, r);
  }
  if (misplaced !== null) msgs.push(`section ${misplaced} is out of order (required order: ${FORM_SECTIONS.join(', ')})`);
  msgs.push(...missingSections(FORM_SECTIONS.filter((s) => !FORM_OPTIONAL.has(s)), form));

  for (const g of form.globs) {
    try { globToRegExp(g); } catch (e) { msgs.push(`glob refused: ${e.message}`); }
  }

  const iface = nonEmpty(form.sections.Interface).length;
  if (iface > MAX_INTERFACE_LINES) msgs.push(`Interface has ${iface} lines; the limit is ${MAX_INTERFACE_LINES}. A longer one is a restatement of the code`);

  const recipes = form.recipes ? form.recipes.split('\n').length : 0;
  if (recipes > MAX_RECIPES_LINES) msgs.push(`Recipes has ${recipes} lines; the limit is ${MAX_RECIPES_LINES}`);

  for (const line of unparsedInvariantLines(form.sections.Invariants)) msgs.push(`invariant not parsed: "${line}" (write "In: text", "In. text" or "In text")`);

  for (const e of form.unenforced) {
    if (e.date === null) msgs.push(`Unenforced ${e.id} needs a date: write (YYYY-MM-DD) after the reason`);
    else if (!isCalendarDate(e.date)) msgs.push(`Unenforced ${e.id} has an invalid date ${e.date}; use a real YYYY-MM-DD date`);
  }
  for (const line of form.sections.Unenforced ? form.sections.Unenforced.split('\n') : []) {
    if (/^\s*[-*]\s+/.test(line) && !/^\s*[-*]\s+I\d+\s*:/.test(line)) msgs.push(`Unenforced entry not parsed: "${line.trim()}" (write "- In: reason (YYYY-MM-DD)")`);
  }

  for (const [name, section] of Object.entries(form.sections)) {
    for (const [phrase, re] of DIRECTIVE_RES) {
      if (re.test(section)) msgs.push(`process directive "${phrase}" in ${name}; a Form states facts, not process`);
    }
  }

  return msgs.map((m) => `${form.path}: ${m}`);
}

export function lintFeature(filePath, text) {
  const doc = parseForm(text, filePath);
  const lines = normalize(text).replace(/\n+$/, '').split('\n');
  const msgs = [];
  if (lines.length > MAX_FEATURE_LINES) msgs.push(`feature doc is ${lines.length} lines; the limit is ${MAX_FEATURE_LINES}`);
  msgs.push(...missingSections(FEATURE_SECTIONS, doc));
  if (lines.slice(doc.frontmatterEnd).filter((l) => FILE_LIST_LINE.test(l)).length > MAX_FILE_LIST) msgs.push('file list (git and the map have it)');
  return msgs.map((m) => `${doc.path}: ${m}`);
}

export function lintDecision(filePath, text) {
  const doc = parseForm(text, filePath);
  return missingSections(DECISION_SECTIONS, doc).map((m) => `${doc.path}: ${m}`);
}

const DOC_FILE = /^docs\/atlas\/(forms|features|decisions)\/[^/]+\.md$/;
const DOC_DIRS = ['forms', 'features', 'decisions'];

// Lints every docs/atlas/{forms,features,decisions}/*.md in the working tree (tracked plus untracked).
export function lintRepo(root) {
  const paths = new Set(lsFiles(root, null).filter((p) => DOC_FILE.test(p)));
  for (const d of DOC_DIRS) {
    const dir = path.join(root, 'docs', 'atlas', d);
    if (existsSync(dir)) for (const f of readdirSync(dir)) if (f.endsWith('.md')) paths.add(`docs/atlas/${d}/${f}`);
  }
  const msgs = [];
  for (const p of [...paths].sort(cmp)) {
    const text = readAt(root, null, p);
    if (text === null) continue;
    if (p.startsWith('docs/atlas/forms/')) msgs.push(...lintForm(parseForm(text, p), text));
    else if (p.startsWith('docs/atlas/features/')) msgs.push(...lintFeature(p, text));
    else msgs.push(...lintDecision(p, text));
  }
  return msgs;
}
