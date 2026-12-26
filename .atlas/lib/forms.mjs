// Forms: parse docs/atlas/forms/<name>.md, find the Form covering a path, build injection text.
// The parser is forgiving: lint (a later module) reports structural problems, so a malformed Form
// yields whatever could be read and never throws.
import { existsSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { lsFiles, readAt } from './git.mjs';
import { matchAny } from './glob.mjs';
import { toPosix } from './paths.mjs';

const FORMS_DIR = 'docs/atlas/forms';
const FORM_FILE = /^docs\/atlas\/forms\/[^/]+\.md$/;
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const unquote = (v) => {
  const m = /^(["'])(.*)\1$/.exec(v);
  return m ? m[2] : v;
};

// Drops an inline YAML comment: a `#` at the start of the value or after whitespace, outside quotes.
function stripComment(v) {
  let quote = null;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === '#' && (i === 0 || /\s/.test(v[i - 1]))) {
      return v.slice(0, i).trimEnd();
    }
  }
  return v;
}

// Frontmatter: a leading `---` line to the next `---` line. `end` is the number of lines it occupies
// (delimiters included), 0 when absent or unterminated.
function splitFrontmatter(lines) {
  if (lines[0]?.trimEnd() !== '---') return { fm: {}, end: 0 };
  const close = lines.findIndex((l, i) => i > 0 && l.trimEnd() === '---');
  if (close < 0) return { fm: {}, end: 0 };
  const fm = {};
  for (const line of lines.slice(1, close)) {
    const m = /^([A-Za-z][\w-]*)\s*:\s*(.*?)\s*$/.exec(line);
    if (m) fm[m[1]] = stripComment(m[2]);
  }
  return { fm, end: close + 1 };
}

// `["a", "b"]` as JSON; anything unparseable gives [].
function parseGlobs(raw) {
  if (raw === undefined) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// The `globs` list from a doc's frontmatter (Forms and feature docs share the format); [] when absent.
export function frontmatterGlobs(text) {
  const lines = String(text).replace(/^﻿/, '').replace(/\r\n?/g, '\n').split('\n');
  return parseGlobs(splitFrontmatter(lines).fm.globs);
}

// Body split on `## ` headings; a heading-looking line inside a fenced code block is content.
function splitSections(lines) {
  const sections = {};
  const order = [];
  let name = null;
  let buf = [];
  let fence = false;
  const flush = () => {
    if (name !== null && !(name in sections)) sections[name] = buf.join('\n').replace(/^\n+/, '').trimEnd();
  };
  for (const line of lines) {
    if (/^\s*(```|~~~)/.test(line)) fence = !fence;
    const h = !fence && /^## (.*)$/.exec(line);
    if (h) {
      flush();
      name = h[1].trim();
      order.push(name);
      buf = [];
    } else if (name !== null) {
      buf.push(line);
    }
  }
  flush();
  return { sections, order };
}

const sectionLines = (text) => (text ? text.split('\n') : []);

function parseInvariants(text) {
  const out = [];
  for (const line of sectionLines(text)) {
    const m = /^\s*(I\d+)[.:]?\s+(.*)/.exec(line);
    if (m) out.push({ id: m[1], text: m[2].trim() });
  }
  return out;
}

const splitRow = (line) => line.trim().replace(/^\|/, '').replace(/\|$/, '').split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));

function parseGates(text) {
  const out = [];
  for (const line of sectionLines(text)) {
    if (!line.trim().startsWith('|')) continue;
    const [id = '', guards = '', mode = ''] = splitRow(line);
    if (id === '' || id.toLowerCase() === 'id' || /^:?-+:?$/.test(id)) continue;
    out.push({ id, guards: guards.split(',').map((g) => g.trim()).filter((g) => g !== ''), mode });
  }
  return out;
}

function parseUnenforced(text) {
  const out = [];
  for (const line of sectionLines(text)) {
    const m = /^\s*[-*]\s+(I\d+)\s*:\s*(.*?)(?:\s*\((\d{4}-\d{2}-\d{2})\))?\s*$/.exec(line);
    if (m) out.push({ id: m[1], reason: m[2], date: m[3] ?? null });
  }
  return out;
}

export function parseForm(text, filePath) {
  const lines = String(text).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  const { fm, end } = splitFrontmatter(lines);
  const { sections, order } = splitSections(lines.slice(end));
  const posix = toPosix(filePath);
  return {
    name: unquote(fm.form ?? '') || path.posix.basename(posix).replace(/\.md$/i, ''),
    path: posix,
    owner: unquote(fm.owner ?? ''),
    status: unquote(fm.status ?? ''),
    globs: parseGlobs(fm.globs),
    level: unquote(fm.level ?? ''),
    sections,
    order,
    invariants: parseInvariants(sections.Invariants),
    gates: parseGates(sections.Gates),
    unenforced: parseUnenforced(sections.Unenforced),
    recipes: sections.Recipes ?? '',
    frontmatterEnd: end,
  };
}

// Every docs/atlas/forms/*.md at `ref`, or in the working tree (tracked plus untracked) when ref is null; sorted by name.
export function loadForms(root, ref = null) {
  const paths = new Set(lsFiles(root, ref).filter((p) => FORM_FILE.test(p)));
  if (!ref) {
    const dir = path.join(root, FORMS_DIR);
    if (existsSync(dir)) {
      for (const f of readdirSync(dir)) if (f.endsWith('.md')) paths.add(`${FORMS_DIR}/${f}`);
    }
  }
  const forms = [];
  for (const p of paths) {
    const text = readAt(root, ref, p);
    if (text !== null) forms.push(parseForm(text, p));
  }
  return forms.sort((a, b) => cmp(a.name, b.name) || cmp(a.path, b.path));
}

// The first Form (in the given order) whose globs match the repo-relative path, else null.
export function formForPath(forms, relPath) {
  const p = toPosix(relPath);
  return forms.find((f) => {
    // A glob that globToRegExp refuses matches nothing; the Form's other globs still apply. Lint reports it.
    return f.globs.some((g) => { try { return matchAny(p, [g]); } catch { return false; } });
  }) ?? null;
}

export function injectionText(form) {
  const part = (label, text) => (text ? `${label}: ${text}` : `${label}:`);
  const lines = [
    `Atlas Form "${form.name}" (owner: ${form.owner}) covers this file.`,
    part('Invariants', form.sections.Invariants ?? ''),
    part('Hazards', form.sections.Hazards ?? ''),
  ];
  if (form.recipes) lines.push(part('Recipes', form.recipes));
  return lines.join('\n');
}
