// Hook event handlers behind `atlas hook <Event>` (spec §6.1): SessionStart, PostToolUse, Stop, SessionEnd.
// handleHook never throws: any internal error yields {additionalContext: null, block: null}.
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { headSha, lsFiles, readAt, changedSince } from './git.mjs';
import { buildMap, writeCache } from './map.mjs';
import { loadConfig, DEFAULT_SOURCES } from './config.mjs';
import { loadForms, formForPath, injectionText } from './forms.mjs';
import { extractSurface } from './surface.mjs';
import { runGates, DEFAULT_BUDGETS } from './gates.mjs';
import { ATTESTATIONS_PATH, attestationsAdded } from './attest.mjs';
import { featureDocs, owedDocs } from './surfacediff.mjs';
import { matchAny } from './glob.mjs';
import { appendLedger, appendSession, readSession, sessionDir } from './ledger.mjs';
import { repoRelative, toPosix } from './paths.mjs';

// git's well-known empty tree: the baseline tree of a repo with no commits.
const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit']);
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const none = () => ({ additionalContext: null, block: null });
const nonEmpty = (v) => typeof v === 'string' && v !== '';

// payload.session_id, else a hash of the transcript path, else 't-unknown'.
export function sessionKey(payload) {
  if (nonEmpty(payload.session_id)) return payload.session_id;
  if (nonEmpty(payload.transcript_path)) return 't-' + createHash('sha1').update(payload.transcript_path).digest('hex').slice(0, 12);
  return 't-unknown';
}

const baselineFile = (env, id) => path.join(sessionDir(env, id), 'baseline.json');
const copyPath = (env, id, rel) => path.join(sessionDir(env, id), 'base', ...rel.split('/'));

// The session's baseline {head, dirty, deleted}, or null when SessionStart never recorded one.
function readBaseline(env, id) {
  try {
    const b = JSON.parse(readFileSync(baselineFile(env, id), 'utf8'));
    if ((b.head === null || typeof b.head === 'string') && Array.isArray(b.dirty)) {
      return { head: b.head, dirty: b.dirty, deleted: Array.isArray(b.deleted) ? b.deleted : [] };
    }
  } catch { /* absent or unreadable */ }
  return null;
}

// A path's text at baseline: absent when it was already deleted, the saved copy when it was dirty, else its content
// at the baseline HEAD.
function baselineText(root, env, id, baseline, rel) {
  if (baseline.deleted.includes(rel)) return null;
  if (baseline.dirty.includes(rel)) {
    try { return readFileSync(copyPath(env, id, rel), 'utf8'); } catch { return null; }
  }
  return baseline.head ? readAt(root, baseline.head, rel) : null;
}

function sessionStart(root, env, id, payload) {
  const source = payload.source ?? 'startup';
  if (source === 'compact' || source === 'clear') {
    appendSession(env, id, { event: 'injected.reset' });
    return;
  }
  if (source !== 'startup') return; // resume keeps the existing baseline
  const head = headSha(root);
  const tracked = new Set(lsFiles(root));
  const { config } = loadConfig(root);
  const sources = config?.sources ?? DEFAULT_SOURCES;
  rmSync(path.join(sessionDir(env, id), 'base'), { recursive: true, force: true });
  // dirty: tracked files that differ from HEAD, plus untracked source files (Stop overlays untracked source files onto
  // its current map, so the baseline needs them too). deleted: HEAD paths already gone, rename sources included.
  const dirty = [];
  const deleted = [];
  for (const c of changedSince(root, head)) {
    if (c.oldPath) deleted.push(c.oldPath);
    if (c.status === 'D') { deleted.push(c.path); continue; }
    if (!tracked.has(c.path) && !matchAny(c.path, sources)) continue;
    try {
      const dest = copyPath(env, id, c.path);
      mkdirSync(path.dirname(dest), { recursive: true });
      copyFileSync(path.join(root, c.path), dest);
      dirty.push(c.path);
    } catch { /* unreadable: compared against HEAD instead */ }
  }
  mkdirSync(sessionDir(env, id), { recursive: true });
  writeFileSync(baselineFile(env, id), JSON.stringify({ head, dirty, deleted }) + '\n');
  if (config) writeCache(root, buildMap({ root, config, forms: loadForms(root) }));
}

function postToolUse(root, env, id, payload) {
  const tool = payload.tool_name;
  const file = payload.tool_input?.file_path;
  if (!nonEmpty(file) || (tool !== 'Read' && !EDIT_TOOLS.has(tool))) return none();
  const rel = repoRelative(root, path.resolve(root, toPosix(file)));
  if (rel === null) return none();
  const form = formForPath(loadForms(root), rel);

  if (tool === 'Read') {
    if (!form) return none();
    const agent = nonEmpty(payload.agent_id) ? payload.agent_id : 'main';
    const records = readSession(env, id);
    const since = records.slice(records.findLastIndex((r) => r.event === 'injected.reset') + 1);
    if (since.some((r) => r.event === 'form.injected' && r.agent === agent && r.form === form.name)) return none();
    const record = { event: 'form.injected', form: form.name, agent };
    appendSession(env, id, record);
    appendLedger(env, root, { ...record, session: id });
    return { additionalContext: injectionText(form), block: null };
  }

  // Single file only, so PostToolUse stays cheap: no map build.
  const baseline = readBaseline(env, id) ?? { head: headSha(root), dirty: [], deleted: [] };
  const before = baselineText(root, env, id, baseline, rel);
  const after = readAt(root, null, rel);
  const surface = JSON.stringify(extractSurface(rel, before ?? '')) !== JSON.stringify(extractSurface(rel, after ?? ''));
  const record = { event: 'edit', path: rel, form: form?.name ?? null, surface };
  appendSession(env, id, record);
  appendLedger(env, root, { ...record, session: id });
  return none();
}

// The Stop duty: surface changes since the session baseline whose covering doc was neither changed nor attested since.
// Returns null when the session has no baseline; otherwise {changed: sorted paths, violations, info} as owedDocs.
// Refreshes the map cache (from the plain index build) as a side effect.
export function stopDuty(root, env, id, config) {
  const baseline = readBaseline(env, id);
  if (!baseline) return null;
  const changes = changedSince(root, baseline.head);
  const changed = new Set(changes.flatMap((c) => (c.oldPath ? [c.path, c.oldPath] : [c.path])));

  // Baseline: the tree at baseline HEAD, with files dirty at baseline overlaid and files already deleted removed.
  const baseOverlay = {};
  for (const p of baseline.dirty) {
    const text = baselineText(root, env, id, baseline, p);
    if (text !== null) baseOverlay[p] = text;
  }
  for (const p of baseline.deleted) baseOverlay[p] = null;
  const baseForms = baseline.head ? loadForms(root, baseline.head) : [];
  const baseMap = buildMap({ root, ref: baseline.head ?? EMPTY_TREE, config, forms: baseForms, overlay: baseOverlay });

  // Current: the index build (cached as is), plus untracked source files, which the index does not list.
  const headForms = loadForms(root);
  const plainMap = buildMap({ root, config, forms: headForms });
  writeCache(root, plainMap);
  const tracked = new Set(lsFiles(root));
  const untracked = {};
  for (const c of changes) {
    if (c.status !== 'A' || tracked.has(c.path) || !matchAny(c.path, config.sources)) continue;
    const text = readAt(root, null, c.path);
    if (text !== null) untracked[c.path] = text;
  }
  const headMap = Object.keys(untracked).length ? buildMap({ root, config, forms: headForms, overlay: untracked }) : plainMap;

  const attested = attestationsAdded(baselineText(root, env, id, baseline, ATTESTATIONS_PATH), readAt(root, null, ATTESTATIONS_PATH));
  const { violations, info } = owedDocs({
    baseMap, headMap, baseForms, headForms,
    baseFeatures: baseline.head ? featureDocs(root, baseline.head) : [], headFeatures: featureDocs(root, null),
    changed, attested,
  });
  return { changed: [...changed].sort(cmp), violations, info };
}

// Violations grouped by doc: [{doc, modules}] sorted by doc.
function groupByDoc(violations) {
  const owed = new Map();
  for (const v of violations) {
    if (!owed.has(v.doc)) owed.set(v.doc, []);
    if (!owed.get(v.doc).includes(v.module)) owed.get(v.doc).push(v.module);
  }
  return [...owed.keys()].sort(cmp).map((doc) => ({ doc, modules: owed.get(doc) }));
}

function dutyReason(owed) {
  const lines = owed.map(({ doc, modules }) =>
    `• ${doc} (module ${modules.join(', ')}): edit it, or run: node .atlas/atlas.mjs attest ${doc} "<reason>"`);
  return ['Atlas: public surface changed since this session started, and its covering doc was neither updated nor attested.', ...lines].join('\n');
}

function stop(root, env, id, payload, now) {
  const active = !!payload.stop_hook_active;
  appendLedger(env, root, { event: 'stop', stopHookActive: active, session: id });
  const { config, gates } = loadConfig(root);
  // The gates run first, before the duty's map builds; a failure in the duty cannot keep them from running.
  const result = runGates({
    root,
    gates: gates.filter((g) => g.where.includes('session-stop')),
    where: 'session-stop',
    budgetMs: config?.budgets?.['session-stop'] ?? DEFAULT_BUDGETS['session-stop'],
    env,
    now,
    session: id,
  });
  let owed = [];
  try { if (config) owed = groupByDoc(stopDuty(root, env, id, config)?.violations ?? []); } catch { owed = []; }

  const dutyBlocks = config?.checks?.duty === 'block';
  const docs = owed.map((o) => o.doc);
  const reasons = [];
  if (!active) {
    if (result.deny) reasons.push(result.denyReason);
    if (docs.length && dutyBlocks) reasons.push(dutyReason(owed));
  }
  if (docs.length && dutyBlocks && !active) appendLedger(env, root, { event: 'stop.blocked', docs, session: id });
  if (docs.length && !dutyBlocks) appendLedger(env, root, { event: 'duty.shadow', docs, session: id });
  return { additionalContext: null, block: reasons.length ? reasons.join('\n\n') : null };
}

// Totals from the transcript JSONL, counting each message's usage once per message.id (the transcript repeats it
// on every content-block line). No record when the transcript cannot be read.
function sessionEnd(root, env, id, payload) {
  const text = readFileSync(payload.transcript_path, 'utf8');
  const totals = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  const n = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  const seen = new Set();
  const turns = new Set();
  let model = null;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    const msg = obj?.message;
    if (!msg || typeof msg !== 'object') continue;
    const assistant = obj.type === 'assistant' || msg.role === 'assistant';
    if (assistant && nonEmpty(msg.model)) model = msg.model;
    if (nonEmpty(msg.id)) {
      if (assistant) turns.add(msg.id);
      if (seen.has(msg.id)) continue;
      seen.add(msg.id);
    }
    const u = msg.usage;
    if (!u || typeof u !== 'object') continue;
    totals.inputTokens += n(u.input_tokens);
    totals.outputTokens += n(u.output_tokens);
    totals.cacheReadTokens += n(u.cache_read_input_tokens);
    totals.cacheWriteTokens += n(u.cache_creation_input_tokens);
  }
  appendLedger(env, root, { event: 'session.end', turns: turns.size, ...totals, model, session: id });
}

export function handleHook(event, payload, { root, env = process.env, now = Date.now } = {}) {
  try {
    if (!root || payload === null || typeof payload !== 'object' || Array.isArray(payload)) return none();
    const id = sessionKey(payload);
    if (event === 'SessionStart') sessionStart(root, env, id, payload);
    else if (event === 'PostToolUse') return postToolUse(root, env, id, payload);
    else if (event === 'Stop') return stop(root, env, id, payload, now);
    else if (event === 'SessionEnd') sessionEnd(root, env, id, payload);
    return none();
  } catch {
    return none();
  }
}
