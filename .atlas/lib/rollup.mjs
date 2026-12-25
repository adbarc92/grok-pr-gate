// Ledger rollups: `atlas ledger report` (design §6.2) and `atlas gates status` (design §5.5). Read-only.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { ledgerDir, repoSlug } from './ledger.mjs';

// Default promotion bar (§5.5): at least this many runs that executed (pass or fail), every fail labelled true.
export const DEFAULT_MIN_RUNS = 10;
// Atlas's own checks; only `duty` leaves ledger rows (the Stop hook). The others run in CI only.
const CHECK_WHERE = { docs: 'ci', formchange: 'ci', lint: 'ci', duty: 'session-stop' };
const FAIL_LIST_CAP = 10;

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// {rows, skipped}: parsed JSON objects in file order; blank lines are ignored, torn or non-object lines counted as skipped.
export function parseLedger(text) {
  const rows = [];
  let skipped = 0;
  for (const line of String(text).split('\n')) {
    if (!line.trim()) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { skipped++; continue; }
    if (isObj(obj)) rows.push(obj);
    else skipped++;
  }
  return { rows, skipped };
}

function readFile(file) {
  try { return statSync(file).isFile() ? readFileSync(file, 'utf8') : null; } catch { return null; }
}

// The ledger of the repo at `root`. A missing file is {exists:false, rows:[]}; never throws.
export function readRepoLedger(env, root) {
  const dir = ledgerDir(env);
  const name = `${repoSlug(root)}.jsonl`;
  const text = readFile(path.join(dir, name));
  if (text === null) return { dir, files: [], exists: false, rows: [], skipped: 0 };
  return { dir, files: [name], exists: true, ...parseLedger(text) };
}

// Rows whose `repo` field equals `repo`, from every <slug>.jsonl in the ledger dir, ordered by ts. Never throws.
export function readLedgerByRepo(env, repo) {
  const dir = ledgerDir(env);
  let names = [];
  try { names = readdirSync(dir).filter((f) => f.endsWith('.jsonl')).sort(); } catch { /* no ledger dir */ }
  const files = [];
  const rows = [];
  let skipped = 0;
  for (const name of names) {
    const text = readFile(path.join(dir, name));
    if (text === null) continue;
    const parsed = parseLedger(text);
    const mine = parsed.rows.filter((r) => r.repo === repo);
    if (!mine.length) continue;
    files.push(name);
    rows.push(...mine);
    skipped += parsed.skipped;
  }
  // Stable sort: rows from one file keep their append order when timestamps tie.
  rows.sort((a, b) => cmp(String(a.ts ?? ''), String(b.ts ?? '')));
  return { dir, files, exists: files.length > 0, rows, skipped };
}

// Keeps rows at or after `since` (anything Date.parse reads) and, when given, with arm === `arm`.
export function filterRows(rows, { since = null, arm = null } = {}) {
  const t0 = since === null ? null : Date.parse(since);
  return rows.filter((r) => {
    if (arm !== null && (r.arm ?? 'live') !== arm) return false;
    if (t0 !== null) {
      const t = Date.parse(r.ts);
      if (Number.isNaN(t) || t < t0) return false;
    }
    return true;
  });
}

const point = (r) => ({ ts: r.ts ?? null, session: r.session ?? null, where: r.where ?? null, mode: r.mode ?? null });

// Per gate id, in id order: counts by outcome, where and reason, timings, last run, last fail, and every fail.
export function gateStats(rows) {
  const by = new Map();
  for (const r of rows) {
    if (r.event !== 'gate' || typeof r.id !== 'string' || !r.id) continue;
    if (!by.has(r.id)) {
      by.set(r.id, { id: r.id, mode: null, runs: 0, pass: 0, fail: 0, couldNotRun: 0, executed: 0, where: {}, reasons: {}, totalMs: 0, maxMs: 0, lastRun: null, lastFail: null, fails: [] });
    }
    const s = by.get(r.id);
    s.runs++;
    if (typeof r.mode === 'string') s.mode = r.mode;
    if (typeof r.where === 'string') s.where[r.where] = (s.where[r.where] ?? 0) + 1;
    if (r.outcome === 'pass') s.pass++;
    else if (r.outcome === 'fail') s.fail++;
    else if (r.outcome === 'could-not-run') {
      s.couldNotRun++;
      const why = typeof r.reason === 'string' ? r.reason : 'unknown';
      s.reasons[why] = (s.reasons[why] ?? 0) + 1;
    }
    if (r.outcome === 'pass' || r.outcome === 'fail') {
      s.executed++;
      const ms = typeof r.ms === 'number' && Number.isFinite(r.ms) ? r.ms : 0;
      s.totalMs += ms;
      s.maxMs = Math.max(s.maxMs, ms);
    }
    s.lastRun = { ...point(r), outcome: r.outcome ?? null };
    if (r.outcome === 'fail') {
      s.lastFail = point(r);
      s.fails.push(point(r));
    }
  }
  return [...by.values()].sort((a, b) => cmp(a.id, b.id)).map(({ totalMs, ...s }) => ({
    ...s, avgMs: s.executed ? Math.round(totalMs / s.executed) : null,
  }));
}

// healthy: passing; failing: last run failed; degraded: last run could not run; missing: no runs.
export function gateHealth(stats) {
  if (!stats || !stats.runs) return 'missing';
  const o = stats.lastRun?.outcome;
  if (o === 'pass') return 'passing';
  if (o === 'fail') return 'failing';
  return 'degraded';
}

// block: already blocking; fix-gate: a shadow gate that last could not run; needs-runs: fewer executed runs than
// the bar; label-fails: enough runs, but each fail must be labelled true before promotion; ready: enough clean runs.
export function readiness({ mode, executed, fails, health }, minRuns = DEFAULT_MIN_RUNS) {
  if (mode === 'block') return 'block';
  if (health === 'degraded') return 'fix-gate';
  if (executed < minRuns) return 'needs-runs';
  return fails > 0 ? 'label-fails' : 'ready';
}

function formRollup(rows) {
  const by = new Map();
  const get = (form) => {
    if (!by.has(form)) by.set(form, { form, injected: 0, edits: 0, surfaceEdits: 0 });
    return by.get(form);
  };
  let unformedEdits = 0;
  for (const r of rows) {
    if (r.event === 'form.injected' && typeof r.form === 'string') get(r.form).injected++;
    else if (r.event === 'edit') {
      if (typeof r.form !== 'string' || !r.form) { unformedEdits++; continue; }
      const f = get(r.form);
      f.edits++;
      if (r.surface === true) f.surfaceEdits++;
    }
  }
  return { forms: [...by.values()].sort((a, b) => cmp(a.form, b.form)), unformedEdits };
}

// The `duty` check from Stop rows: each `stop` is one evaluation; `stop.blocked` and `duty.shadow` are its fails.
function dutyStats(rows) {
  let runs = 0;
  let blocked = 0;
  let shadow = 0;
  let lastStop = -1;
  let lastFailAt = -1;
  let lastFail = null;
  const fails = [];
  const docs = new Map();
  rows.forEach((r, i) => {
    if (r.event === 'stop') { runs++; lastStop = i; return; }
    if (r.event !== 'stop.blocked' && r.event !== 'duty.shadow') return;
    if (r.event === 'stop.blocked') blocked++;
    else shadow++;
    lastFailAt = i;
    lastFail = { ts: r.ts ?? null, session: r.session ?? null, where: 'session-stop', mode: r.event === 'stop.blocked' ? 'block' : 'shadow' };
    fails.push(lastFail);
    for (const d of Array.isArray(r.docs) ? r.docs : []) if (typeof d === 'string') docs.set(d, (docs.get(d) ?? 0) + 1);
  });
  const health = runs === 0 ? 'missing' : (lastFailAt > lastStop ? 'failing' : 'passing');
  return {
    runs, blocked, shadow, fails, lastFail, health,
    docs: [...docs.entries()].map(([doc, count]) => ({ doc, count })).sort((a, b) => b.count - a.count || cmp(a.doc, b.doc)),
  };
}

function sessionRollup(rows) {
  const ids = new Set();
  const out = { count: 0, ended: 0, turns: 0, inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  const n = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  for (const r of rows) {
    if (typeof r.session === 'string' && r.session) ids.add(r.session);
    if (r.event !== 'session.end') continue;
    out.ended++;
    for (const k of ['turns', 'inputTokens', 'outputTokens', 'cacheReadTokens', 'cacheWriteTokens']) out[k] += n(r[k]);
  }
  out.count = ids.size;
  return out;
}

const tally = (rows, key, fallback) => {
  const out = {};
  for (const r of rows) {
    const k = typeof r[key] === 'string' && r[key] ? r[key] : fallback;
    out[k] = (out[k] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(out).sort((a, b) => cmp(a[0], b[0])));
};

// The `ledger report` rollup over already-filtered rows. Promotion candidates are shadow gates (by the mode on their
// latest row) whose `arm = live` rows reach the bar.
export function ledgerReport(rows, { minRuns = DEFAULT_MIN_RUNS } = {}) {
  const gates = gateStats(rows).map((s) => ({ ...s, health: gateHealth(s) }));
  const live = new Map(gateStats(rows.filter((r) => (r.arm ?? 'live') === 'live')).map((s) => [s.id, s]));
  const candidates = [];
  for (const g of gates) {
    const l = live.get(g.id);
    if (g.mode !== 'shadow' || !l) continue;
    const ready = readiness({ mode: 'shadow', executed: l.executed, fails: l.fail, health: gateHealth(l) }, minRuns);
    if (ready === 'ready' || ready === 'label-fails') candidates.push({ id: g.id, executed: l.executed, fails: l.fail, readiness: ready });
  }
  const { forms, unformedEdits } = formRollup(rows);
  const duty = dutyStats(rows);
  return {
    version: 1,
    rows: rows.length,
    events: tally(rows, 'event', '(none)'),
    arms: tally(rows, 'arm', 'live'),
    sessions: sessionRollup(rows),
    gates,
    forms,
    unformedEdits,
    duty: { stops: duty.runs, blocked: duty.blocked, shadow: duty.shadow, docs: duty.docs },
    minRuns,
    candidates,
  };
}

// `gates status`: every registered gate and every Atlas check against the `arm = live` rows only (§6.1).
export function gatesStatus({ gates = [], config = null, rows = [], minRuns = DEFAULT_MIN_RUNS }) {
  const live = rows.filter((r) => (r.arm ?? 'live') === 'live');
  const stats = new Map(gateStats(live).map((s) => [s.id, s]));
  const out = [];
  for (const g of gates) {
    const s = stats.get(g.id);
    const health = gateHealth(s);
    out.push({
      id: g.id,
      form: g.form ?? null,
      mode: g.mode,
      where: g.where,
      since: g.since ?? null,
      promoted: g.promoted ?? null,
      status: health,
      runs: s?.runs ?? 0,
      pass: s?.pass ?? 0,
      fail: s?.fail ?? 0,
      couldNotRun: s?.couldNotRun ?? 0,
      executed: s?.executed ?? 0,
      reasons: s?.reasons ?? {},
      lastRun: s?.lastRun ?? null,
      lastFail: s?.lastFail ?? null,
      fails: s?.fails ?? [],
      readiness: readiness({ mode: g.mode, executed: s?.executed ?? 0, fails: s?.fail ?? 0, health }, minRuns),
    });
    stats.delete(g.id);
  }
  const unregistered = [...stats.values()].map((s) => ({ id: s.id, runs: s.runs, lastRun: s.lastRun }));
  const modes = config?.checks ?? {};
  const duty = dutyStats(live);
  const checks = Object.keys(CHECK_WHERE).map((id) => {
    const mode = modes[id] ?? 'shadow';
    if (id !== 'duty') {
      return { id, mode, where: CHECK_WHERE[id], status: 'ci-only', runs: null, fail: null, lastFail: null, fails: [], readiness: mode === 'block' ? 'block' : 'see-ci' };
    }
    return {
      id, mode, where: CHECK_WHERE[id], status: duty.health, runs: duty.runs, fail: duty.fails.length, lastFail: duty.lastFail, fails: duty.fails,
      readiness: readiness({ mode, executed: duty.runs, fails: duty.fails.length, health: duty.health }, minRuns),
    };
  });
  return { version: 1, arm: 'live', minRuns, rows: live.length, gates: out, unregistered, checks };
}

// ---- human output ----

function table(header, rows) {
  const all = [header, ...rows].map((r) => r.map((c) => String(c)));
  const widths = header.map((_, i) => Math.max(...all.map((r) => r[i].length)));
  return all.map((r) => r.map((c, i) => c.padEnd(widths[i])).join('  ').trimEnd());
}

const dash = (v) => (v === null || v === undefined || v === '' ? '-' : v);
const failAt = (f) => (f ? `${dash(f.ts)}${f.session ? ` session ${f.session}` : ''}${f.where ? ` (${f.where})` : ''}` : '-');

function failList(lines, label, fails) {
  if (!fails.length) return;
  const shown = fails.slice(-FAIL_LIST_CAP);
  lines.push(`  ${label}: ${fails.length} fail(s) to label true or false`);
  for (const f of shown) lines.push(`    ${failAt(f)}`);
  if (fails.length > shown.length) lines.push(`    (+${fails.length - shown.length} earlier; --json lists all)`);
}

export function formatLedgerReport(r, source) {
  const lines = [];
  const where = source.files.length ? source.files.join(', ') : 'none';
  lines.push(`ledger: ${source.dir} (files: ${where}; ${r.rows} rows${source.skipped ? `, ${source.skipped} unreadable lines skipped` : ''})`);
  if (!r.rows) {
    lines.push(source.exists ? 'no ledger rows match the filters' : 'no ledger rows yet: hooks and gate runs write them in an adopted repo');
    return lines.join('\n') + '\n';
  }
  lines.push(`events: ${Object.entries(r.events).map(([k, v]) => `${k} ${v}`).join(', ')}`);
  lines.push(`arms: ${Object.entries(r.arms).map(([k, v]) => `${k} ${v}`).join(', ')}`);
  const s = r.sessions;
  lines.push(`sessions: ${s.count} (${s.ended} ended; turns ${s.turns}; tokens in ${s.inputTokens}, out ${s.outputTokens}, cache read ${s.cacheReadTokens}, cache write ${s.cacheWriteTokens})`);
  lines.push('', 'gates');
  if (r.gates.length) {
    lines.push(...table(['id', 'mode', 'status', 'runs', 'pass', 'fail', 'could-not-run', 'avg ms', 'last fail'],
      r.gates.map((g) => [g.id, dash(g.mode), g.health, g.runs, g.pass, g.fail, g.couldNotRun, dash(g.avgMs), failAt(g.lastFail)])).map((l) => `  ${l}`));
  } else lines.push('  no gate rows');
  lines.push('', 'forms');
  if (r.forms.length) {
    lines.push(...table(['form', 'injected', 'edits', 'surface edits'], r.forms.map((f) => [f.form, f.injected, f.edits, f.surfaceEdits])).map((l) => `  ${l}`));
  } else lines.push('  no form rows');
  if (r.unformedEdits) lines.push(`  edits outside any Form: ${r.unformedEdits}`);
  lines.push('', `duty: ${r.duty.stops} stop(s), ${r.duty.blocked} blocked, ${r.duty.shadow} shadow would-block`);
  for (const d of r.duty.docs) lines.push(`  owed ${d.doc}: ${d.count}`);
  lines.push('', `promotion candidates (shadow gates, arm=live, bar: ${r.minRuns} executed runs)`);
  if (r.candidates.length) {
    lines.push(...table(['id', 'executed', 'fails', 'readiness'], r.candidates.map((c) => [c.id, c.executed, c.fails, c.readiness])).map((l) => `  ${l}`));
  } else lines.push('  none yet');
  return lines.join('\n') + '\n';
}

export function formatGatesStatus(st, source) {
  const lines = [];
  lines.push(`gates status (arm=live, ${st.rows} rows; promotion bar: ${st.minRuns} executed runs, every fail labelled true)`);
  if (!source.exists) lines.push(`no ledger yet in ${source.dir}: every gate reads missing until hooks or gate runs record rows`);
  lines.push('', 'gates');
  if (st.gates.length) {
    lines.push(...table(['id', 'mode', 'status', 'runs', 'pass', 'fail', 'could-not-run', 'last fail', 'promotion'],
      st.gates.map((g) => [g.id, g.mode, g.status, g.runs, g.pass, g.fail, g.couldNotRun, failAt(g.lastFail), g.readiness])).map((l) => `  ${l}`));
    for (const g of st.gates) {
      if (g.mode === 'shadow') failList(lines, g.id, g.fails);
      if (g.status === 'degraded') {
        const why = Object.entries(g.reasons).map(([k, v]) => `${k} ${v}`).join(', ');
        lines.push(`  ${g.id}: last run could not run (${why || 'unknown'}); fix the gate before promoting it`);
      }
    }
  } else lines.push('  no gates registered in docs/atlas/gates.json');
  if (st.unregistered.length) {
    lines.push(`  in the ledger but not registered: ${st.unregistered.map((u) => `${u.id} (${u.runs} runs)`).join(', ')}`);
  }
  lines.push('', 'checks');
  lines.push(...table(['id', 'mode', 'where', 'status', 'runs', 'fail', 'last fail', 'promotion'],
    st.checks.map((c) => [c.id, c.mode, c.where, c.status, dash(c.runs), dash(c.fail), failAt(c.lastFail), c.readiness])).map((l) => `  ${l}`));
  for (const c of st.checks) if (c.mode === 'shadow') failList(lines, c.id, c.fails);
  if (st.checks.some((c) => c.status === 'ci-only')) lines.push('  ci-only checks leave no ledger rows; their evidence is the SHADOW lines in the CI job logs');
  return lines.join('\n') + '\n';
}
