#!/usr/bin/env node
// atlas — Atlas v2 CLI. Zero dependencies. Commands are added module by module.
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readVersion, loadConfig } from './lib/config.mjs';
import { repoRoot, logPaths } from './lib/git.mjs';
import { buildMap, writeCache, loadOrBuildMap } from './lib/map.mjs';
import { loadForms } from './lib/forms.mjs';
import { runGates, DEFAULT_BUDGETS } from './lib/gates.mjs';
import { appendAttestation } from './lib/attest.mjs';
import { surfaceDiff } from './lib/surfacediff.mjs';
import { formChange } from './lib/formchange.mjs';
import { parity } from './lib/parity.mjs';
import { lintRepo } from './lib/lint.mjs';
import { query, resolveTarget } from './lib/query.mjs';
import { toPosix, repoRelative, safeRealpath } from './lib/paths.mjs';
import { handleHook } from './lib/hook.mjs';
import { init, vendor } from './lib/init.mjs';
import { appendSummary, renderGatesSummary, renderCheckSummary } from './lib/summary.mjs';
import {
  DEFAULT_MIN_RUNS, readRepoLedger, readLedgerByRepo, filterRows, ledgerReport, gatesStatus, formatLedgerReport, formatGatesStatus,
} from './lib/rollup.mjs';

const USAGE = 'usage: atlas <command> [options]\n       atlas --version\n       atlas map [--tree <ref>]\n       atlas gates run --where <commit|ci|session-stop> [--id <id>] [--json]\n       atlas gates status [--min-runs <n>] [--json]\n       atlas ledger report [--since <date>] [--repo <name>] [--arm <arm>] [--min-runs <n>] [--json]\n       atlas attest <doc> "<reason>"\n       atlas surface-diff --base <ref> [--json]\n       atlas check formchange --base <ref>\n       atlas parity [--outcomes <file>] [--json]\n       atlas lint [--json]\n       atlas query <path|symbol>\n       atlas hook <SessionStart|PostToolUse|Stop|SessionEnd>   (hook payload JSON on stdin)\n       atlas init [--ci-setup <file>]\n       atlas vendor\n';

// atlas map [--tree <ref>]: rebuild the cache, or print map.json for a git ref without touching the cache.
function mapCommand(args, { stdout, stderr, cwd }) {
  let ref = null;
  if (args[0] === '--tree') {
    ref = args[1] ?? null;
    if (!ref || args.length > 2) { stderr.write('atlas map: --tree needs exactly one <ref>\n'); return 2; }
  } else if (args.length) {
    stderr.write(`atlas map: unexpected argument ${args[0]}\n`);
    return 2;
  }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas map: not inside a git repository\n'); return 2; }
  const { config, errors } = loadConfig(root);
  if (!config) {
    stderr.write(errors.length ? errors.map((e) => `atlas map: ${e}\n`).join('') : 'atlas map: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  let map;
  try {
    map = buildMap({ root, ref, config, forms: loadForms(root, ref) });
  } catch (e) {
    stderr.write(`atlas map: ${e.message}\n`);
    return 1;
  }
  if (ref) {
    stdout.write(JSON.stringify(map, null, 2) + '\n');
  } else {
    writeCache(root, map);
    stdout.write(`wrote .atlas/cache/map.json and MAP.md (${map.modules.length} modules, ${map.unmapped.length} unmapped)\n`);
  }
  return 0;
}

const WHERES = ['commit', 'ci', 'session-stop'];

function gatesTable(r) {
  const rows = r.results.map((x) => [x.id, x.mode, x.outcome + (x.reason ? ` (${x.reason})` : ''), `${x.ms}ms`]);
  const widths = [0, 1, 2, 3].map((i) => Math.max(...rows.map((row) => row[i].length)));
  const lines = rows.map((row) => row.map((c, i) => c.padEnd(widths[i])).join('  ').trimEnd());
  if (!lines.length) lines.push(`no gates registered for ${r.where}`);
  lines.push(r.deny ? `DENY\n${r.denyReason}` : 'ok');
  return lines.join('\n') + '\n';
}

// --min-runs <n>: a positive integer, or null when invalid.
const parseMinRuns = (s) => (/^[1-9]\d*$/.test(String(s)) ? Number(s) : null);

// atlas gates status [--min-runs <n>] [--json]: per gate and per check, live ledger runs, fails, could-not-run, last
// fail and promotion readiness (§5.5). Read-only; exits 0 whatever the gates' state, 2 when the CLI cannot run.
function gatesStatusCommand(args, { stdout, stderr, cwd, env }) {
  let json = false;
  let minRuns = DEFAULT_MIN_RUNS;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') json = true;
    else if (a === '--min-runs' && i + 1 < args.length) {
      minRuns = parseMinRuns(args[++i]);
      if (minRuns === null) { stderr.write('atlas gates status: --min-runs must be a positive integer\n'); return 2; }
    } else { stderr.write(`atlas gates status: unexpected argument ${a}\n`); return 2; }
  }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas gates status: not inside a git repository\n'); return 2; }
  const { config, gates, errors } = loadConfig(root);
  if (!config || errors.length) {
    stderr.write(errors.length ? errors.map((e) => `atlas gates status: ${e}\n`).join('') : 'atlas gates status: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  const source = readRepoLedger(env, root);
  const result = gatesStatus({ gates, config, rows: source.rows, minRuns });
  stdout.write(json ? JSON.stringify({ ...result, ledger: { dir: source.dir, files: source.files, skipped: source.skipped } }) + '\n' : formatGatesStatus(result, source));
  return 0;
}

// atlas gates run --where <w> [--id <id>] [--json]: exits 0 after printing whatever the gates did; non-zero only when the CLI itself cannot run.
// With --where ci it also appends the outcomes to GITHUB_STEP_SUMMARY when that is set (the hooks' runs never do).
function gatesCommand(args, { stdout, stderr, cwd, env }) {
  if (args[0] === 'status') return gatesStatusCommand(args.slice(1), { stdout, stderr, cwd, env });
  if (args[0] !== 'run') { stderr.write(`atlas gates: expected "run" or "status", got ${args[0] ?? 'nothing'}\n`); return 2; }
  let where = null;
  let id = null;
  let json = false;
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') json = true;
    else if (a === '--where' && i + 1 < args.length) where = args[++i];
    else if (a === '--id' && i + 1 < args.length) id = args[++i];
    else { stderr.write(`atlas gates run: unexpected argument ${a}\n`); return 2; }
  }
  if (!WHERES.includes(where)) { stderr.write(`atlas gates run: --where must be one of ${WHERES.join(', ')}\n`); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas gates run: not inside a git repository\n'); return 2; }
  const { config, gates, errors } = loadConfig(root);
  if (errors.length) { stderr.write(errors.map((e) => `atlas gates run: ${e}\n`).join('')); return 2; }
  const selected = gates.filter((g) => g.where.includes(where) && (id === null || g.id === id));
  if (id !== null && !selected.length) { stderr.write(`atlas gates run: no gate ${id} applies to ${where}\n`); return 2; }
  const budgetMs = config?.budgets?.[where] ?? DEFAULT_BUDGETS[where];
  const result = runGates({ root, gates: selected, where, budgetMs, env });
  stdout.write(json ? JSON.stringify(result) + '\n' : gatesTable(result));
  if (where === 'ci') appendSummary(env, renderGatesSummary(result), stderr);
  return 0;
}

// atlas ledger report [--since <date>] [--repo <name>] [--arm <arm>] [--min-runs <n>] [--json]: rolls the ledger up
// per gate and per Form (§6.2). Without --repo it reads the current repo's ledger; with it, every ledger row whose
// `repo` is <name>, so it also runs outside a repo. A missing or empty ledger is a report with zero rows, exit 0.
function ledgerCommand(args, { stdout, stderr, cwd, env }) {
  if (args[0] !== 'report') { stderr.write(`atlas ledger: expected "report", got ${args[0] ?? 'nothing'}\n`); return 2; }
  let since = null;
  let repo = null;
  let arm = null;
  let json = false;
  let minRuns = DEFAULT_MIN_RUNS;
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') json = true;
    else if (a === '--since' && i + 1 < args.length) since = args[++i];
    else if (a === '--repo' && i + 1 < args.length) repo = args[++i];
    else if (a === '--arm' && i + 1 < args.length) arm = args[++i];
    else if (a === '--min-runs' && i + 1 < args.length) {
      minRuns = parseMinRuns(args[++i]);
      if (minRuns === null) { stderr.write('atlas ledger report: --min-runs must be a positive integer\n'); return 2; }
    } else { stderr.write(`atlas ledger report: unexpected argument ${a}\n`); return 2; }
  }
  if (since !== null && Number.isNaN(Date.parse(since))) { stderr.write(`atlas ledger report: --since ${since} is not a date (use YYYY-MM-DD)\n`); return 2; }
  if (repo === '' || arm === '') { stderr.write('atlas ledger report: --repo and --arm need a non-empty value\n'); return 2; }
  let source;
  if (repo !== null) source = readLedgerByRepo(env, repo);
  else {
    const root = repoRoot(cwd);
    if (!root) { stderr.write('atlas ledger report: not inside a git repository (or pass --repo <name>)\n'); return 2; }
    source = readRepoLedger(env, root);
  }
  const rows = filterRows(source.rows, { since, arm });
  const report = ledgerReport(rows, { minRuns });
  if (json) {
    stdout.write(JSON.stringify({ ...report, filters: { since, repo, arm }, ledger: { dir: source.dir, files: source.files, exists: source.exists, skipped: source.skipped } }) + '\n');
  } else {
    stdout.write(formatLedgerReport(report, source));
  }
  return 0;
}

// atlas attest <doc> "<reason>": records that <doc> was reviewed and needs no change.
function attestCommand(args, { stdout, stderr, cwd }) {
  if (args.length !== 2 || !args[0] || !args[1]) { stderr.write('atlas attest: usage: atlas attest <doc> "<reason>"\n'); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas attest: not inside a git repository\n'); return 2; }
  // Resolve against cwd so `.\docs\...` and paths typed from a subdirectory record the repo-relative path.
  const abs = path.resolve(cwd, toPosix(args[0]));
  const real = (p) => { try { return safeRealpath(p); } catch { return p; } };
  const doc = repoRelative(real(root), existsSync(abs) ? real(abs) : abs);
  if (!doc) { stderr.write(`atlas attest: ${args[0]} is outside the repository\n`); return 2; }
  if (!existsSync(abs) || !statSync(abs).isFile()) { stderr.write(`atlas attest: ${doc} does not exist or is not a file\n`); return 2; }
  appendAttestation(root, doc, args[1], new Date().toISOString().slice(0, 10));
  stdout.write(`attested ${doc}\n`);
  return 0;
}

// atlas surface-diff --base <ref> [--json]: exits 1 on violations only when checks.docs is "block".
// surface-diff, check formchange and lint also append their findings to GITHUB_STEP_SUMMARY when that is set.
function surfaceDiffCommand(args, { stdout, stderr, cwd, env }) {
  let base = null;
  let json = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') json = true;
    else if (args[i] === '--base' && i + 1 < args.length) base = args[++i];
    else { stderr.write(`atlas surface-diff: unexpected argument ${args[i]}\n`); return 2; }
  }
  if (!base) { stderr.write('atlas surface-diff: --base <ref> is required\n'); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas surface-diff: not inside a git repository\n'); return 2; }
  const { config, errors } = loadConfig(root);
  if (!config) {
    stderr.write(errors.length ? errors.map((e) => `atlas surface-diff: ${e}\n`).join('') : 'atlas surface-diff: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  let result;
  try {
    result = surfaceDiff({ root, base, config });
  } catch (e) {
    stderr.write(`atlas surface-diff: ${e.message}\n`);
    return 2;
  }
  const block = config.checks.docs === 'block';
  const findings = result.violations.map((v) => {
    const parts = [...v.added.map((k) => `+${k}`), ...v.removed.map((k) => `-${k}`)];
    return `${v.module}: surface changed (${parts.join(', ')}) but ${v.doc} was not updated or attested (atlas attest ${v.doc} "<reason>")`;
  });
  if (json) {
    stdout.write(JSON.stringify(result) + '\n');
  } else {
    const prefix = block ? '' : 'SHADOW: would fail: ';
    for (const f of findings) stdout.write(`${prefix}${f}\n`);
    for (const line of result.info) stdout.write(line + '\n');
    if (!result.violations.length && !result.info.length) stdout.write('surface-diff: ok\n');
  }
  appendSummary(env, renderCheckSummary({ check: 'docs', command: 'surface-diff', mode: block ? 'block' : 'shadow', findings, info: result.info }), stderr);
  return block && result.violations.length ? 1 : 0;
}

// atlas check formchange --base <ref>: exits 1 on violations only when checks.formchange is "block".
function checkCommand(args, { stdout, stderr, cwd, env }) {
  if (args[0] !== 'formchange') { stderr.write(`atlas check: expected "formchange", got ${args[0] ?? 'nothing'}\n`); return 2; }
  let base = null;
  for (let i = 1; i < args.length; i++) {
    if (args[i] === '--base' && i + 1 < args.length) base = args[++i];
    else { stderr.write(`atlas check formchange: unexpected argument ${args[i]}\n`); return 2; }
  }
  if (!base) { stderr.write('atlas check formchange: --base <ref> is required\n'); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas check formchange: not inside a git repository\n'); return 2; }
  const { config, errors } = loadConfig(root);
  if (!config) {
    stderr.write(errors.length ? errors.map((e) => `atlas check formchange: ${e}\n`).join('') : 'atlas check formchange: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  let violations;
  try {
    violations = formChange({ root, base });
  } catch (e) {
    stderr.write(`atlas check formchange: ${e.message}\n`);
    return 2;
  }
  const block = config.checks.formchange === 'block';
  const prefix = block ? '' : 'SHADOW: would fail: ';
  for (const v of violations) stdout.write(`${prefix}${v}\n`);
  if (!violations.length) stdout.write('formchange: ok\n');
  appendSummary(env, renderCheckSummary({ check: 'formchange', command: 'check formchange', mode: block ? 'block' : 'shadow', findings: violations }), stderr);
  return block && violations.length ? 1 : 0;
}

// The text of every .github/workflows/*.yml and *.yaml.
function workflowTexts(root) {
  const dir = path.join(root, '.github', 'workflows');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => /\.ya?ml$/i.test(f)).sort().map((f) => readFileSync(path.join(dir, f), 'utf8'));
}

// atlas parity [--outcomes <file>] [--json]: always blocks; exits 1 on any failure.
function parityCommand(args, { stdout, stderr, cwd }) {
  let outcomesFile = null;
  let json = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json') json = true;
    else if (args[i] === '--outcomes' && i + 1 < args.length) outcomesFile = args[++i];
    else { stderr.write(`atlas parity: unexpected argument ${args[i]}\n`); return 2; }
  }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas parity: not inside a git repository\n'); return 2; }
  const { config, gates, errors } = loadConfig(root);
  if (!config || errors.length) {
    stderr.write(errors.length ? errors.map((e) => `atlas parity: ${e}\n`).join('') : 'atlas parity: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  let outcomes = null;
  if (outcomesFile) {
    try { outcomes = JSON.parse(readFileSync(path.resolve(cwd, outcomesFile), 'utf8')); }
    catch (e) { stderr.write(`atlas parity: cannot read --outcomes ${outcomesFile}: ${e.message}\n`); return 2; }
  }
  const result = parity({ root, config, gates, forms: loadForms(root), outcomes, workflowsText: workflowTexts(root) });
  if (json) {
    stdout.write(JSON.stringify(result) + '\n');
  } else {
    for (const f of result.failures) stdout.write(`FAIL: ${f}\n`);
    for (const w of result.warnings) stdout.write(`WARN: ${w}\n`);
    stdout.write(`E-level: ${result.eLevel}  ratio: ${result.ratio === null ? 'n/a' : result.ratio.toFixed(2)}\n`);
  }
  return result.failures.length ? 1 : 0;
}

// atlas lint [--json]: exits 1 on messages only when checks.lint is "block".
function lintCommand(args, { stdout, stderr, cwd, env }) {
  let json = false;
  for (const a of args) {
    if (a === '--json') json = true;
    else { stderr.write(`atlas lint: unexpected argument ${a}\n`); return 2; }
  }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas lint: not inside a git repository\n'); return 2; }
  const { config, errors } = loadConfig(root);
  if (!config) {
    stderr.write(errors.length ? errors.map((e) => `atlas lint: ${e}\n`).join('') : 'atlas lint: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  const messages = lintRepo(root);
  const block = config.checks.lint === 'block';
  if (json) {
    stdout.write(JSON.stringify({ messages }) + '\n');
  } else {
    const prefix = block ? '' : 'SHADOW: would fail: ';
    for (const m of messages) stdout.write(`${prefix}${m}\n`);
    if (!messages.length) stdout.write('lint: ok\n');
  }
  appendSummary(env, renderCheckSummary({ check: 'lint', command: 'lint', mode: block ? 'block' : 'shadow', findings: messages }), stderr);
  return block && messages.length ? 1 : 0;
}

// atlas query <path|symbol>: a bounded (at most 40 lines) answer for agents; builds the map cache when it is absent or stale.
function queryCommand(args, { stdout, stderr, cwd }) {
  if (args.length !== 1 || !args[0]) { stderr.write('atlas query: usage: atlas query <path|symbol>\n'); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas query: not inside a git repository\n'); return 2; }
  const { config, errors } = loadConfig(root);
  if (!config) {
    stderr.write(errors.length ? errors.map((e) => `atlas query: ${e}\n`).join('') : 'atlas query: no docs/atlas/atlas.json (run atlas init)\n');
    return 2;
  }
  // An absolute path under the repo is queried by its repo-relative form.
  const target = path.isAbsolute(args[0]) ? (repoRelative(root, args[0]) ?? toPosix(args[0])) : toPosix(args[0]);
  let out;
  try {
    const map = loadOrBuildMap(root);
    const r = resolveTarget(map, target);
    const log = r.kind === 'module' ? logPaths(root, r.files, 10) : [];
    out = query({ map, forms: loadForms(root), target, log });
  } catch (e) {
    stderr.write(`atlas query: ${e.message}\n`);
    return 1;
  }
  stdout.write(out);
  return 0;
}

// atlas init [--ci-setup <file>]: seeds docs/atlas, the CLAUDE.md block, the CI workflow and .atlas/; never overwrites a file.
function initCommand(args, { stdout, stderr, cwd }) {
  let setupFile = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--ci-setup' && i + 1 < args.length) setupFile = args[++i];
    else { stderr.write(`atlas init: unexpected argument ${args[i]}\n`); return 2; }
  }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas init: not inside a git repository\n'); return 2; }
  let ciSetup;
  if (setupFile !== null) {
    try { ciSetup = readFileSync(path.resolve(cwd, setupFile), 'utf8'); }
    catch (e) { stderr.write(`atlas init: cannot read --ci-setup ${setupFile}: ${e.message}\n`); return 2; }
  }
  let result;
  try {
    result = init(root, { ciSetup });
  } catch (e) {
    stderr.write(`atlas init: ${e.message}\n`);
    return 1;
  }
  for (const p of result.written) stdout.write(`wrote ${p}\n`);
  if (!result.written.length) stdout.write('nothing to write; everything is already in place\n');
  if (result.migrated.length) stdout.write(`migrated ${result.migrated.length} legacy commit gate(s) as block-mode gates: ${result.migrated.join(', ')}\n`);
  if (setupFile === null && result.written.includes('.github/workflows/atlas.yml')) {
    stdout.write("notice: .github/workflows/atlas.yml has a bare Node 20 setup; copy the repo's CI setup steps into it (toolchain gates need the toolchain), or delete it and rerun with --ci-setup <file>\n");
  }
  return 0;
}

// atlas vendor: refreshes .atlas/ from the CLI that is running.
function vendorCommand(args, { stdout, stderr, cwd }) {
  if (args.length) { stderr.write(`atlas vendor: unexpected argument ${args[0]}\n`); return 2; }
  const root = repoRoot(cwd);
  if (!root) { stderr.write('atlas vendor: not inside a git repository\n'); return 2; }
  try {
    vendor(undefined, root);
  } catch (e) {
    stderr.write(`atlas vendor: ${e.message}\n`);
    return 1;
  }
  stdout.write(`vendored atlas ${readVersion()} into .atlas/\n`);
  return 0;
}

async function readAll(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
  return Buffer.concat(chunks).toString('utf8');
}

// atlas hook <Event>: reads the hook payload JSON on stdin and prints one line {additionalContext, block}.
// Always exits 0; unparseable input or any internal error prints both fields null.
async function hookCommand(args, { stdout, stdin, cwd, env }) {
  let result = { additionalContext: null, block: null };
  try {
    const payload = JSON.parse(typeof stdin === 'string' ? stdin : await readAll(stdin));
    if (payload !== null && typeof payload === 'object') {
      const event = args[0] ?? payload.hook_event_name;
      const root = (typeof payload.cwd === 'string' && payload.cwd ? repoRoot(payload.cwd) : null) ?? repoRoot(cwd);
      if (root && event) result = handleHook(event, payload, { root, env });
    }
  } catch { /* unparseable input: allow and record nothing */ }
  stdout.write(JSON.stringify(result) + '\n');
  return 0;
}

export async function main(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const cwd = io.cwd ?? process.cwd();
  const env = io.env ?? process.env;
  const cmd = argv[0];
  if (cmd === '--version') {
    stdout.write(readVersion() + '\n');
    return 0;
  }
  if (cmd === 'map') return mapCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'gates') return gatesCommand(argv.slice(1), { stdout, stderr, cwd, env });
  if (cmd === 'ledger') return ledgerCommand(argv.slice(1), { stdout, stderr, cwd, env });
  if (cmd === 'attest') return attestCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'surface-diff') return surfaceDiffCommand(argv.slice(1), { stdout, stderr, cwd, env });
  if (cmd === 'check') return checkCommand(argv.slice(1), { stdout, stderr, cwd, env });
  if (cmd === 'parity') return parityCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'lint') return lintCommand(argv.slice(1), { stdout, stderr, cwd, env });
  if (cmd === 'query') return queryCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'init') return initCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'vendor') return vendorCommand(argv.slice(1), { stdout, stderr, cwd });
  if (cmd === 'hook') return hookCommand(argv.slice(1), { stdout, stdin: io.stdin ?? process.stdin, cwd, env });
  stderr.write(cmd ? `atlas: unknown command ${cmd}\n${USAGE}` : USAGE);
  return 2;
}

// Compare real paths so the CLI also runs through a symlink (see hooks/jev-gate.mjs).
const isCli = (() => {
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
})();

if (isCli) {
  process.exitCode = await main(process.argv.slice(2));
}
