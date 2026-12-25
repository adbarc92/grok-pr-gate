// Gate runner: preflight, execution, outcome classification, budgets.
// Gates run through the platform default shell (cmd.exe on Windows, sh elsewhere), as hooks/commit-gate.js does.
// The `check` strings come from committed config only (see the trust note in hooks/commit-gate.js).
import { spawnSync } from 'node:child_process';
import { accessSync, constants, existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { appendLedger } from './ledger.mjs';

// Spec §5.2. null means no budget.
export const DEFAULT_BUDGETS = { commit: 100000, 'session-stop': 50000, ci: null };

const DEFAULT_TIMEOUT_MS = 60000;
const TAIL_LINES = 20;
const BUILTINS = new Set(['exit', 'true', 'false', 'test', 'echo', 'cd', '[', ':']);

// Replaces ${ATLAS_TOOLS} with env.ATLAS_TOOLS, else with `root` (the repo root) when one is given.
export function expandTools(s, env, root) {
  const tools = env.ATLAS_TOOLS || root;
  if (tools === undefined) return s;
  return s.replace(/\$\{ATLAS_TOOLS\}/g, () => tools);
}

// First word of a shell command line, or null when it cannot be determined statically.
function firstWord(check) {
  const s = check.trim();
  const quoted = /^(["'])(.*?)\1/.exec(s);
  const word = quoted ? quoted[2] : (/^[^\s;&|<>()]+/.exec(s) || [''])[0];
  if (!word) return null;
  // Variables, assignments, globs and backticks are shell syntax we do not evaluate.
  if (/[$%`=*?{}]/.test(word)) return null;
  return word;
}

const envGet = (env, name) => {
  const key = Object.keys(env).find((k) => k.toLowerCase() === name.toLowerCase());
  return key === undefined ? undefined : env[key];
};

function pathExts(env) {
  if (process.platform !== 'win32') return [''];
  const exts = (envGet(env, 'PATHEXT') || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  return ['', ...exts];
}

const isFile = (p) => { try { return statSync(p).isFile(); } catch { return false; } };

function resolvesOnPath(word, env) {
  const dirs = (envGet(env, 'PATH') || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const ext of pathExts(env)) {
      const file = path.join(dir, word + ext);
      if (!isFile(file)) continue;
      if (process.platform === 'win32') return true;
      try { accessSync(file, constants.X_OK); return true; } catch { /* not executable */ }
    }
  }
  return false;
}

// Returns a could-not-run reason ('requires' | 'unresolved'), or null when the gate can be spawned.
export function preflight(gate, root, env) {
  for (const req of gate.requires ?? []) {
    if (!existsSync(path.resolve(root, expandTools(req, env, root)))) return 'requires';
  }
  const word = firstWord(expandTools(gate.check, env, root));
  if (word === null || BUILTINS.has(word)) return null;
  if (/[\\/]/.test(word) || word.startsWith('~')) {
    const expanded = word.startsWith('~') ? path.join(homedir(), word.slice(1)) : word;
    const abs = path.resolve(root, expanded);
    return pathExts(env).some((ext) => existsSync(abs + ext)) ? null : 'unresolved';
  }
  return resolvesOnPath(word, env) ? null : 'unresolved';
}

const tail = (text) => String(text ?? '').replace(/\s+$/, '').split(/\r?\n/).slice(-TAIL_LINES).join('\n');

// remainingMs (when a budget exists) clamps the gate's timeout; a gate killed by that clamp is could-not-run (budget).
function execute(gate, root, env, remainingMs = null) {
  const own = gate.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const clamped = remainingMs !== null && remainingMs < own;
  const timeout = clamped ? remainingMs : own;
  const t0 = Date.now();
  const r = spawnSync(expandTools(gate.check, env, root), {
    shell: true, cwd: root, timeout, env: { ...env }, encoding: 'utf8', windowsHide: true, maxBuffer: 16 * 1024 * 1024,
  });
  const ms = Date.now() - t0;
  // Many tools (node:test, tsc, eslint, pytest) print failures to stdout, so the tail covers stdout then stderr.
  const stderrTail = tail([r.stdout, r.stderr].map((x) => String(x ?? '').replace(/\s+$/, '')).filter(Boolean).join('\n'));
  if (r.error) return { outcome: 'could-not-run', reason: r.error.code === 'ETIMEDOUT' ? (clamped ? 'budget' : 'timeout') : 'spawn', ms, exit: null, stderrTail };
  // cmd.exe reports a missing command that is not the first word as exit 1; preflight only sees the first word.
  if (process.platform === 'win32' && r.status !== 0 && /is not recognized as an internal or external command/.test(r.stderr ?? '')) {
    return { outcome: 'could-not-run', reason: 'exit-127', ms, exit: r.status, stderrTail };
  }
  if (r.status === 126 || r.status === 127) return { outcome: 'could-not-run', reason: `exit-${r.status}`, ms, exit: r.status, stderrTail };
  return { outcome: r.status === 0 ? 'pass' : 'fail', ms, exit: r.status, stderrTail };
}

function denyReasonFor(results) {
  const parts = results.filter((r) => r.mode === 'block' && r.outcome === 'fail').map((r) => {
    const out = r.stderrTail ? r.stderrTail.split('\n').map((l) => `    ${l}`).join('\n') : '    (no output)';
    return `• ${r.id} FAILED.\n  Fix: ${r.fixHint}\n  Last output:\n${out}`;
  });
  return parts.length ? parts.join('\n\n') : null;
}

export function runGates({ root, gates, where, budgetMs, env, now = Date.now, session = null }) {
  const start = now();
  const results = [];
  for (const gate of gates) {
    const base = { id: gate.id, mode: gate.mode, fixHint: gate.fixHint ?? '' };
    let res;
    const skipped = (reason) => ({ outcome: 'could-not-run', reason, ms: 0, exit: null, stderrTail: '' });
    const elapsed = now() - start;
    if (budgetMs != null && elapsed >= budgetMs) res = skipped('budget');
    else {
      const reason = preflight(gate, root, env);
      res = reason ? skipped(reason) : execute(gate, root, env, budgetMs != null ? budgetMs - elapsed : null);
    }
    const { outcome, reason, ms, exit, stderrTail } = res;
    results.push({ ...base, outcome, ...(reason ? { reason } : {}), ms, exit, stderrTail });
    appendLedger(env, root, {
      event: 'gate', id: gate.id, where, mode: gate.mode, outcome, ...(reason ? { reason } : {}), ms, session,
    });
  }
  const denyReason = denyReasonFor(results);
  return { version: 1, where, budgetMs: budgetMs ?? null, results, deny: denyReason !== null, denyReason };
}
