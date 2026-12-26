// Ledger and per-session files. Everything here is best-effort: a failure to record must never break a hook or a gate run.
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';
import { readVersion } from './config.mjs';

export function ledgerDir(env) {
  return env.ATLAS_LEDGER_DIR || path.join(homedir(), '.claude', 'state', 'atlas');
}

// Root basename plus the first 8 hex characters of sha1(absolute root).
export function repoSlug(root) {
  const abs = path.resolve(root);
  return `${path.basename(abs)}-${createHash('sha1').update(abs).digest('hex').slice(0, 8)}`;
}

function appendLine(file, obj) {
  mkdirSync(path.dirname(file), { recursive: true });
  appendFileSync(file, JSON.stringify(obj) + '\n');
}

// Appends one record to <ledgerDir>/<repoSlug>.jsonl with the common fields filled in. Never throws.
export function appendLedger(env, root, record) {
  try {
    const row = {
      ts: new Date().toISOString(),
      repo: path.basename(path.resolve(root)),
      session: null,
      arm: env.ATLAS_ARM || 'live',
      kitVersion: readVersion(),
      ...record,
    };
    appendLine(path.join(ledgerDir(env), `${repoSlug(root)}.jsonl`), row);
  } catch { /* best effort */ }
}

// <ledgerDir>/sessions/<id>/. The id is reduced to filename-safe characters.
export function sessionDir(env, sessionId) {
  return path.join(ledgerDir(env), 'sessions', String(sessionId).replace(/[^A-Za-z0-9._-]/g, '_').replace(/^[.]+/, '_'));
}

const sessionFile = (env, sessionId) => path.join(sessionDir(env, sessionId), 'events.jsonl');

// Never throws, like appendLedger.
export function appendSession(env, sessionId, record) {
  try { appendLine(sessionFile(env, sessionId), record); } catch { /* best effort */ }
}

// Records in append order; [] when the session has none. Unparseable lines are skipped.
export function readSession(env, sessionId) {
  let text;
  try { text = readFileSync(sessionFile(env, sessionId), 'utf8'); } catch { return []; }
  const out = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line)); } catch { /* skip a torn line */ }
  }
  return out;
}
