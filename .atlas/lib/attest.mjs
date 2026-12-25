// Attestations: "reviewed, no doc change needed" records in docs/atlas/attestations.jsonl.
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const ATTESTATIONS_PATH = 'docs/atlas/attestations.jsonl';

export function appendAttestation(root, doc, reason, date) {
  const file = path.join(root, ATTESTATIONS_PATH);
  mkdirSync(path.dirname(file), { recursive: true });
  // A file left without a trailing newline would otherwise glue the new record onto its last line.
  const existing = existsSync(file) ? readFileSync(file, 'utf8') : '';
  const needsBreak = existing !== '' && !existing.endsWith('\n');
  const line = JSON.stringify({ doc, kind: 'reviewed-no-change', reason, date });
  appendFileSync(file, (needsBreak ? '\n' : '') + line + '\n');
}

const lines = (text) => (text ?? '').split(/\r?\n/).filter((l) => l.trim() !== '');

// Records parsed from JSONL text; blank, unparseable and non-record lines are skipped.
export function parseAttestations(text) {
  const out = [];
  for (const l of lines(text)) {
    try {
      const rec = JSON.parse(l);
      if (rec !== null && typeof rec === 'object' && !Array.isArray(rec) && typeof rec.doc === 'string') out.push(rec);
    } catch { /* skip */ }
  }
  return out;
}

// Docs with a record present in `afterText` whose line is not in `beforeText` (compared by line string).
export function attestationsAdded(beforeText, afterText) {
  const before = new Set(lines(beforeText));
  const added = lines(afterText).filter((l) => !before.has(l));
  return new Set(parseAttestations(added.join('\n')).map((r) => r.doc));
}
