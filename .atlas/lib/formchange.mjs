// Form-change rule: a change to a Form's normative sections needs a decision record in the same range.
import { diffRange, mergeBase, readAt } from './git.mjs';
import { parseForm } from './forms.mjs';

const FORM_FILE = /^docs\/atlas\/forms\/[^/]+\.md$/;
const DECISION_FILE = /^docs\/atlas\/decisions\/[^/]+\.md$/;
const NORMATIVE = ['Invariants', 'Hidden decisions'];

// The Gates table's Mode column mirrors gates.json (parity (b) checks it), so only each row's id and guards are normative.
const normative = (form) => [
  ...NORMATIVE.map((s) => (form.sections[s] ?? '').trim()),
  JSON.stringify(form.gates.map((row) => [row.id, row.guards])),
];

export function formChange({ root, base: givenBase, head = 'HEAD' }) {
  // diffRange compares from the merge-base (base...head), so the section text must too (see surfaceDiff).
  const base = mergeBase(root, givenBase, head) ?? givenBase;
  const changes = diffRange(root, base, head);
  if (changes.some((c) => DECISION_FILE.test(c.path) && (c.status === 'A' || c.status === 'M'))) return [];

  const violations = [];
  for (const c of changes) {
    if (!FORM_FILE.test(c.path)) continue;
    const headText = readAt(root, head, c.path);
    if (headText === null) continue;
    const form = parseForm(headText, c.path);
    let changed;
    if (c.status === 'A') {
      changed = true;
    } else if (c.status === 'M' || (c.status === 'R' && FORM_FILE.test(c.oldPath))) {
      const baseText = readAt(root, base, c.oldPath ?? c.path);
      const was = baseText === null ? null : parseForm(baseText, c.oldPath ?? c.path);
      changed = was === null || normative(was).some((t, i) => t !== normative(form)[i]);
    } else {
      continue;
    }
    if (changed) violations.push(`${form.name}: normative sections changed without a decision record`);
  }
  return violations;
}
