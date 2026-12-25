// surface-diff: a changed public surface needs its covering doc changed or attested in the same range.
import { lsFiles, readAt, diffRange, mergeBase } from './git.mjs';
import { buildMap } from './map.mjs';
import { loadForms, frontmatterGlobs } from './forms.mjs';
import { matchAny } from './glob.mjs';
import { ATTESTATIONS_PATH, attestationsAdded } from './attest.mjs';

const FEATURE_FILE = /^docs\/atlas\/features\/[^/]+\.md$/;
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const keys = (module) => new Set((module?.surface ?? []).map((s) => `${s.file}:${s.symbol}`));
const fileOf = (key) => key.slice(0, key.lastIndexOf(':'));
const globMatches = (p, globs) => globs.some((g) => { try { return matchAny(p, [g]); } catch { return false; } });

// Feature docs at `ref` (the working tree when null) as {path, globs}.
export function featureDocs(root, ref) {
  return lsFiles(root, ref).filter((p) => FEATURE_FILE.test(p)).map((p) => ({ path: p, globs: frontmatterGlobs(readAt(root, ref, p) ?? '') }));
}

export function surfaceDiff({ root, base: givenBase, head = 'HEAD', config, forms }) {
  // diffRange compares from the merge-base (base...head), so the surface and attestations must too:
  // a moving base such as origin/main may hold changes the branch never made.
  const base = mergeBase(root, givenBase, head) ?? givenBase;
  const baseForms = loadForms(root, base);
  const headForms = forms ?? loadForms(root, head);
  const baseMap = buildMap({ root, ref: base, config, forms: baseForms });
  const headMap = buildMap({ root, ref: head, config, forms: headForms });
  const changed = new Set(diffRange(root, base, head).flatMap((c) => (c.oldPath ? [c.path, c.oldPath] : [c.path])));
  const attested = attestationsAdded(readAt(root, base, ATTESTATIONS_PATH), readAt(root, head, ATTESTATIONS_PATH));
  return owedDocs({
    baseMap, headMap, baseForms, headForms,
    baseFeatures: featureDocs(root, base), headFeatures: featureDocs(root, head), changed, attested,
  });
}

// Covering docs owed an update. For each module whose surface differs between baseMap and headMap, the covering docs
// are its Form and the feature docs whose globs match a file of an added or removed symbol. A covering doc in `changed`
// or `attested` (Sets of repo-relative paths) is not owed. A module with no covering doc is reported in `info`.
// Shared by surface-diff (CI) and the Stop hook's duty check.
export function owedDocs({ baseMap, headMap, baseForms, headForms, baseFeatures, headFeatures, changed, attested }) {
  const features = new Map([...baseFeatures, ...headFeatures].map((f) => [f.path, f]));
  const names = [...new Set([...baseMap.modules, ...headMap.modules].map((m) => m.name))].sort(cmp);
  const violations = [];
  const info = [];
  for (const name of names) {
    const was = baseMap.modules.find((m) => m.name === name);
    const now = headMap.modules.find((m) => m.name === name);
    const before = keys(was);
    const after = keys(now);
    const added = [...after].filter((k) => !before.has(k)).sort(cmp);
    const removed = [...before].filter((k) => !after.has(k)).sort(cmp);
    if (!added.length && !removed.length) continue;

    const docs = new Set();
    const formName = now?.form ?? was?.form ?? null;
    const form = formName === null ? null : (headForms.find((f) => f.name === formName) ?? baseForms.find((f) => f.name === formName));
    if (form) docs.add(form.path);
    const files = [...added, ...removed].map(fileOf);
    for (const f of features.values()) if (files.some((file) => globMatches(file, f.globs))) docs.add(f.path);

    if (!docs.size) {
      info.push(`${name}: surface changed; no covering doc (ok)`);
      continue;
    }
    for (const doc of [...docs].sort(cmp)) {
      if (!changed.has(doc) && !attested.has(doc)) violations.push({ module: name, doc, added, removed });
    }
  }
  return { violations, info };
}
