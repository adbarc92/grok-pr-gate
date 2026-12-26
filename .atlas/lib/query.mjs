// Bounded lookup for agents: what module owns a path or symbol, its Form, surface, edges and recent commits.
// Output is at most MAX_LINES lines whatever the repo looks like.
import { globToRegExp } from './glob.mjs';
import { toPosix } from './paths.mjs';

const MAX_LINES = 40;
const SURFACE_MAX = 12;
const LIST_MAX = 8;

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// "a, b, … +N": the first `max` items and a count of the rest.
function capped(items, max) {
  if (items.length <= max) return items.join(', ');
  return `${items.slice(0, max).join(', ')}, … +${items.length - max}`;
}

const normalize = (target) => toPosix(target).replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');

// The unmappedOnPurpose glob covering `p` (as a file or as a directory), or null.
function purposeGlob(map, p) {
  for (const g of map.unmappedOnPurpose ?? []) {
    let re;
    try { re = globToRegExp(g); } catch { continue; }
    if (re.test(p) || re.test(p + '/')) return g;
  }
  return null;
}

// The module with the longest shared directory prefix with `p`, as {module, prefix}, or null.
function closestByPrefix(map, p) {
  const want = p.split('/').slice(0, -1);
  let best = null;
  for (const module of map.modules) {
    for (const file of module.files) {
      const have = file.split('/').slice(0, -1);
      let n = 0;
      while (n < want.length && n < have.length && want[n] === have[n]) n++;
      if (n > 0 && (best === null || n > best.n)) best = { module, n, prefix: want.slice(0, n).join('/') };
    }
  }
  return best && { module: best.module, prefix: best.prefix };
}

// Resolve a target to one of:
//   {kind:'module', module, files, also}   files: the paths to look up in the log; also: other modules defining the symbol
//   {kind:'purpose', glob}                 a path deliberately outside every module
//   {kind:'unknown', closest}              nothing matched; closest is {module, prefix} or null
export function resolveTarget(map, target) {
  const p = normalize(target);
  // A repo-relative path (a file, or a directory prefix) wins; the module holding most of a directory wins.
  let best = null;
  for (const module of map.modules) {
    const hits = module.files.filter((f) => f === p || f.startsWith(p + '/'));
    if (hits.length && (best === null || hits.length > best.hits.length)) best = { module, hits };
  }
  if (p !== '' && best) return { kind: 'module', module: best.module, files: [p], also: [] };
  const purpose = p === '' ? null : purposeGlob(map, p);
  if (purpose) return { kind: 'purpose', glob: purpose };
  // Otherwise an exact surface symbol.
  const owners = map.modules.filter((m) => m.surface.some((s) => s.symbol === target));
  if (owners.length) {
    const files = [...new Set(owners[0].surface.filter((s) => s.symbol === target).map((s) => s.file))].sort(cmp);
    return { kind: 'module', module: owners[0], files, also: owners.slice(1).map((m) => m.name) };
  }
  return { kind: 'unknown', closest: closestByPrefix(map, p) };
}

function formLine(module, forms) {
  if (!module.form) return 'Form: none';
  const form = forms.find((f) => f.name === module.form);
  const ids = form ? form.invariants.map((i) => i.id) : [];
  if (!ids.length) return `Form: ${module.form}`;
  const span = ids.length === 1 ? `invariant ${ids[0]}` : `invariants ${ids[0]}–${ids[ids.length - 1]}`;
  return `Form: ${module.form} (${span})`;
}

// query({map, forms, target, log}): the bounded answer for `target`. `log` is the output of
// logPaths(root, resolveTarget(...).files, 10), newest first.
export function query({ map, forms = [], target, log = [] }) {
  const r = resolveTarget(map, target);
  const name = normalize(target) || target;
  let lines;
  if (r.kind === 'purpose') {
    lines = [`${name} → no module (unmapped on purpose: ${r.glob})`, 'Form: deliberately unformed'];
  } else if (r.kind === 'unknown') {
    lines = [`${name}: not in any module (unmapped)`];
    if (r.closest) lines.push(`Closest module by path: ${r.closest.module.name} (${r.closest.prefix})`);
  } else {
    const m = r.module;
    const symbols = [...new Set(m.surface.map((s) => s.symbol))];
    lines = [
      `${name} → module ${m.name} (${m.files.length} files)`,
      formLine(m, forms),
      `Surface: ${symbols.length ? capped(symbols, SURFACE_MAX) : 'none'}`,
      `Depends on: ${m.dependsOn.length ? capped(m.dependsOn, LIST_MAX) : 'none'} · Depended on by: ${m.dependedOnBy.length ? capped(m.dependedOnBy, LIST_MAX) : 'none'}`,
    ];
    if (r.also.length) lines.push(`Also defined in: ${capped(r.also, LIST_MAX)}`);
    if (log.length) lines.push('Recent:', ...log.map((l) => `  ${l}`));
    else lines.push('Recent: none');
  }
  if (lines.length > MAX_LINES) {
    const dropped = lines.length - (MAX_LINES - 1);
    lines = [...lines.slice(0, MAX_LINES - 1), `… +${dropped}`];
  }
  return lines.join('\n') + '\n';
}
