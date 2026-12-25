// Glob matching. globToRegExp is ported verbatim from skills/testing-plan/check-globs.mjs,
// keeping its ReDoS caps.

export function globToRegExp(glob) {
  // Normalize redundant `**` before translating. `**/` emits `(?:[^/]+/)*`, so two of them in one
  // pattern nest unbounded quantifiers and backtrack exponentially on a non-match.
  //   - `***`+ is not a defined glob token anywhere; normalize any run of 3+ stars to `**`.
  //     (This does change behaviour for such input, deliberately: `***/x` now matches `x` at
  //     depth zero, as `**/x` does. Undefined input given defined semantics.)
  //   - `**/**/x` means the same as `**/x`; collapse adjacent pairs.
  const g = String(glob).replace(/\*{3,}/g, '**').replace(/\*\*(?:\/\*\*)+/g, '**');
  // `**` separated by a literal segment (`**/a/**/b`) cannot be collapsed, and each one adds an
  // unbounded quantifier. Two is quadratic and fine; three or more degrades exponentially, so
  // refuse rather than hang — a module glob needing three is a modelling smell, not a use case.
  const starstars = (g.match(/\*\*/g) || []).length;
  if (starstars > 2) throw new Error(`glob has ${starstars} '**' segments (max 2): ${glob}`);
  // Each `*` emits `[^/]*`. Several within ONE segment backtrack against a non-matching segment
  // (measured on the pre-cap code: 8 stars in a segment = 986ms; 12 = over a minute). A `/` is a
  // hard boundary `[^/]*` cannot cross, so the blow-up is contained per segment and capping each
  // segment at 2 is sufficient. `**` is exactly two stars and passes, as it must.
  for (const seg of g.split('/')) {
    const stars = (seg.match(/\*/g) || []).length;
    if (stars > 2) {
      throw new Error(`glob segment "${seg}" has ${stars} wildcards (max 2 per segment): ${glob}`);
    }
  }
  let re = '';
  let i = 0;
  while (i < g.length) {
    if (g.startsWith('**/', i)) { re += '(?:[^/]+/)*'; i += 3; continue; }
    if (g.startsWith('**', i))  { re += '.*';          i += 2; continue; }
    const c = g[i++];
    if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp('^' + re + '$');
}

export function matchAny(path, globs) {
  return globs.some((g) => globToRegExp(g).test(path));
}
