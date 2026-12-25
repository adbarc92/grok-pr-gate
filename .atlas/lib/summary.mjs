// GitHub Actions job summary (design §5.4, step 6). When GITHUB_STEP_SUMMARY names a file, `gates run --where ci`,
// `surface-diff`, `check formchange` and `lint` each append one Markdown section to it; when it is unset or blank they
// write nothing. Appending keeps what earlier commands and steps wrote. A failed write warns on stderr and changes
// neither a command's stdout nor its exit code.
import { appendFileSync } from 'node:fs';

// The summary file, or null when GITHUB_STEP_SUMMARY is unset or blank.
export function summaryFile(env) {
  const f = env?.GITHUB_STEP_SUMMARY;
  return typeof f === 'string' && f.trim() ? f : null;
}

// Appends `markdown` as its own block ending in a newline. Returns true when written; false when there is no summary
// file or the write failed. Never throws.
export function appendSummary(env, markdown, stderr) {
  const file = summaryFile(env);
  if (!file) return false;
  try {
    appendFileSync(file, `\n${String(markdown).replace(/\s+$/, '')}\n`);
    return true;
  } catch (e) {
    stderr?.write(`atlas: cannot append to GITHUB_STEP_SUMMARY: ${e.message}\n`);
    return false;
  }
}

// ---------------------------------------------------------------- Markdown

const oneLine = (s) => String(s ?? '').replace(/\s*\r?\n\s*/g, ' ').trim();
const longestRun = (s, ch) => Math.max(0, ...(s.match(new RegExp(`${ch}+`, 'g')) ?? []).map((m) => m.length));
// Plain text on one line. Characters that would start markup are backslash-escaped, so `"<reason>"` is not an HTML tag
// and `src/**` is not emphasis.
const text = (s) => oneLine(s).replace(/[\\`*_[\]<>|~&#]/g, '\\$&');
// An inline code span that survives backticks in `s`.
const code = (s) => {
  const t = oneLine(s);
  const fence = '`'.repeat(longestRun(t, '`') + 1);
  return /^`|`$/.test(t) ? `${fence} ${t} ${fence}` : `${fence}${t}${fence}`;
};
// In a table cell a pipe must be escaped even inside a code span.
const cell = (s) => s.replace(/\|/g, '\\|');
const html = (s) => oneLine(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
// A fenced block that survives backtick fences in `s`.
const fenced = (s) => {
  const fence = '`'.repeat(Math.max(3, longestRun(s, '`') + 1));
  return `${fence}text\n${s}\n${fence}`;
};
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ---------------------------------------------------------------- gates

const isBlock = (r) => r.mode === 'block';
const exitOf = (r) => `exit ${r.exit ?? '?'}`;
const reasonOf = (r) => (r.reason ? `: ${text(r.reason)}` : '');

function outcomeCell(r) {
  if (r.outcome === 'pass') return 'pass';
  if (r.outcome === 'fail') return isBlock(r) ? `**fail** (${exitOf(r)})` : `would fail (${exitOf(r)})`;
  if (r.outcome === 'could-not-run') return isBlock(r) ? `**could not run${reasonOf(r)}**` : `could not run${reasonOf(r)}`;
  return text(r.outcome);
}

const withFix = (r) => (r.fixHint ? `. Fix: ${text(r.fixHint)}` : '');

// One section for a `gates run` result (the object `--json` prints, i.e. outcomes.json).
export function renderGatesSummary(result) {
  const where = text(result.where);
  const results = Array.isArray(result.results) ? result.results : [];
  const out = [`### Atlas gates (${where})`, ''];
  if (!results.length) {
    out.push(`No gates registered for ${where}.`);
    return out.join('\n') + '\n';
  }
  const blockFails = results.filter((r) => r.outcome === 'fail' && isBlock(r));
  const shadowFails = results.filter((r) => r.outcome === 'fail' && !isBlock(r));
  const couldNotRun = results.filter((r) => r.outcome === 'could-not-run');
  const passes = results.filter((r) => r.outcome === 'pass');
  const tally = [[passes, 'pass'], [blockFails, 'fail'], [shadowFails, 'would fail (shadow)'], [couldNotRun, 'could not run']]
    .filter(([list]) => list.length).map(([list, label]) => `${list.length} ${label}`);

  out.push(result.deny
    ? `**Deny:** ${count(blockFails.length, 'block-mode gate')} failed.`
    : '**Allow:** no block-mode gate failed.');
  out.push('', `${count(results.length, 'gate')}: ${tally.join(', ')}.`, '');
  out.push('| Gate | Mode | Outcome | Time |', '| --- | --- | --- | --- |');
  for (const r of results) out.push(`| ${cell(code(r.id))} | ${text(r.mode)} | ${outcomeCell(r)} | ${Number(r.ms) || 0} ms |`);

  if (blockFails.length) {
    out.push('', '#### Block-mode gates that failed', '');
    for (const r of blockFails) out.push(`- ${code(r.id)}: ${exitOf(r)}${withFix(r)}`);
  }
  if (shadowFails.length) {
    out.push('', '#### Shadow gates that would fail', '', 'Shadow mode only logs. In block mode these gates would deny.', '');
    for (const r of shadowFails) out.push(`- ${code(r.id)}: ${exitOf(r)}${withFix(r)}`);
  }
  if (couldNotRun.length) {
    out.push('', '#### Gates that could not run', '');
    for (const r of couldNotRun) {
      const effect = isBlock(r) ? 'parity fails the job on a block-mode gate that could not run' : 'a warning only';
      out.push(`- ${code(r.id)} (${text(r.mode)})${reasonOf(r)}; ${effect}.`);
    }
  }
  const withOutput = results.filter((r) => r.outcome !== 'pass' && String(r.stderrTail ?? '').trim());
  for (const r of withOutput) {
    out.push('', `<details><summary>Output of ${html(r.id)} (${html(r.outcome)}, ${html(r.mode)})</summary>`, '', fenced(String(r.stderrTail).replace(/\s+$/, '')), '', '</details>');
  }
  return out.join('\n') + '\n';
}

// ---------------------------------------------------------------- checks

// One section for a moded check: `check` is its key under `checks` in atlas.json, `command` the CLI command that ran it,
// `findings` the messages the command printed (without the `SHADOW: would fail: ` prefix).
export function renderCheckSummary({ check, command, mode, findings, info = [] }) {
  const block = mode === 'block';
  const out = [`### Atlas check: ${text(check)} (${code(`atlas ${command}`)})`, ''];
  if (!findings.length) out.push(`Passed (${block ? 'block' : 'shadow'} mode).`);
  else if (block) out.push(`**Failed** (block mode): ${count(findings.length, 'finding')}. This check fails the job.`);
  else out.push(`**Shadow: would fail** (${count(findings.length, 'finding')}). Shadow mode only logs; in block mode this check would fail the job.`);
  if (findings.length) out.push('', ...findings.map((f) => `- ${text(f)}`));
  if (info.length) out.push('', 'Info:', '', ...info.map((l) => `- ${text(l)}`));
  return out.join('\n') + '\n';
}
