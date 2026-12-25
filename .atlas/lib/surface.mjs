// Grep-grade public-surface and import extraction. Pure: text in, arrays out, no I/O.
// Line-oriented regexes over comment-stripped text; deliberately not a parser (spec call C7).

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sortedUnique = (list) => [...new Set(list)].sort(cmp);

function langOf(path) {
  const dot = path.lastIndexOf('.');
  const ext = dot < 0 ? '' : path.slice(dot + 1).toLowerCase();
  if (['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts'].includes(ext)) return 'js';
  if (ext === 'py') return 'py';
  if (ext === 'rs') return 'rs';
  return null;
}

const blank = (s) => s.replace(/[^\n]/g, ' ');

// Removes comments, keeping newlines so line structure survives. Quoted strings are copied
// through untouched, so 'http://x' or "// y" inside a string is never mistaken for a comment.
// Python triple-quoted strings (docstrings) are blanked: they hold prose, not code.
function stripComments(text, lang) {
  const quotes = lang === 'js' ? '\'"`' : '\'"';
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (lang === 'py') {
      if (c === '#') { while (i < n && text[i] !== '\n') i++; continue; }
      const tri = text.substr(i, 3);
      if (tri === '"""' || tri === "'''") {
        const end = text.indexOf(tri, i + 3);
        const stop = end < 0 ? n : end + 3;
        out += blank(text.slice(i, stop));
        i = stop;
        continue;
      }
    } else {
      if (text.startsWith('//', i)) { while (i < n && text[i] !== '\n') i++; continue; }
      if (text.startsWith('/*', i)) {
        // Rust block comments nest; JS ones do not.
        let depth = 1;
        let j = i + 2;
        while (j < n && depth > 0) {
          if (text.startsWith('*/', j)) { depth--; j += 2; }
          else if (lang === 'rs' && text.startsWith('/*', j)) { depth++; j += 2; }
          else j++;
        }
        out += blank(text.slice(i, j));
        i = j;
        continue;
      }
    }
    if (quotes.includes(c)) {
      // Rust: a lone ' is a lifetime or char literal, not a string opener.
      if (lang === 'rs' && c === "'") { out += c; i++; continue; }
      let j = i + 1;
      while (j < n && text[j] !== c && (c === '`' || text[j] !== '\n')) j += text[j] === '\\' ? 2 : 1;
      j = Math.min(j + 1, n);
      out += text.slice(i, j);
      i = j;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

const normalise = (text) => String(text).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
const IDENT = '[A-Za-z_$][\\w$]*';

// --- ts / js -------------------------------------------------------------------------------

function jsSurface(src) {
  const names = [];
  const decl = new RegExp(
    '^[ \\t]*export[ \\t]+(?:default[ \\t]+)?(?:declare[ \\t]+)?(?:abstract[ \\t]+)?(?:async[ \\t]+)?' +
    `(?:const[ \\t]+enum|function\\*?|class|const|let|var|interface|type|enum)[ \\t]+(${IDENT})`,
    'gm',
  );
  for (const m of src.matchAll(decl)) names.push(m[1]);
  // export { a, b as c } / export type { T } / export { x } from '...'; the braces may span lines.
  for (const m of src.matchAll(/^[ \t]*export[ \t]+(?:type[ \t]+)?\{([^}]*)\}/gm)) {
    for (const part of m[1].split(',')) {
      const item = part.trim().replace(/^type\s+/, '');
      if (!item) continue;
      const as = item.split(/\s+as\s+/);
      names.push(as[as.length - 1].trim());
    }
  }
  // export * from 'x' is "*from:x"; export * as ns from 'x' exports the name ns.
  const star = new RegExp(`^[ \\t]*export[ \\t]+\\*[ \\t]*(?:as[ \\t]+(${IDENT})[ \\t]+)?from[ \\t]*['"]([^'"\\n]+)['"]`, 'gm');
  for (const m of src.matchAll(star)) names.push(m[1] ? m[1] : `*from:${m[2]}`);
  return names;
}

function jsImports(src) {
  const specs = [];
  const patterns = [
    /\bfrom\s*['"]([^'"\n]+)['"]/g,
    /\bimport\s*\(\s*['"]([^'"\n]+)['"]\s*\)/g,
    /\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)/g,
    /^[ \t]*import\s*['"]([^'"\n]+)['"]/gm, // side-effect import
  ];
  for (const re of patterns) for (const m of src.matchAll(re)) specs.push(m[1]);
  return specs;
}

// --- python --------------------------------------------------------------------------------

function pySurface(src) {
  const all = src.match(/^__all__[ \t]*=[ \t]*\[([^\]]*)\]/m);
  if (all) return [...all[1].matchAll(/['"]([^'"\n]+)['"]/g)].map((m) => m[1]);
  return [...src.matchAll(/^(?:async[ \t]+def|def|class)[ \t]+([A-Za-z]\w*)/gm)].map((m) => m[1]);
}

function pyImports(src) {
  const specs = [];
  for (const m of src.matchAll(/^[ \t]*import[ \t]+([^\n]+)/gm)) {
    for (const part of m[1].split(',')) {
      const mod = part.trim().split(/\s+as\s+/)[0].trim();
      if (/^[A-Za-z_][\w.]*$/.test(mod)) specs.push(mod);
    }
  }
  for (const m of src.matchAll(/^[ \t]*from[ \t]+(\.*(?:[A-Za-z_]\w*(?:\.\w+)*)?)[ \t]+import\b/gm)) {
    if (m[1]) specs.push(m[1]);
  }
  return specs;
}

// --- rust ----------------------------------------------------------------------------------

// A Rust char literal ('x', '\n', '\''); a lifetime such as 'a has no closing quote and does not match.
const RS_CHAR = /^'(?:\\[^']*'?|[^\\'])'/;

// Blanks every item guarded by #[cfg(test)]: from the attribute to the matching close brace
// (tracked by depth), or to the first ';' when the item has no body.
function rsDropCfgTest(src) {
  const attr = /#\[\s*cfg\s*\(\s*test\s*\)\s*\]/g;
  let out = src;
  let m;
  while ((m = attr.exec(src))) {
    let i = m.index + m[0].length;
    let end = src.length;
    while (i < src.length && src[i] !== '{' && src[i] !== ';') i++;
    if (src[i] === ';') end = i + 1;
    else if (src[i] === '{') {
      let depth = 0;
      for (; i < src.length; i++) {
        const c = src[i];
        const chr = c === "'" ? RS_CHAR.exec(src.slice(i, i + 12)) : null;
        if (chr) { // char literal such as '"', '{' or '}'; a lifetime like 'a does not match
          i += chr[0].length - 1;
        } else if (c === '"') { // skip string contents; they may hold braces
          for (i++; i < src.length && src[i] !== '"'; i++) if (src[i] === '\\') i++;
        } else if (c === '{') depth++;
        else if (c === '}' && --depth === 0) { end = i + 1; break; }
      }
    }
    out = out.slice(0, m.index) + blank(src.slice(m.index, end)) + out.slice(end);
    attr.lastIndex = Math.max(attr.lastIndex, end);
  }
  return out;
}

function rsSurface(src) {
  const re = /^[ \t]*pub[ \t]+(?:(?:async|unsafe|const|extern(?:[ \t]+"[^"\n]*")?)[ \t]+)*(?:fn|struct|enum|trait|type|const|static|mod)[ \t]+(?:mut[ \t]+)?([A-Za-z_]\w*)/gm;
  return [...rsDropCfgTest(src).matchAll(re)].map((m) => m[1]);
}

function rsImports(src) {
  const re = /^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+(?:::)?([A-Za-z_]\w*)[ \t]*::/gm;
  return [...src.matchAll(re)].map((m) => m[1]);
}

// --- public API ----------------------------------------------------------------------------

const EXTRACTORS = {
  js: { surface: jsSurface, imports: jsImports },
  py: { surface: pySurface, imports: pyImports },
  rs: { surface: rsSurface, imports: rsImports },
};

function extract(kind, path, text) {
  const lang = langOf(path);
  if (!lang) return [];
  return sortedUnique(EXTRACTORS[lang][kind](stripComments(normalise(text), lang)));
}

export const extractSurface = (path, text) => extract('surface', path, text);
export const extractImports = (path, text) => extract('imports', path, text);
