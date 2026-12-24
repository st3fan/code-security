import { Lexer } from './vendor/marked.esm.js';

export function el(tag, className, ...children) {
  const node = document.createElement(tag);
  node.className = className;
  node.append(...children.flat().filter(child => child != null));
  return node;
}

export function button(caption, action, name) {
  const node = el('button', 'button', caption);
  node.type = 'button';
  node.onclick = action;
  if (name) node.setAttribute('aria-label', name);
  return node;
}

export function evidenceReferences(scan, source) {
  const { name, commit } = scan.request.repository;
  const { reads, citations = [] } = source.provenance ?? {};
  const scope = reads?.scope;
  const matches = repo => repo?.name === name && repo.commit === commit;
  const pinned = matches(scope?.pin?.repository) && matches(source.request.repository) &&
    scope.scan?.runId === scan.runId && source.scan.runId === scan.runId &&
    /^[a-z\d][a-z\d-]*\/\.*[a-z\d_-][a-z\d_.-]*$/i.test(name) && /^[a-f\d]{40}$/.test(commit);
  const byId = new Map(citations.map(c => [c.id, c]));
  const spans = new Map(reads?.spans?.map(s => [s.id, s]));
  const references = new Map();
  for (const { id, path, line } of source.evidence) {
    const reference = { location: `${path}:${line}` };
    references.set(id, reference);
    if (!pinned) continue;
    const citation = byId.get(id);
    const span = spans.get(citation?.spanId);
    const parts = path.split('/');
    if (!span || span.path !== path || span.start !== line || !Number.isSafeInteger(line) || line < 1 ||
        !Number.isSafeInteger(span.end) || span.end < line || parts.some(p => !p || p === '.' || p === '..')) continue;

    const url = `https://github.com/${name}/blob/${commit}/${parts.map(encodeURIComponent).join('/')}`;
    if (citation.extent === 'file' && line === 1) {
      reference.location = path;
      reference.href = url;
    } else if (citation.extent === 'lines') {
      // GitHub's rendered previews (e.g. Markdown) don't have line anchors.
      if (span.end !== line) reference.location += `–${span.end}`;
      reference.href = `${url}?plain=1#L${line}` + (span.end === line ? '' : `-L${span.end}`);
    }
  }
  return references;
}

function sourceLink(id, reference, ...children) {
  const a = el('a', 'source-link', ...children);
  a.href = reference.href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.title = `${id} · ${reference.location} on GitHub (opens in a new tab)`;
  a.setAttribute('aria-label', a.title);
  return a;
}

export function evidenceList(references, ids) {
  const list = el('ul', 'evidence');
  list.setAttribute('aria-label', 'Evidence');
  for (const [id, reference] of references) {
    if (!ids.includes(id)) continue;
    const label = [el('code', '', id), el('span', '', reference.location)];
    list.append(el('li', '', reference.href ? sourceLink(id, reference, ...label) : el('span', '', label)));
  }
  return list.childElementCount ? list : null;
}

function mentions(text, references) {
  if (!references) return text;
  return text.split(/(?<![\w./])(E\d+)(?![\w/]|\.\w)/).map((part, index) => {
    const ref = index % 2 ? references.get(part) : null;
    return ref?.href ? sourceLink(part, ref, part) : part;
  });
}

// Only the application creates links. Never pass report HTML, URLs or attributes
// to the browser's HTML parser, even for the purpose of stripping them out.
function render(tokens, heading, references) {
  const children = tokens => render(tokens, heading, references);
  return tokens.flatMap(token => {
    switch (token.type) {
      case 'space': case 'def': return [];
      case 'text': return token.tokens ? children(token.tokens) : mentions(token.text, references);
      case 'escape': return token.text;
      case 'html': return token.block ? el('p', '', token.text) : token.text;
      case 'link': case 'image': return render(token.tokens, heading);
      case 'br': case 'hr': return el(token.type, '');
      case 'codespan': return el('code', '', mentions(token.text, references));
      case 'code': return el('pre', '', el('code', '', token.text));
      case 'em': case 'strong': case 'del': case 'blockquote':
        return el(token.type, '', children(token.tokens));
      case 'paragraph': return el('p', '', children(token.tokens));
      case 'heading':
        return el(`h${Math.min(6, heading + token.depth - 1)}`, '', children(token.tokens));
      case 'list': {
        const list = el(token.ordered ? 'ol' : 'ul', '',
          token.items.map(item => el('li', '', children(item.tokens))));
        if (token.ordered) list.start = token.start;
        return list;
      }
      case 'table': {
        const row = cells => el('tr', '', cells.map(cell =>
          el(cell.header ? 'th' : 'td', '', children(cell.tokens))));
        return el('div', 'table-scroll', el('table', '',
          el('thead', '', row(token.header)), el('tbody', '', token.rows.map(row))));
      }
      default: return token.raw;
    }
  });
}

function formatted(value, heading, references) {
  const node = heading ? el('div', 'prose') : el('span', 'inline');
  try {
    const tokens = heading ? Lexer.lex(value) : Lexer.lexInline(value);
    node.append(...render(tokens, heading, references));
  } catch (error) {
    // Deeply nested markup can exhaust the lexer stack. Keep the field readable.
    if (!(error instanceof RangeError)) throw error;
    node.textContent = value;
  }
  return node;
}

export function prose(value, heading = 3, references) {
  return value ? formatted(value, heading, references) : null;
}

export function inline(value) {
  return formatted(value);
}

export function scanStatus(scan, report) {
  if (scan.state !== 'partial') return scan.state;
  // History has only links. The final validation link commits with the manifest.
  const published = report === undefined ? scan.documents.some(d => d.key === '13-validation') : report !== null;
  return published ? 'complete' : 'failed';
}

export function coverageGaps({ missing, unassessed }, source) {
  // Inventory gaps contain literal repository paths, even when they resemble Markdown.
  const items = missing.map(gap => el('li', '', source.provenance ? gap : prose(gap, 4)));
  if (unassessed.length) {
    const names = unassessed.map(key => key.slice(3).replaceAll('-', ' '));
    items.push(el('li', '', `No evidence for ${names.join(', ')}.`));
  }
  return items.length ? el('div', 'prose', el('ul', '', items)) : el('p', '', 'No gaps recorded.');
}
