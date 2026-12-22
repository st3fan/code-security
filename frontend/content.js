import { Lexer } from './vendor/marked.esm.js';

export function el(tag, className, ...children) {
  const node = document.createElement(tag);
  node.className = className;
  node.append(...children.flat().filter(child => child != null));
  return node;
}

// Only the application creates links. Never pass report HTML, URLs or attributes
// to the browser's HTML parser, even for the purpose of stripping them out.
function render(tokens, heading) {
  const children = tokens => render(tokens, heading);
  return tokens.flatMap(token => {
    switch (token.type) {
      case 'space': case 'def': return [];
      case 'text': return token.tokens ? children(token.tokens) : token.text;
      case 'escape': return token.text;
      case 'html': return token.block ? el('p', '', token.text) : token.text;
      case 'link': case 'image': return children(token.tokens);
      case 'br': case 'hr': return el(token.type, '');
      case 'codespan': return el('code', '', token.text);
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

function formatted(value, heading) {
  const node = heading ? el('div', 'prose') : el('span', 'inline');
  try {
    const tokens = heading ? Lexer.lex(value) : Lexer.lexInline(value);
    node.append(...render(tokens, heading));
  } catch (error) {
    // Deeply nested markup can exhaust the lexer stack. Keep the field readable.
    if (!(error instanceof RangeError)) throw error;
    node.textContent = value;
  }
  return node;
}

export function prose(value, heading = 3) {
  return value ? formatted(value, heading) : null;
}

export function inline(value) {
  return formatted(value);
}

export function coverageGaps({ missing, unassessed }, source) {
  // Inventory gaps contain literal repository paths, even when they resemble Markdown.
  const items = missing.map(gap => el('li', '', source.provenance ? gap : prose(gap, 4)));
  if (unassessed.length) items.push(el('li', '', `Missing evidence for ${unassessed.length} of 7 chapters.`));
  return items.length ? el('div', 'prose', el('ul', '', items)) : el('p', '', 'No gaps recorded.');
}
