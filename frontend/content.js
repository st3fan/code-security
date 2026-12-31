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

function singleLocation(scan, source) {
  const { name, commit } = scan.request.repository;
  const { reads, citations = [] } = source.provenance ?? {};
  const scope = reads?.scope;
  const matches = repo => repo?.name === name && repo.commit === commit;
  const pinned = matches(scope?.pin?.repository) && matches(source.request.repository) &&
    scope.scan?.runId === scan.runId && source.scan.runId === scan.runId;
  const byId = new Map(citations.map(c => [c.id, c]));
  const spans = new Map(reads?.spans?.map(s => [s.id, s]));
  return ({ id, path, line }) => {
    const citation = byId.get(id);
    const span = spans.get(citation?.spanId);
    if (!pinned || !span || span.path !== path || span.start !== line) return;
    return { name, commit, end: span.end, extent: citation.extent };
  };
}

function projectLocation(scan, source) {
  // The API verifies the span receipts. Only link evidence supplied by its own pinned repository.
  const sameRun = source.schemaVersion === 2 && source.scan?.runId === scan.runId &&
    ['version', 'projectId', 'project', 'projectRevision', 'planDigest'].every(key =>
      source.request?.[key] != null && source.request[key] === scan.request[key]);
  const supplied = new Map();
  for (const repo of source.coverage ?? []) {
    const excluded = new Set(repo.excluded.map(item => item.path));
    for (const id of repo.supplied) supplied.set(id, supplied.has(id) ? null : { repo, excluded });
  }
  return ({ id, path, line, origin, excerpt }) => {
    const coverage = supplied.get(id);
    if (!sameRun || !coverage || coverage.excluded.has(path)) return;
    const { repo } = coverage;
    const pin = origin?.pin;
    if (!repo.pin?.repository || !pin?.repository || !['scan', 'context'].includes(origin.mode) ||
        origin.mode !== repo.mode || !Number.isSafeInteger(repo.repositoryId) || repo.repositoryId < 1 ||
        pin.repositoryId !== repo.repositoryId || repo.pin.repositoryId !== repo.repositoryId ||
        pin.repository.name !== repo.repository || repo.pin.repository.name !== repo.repository ||
        pin.repository.commit !== repo.pin.repository.commit || !pin.tree || pin.tree !== repo.pin.tree ||
        !origin.spanId || !origin.digest || typeof excerpt !== 'string' || origin.end - line + 1 !== excerpt.split('\n').length) return;
    return { ...pin.repository, mode: origin.mode, end: origin.end, extent: 'lines' };
  };
}

export function evidenceReferences(scan, source) {
  const project = scan.request.version === 2;
  const locate = project ? projectLocation(scan, source) : singleLocation(scan, source);
  const references = new Map();
  for (const item of source.evidence) {
    const { id, path, line } = item;
    const reference = { location: `${path}:${line}` };
    references.set(id, reference);
    const location = locate(item);
    if (!location) continue;
    const { name, commit, mode, end, extent } = location;
    const parts = path.split('/');
    if (!/^[a-z\d][a-z\d-]*\/\.*[a-z\d_-][a-z\d_.-]*$/i.test(name) || !/^[a-f\d]{40}$/.test(commit) ||
        !Number.isSafeInteger(line) || line < 1 || !Number.isSafeInteger(end) || end < line ||
        parts.some(p => !p || p === '.' || p === '..')) continue;

    if (project) {
      const role = mode === 'context' ? 'Context' : 'Scan';
      reference.location = `${name}@${commit.slice(0, 8)} · ${role} · ${reference.location}`;
    }
    const url = `https://github.com/${name}/blob/${commit}/${parts.map(encodeURIComponent).join('/')}`;
    if (extent === 'file' && line === 1) {
      reference.location = path;
      reference.href = url;
    } else if (extent === 'lines') {
      // GitHub's rendered previews (e.g. Markdown) don't have line anchors.
      if (end !== line) reference.location += `–${end}`;
      reference.href = `${url}?plain=1#L${line}` + (end === line ? '' : `-L${end}`);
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
  const selected = new Set(ids);
  for (const [id, reference] of references) {
    if (!selected.has(id)) continue;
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

export function cweLabel(cwe) {
  if (!cwe) return null;
  const labels = {
    'not-applicable': 'No applicable CWE',
    'insufficient-evidence': 'Insufficient evidence for CWE mapping',
    'no-candidates': 'No CWE candidates found',
    unavailable: 'CWE unavailable',
    cleared: 'CWE cleared manually',
  };
  return el('span', 'cwe-label', cwe.status === 'matched'
    ? [el('strong', '', `CWE-${cwe.id}`), ` · ${cwe.name}`, cwe.original ? ' · Manual' : null]
    : labels[cwe.status] ?? labels.unavailable);
}

export function cweMapping(cwe) {
  if (!cwe) return null;
  const heading = cweLabel(cwe);
  let reference = heading;
  if (cwe.status === 'matched' && Number.isSafeInteger(cwe.id) && cwe.id > 0) {
    reference = el('a', 'cwe-link', heading, ' ↗');
    reference.href = `https://cwe.mitre.org/data/definitions/${cwe.id}.html`;
    reference.target = '_blank';
    reference.rel = 'noopener noreferrer';
    reference.title = 'CWE definition on MITRE (opens in a new tab)';
  }
  return el('div', 'cwe-mapping', reference, cwe.rationale && el('p', '', cwe.rationale),
    cwe.version && el('small', '', `CWE catalog ${cwe.version}`),
    cwe.original && el('div', 'cwe-original', el('strong', '', 'Original assessment'), cweMapping(cwe.original)));
}

export function engineName(id) {
  if (id === 'fixed-v4') return 'Fixed V4';
  if (id === 'conversation-v4') return 'Conversational V1';
  if (id === 'conversation-v4-v2') return 'Conversational V2';
  if (id === 'conversation-v4-v3') return 'Conversational V3';
  if (id === 'conversation-v4-v4') return 'Conversational V4';
  if (id === 'conversation-v4-v5') return 'Conversational V5';
  return id;
}

export const label = value => value === 'cwe' ? 'CWE mapping' : value[0].toUpperCase() + value.slice(1).replaceAll('-', ' ');
export const providerNames = { homelab: 'Homelab', openai: 'OpenAI', deepseek: 'DeepSeek', kimi: 'Kimi', xai: 'XAI' };
export const runModel = ({ provider, model }) => `${provider === 'xai' ? providerNames.xai : provider} · ${model}`;

export function stageProgress({ progress, waitingForProvider }) {
  const { stages, current } = progress ?? { stages: [] };
  const index = current === null ? stages.length : stages.indexOf(current);
  const phase = !progress ? null : current === null ? 'Publishing' : `Stage ${index + 1} of ${stages.length}`;
  const rail = stages.length ? el('ol', 'stage-rail', stages.map((stage, i) => {
    const step = el('li', i < index ? 'done' : '', el('span', '', i < index ? '✓ ' : '', label(stage)));
    if (i === index) step.setAttribute('aria-current', 'step');
    return step;
  })) : null;
  const wait = waitingForProvider ? `Waiting for ${providerNames[waitingForProvider] ?? waitingForProvider} capacity` : null;
  return { rail, phase, wait };
}

export function duration(startedAt, finishedAt) {
  if (!startedAt) return '—';
  const end = finishedAt ? Date.parse(finishedAt) : Date.now();
  const seconds = Math.max(0, Math.floor((end - Date.parse(startedAt)) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const pad = n => String(n).padStart(2, '0');
  return `${Math.floor(minutes / 60)}h ${pad(minutes % 60)}m ${pad(seconds % 60)}s`;
}

export function scanTime(iso) {
  const date = new Date(iso).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' });
  const time = el('time', '', date);
  time.dateTime = iso;
  return time;
}

export function scanStatus(scan, report) {
  if (scan.cancelRequestedAt) {
    if (scan.state === 'running') return 'cancelling';
    if (scan.state === 'skipped') return 'cancelled-before-start';
    if (scan.state === 'failed') return 'cancelled';
  }
  if (scan.state !== 'partial') return scan.state;
  // History has only links. The final validation link commits with the manifest.
  const published = report === undefined ? scan.published ?? scan.documents.some(d => d.key === '13-validation') : report !== null;
  return published ? 'complete' : 'failed';
}

export const repositoryProblems = {
  'access-or-identity': 'Could not verify public access or repository identity.',
  unavailable: 'Could not load this repository.',
  'no-source': 'No usable source in the selected files.',
};

export function coverageGaps({ missing, unassessed, omissions = [] }, source) {
  // Inventory gaps contain literal repository paths, even when they resemble Markdown.
  const literal = source.provenance || source.coverage;
  const items = missing.map(gap => {
    const [repo, reason] = gap.split(': ');
    if (source.coverage && Object.hasOwn(repositoryProblems, reason) && gap === `${repo}: ${reason}`) {
      return el('li', '', `${repo}: ${repositoryProblems[reason]}`);
    }
    return el('li', '', literal ? gap : prose(gap, 4));
  });
  for (const { evidenceIds, limitation } of omissions) {
    const count = evidenceIds.length;
    items.push(el('li', '', `Assessment skipped ${count} excerpt${count === 1 ? '' : 's'}. ${limitation}`));
  }
  if (unassessed.length) {
    const names = unassessed.map(key => key.slice(3).replaceAll('-', ' '));
    items.push(el('li', '', `No evidence for ${names.join(', ')}.`));
  }
  return items.length ? el('div', 'prose', el('ul', '', items)) : el('p', '', 'No gaps recorded.');
}
