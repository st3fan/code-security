import { coverageGaps, cweLabel, cweMapping, el, engineName, evidenceList, evidenceReferences, inline, prose, repositoryProblems, scanStatus, scanTime } from './content.js';
import { renderHome } from './home.js';
import { effortLabel, modelPicker, renderCatalog } from './models.js';
import { cweConfiguration, editableMapping, effectiveCwe } from './cwe.js';
import { renderProjects, repositoryList } from './projects.js';
import { renderQueue } from './queue.js';
import { findingPath, historyPath, observationQuery, observationTags, parsePath, projectPath, runPath } from './routes.js';

const main = document.querySelector('main');
const nav = document.querySelector('nav');
const menu = document.querySelector('#menu');
const settings = document.querySelector('#settings');
const queueLink = document.querySelector('#queue');
const projects = document.querySelector('#projects');
const fixture = document.querySelector('#fixture');
const debugMode = document.querySelector('#debug-mode');
const newRun = document.querySelector('#new-run');
const activeRun = document.querySelector('#active-run');
const dialog = document.querySelector('#confirm-run');
const picker = document.querySelector('#run-picker');
const advanced = document.querySelector('#run-advanced');
const engines = document.querySelector('#run-engines');
const engineLabel = document.querySelector('#run-engine');
const cancelRun = document.querySelector('#cancel-run');
const queueRun = document.querySelector('#queue-run');
const runStatus = document.querySelector('#run-status');
const historyLink = document.querySelector('#history');
const browserPath = () => location.pathname + location.search;
let page = parsePath(browserPath());

function link(href, ...children) {
  const a = el('a', '', ...children);
  a.href = href;
  return a;
}

const paths = {
  debug: 'M8 8V7a4 4 0 0 1 8 0v1M9 4 7 2m8 2 2-2M6 11a3 3 0 0 1 3-3h6a3 3 0 0 1 3 3v4a6 6 0 0 1-12 0zM12 13v8M6 10 3 7m3 7H2m5 4-4 3m15-11 3-3m-3 7h4m-5 4 4 3',
  menu: 'M3 5h18M3 12h18M3 19h18',
  settings: 'M10 2h4l.7 2.3 2 .9 2.2-1.1 2.8 3-1.2 2.2.7 1.7 1.8.6v2.8l-2.3.8-.9 1.8 1 2-2.8 2.8-2.2-1.1-1.6.6L13.6 23h-3.2l-.6-1.7-1.6-.6L6 21.8 3.2 19l1-2-.9-1.8-2.3-.8v-2.8l1.8-.6.7-1.7-1.2-2.2 2.8-3 2.2 1.1 2-.9zM15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  key: 'M21 7a5 5 0 0 1-6.8 4.7L11 15H8v3H5v3H2v-5l9.4-9.4A5 5 0 0 1 21 7ZM16 7h1',
  repo: 'M6 2h13v20H6a3 3 0 0 1-3-3V5a3 3 0 0 1 3-3ZM3 19q0-3 3-3h13M8 6v6',
  down: 'm7 10 5 5 5-5',
  flask: 'M9 3h6M10 3v7L4 20q0 1 1 1h14q1 0 1-1l-6-10V3M8 14h8',
  history: 'M3 5v5h5M3 10a9 9 0 1 1 1 7M12 7v5l3 2',
  queue: 'M3 5h18M3 12h8M3 19h6M22 16a5 5 0 1 1-10 0 5 5 0 1 1 10 0M17 13v3l2 1',
  models: 'm12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5M12 12v10',
  plus: 'M12 5v14M5 12h14',
  tag: 'M3 3h9l10 10-9 9L3 12zM9 8a1 1 0 1 1-2 0 1 1 0 0 1 2 0',
  summary: 'M4 3h6v7H4zM14 3h6v4h-6zM4 14h6v7H4zM14 11h6v10h-6z',
  observations: 'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
  groups: 'm2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  progress: 'M3 12h4l3-9 4 18 3-9h4',
  register: 'M5 3h14v18H5zM9 8h6M9 12h6M9 16h3',
  reconciliation: 'M3 7h17l-4-4M21 17H4l4 4',
  validation: 'm12 2 8 3v7q0 6-8 10-8-4-8-10V5zM8.5 12l2.5 2.5 5-5',
  tick: 'm5 12 5 5 9-10',
  dash: 'M6 12h12',
  clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2',
  commit: 'M2 12h5m10 0h5M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0',
  scope: 'M3 8V3h5m8 0h5v5m0 8v5h-5m-8 0H3v-5M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
  engine: 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  download: 'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  gap: 'M12 3 2 21h20zM12 10v4m0 3v.2',
};

function svg(tag, attributes) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return node;
}

function icon(name) {
  const image = svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': true, class: `icon ${name}` });
  image.append(svg('path', { d: paths[name] }));
  return image;
}

document.querySelector('.project').prepend(icon('repo'));
document.querySelector('.project').append(icon('down'));
historyLink.prepend(icon('history'));
newRun.prepend(icon('plus'));
advanced.querySelector('summary').prepend(icon('down'));
activeRun.prepend(icon('progress'));
fixture.prepend(icon('flask'));
debugMode.prepend(icon('debug'));
menu.append(icon('menu'));
queueLink.prepend(icon('queue'));
settings.append(icon('settings'));

function toggleMenu(open) {
  menu.setAttribute('aria-expanded', String(open));
  nav.classList.toggle('open', open);
  main.inert = open;
}

menu.onclick = () => toggleMenu(!nav.classList.contains('open'));
nav.onclick = event => {
  if (event.target.closest('a')) toggleMenu(false);
};
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && nav.classList.contains('open')) {
    toggleMenu(false);
    menu.focus();
  }
});
matchMedia('(max-width: 760px)').onchange = () => toggleMenu(false);

const label = value => value === 'cwe' ? 'CWE mapping' : value[0].toUpperCase() + value.slice(1).replaceAll('-', ' ');
const title = text => el('h2', '', text);
const text = value => el('p', '', value);
const card = (...content) => el('section', 'card', ...content);
const more = (route, caption) => reviewLink(route, caption, icon('arrow'));
const narratives = (values, heading) => values.map(value => prose(value, heading));
const chip = value => el('span', `chip ${value}`, label(value));
const chapters = ['01-project-overview', '02-source-inventory', '03-security-architecture',
  '04-security-controls', '05-dependencies', '06-deployment', '07-test-coverage'];
const chapterName = key => label(key.slice(3));
const chapterLink = key => reviewLink(key, chapterName(key));
const observationLink = id => reviewLink(`observations/${id}`, id);

function reviewLink(section, ...children) {
  const path = runPath(page.slug, page.run);
  if (chapters.includes(section)) section = `chapters/${section}`;
  return link(section === 'summary' ? path : `${path}/${section}`, ...children);
}

function breadcrumbs(currentPage, ...parents) {
  const links = [link('/', 'Projects')];
  if (page.run || page.history || page.finding) links.push(link(projectPath(page.slug), projects.selectedOptions[0].text));
  const here = el('span', '', currentPage);
  here.setAttribute('aria-current', 'page');
  const items = [...links, ...parents, here].map(item => el('li', '', item));
  const trail = el('div', 'breadcrumbs', el('ol', '', items));
  trail.setAttribute('role', 'navigation');
  trail.setAttribute('aria-label', 'Breadcrumb');
  main.prepend(trail);
}

function historyNav() {
  if (!selected) return;
  const history = link(historyPath(selected), icon('history'), 'Run history');
  if (page.history) history.setAttribute('aria-current', 'page');
  nav.append(title('Project'), link(projectPath(selected), icon('observations'), 'Observations'), history);
  if (current) nav.append(link(runPath(selected, current.scan.runId), icon('summary'), 'Selected review'));
}

async function renderSettings() {
  const tabs = el('div', 'settings-tabs');
  tabs.setAttribute('role', 'navigation');
  tabs.setAttribute('aria-label', 'Global settings');
  const tab = page.configuration;
  for (const [key, image, caption] of [
    ['projects', 'repo', 'Projects'], ['providers', 'groups', 'Providers'],
    ['models', 'models', 'Models'], ['cwe', 'validation', 'CWE MCP'], ['oidc', 'key', 'OIDC'],
  ]) {
    const item = link(`/configuration/${key}`, icon(image), caption);
    if (tab === key) item.setAttribute('aria-current', 'page');
    tabs.append(item);
  }
  const action = el('div', '');
  const catalog = el('div', 'stack catalog');
  main.replaceChildren(el('div', 'spread settings-heading', el('h1', '', 'Global settings'), action), tabs, catalog);
  function setAction(add) {
    action.replaceChildren();
    if (add === null) action.append(el('span', 'read-only', icon('lock'), 'Read-only'));
    if (add) {
      add.prepend(icon('plus'));
      add.classList.add('primary');
      action.append(add);
    }
  }
  if (tab === 'projects') renderProjects(catalog, icon, setAction);
  if (tab === 'providers' || tab === 'models') renderCatalog(catalog, icon, setAction, tab);
  if (tab === 'cwe') {
    setAction(null);
    catalog.append(text('Loading CWE MCP settings…'));
    const { endpoint, problem } = await cweConfiguration();
    catalog.replaceChildren(card(title('CWE mapping'), fields({
      Status: problem ? 'Configuration problem' : endpoint ? 'Configured' : 'Not configured',
      Endpoint: endpoint && el('code', '', endpoint),
    }), problem ? el('p', 'notice', problem) : null,
    text(endpoint ? 'New manual reviews automatically send observations and cited public evidence here, even with a local review model. This page does not check service availability.' :
      'Reviews will skip CWE mapping. The worker manages this connection.')));
  }
  if (tab === 'oidc') {
    setAction(null);
    catalog.append(el('div', 'notice', icon('gap'), el('div', '',
      el('strong', '', 'OpenID Connect is off in development mode'),
      el('div', '', 'Anyone who can reach this instance gets all roles (view, triage and admin) and permission to start reviews without signing in. Server settings still limit which actions are available.'))));
  }
}

function fields(values) {
  const list = el('dl', '');
  for (const [key, value] of Object.entries(values)) {
    if (value != null && value.length !== 0) list.append(el('dt', '', key), el('dd', '', value));
  }
  return list;
}

function metadata(scan, engine, projectScope) {
  const { repository, config, version, project, projectRevision } = scan.request;
  let revision;
  let scope = `${label(config.scope)} scan`;
  if (version === 2) {
    revision = el('span', '', icon('repo'), `${projectScope?.name ?? project} · rev. ${projectRevision}`);
    if (projectScope) {
      const count = projectScope.repositories.filter(repo => repo.source.mode === 'scan').length;
      const context = projectScope.repositories.length - count;
      scope += ` · ${count} primary` + (context ? ` · ${context} context` : '');
    }
  } else {
    const commit = el('code', '', repository.commit.slice(0, 8));
    commit.title = repository.commit;
    revision = el('span', '', icon('commit'), commit);
  }
  return el('div', 'meta', el('span', '', icon('clock'), scanTime(scan.requestedAt)),
    scan.cancelRequestedAt && scan.finishedAt ? el('span', '', 'Finished ', scanTime(scan.finishedAt)) : null,
    revision, el('span', '', icon('scope'), scope),
    engine ? el('span', '', icon('engine'), engineName(engine)) : null,
    el('span', '', icon('models'), `${config.provider} · ${config.model}`),
    config.reasoningEffort || ['openai', 'kimi'].includes(config.provider)
      ? el('span', 'effort', `Reasoning effort: ${effortLabel(config.reasoningEffort)}`) : null);
}

function coverage(unassessed) {
  const count = chapters.length - unassessed.length;
  const ring = svg('svg', { viewBox: '0 0 100 100', 'aria-hidden': true });
  chapters.forEach((key, i) => ring.append(svg('circle', {
    cx: 50, cy: 50, r: 44, pathLength: 70, 'stroke-dasharray': '9.4 60.6',
    transform: `rotate(${i * 360 / 7 - 89} 50 50)`,
    stroke: i < count ? 'var(--purple)' : 'var(--track)',
  })));
  return card(title('Assessment coverage'),
    el('div', 'coverage', el('div', 'donut', ring, el('strong', '', count, el('small', '', ' / 7'))),
      el('div', 'legend', el('span', '', `${count} assessed`), el('span', '', `${unassessed.length} unassessed`))),
    more('progress', 'View coverage'));
}

const tokens = count => count == null ? '—' : count.toLocaleString('en-US');
const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 4 });

function duration(startedAt, finishedAt) {
  if (!startedAt) return '—';
  const end = finishedAt ? Date.parse(finishedAt) : Date.now();
  const seconds = Math.max(0, Math.floor((end - Date.parse(startedAt)) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  const pad = n => String(n).padStart(2, '0');
  return `${Math.floor(minutes / 60)}h ${pad(minutes % 60)}m ${pad(seconds % 60)}s`;
}

function price(cost) {
  const amount = cost.estimatedNanodollars;
  if (amount == null) return '—';
  return amount > 0 && amount < 100000 ? '<$0.0001' : usd.format(amount / 1e9);
}

function costLabel(scan, cost) {
  if (scan.request.config.provider === 'fixture' || cost?.simulated) return 'Simulated';
  if (cost?.estimatedNanodollars == null) return active(scan) ? 'Pending' : 'Unavailable';
  const subtotal = cost.pricedAttempts < cost.attempts;
  if (subtotal) return active(scan) ? 'Known subtotal so far' : 'Known subtotal';
  return active(scan) ? 'Cost so far' : 'Estimated cost';
}

const metric = (key, value) => el('div', '', el('span', '', key), el('strong', '', value));

function readerContextCard(execution) {
  if (!execution?.readerContext) return null;
  const { window, latestInput, estimatedRoom, excerpts, closing } = execution.readerContext;
  return card(el('div', 'row spread', title('Reader context'), el('span', 'cost-note', 'Tokens per request · Excerpts across the run')),
    el('div', 'stats reader-stats',
      metric('Latest reported input (tokens)', latestInput == null ? 'Not reported' : tokens(latestInput)),
      metric('Window (tokens)', window == null ? 'Unknown' : tokens(window)),
      metric('Estimated room (tokens)', estimatedRoom == null ? 'Unknown' : tokens(estimatedRoom)),
      metric('Verified excerpts', tokens(excerpts))),
    closing ? text(`Closing reason: ${closing}`) : null,
    execution.problem && !execution.inputRef ? text(`Stop reason: ${execution.problem}`) : null);
}

function assessmentCard(execution, omissions = [], evidence) {
  if (!execution?.inputRef) return null;
  const { delivered, skipped, pending, cited, notes } = execution.assessmentProgress ?? {
    delivered: 0, skipped: 0, pending: execution.readerContext.excerpts, cited: 0, notes: 0,
  };
  return card(el('div', 'row spread', title('Assessment evidence'),
    el('span', 'cost-note', `${tokens(delivered + skipped + pending)} verified excerpts · ${tokens(notes)} saved note${notes === 1 ? '' : 's'}`)),
    el('div', 'stats assessment-stats', metric('Delivered', tokens(delivered)), metric('Skipped', tokens(skipped)),
      metric('Pending', tokens(pending)), metric(evidence ? 'Cited in chapters' : 'Cited in draft', tokens(cited))),
    text('Only excerpts delivered to the assessor can be cited. Skipped and pending excerpts stay saved with this run.'),
    omissions.map(({ reason, limitation, evidenceIds }) => el('article', 'scope-repo',
      el('h3', '', 'Skipped during assessment'), fields({ Reason: reason, 'Still unknown': limitation }), evidence(evidenceIds))));
}

function costCard(scan, usage, execution) {
  const { provider, model } = scan.request.config;
  const plan = execution?.job.plan;
  const cwe = plan?.cweModel?.selection;
  const review = `${provider} · ${model}`;
  const mapping = plan?.cweMcpEndpoint ? 'CWE MCP' : cwe && `${cwe[0]} · ${cwe[1]}`;
  const totals = usage?.totals;
  const cost = totals?.cost;
  const status = costLabel(scan, cost);
  const heading = el('div', 'row spread', title('Cost'), el('span', 'cost-note',
    plan?.cweMcpEndpoint ? `Review: ${review} / CWE MCP` : cwe ? `Review: ${review} / CWE: ${mapping}` : review));
  if (!cost?.attempts) return card(heading, text(status === 'Simulated' ? 'Simulated scan.' :
    active(scan) && !scan.cancelRequestedAt ? 'Waiting for the first model request.' : 'No model usage recorded.'));

  const { attempts, pricedAttempts, simulated } = cost;
  const { reportedAttempts, cachedTokens, cacheWriteTokens, reasoningTokens } = totals;
  const notes = [];
  const timings = execution?.stageTimings;
  if (Object.keys(usage.stages).some(stage => !timings?.[stage])) {
    notes.push('A dash in Duration means the stage timing was not recorded.');
  }
  if (plan?.cweMcpEndpoint && usage.stages.cwe) notes.push('CWE MCP token usage and costs are unknown and excluded from the totals.');
  if (reportedAttempts < attempts) {
    notes.push(reportedAttempts ? `Token subtotals cover ${reportedAttempts} of ${attempts} attempts.` :
      'No attempt has reported token usage.');
  }
  if (!simulated && pricedAttempts < reportedAttempts) {
    notes.push(pricedAttempts ? `Pricing details are available for ${pricedAttempts} of ${attempts} attempts.` :
      'The saved usage lacks the cache or pricing details needed to estimate cost.');
  }
  const inputs = [];
  if (cachedTokens != null) inputs.push(`${tokens(cachedTokens)} tokens read from cache`);
  if (cacheWriteTokens != null) inputs.push(`${tokens(cacheWriteTokens)} written to cache`);
  if (inputs.length) notes.push(`Input includes ${inputs.join(' and ')}.`);
  if (reasoningTokens != null) notes.push(`Output includes ${tokens(reasoningTokens)} reasoning tokens.`);

  const rows = Object.entries(usage.stages).map(([stage, group]) => {
    const count = group.cost.attempts;
    const partial = group.reportedAttempts < count;
    const subtotal = group.cost.pricedAttempts > 0 && group.cost.pricedAttempts < count;
    const timing = timings?.[stage];
    const last = execution?.attempts.at(-1)?.stage === stage;
    const elapsed = timing && !timing.finishedAt && last && scan.state === 'running';
    const end = timing?.finishedAt ?? (last ? scan.finishedAt : null);
    return el('tr', '', el('th', '', label(stage), mapping ? el('small', '', stage === 'cwe' ? mapping : review) : null,
      count > 1 ? el('small', '', `${count} attempts`) : null),
      el('td', 'duration', end || elapsed ? duration(timing?.startedAt, end) : '—', elapsed ? el('small', '', 'Elapsed') : null),
      el('td', '', tokens(group.inputTokens), partial && group.reportedAttempts ? el('small', '', 'Subtotal') : null),
      el('td', '', tokens(group.outputTokens), partial && group.reportedAttempts ? el('small', '', 'Subtotal') : null),
      el('td', '', price(group.cost), subtotal ? el('small', '', 'Subtotal') : null));
  });
  const caption = pricedAttempts && (active(scan) || pricedAttempts < attempts)
    ? `${status} (USD)` : 'Estimated API cost (USD)';
  return card(heading, el('div', 'stats cost-stats',
    metric(caption, cost.estimatedNanodollars == null ? status : price(cost)),
    metric('Input tokens', tokens(totals.inputTokens)), metric('Output tokens', tokens(totals.outputTokens)),
    metric('Total tokens', tokens(totals.totalTokens))),
    el('div', 'spread', el('h3', '', 'By stage'), el('span', 'cost-note',
      `${attempts} ${attempts === 1 ? 'attempt' : 'attempts'}`)),
    el('div', 'table-scroll', el('table', 'cost-table',
      el('thead', '', el('tr', '', ['Stage', 'Duration', 'Input', 'Output', 'Est. cost'].map(key => el('th', '', key)))),
      el('tbody', '', rows))),
    notes.length ? el('p', 'cost-note', notes.join(' ')) : null);
}

function fileList(caption, items) {
  return items.length ? el('details', '', el('summary', '', `${caption} (${items.length})`),
    el('ul', '', items.map(item => el('li', '', item)))) : null;
}

function readingCard(scan, projectScope, reading, evidence, cited) {
  if (!reading) return null;
  const { files, excluded, gaps, excerpts, assessmentIds } = reading;
  const names = new Map(projectScope?.repositories.map(({ source }) => [source.repositoryId, source.repository]));
  const stopped = !active(scan);
  const remaining = [];
  let full = 0, delivered = 0, total = 0;
  for (const { repositoryId, path, lines, through } of files) {
    total += lines;
    delivered += through;
    if (through === lines) full++;
    else if (stopped) {
      const repo = names.get(repositoryId) ?? scan.request.repository?.name ?? `Repository ${repositoryId}`;
      const start = through + 1;
      remaining.push(`${repo} · ${path}:${start}${start === lines ? '' : `–${lines}`}`);
    }
  }
  const count = (n, unit) => `${n.toLocaleString('en-US')} ${unit}${n === 1 ? '' : 's'}`;
  function receipts(ids) {
    if (!ids.length) return '0 excerpts';
    return el('details', '', el('summary', '', count(ids.length, 'excerpt')),
      evidence?.(ids) ?? el('code', '', ids.join(', ')));
  }
  return card(title('Evidence delivery'), text('Delivery alone doesn’t show which lines the model understood or assessed.'),
    el('div', 'scope-repo', fields({
      'Primary text': files.length ? `${full.toLocaleString('en-US')} of ${count(files.length, 'eligible file')} delivered in full · ` +
        `${delivered.toLocaleString('en-US')} of ${count(total, 'line')}` : 'No eligible primary text recorded.',
      'Reader received': `${count(excerpts, 'excerpt')}, including any context`,
      'Assessment received': receipts(assessmentIds),
      'Cited in chapters': cited ? receipts([...cited]) : 'Not published',
      Excluded: excluded ? count(excluded, 'primary path') : null,
    }), remaining.length || gaps.length ? el('div', 'selection',
      fileList('Remaining primary line ranges', remaining), fileList('Primary gaps', gaps)) : null));
}

function scopeCard(projectScope, coverage = [], evidence, cited, assessmentIds) {
  const plans = projectScope?.repositories ?? coverage.map(repo => ({ source: repo, pin: repo.pin }));
  if (!plans.length) return null;
  const assessment = assessmentIds && new Set(assessmentIds);
  function selection({ supplied, excluded, gaps }, problem) {
    const count = supplied.filter(id => cited.has(id)).length;
    const missing = gaps.filter(gap => gap !== problem);
    const delivery = assessment ? `${supplied.length} to reader · ${supplied.filter(id => assessment.has(id)).length} to assessment`
      : `${supplied.length} supplied`;
    return el('div', 'selection',
      supplied.length ? el('details', '', el('summary', '', `Evidence: ${delivery} · ${count} cited in chapters`),
        evidence(supplied)) : text('No evidence supplied.'),
      fileList('Coverage gaps', missing),
      fileList('Excluded files', excluded.map(item => `${item.path}: ${item.disposition}`)));
  }
  return card(title('Project scope'), text('Scan marks the primary repositories. Context provides background only.'),
    plans.map(({ source, branch, pin, problem }) => {
      const repo = coverage.find(item => item.repositoryId === source.repositoryId);
      const patterns = key => source[key]?.map(pattern => el('code', '', pattern));
      return el('article', 'scope-repo', el('div', 'row', chip(source.mode), el('h3', '', source.repository)),
        el('div', 'row', projectScope ? source.branch ?? (branch ? `${branch} (default)` : 'Default branch') : null,
          pin ? el('code', '', pin.repository.commit) : el('span', '', 'No commit pinned')),
        projectScope ? fields({ Include: source.include.length ? patterns('include') : 'All eligible files',
          Exclude: patterns('exclude') }) : null,
        problem ? el('p', 'scope-problem', icon('gap'), repositoryProblems[problem]) : null,
        repo ? selection(repo, problem) : null);
    }));
}

function threatCard(scan, context, assumptions, observationId) {
  if (!context) return null;
  const links = (assumptions?.links ?? []).filter(link => !observationId || link.observationId === observationId);
  if (observationId && !links.length) return null;
  const message = {
    absent: 'No threat model was configured.',
    withheld: 'Kept local. This review did not use the threat model.',
    authorized: active(scan) ? 'Sharing approved for this run. No request yet.' : 'Sharing was approved, but the review did not send the threat model.',
    uncertain: active(scan) ? 'Waiting for the private assessment.' : 'The provider may have received the threat model. No assessment was saved.',
    included: links.length ? 'The review used these assumptions to assess impact and priority. Only repository evidence supports factual claims.' :
      'The review included the threat model. No assumptions were linked to observations.',
  };
  const effects = { 'higher-impact': 'Potentially higher impact', 'lower-impact': 'Potentially lower impact', uncertain: 'Impact uncertain' };
  return card(title(`Threat model · Project revision ${context.revision}`), text(message[context.status]),
    links.map(item => el('div', 'row', observationId ? null : scan.finishedAt && scan.state === 'complete' ? observationLink(item.observationId) : item.observationId,
      `Section ${item.section} · ${effects[item.effect]}`)));
}

function tagLabels(tags) {
  return Object.entries(observationTags).filter(([key]) => tags?.includes(key))
    .map(([, name]) => el('span', 'observation-tag', icon('tag'), name));
}

function matchesFilters(severity, tags) {
  return (!page.severity || severity === page.severity) && page.tags.every(tag => tags?.includes(tag));
}

function observationFilters(base, levels) {
  const { severity, tags } = page;
  const choices = el('div', 'tag-choices');
  choices.setAttribute('role', 'group');
  choices.setAttribute('aria-label', 'Match all selected tags');
  for (const [key, name] of Object.entries(observationTags)) {
    const active = tags.includes(key);
    const button = el('button', 'button', icon(active ? 'tick' : 'plus'), name);
    button.id = `tag-${key}`;
    button.setAttribute('aria-pressed', String(active));
    button.onclick = () => {
      const next = page.tags.includes(key) ? page.tags.filter(tag => tag !== key) : [...page.tags, key];
      navigate(base + observationQuery(page.severity, next));
    };
    choices.append(button);
  }
  const select = el('select', '', new Option('All severities', ''), levels.map(level => new Option(label(level), level)));
  select.id = 'observation-severity';
  select.setAttribute('aria-label', 'Filter by severity');
  select.value = severity || '';
  select.onchange = () => navigate(base + observationQuery(select.value, page.tags));
  return el('div', 'observation-filters', choices, select,
    tags.length > 1 ? el('span', '', tags.length === 2 ? 'Matching both tags' : 'Matching all tags') : null,
    severity || tags.length ? link(base, 'Clear filters') : null);
}

function renderReport({ report, scan, usage, engine, projectScope, threatContext, execution, local, findingIds }) {
  const assumptions = execution?.assumptions;
  const docs = Object.fromEntries(report.map(doc => [doc.ref.key, doc.content]));
  const { '09-executive-summary': summary, '00-progress': progress, '08-recommendations': backlog,
    '10-groups': groups, '11-observation-index': index, 'observation-register': register,
    '12-reconciliation': reconciliation, '13-validation': validation } = docs;
  const [route, id] = page.section.split('/');
  const byId = new Map(index.items.map(item => [item.observation.id, {
    ...item, cwe: effectiveCwe(item.cwe, local?.corrections[item.observation.id]),
  }]));
  const ordered = backlog.recommendations.map(rec => ({ ...byId.get(rec.observationId), rec }));
  const levels = ['high', 'medium', 'low', 'informational'];
  if (scan.request.config.severityScale === 'five-level') levels.unshift('critical');
  const { severity, tags } = page;
  const filter = observationQuery(levels.includes(severity) ? severity : null, tags);
  const currentSection = route === 'recommendations' ? 'observations' : route;
  const assessed = key => !progress.unassessed.includes(key);
  let caption = 'Document not found';

  function section(heading, entries) {
    nav.append(el('h2', '', heading));
    for (const [key, name, suffix] of entries) {
      const prefix = chapters.includes(key) ? el('small', '', key.slice(0, 2)) : icon(key);
      const a = reviewLink(key, prefix, name, typeof suffix === 'number' ? el('b', '', suffix) : suffix);
      if (key === currentSection && !severity) {
        a.setAttribute('aria-current', 'page');
        caption = name;
      }
      nav.append(a);
    }
  }

  section('Review', [['summary', 'Executive summary'], ['observations', 'All observations', ordered.length]]);
  const filters = el('div', 'severities');
  if (!levels.includes('critical')) {
    filters.append(el('span', 'unrated', el('span', 'dot'), 'Critical', el('span', '', 'Not rated')));
  }
  for (const level of levels) {
    const count = ordered.filter(item => item.rating.severity === level).length;
    const a = reviewLink(`observations${observationQuery(level, tags)}`, el('span', `dot ${level}`), label(level), el('b', '', count));
    if (severity === level) a.setAttribute('aria-current', 'page');
    filters.append(a);
  }
  nav.append(filters);
  section('Assessment', chapters.map(key => {
    const state = el('span', 'indicator', icon(assessed(key) ? 'tick' : 'dash'));
    state.title = assessed(key) ? 'Assessed' : 'Unassessed';
    return [key, chapterName(key), state];
  }));
  section('Records', [['progress', 'Progress'], ['groups', 'Groups'], ['register', 'Observation register'],
    ['reconciliation', 'Reconciliation'], ['validation', 'Validation']]);
  if (route === 'debug' && development) return;

  const parents = route === 'summary' ? [] : [reviewLink('summary', 'Review')];
  let detail;
  if (levels.includes(severity)) caption = `${label(severity)} observations`;
  if (tags.length) caption = 'Filtered observations';
  if (currentSection === 'observations' && id) {
    parents.push(reviewLink(`observations${filter}`, caption));
    const alias = index.relationships.find(link => link.kind === 'duplicate-of' && link.source === id);
    detail = ordered.find(item => item.observation.id === (alias?.target ?? id));
    caption = detail?.observation.id ?? 'Observation not found';
  }
  breadcrumbs(caption, ...parents);

  const references = evidenceReferences(scan, register.source);
  const evidence = ids => evidenceList(references, ids);

  function action({ observation, rating, cwe }) {
    return el('article', 'action', el('div', 'row', observationLink(observation.id), chip(rating.severity), tagLabels(rating.tags)),
      el('h3', '', reviewLink(`observations/${observation.id}`, inline(observation.title), icon('arrow'))),
      cweLabel(cwe), prose(observation.recommendation, 4));
  }

  function overview() {
    const strengths = chapters.flatMap(key => docs[key].strengths);
    const intro = el('section', 'card overview',
      el('div', 'hero', title('Executive summary'), prose(summary.summary, 3, references)),
      el('div', 'notes', el('div', '', el('h3', '', icon('validation'), 'Strengths'),
        strengths.length ? strengths.map(s => prose(s, 4, references)) : text('No strengths recorded.')),
      el('div', '', el('h3', '', icon('gap'), 'Coverage gaps'), coverageGaps(progress, register.source))));
    const actions = card(el('div', 'spread', title('Recommendations'), more('observations', 'View all')),
      ordered.length ? ordered.slice(0, 3).map(action) : text('No recommendations recorded.'));
    const checks = card(title('Report checks'), validation.checks.map(check =>
      el('div', 'check', icon(check.result === 'pass' ? 'tick' : 'gap'), label(check.category),
        el('span', check.result, check.result === 'pass' ? 'Passed' : label(check.result)))),
      more('validation', 'View validation'));
    return el('div', 'layout', el('div', 'stack', intro, actions),
      el('aside', 'stack', coverage(progress.unassessed), checks));
  }

  function observations() {
    const all = more('observations', 'View all observations');
    if (severity && !levels.includes(severity)) return card(title('Observations'), text('This review does not support that severity.'), all);
    const heading = severity ? `${label(severity)} observations` : 'Observations';
    if (!ordered.length) return card(title(heading), text('No observations recorded. Check what the review covered.'),
      el('div', 'row', more('summary', 'Executive summary'), more('progress', 'View coverage')));
    const controls = tags.length || ordered.some(item => item.rating.tags?.length)
      ? observationFilters(`${runPath(page.slug, page.run)}/observations`, levels) : null;
    const items = ordered.filter(({ rating }) => matchesFilters(rating.severity, rating.tags));
    if (!items.length) return card(title(heading), controls,
      text(tags.length ? 'No observations match these filters.' : `No ${severity} observations in this review.`), controls ? null : all);
    const rows = items.map(({ observation: o, rating: r, rec, groupId, cwe }) =>
      el('details', '', el('summary', '', el('span', 'observation-title', inline(o.title), cweLabel(cwe),
        r.tags?.length ? el('span', 'row', tagLabels(r.tags)) : null), chip(r.severity), icon('down')),
        fields({ Observation: prose(o.current), 'CWE mapping': cweMapping(cwe), 'Recommended next step': prose(rec.nextStep),
          Group: groupId && reviewLink('groups', groupId) }),
        more(`observations/${o.id}${filter}`, `View ${o.id} and evidence`)));
    if (rows.length <= 3) rows[0].open = true;
    const list = el('section', 'card observations-list',
      el('div', 'spread', title(`${heading} (${items.length})`), el('span', 'order', 'In priority order')), controls,
      severity === 'critical' ? text('Critical is reserved for severe, direct exposure of a critical asset in the intended deployment.') : null,
      severity === 'informational' ? text('No direct security impact was established.') : null,
      rows, severity && !controls ? all : null);
    if (filter || !index.relationships.length) return list;
    return [list, card(title('Relationships'), summary.duplicates ? text(`Duplicates: ${summary.duplicates}`) : null,
      index.relationships.map(r =>
        el('div', '', `${r.source} ${label(r.kind)} ${r.target}: `, prose(r.rationale))))];
  }

  function observationDetail({ observation: o, rating: r, rec, groupId, related, dependsOn, cwe }) {
    const entries = register.entries.filter(entry => o.registerIds.includes(entry.id));
    const finding = findingIds?.[o.id];
    return [card(el('div', 'row', chip(r.severity), tagLabels(r.tags),
      scan.finishedAt ? reviewLink('summary', 'Seen ', scanTime(scan.finishedAt)) : null,
      finding ? link(findingPath(page.slug, finding), 'View project finding', icon('arrow')) : null),
      title(inline(o.title)), cweLabel(cwe), prose(r.rationale), fields({
        'CWE mapping': editableMapping(cwe, scan.runId, o.id, local, () => {
          if (current?.local !== local) return;
          renderReview(current);
          main.querySelector('.cwe-mapping > button')?.focus();
        }),
        Expected: prose(o.expected), Current: prose(o.current),
        Applicability: prose(o.applicability),
        'Deployment dependent': o.deploymentDependent == null ? 'Unknown' : o.deploymentDependent ? 'Yes' : 'No',
        Mitigations: narratives(o.mitigations), Limitations: narratives(o.limitations),
        Recommendation: prose(o.recommendation), 'Next step': prose(rec.nextStep), Benefit: prose(rec.benefit),
        Priority: prose(rec.priorityReason), Verification: prose(o.verification) })),
      threatCard(scan, threatContext, assumptions, o.id),
      card(title('Evidence'), evidence(entries.flatMap(e => e.evidenceIds)), fields({
        Chapters: [...new Set(entries.flatMap(e => e.chapters))].map(chapterLink),
        Register: o.registerIds.map(key => reviewLink('register', key)),
      })), card(title('Classification'), fields({ Type: label(r.type), Area: r.area,
        Confidence: label(r.confidence), 'Engineering value': label(r.engineeringValue), Effort: label(r.effort),
        Group: groupId && reviewLink('groups', groupId), Related: related.map(observationLink),
        'Depends on': dependsOn.map(observationLink) }))];
  }

  function documentView() {
    if (chapters.includes(route)) {
      const chapter = docs[route];
      return card(title(chapterName(route)), text(assessed(route) ? 'Assessed' : 'Unassessed'),
        fields({ Strengths: narratives(chapter.strengths), Limitations: narratives(chapter.limitations),
          Register: register.entries.filter(e => e.chapters.includes(route)).map(e => reviewLink('register', e.id)) }),
        evidence(chapter.evidenceIds));
    }
    switch (route) {
      case 'summary': return overview();
      case 'recommendations':
      case 'observations': {
        if (!id) return observations();
        return detail ? observationDetail(detail) : card(title('Observation not found'));
      }
      case 'groups': return card(title('Groups'), groups.groups.length ? groups.groups.map(group =>
        fields({ [group.id]: prose(group.goal), Members: group.members.map(observationLink) })) : text('No grouped observations.'),
        fields({ Ungrouped: groups.ungrouped.map(observationLink) }));
      case 'progress': {
        const { source } = register;
        const cited = new Set(chapters.flatMap(key => docs[key].evidenceIds));
        const skipped = new Set(progress.omissions?.flatMap(group => group.evidenceIds));
        const delivered = execution?.assessmentProgress
          ? source.evidence.map(item => item.id).filter(id => !skipped.has(id)) : execution?.reading?.assessmentIds;
        // The scope card already lists inventory gaps. Keep additional assessment gaps here.
        const inventory = new Set(source.coverage ? source.missing : []);
        return [assessmentCard(execution, progress.omissions, evidence),
          readingCard(scan, projectScope, execution?.reading, evidence, cited), readingRejections(execution),
          threatCard(scan, threatContext, assumptions), scopeCard(projectScope, source.coverage, evidence, cited, delivered),
          readerContextCard(execution), costCard(scan, usage, execution), card(
          title(`Coverage: ${chapters.length - progress.unassessed.length} of ${chapters.length} chapters assessed`),
          progress.missing.filter(gap => !inventory.has(gap)).map(text),
          fields({ 'Next step': progress.nextStep }), chapters.map(key => el('div', 'check', chapterLink(key),
            el('span', '', assessed(key) ? 'Assessed' : 'Unassessed')))),
          card(title('Review details'), fields({ Commit: progress.request.repository?.commit, Engine: engineName(engine),
            Provider: progress.request.config.provider, Model: progress.request.config.model,
            'CWE MCP': execution?.job.plan.cweMcpEndpoint,
            'Prompt revision': progress.promptRevision, 'Knowledge base': progress.knowledgeBase, Stage: progress.stage }))];
      }
      case 'register': return card(title('Observation register'), register.entries.length ? register.entries.map(e =>
        el('article', 'action', el('h3', '', `${e.id} · `, inline(e.concern)), prose(e.limitation, 4),
          fields({ Chapters: e.chapters.map(chapterLink) }), evidence(e.evidenceIds))) : text('No concerns recorded.'),
        more('reconciliation', 'View reconciliation'));
      case 'reconciliation': return card(title('Reconciliation'), reconciliation.rows.length ? reconciliation.rows.map(row =>
        fields({ [row.registerId]: label(row.disposition), Rationale: prose(row.rationale),
          Observations: row.observationIds.map(observationLink), 'Follow-up': prose(row.followUp) })) : text('No concerns to reconcile.'));
      case 'validation': return card(title('Report checks'), text('These checks verify the report records. They do not establish security or full coverage.'),
        validation.checks.map(c => fields({ [label(c.category)]: label(c.result), Method: c.method, Checked: c.checked })),
        more('progress', 'View coverage'));
      default: return card(title('Document not found'), more('summary', 'Executive summary'));
    }
  }
  main.append(el('div', 'stack', documentView()));
}

const active = scan => ['queued', 'running'].includes(scan.state);

let manual;
let pendingRun;
function runControls(pending) {
  pendingRun = pending?.runId;
  newRun.hidden = !manual || !!pending;
  activeRun.hidden = !manual || !pending;
  if (pending) activeRun.href = `${runPath(projects.value, pending.runId)}/progress`;
}

cancelRun.onclick = () => dialog.close();
dialog.oncancel = event => { if (cancelRun.disabled) event.preventDefault(); };
dialog.onclose = () => {
  if (dialog.open) return;
  picker.replaceChildren();
  if (!page.confirm) return;
  if (history.state?.project) history.back();
  else navigate(historyPath(page.slug), true);
};
function confirmRun() {
  toggleMenu(false);
  const confirmation = page;
  const slug = confirmation.slug;
  const { projectRevision, repositories, confirmedScope, threatModel } = manual;
  const threat = document.querySelector('#run-threat');
  const effort = document.querySelector('#run-effort');
  effort.hidden = true;
  threat.hidden = true;
  const consent = el('input', '');
  consent.type = 'checkbox';
  consent.autocomplete = 'off';
  const enabled = manual.enabled && !!repositories?.length;
  document.querySelector('#run-title').textContent = enabled ? 'New run' : 'Manual runs unavailable';
  const details = document.querySelector('#run-details');
  engineLabel.hidden = advanced.hidden = !enabled;
  advanced.open = false;
  if (enabled) {
    engines.disabled = picker.disabled = false;
    engines.querySelector('[checked]').checked = true;
    engines.onchange = () => {
      consent.checked = false;
      engineLabel.replaceChildren(icon('engine'), engineName(engines.querySelector(':checked').value));
    };
    engines.onchange();
    const [repo] = repositories;
    if (repositories.length === 1 && !repo.include.length && !repo.exclude.length) {
      details.replaceChildren(el('div', 'run-repo', icon('repo'), el('div', '', el('strong', '', repo.repository),
        el('p', 'model-status', `Latest commit on ${repo.branch || 'the default branch'}`))));
    } else {
      details.replaceChildren(el('strong', '', projects.selectedOptions[0].text), repositoryList(repositories));
    }
  } else {
    details.replaceChildren(text(manual.enabled ? 'Restart the API and worker with the project update before starting this run.' :
      manual.problem ?? `This project is unavailable. Reload and check its current settings before starting a review.`));
  }
  cancelRun.textContent = enabled ? 'Cancel' : 'Close';
  cancelRun.disabled = false;
  queueRun.disabled = true;
  queueRun.hidden = !enabled;
  queueRun.textContent = 'Queue run';
  runStatus.hidden = true;
  dialog.showModal();
  dialog.scrollTop = 0;
  if (!enabled) return;
  let selection;
  modelPicker(picker, advanced.querySelector('summary span'), (provider, model, level) => {
    effort.hidden = !level;
    effort.querySelector('strong').textContent = level;
    consent.checked = false;
    threat.hidden = !model || threatModel !== 'optional';
    runStatus.hidden = true;
    queueRun.disabled = !model;
    if (!model) return;
    selection = { providerId: provider.id, revision: provider.revision, model, endpoint: provider.endpoint };
    if (threatModel === 'optional') {
      threat.replaceChildren(el('label', '', consent, el('span', '', 'Share the private threat model for this run',
        el('small', '', `Send the full text from project revision ${projectRevision} to ${provider.name} (${provider.endpoint}) using `,
          el('code', '', model), '. Adds one request if there are observations to assess.'))));
    }
  });
  const key = crypto.randomUUID();
  queueRun.onclick = async () => {
    const { providerId, revision, model, endpoint } = selection;
    const engine = engines.querySelector(':checked').value;
    consent.disabled = engines.disabled = picker.disabled = cancelRun.disabled = queueRun.disabled = true;
    const threatDestination = threatModel === 'optional' && consent.checked ? endpoint : undefined;
    queueRun.textContent = 'Preparing…';
    runStatus.hidden = false;
    runStatus.textContent = 'Preparing the selected repositories from GitHub…';
    try {
      const response = await fetch(`/v1/projects/${slug}/runs`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': key, 'If-Match': `"${revision}"` },
        body: JSON.stringify({ scope: 'full', engine, providerId, model, projectRevision, confirmedScope, threatDestination }),
        signal: AbortSignal.timeout(15000 + 60000 * repositories.length),
      });
      const body = await response.json();
      if (page !== confirmation) return;
      if (response.ok) {
        navigate(`${runPath(slug, body.runId)}/progress`, true);
        return;
      }
      runStatus.textContent = typeof body.detail === 'string' ? body.detail : 'Could not queue the run.';
      if (response.status === 409 || response.status === 412) {
        queueRun.hidden = true;
      }
    } catch {
      if (page !== confirmation) return;
      runStatus.textContent = 'Could not confirm submission. Retry to check the same request without starting a duplicate.';
    }
    cancelRun.disabled = queueRun.disabled = false;
    cancelRun.textContent = 'Close';
    queueRun.textContent = 'Retry';
    (queueRun.hidden ? cancelRun : queueRun).focus();
  };
}

let development = false;

function workflowCard(workflow, role, now) {
  const { name, workflowId, runId, status, startedAt, closedAt } = workflow;
  const start = new Date(startedAt);
  const end = closedAt ? new Date(closedAt) : now;
  const seconds = Math.max(0, Math.floor((end - start) / 1000));
  const duration = seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  const state = chip(status);
  if (status === 'completed') state.classList.add('complete');
  if (['timed-out', 'terminated', 'canceled'].includes(status)) state.classList.add('medium');
  return card(el('div', 'spread', title(`${role} · ${name}`), state), fields({
    'Workflow ID': workflowId, 'Temporal run ID': runId, Started: start.toLocaleString(),
    [closedAt ? 'Duration' : 'Elapsed']: closedAt || status === 'running' ? duration : 'Unknown',
    Failure: workflow.failure,
  }));
}

function temporalDetails(runId) {
  const refresh = el('button', 'button', icon('history'), 'Refresh');
  const result = el('div', 'stack');
  result.setAttribute('aria-live', 'polite');
  const root = el('div', 'stack temporal', el('div', 'spread', title('Workflow executions'), refresh), result);
  root.dataset.run = runId;
  async function read() {
    refresh.disabled = true;
    result.replaceChildren(text('Loading workflow history…'));
    try {
      const { parent, children, problems, partial } = await get(`debug/${runId}/temporal`);
      const now = new Date();
      result.replaceChildren();
      if (!parent) {
        result.append(card(title('No execution found'), text('This scan may not have started in Temporal, or its history may have expired.')));
        return;
      }
      if (partial) result.append(text('History is incomplete. Some workflows or outcomes may be missing.'));
      const summary = workflowCard(parent, 'Parent', now);
      if (problems.length) summary.append(el('ul', '', problems.map(problem => el('li', '', problem))));
      result.append(summary);
      if (children.length) {
        const failures = children.filter(child => ['failed', 'timed-out', 'terminated', 'canceled'].includes(child.status));
        result.append(title(`Child workflows (${children.length})` + (failures.length ? ` · ${failures.length} unsuccessful` : '')),
          ...children.map(child => workflowCard(child, 'Child', now)));
      }
    } catch (error) {
      result.replaceChildren(card(title('Could not load workflow history'), text(error.message)));
    } finally {
      refresh.disabled = false;
    }
  }
  refresh.onclick = read;
  read();
  return root;
}

function rawDetails({ scan, engine, execution }, previous) {
  const route = page.section;
  const root = el('section', 'card raw');
  root.dataset.route = `${scan.runId}/${route}`;
  const saved = new Map();
  if (previous?.dataset.route === root.dataset.route) {
    for (const node of previous.querySelectorAll('details')) saved.set(node.dataset.key, node);
  }
  function section(key, name, note, ...children) {
    const suffix = el('small', typeof note === 'number' ? 'count' : '', note);
    const node = el('details', '', el('summary', '', icon('down'), name, suffix), ...children);
    node.dataset.key = key;
    node.open = saved.get(key)?.open ?? (route === `debug/${key}` || route.startsWith(`debug/${key}/`));
    return node;
  }
  function body(key, name, read) {
    const old = saved.get(key);
    if (old && key.includes('/') && !old.querySelector('button')) return old;
    const content = el('div', 'raw-body');
    const node = section(key, name, '', content);
    async function show() {
      if (!node.open || content.childNodes.length) return;
      content.append(text('Loading…'));
      try {
        const value = await read();
        content.replaceChildren(el('pre', '', JSON.stringify(value, null, 2)));
      } catch (error) {
        const retry = el('button', 'button', 'Retry');
        retry.onclick = () => { content.replaceChildren(); show(); };
        content.replaceChildren(el('div', 'row', text(error.message), retry));
      }
    }
    node.ontoggle = show;
    return node;
  }
  const path = `debug/${scan.runId}`;
  function part(slot, key, name) {
    const id = `calls/${slot}/${key}`;
    return body(id, name, async () => {
      const capture = await get(`${path}/${id}`);
      if (capture.reason) throw new Error(capture.reason);
      return JSON.parse(capture.body);
    });
  }
  const docs = scan.documents.map(({ key }) => {
    const id = `documents/${key}`;
    const doc = body(id, key, () => get(`${path}/${id}`));
    if (!doc.querySelector('a')) doc.append(more(`debug/${id}`, 'Link to document'));
    return doc;
  });
  const stages = new Map();
  const attempts = execution?.attempts ?? [];
  attempts.forEach(({ stage, rejection, readingIssue, usage, turnDigest }, slot) => {
    if (!stages.has(stage)) stages.set(stage, []);
    const group = stages.get(stage);
    const tokens = usage ? ` · ${(usage.prompt_tokens + usage.completion_tokens).toLocaleString()} tokens` : '';
    const paged = engine === 'conversation-v4-v5' && ['assess', 'observe', 'classify', 'consolidate', 'report'].includes(stage);
    const accepted = stage === 'assumptions' ? !!execution.assumptions :
      stage === 'read' ? !!usage && (execution.completed > 0 || attempts[slot + 1]?.stage === 'read') :
      paged ? !!turnDigest :
      stages.size - Number(stages.has('assumptions')) <= execution.completed && attempts[slot + 1]?.stage !== stage;
    let state = active(scan) && slot === attempts.length - 1 ? 'Pending' : 'Incomplete';
    if (rejection) state = `Rejected: ${rejection}`;
    else if (accepted) state = 'Accepted';
    const id = `calls/${stage}/${slot}`;
    const agentRead = stage === 'read' && ['conversation-v4-v3', 'conversation-v4-v4', 'conversation-v4-v5'].includes(engine);
    const stopped = agentRead && slot === attempts.length - 1 && !accepted && execution.problem;
    if (stopped) state = 'Stopped';
    group.push(section(id, `Attempt ${group.length + 1}`, state + tokens,
      readingIssue ? text(`${readingIssue}.`) : null,
      stopped ? text(execution.problem) : null,
      agentRead ? text(`${engineName(engine)} does not save reading prompts or responses because they can contain workspace notes and scripts.`) :
      paged ? text('Conversational V5 saves accepted edits without raw prompts or responses.') :
      stage === 'assumptions' ? text('Private request and response are never captured.') :
        [part(slot, 'prompt', 'Prompt'), part(slot, 'response', 'Raw response')], more(`debug/${id}`, 'Link to attempt')));
  });
  root.append(body('scan', 'Scan metadata', () => scan),
    section('documents', 'Review documents', docs.length, docs.length ? docs : text('No saved documents yet.')),
    execution ? body('execution', 'Execution details', () => execution) : section('execution', 'Execution details', '', text('No execution details recorded.')),
    section('calls', 'Model calls', attempts.length, attempts.length ? Array.from(stages, ([stage, calls]) =>
      section(`calls/${stage}`, label(stage), calls.length, calls)) : text('No model calls recorded.')));
  main.append(el('div', 'stack', el('div', 'row', el('code', '', scan.runId), more('summary', 'Back to review')), root));
}

function readingRejections(execution) {
  const rejected = new Map();
  let turn = 1;
  for (const [slot, attempt] of (execution?.attempts ?? []).entries()) {
    if (attempt.stage !== 'read') break;
    if (!attempt.rejection) {
      turn++;
      continue;
    }
    const reason = attempt.readingIssue ?? (attempt.rejection === 'repeated_id'
      ? 'The response contained a repeated JSON key' : 'The response did not match the reading schema');
    const key = `Turn ${turn}: ${reason}.`;
    if (!rejected.has(key)) rejected.set(key, []);
    const label = `Attempt ${slot + 1}`;
    rejected.get(key).push(development ? reviewLink(`debug/calls/read/${slot}`, icon('debug'), label) : label);
  }
  if (!rejected.size) return null;
  return card(title('Rejected reading responses'), Array.from(rejected, ([reason, calls]) =>
    el('div', 'rejection', text(reason), el('p', 'row', calls.map(call => el('span', '', call))))));
}

const providerNames = { homelab: 'Homelab', openai: 'OpenAI', deepseek: 'DeepSeek', kimi: 'Kimi' };

function runningProgress({ scan, progress, waitingForProvider }, records) {
  function offset(at) {
    const seconds = Math.max(0, Math.floor((at - Date.parse(scan.startedAt)) / 1000));
    return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
  }
  const { stages, current, updates } = progress ?? { stages: [], updates: [] };
  const index = current === null ? stages.length : stages.indexOf(current);
  const phase = !progress ? null : current === null ? 'Publishing' : `Stage ${index + 1} of ${stages.length}`;
  const elapsed = scan.startedAt ? `${offset(Date.now())} elapsed` : null;
  const rail = stages.map((stage, i) => {
    const step = el('li', i < index ? 'done' : '', el('span', '', i < index ? '✓ ' : '', label(stage)));
    if (i === index) step.setAttribute('aria-current', 'step');
    return step;
  });
  const history = updates.slice(0, waitingForProvider ? 2 : 3).map(({ at, message }) =>
    el('li', '', el('span', '', message), scan.startedAt ? el('time', '', offset(Date.parse(at))) : null));
  if (waitingForProvider) {
    const name = providerNames[waitingForProvider] ?? waitingForProvider;
    history.unshift(el('li', '', `Waiting for ${name} capacity`));
  } else if (!history.length) {
    history.push(el('li', '', progress ? 'Waiting for the first update.' : 'Waiting for the first review checkpoint.'));
  }
  return el('section', `card review-progress${waitingForProvider ? ' waiting' : ''}`,
    el('div', 'spread', title('Review Progress'), el('span', '', [phase, elapsed].filter(Boolean).join(' · '))),
    rail.length ? el('ol', 'stage-rail', rail) : null, el('ol', 'stage-updates', history),
    waitingForProvider ? text('This review will resume automatically when a request slot opens. Waiting does not use a model attempt.') : null,
    el('footer', 'spread', el('span', '', records), el('span', '', 'Checks every 5 seconds')));
}

function progressMessage({ scan, execution }, status) {
  if (status === 'cancelling') return [title('Waiting for the scan to stop'),
    text('Cancellation requested. You can start another scan for this project once the worker confirms it has stopped.')];
  if (status === 'cancelled-before-start') return [title('Cancelled before start'), text('The worker did not start this scan.')];
  if (status === 'cancelled') return [title('Scan cancelled'),
    text('No report was published. Saved work and any recorded usage are shown below.')];
  if (execution?.problem === 'Reading attempt has no checkpoint') {
    const last = execution.attempts.at(-1);
    if (last?.stage === 'read' && last.rejection && last.usage && !last.readingIssue) {
      return [title('Reading stopped after a rejected response'),
        text('This older run saved the rejection code but no field details. The reader stopped before requesting a correction.')];
    }
    return [title('Reading stopped without a checkpoint'),
      text('The worker could not verify the last reading result. It stopped to avoid sending the same request twice.')];
  }
  if (execution?.problem?.startsWith('Reading turn ') && execution.attempts.at(-1)?.rejection) {
    return [title('Reading stopped after validation failed'), text(execution.problem)];
  }
  if (execution?.problem === 'Provider returned HTTP 524') {
    const stages = {
      read: 'reading', assess: 'assessment', observe: 'observation', classify: 'classification',
      consolidate: 'consolidation', report: 'report generation', assumptions: 'private assessment', cwe: 'CWE mapping',
    };
    const last = execution.attempts.at(-1)?.stage;
    const stage = stages[last];
    const heading = title(`Gateway timeout${stage ? ` during ${stage}` : ''} (HTTP 524)`);
    if (last === 'cwe' && execution.job.plan.cweMcpEndpoint) {
      return [heading,
        text('The gateway timed out waiting for the CWE MCP service. It may still be processing the request.')];
    }
    const provider = last === 'cwe' && execution.job.plan.cweModel
      ? execution.job.plan.cweModel.selection[0] : scan.request.config.provider;
    const name = providerNames[provider] ?? provider;
    return [heading,
      text(`The gateway timed out waiting for ${name} to respond. The model may still be processing the request.`),
      text('Check the inference server’s load and the gateway timeout settings, or choose a faster model for a new run.')];
  }
  const message = {
    queued: 'Queued. Waiting for the review worker.', running: 'Review Progress',
    failed: 'The scan failed before publication.',
    skipped: 'The scan was skipped.', complete: 'This scan has no published report.',
  };
  return [title(message[status]), execution?.problem && text(execution.problem)];
}

function renderReview(review) {
  const { scan, engine, report, execution, usage, projectScope, threatContext } = review;
  const status = scanStatus(scan, report);
  const previous = main.querySelector('.raw');
  const debug = development && page.section.split('/')[0] === 'debug';
  const temporal = page.section === 'debug/temporal';
  const workflows = main.querySelector('.temporal');
  const debugTitle = temporal ? 'Temporal' : 'Raw scan details';
  const details = metadata(scan, engine, projectScope);
  if (report && scan.finishedAt) details.append(el('span', '', 'Scan completed ', scanTime(scan.finishedAt)));
  if (execution) {
    const { budget } = execution.job.plan;
    const count = execution.attempts.length;
    const attempts = !budget || budget === 'development'
      ? `${count} ${count === 1 ? 'attempt' : 'attempts'}`
      : `${count} of ${budget.requests} attempts`;
    details.append(el('span', '', icon('progress'), attempts));
  }
  const heading = el('div', 'heading', el('div', '', el('div', 'row', el('h1', '', debug ? debugTitle : 'Security review'),
    temporal ? el('span', `chip ${status}`, `Scan: ${label(status)}`) : chip(status)), details));
  main.replaceChildren(heading);
  nav.replaceChildren();
  fixture.hidden = scan.request.config.provider !== 'fixture' && !execution?.simulated;
  if (report) {
    const download = link(`/v1/runs/${scan.runId}`, icon('download'), 'Export JSON');
    download.download = `${scan.runId}.json`;
    download.className = 'button';
    heading.append(download);
    if (review.local === null) main.append(text('Local CWE changes could not be loaded. Showing the original report. Reload to retry.'));
    renderReport(review);
  } else if (!debug) {
    const records = `Run ${scan.runId} · ${scan.documents.length} saved report records`;
    const panel = status === 'running' && (!execution?.problem || review.waitingForProvider)
      ? runningProgress(review, records)
      : card(progressMessage(review, status),
        scan.state === 'queued' && manual ? text('If the run stays queued, check Temporal and the review worker.') : null,
        text(records), active(scan) ? text('Checking for updates every 5 seconds.') : link(historyPath(page.slug), 'Run history', icon('arrow')));
    main.append(el('div', 'stack', panel, assessmentCard(execution),
      readingCard(scan, projectScope, execution?.reading), readingRejections(execution),
      threatCard(scan, threatContext, execution?.assumptions), scopeCard(projectScope),
      readerContextCard(execution), costCard(scan, usage, execution)));
  }
  if (!report) {
    const progress = reviewLink('progress', icon('progress'), 'Progress');
    if (!debug) progress.setAttribute('aria-current', 'page');
    nav.append(title('Review'), progress);
    if (!debug) breadcrumbs('Progress');
  }
  if (development) {
    const item = reviewLink('debug', icon('debug'), 'Raw scan details');
    const history = reviewLink('debug/temporal', icon('clock'), 'Temporal');
    nav.append(title('DEBUG (RUN)'), item, history);
    if (debug) {
      (temporal ? history : item).setAttribute('aria-current', 'page');
      breadcrumbs(debugTitle, reviewLink('summary', report ? 'Review' : 'Progress'));
      if (temporal) {
        // Scan polling must not trigger additional Temporal reads.
        main.append(workflows?.dataset.run === scan.runId ? workflows : temporalDetails(scan.runId));
      } else rawDetails(review, previous);
    }
  }
}

function eventLink(event) {
  const path = runPath(page.slug, event.runId);
  const a = link(event.observationId ? `${path}/observations/${event.observationId}` : path, scanTime(event.at));
  a.title = [event.runId, event.observationId].filter(Boolean).join(' · ');
  return a;
}

function findingStatus(item, runId) {
  const { resolution, lastSeen, possibleMatches } = item;
  return el('div', 'row', chip(lastSeen.severity), tagLabels(item.tags),
    resolution ? el('span', 'chip complete', icon('tick'), `Resolved · ${label(resolution.reason)}`) :
      Object.hasOwn(item.inconclusive, runId) ? el('span', 'chip cancelling', 'Inconclusive recheck') :
      lastSeen.runId !== runId ? el('span', 'chip cancelling', 'Not rechecked') : null,
    possibleMatches.length ? el('span', 'chip cancelling', 'Possible match') : null);
}

function findingDates({ firstSeen, lastSeen, resolution }) {
  return el('div', 'finding-dates', el('span', '', 'First seen ', eventLink(firstSeen)),
    el('span', '', 'Last seen ', eventLink(lastSeen)),
    resolution ? el('span', '', 'Resolved ', eventLink(resolution)) : null);
}

function renderFindings(view, runs) {
  const { slug, severity, tags, finding } = page;
  const base = projectPath(slug);
  const filter = observationQuery(severity, tags);
  const latest = runs[0];
  const completed = runs.filter(s => scanStatus(s) === 'complete' && s.finishedAt)
    .sort((a, b) => Date.parse(b.finishedAt) - Date.parse(a.finishedAt))[0];
  const tracked = runs.find(s => s.runId === view?.runId);
  fixture.hidden = (tracked ?? completed)?.request.config.provider !== 'fixture';
  const name = projects.selectedOptions[0].text;
  const counts = view?.openCounts;
  const total = counts && Object.values(counts).reduce((sum, count) => sum + count, 0);
  const all = link(base, icon('observations'), 'Observations', counts ? el('b', '', `${total} open`) : null);
  nav.replaceChildren(title('Project'), all);
  if (!severity && !finding) all.setAttribute('aria-current', 'page');
  if (counts) {
    nav.append(el('div', 'severities', Object.entries(counts).map(([level, count]) => {
      const a = link(base + observationQuery(level, tags), el('span', `dot ${level}`), label(level), el('b', '', count));
      if (severity === level) a.setAttribute('aria-current', 'page');
      return a;
    })));
  }
  nav.append(link(historyPath(slug), icon('history'), 'Run history'));
  if (finding) {
    const [item] = view.items;
    main.replaceChildren(el('h1', '', inline(item.title ?? 'Observation unavailable')), findingDetail(view, item, runs));
    breadcrumbs('Finding', ...(filter ? [link(base + filter, tags.length ? 'Filtered observations' : label(severity))] : []));
    return;
  }
  const heading = el('div', 'heading', el('div', 'row', el('h1', '', 'Observations'), counts ? el('span', 'chip', `${total} open`) : null));
  const list = el('div', 'stack');
  const activity = card(title('Scan activity'));
  function scanDate(id, date) {
    return link(runPath(slug, id), date ? scanTime(date) : id, icon('arrow'));
  }
  if (latest) activity.append(fields({
    'Last attempt': el('div', 'row', scanDate(latest.runId, latest.requestedAt), chip(scanStatus(latest))),
    'Last completed': completed ? scanDate(completed.runId, completed.finishedAt) : 'No completed scan',
  }));
  if (view) {
    const start = runs.find(s => s.runId === view.startRunId);
    const coverage = view.unassessed == null ? 'Coverage unavailable' :
      `${chapters.length - view.unassessed} of ${chapters.length} chapters assessed` +
      (view.gaps ? ` · ${view.gaps} recorded gap${view.gaps === 1 ? '' : 's'}` : '');
    activity.append(fields({
      'Tracking started': scanDate(view.startRunId, start?.finishedAt),
      'Findings updated': view.runId !== completed?.runId ? scanDate(view.runId, tracked?.finishedAt) : null,
      'Coverage at last update': link(`${runPath(slug, view.runId)}/progress`, coverage, icon('arrow')),
    }));
    if (view.scopeChanged) activity.append(text('Project scope changed since this scan.'));
    const levels = Object.keys(counts);
    const controls = tags.length || view.items.some(i => i.tags?.length) ? observationFilters(base, levels) : null;
    const open = view.items.filter(i => !i.resolution && matchesFilters(i.lastSeen.severity, i.tags));
    const resolved = view.items.filter(i => i.resolution);
    const row = item => el('article', 'action', findingStatus(item, view.runId),
      el('h3', '', link(findingPath(slug, item.id) + filter,
        inline(item.title ?? `${item.lastSeen.observationId} · Title unavailable`), icon('arrow'))), findingDates(item));
    open.sort((a, b) => levels.indexOf(a.lastSeen.severity) - levels.indexOf(b.lastSeen.severity) ||
      Date.parse(b.lastSeen.at) - Date.parse(a.lastSeen.at));
    resolved.sort((a, b) => Date.parse(b.resolution.at) - Date.parse(a.resolution.at));
    const caption = severity && levels.includes(severity) ? `Open · ${label(severity)}` : 'Open';
    if (controls) list.append(controls);
    list.append(card(title(`${caption} (${open.length})`), open.length ? open.map(row) :
      text(filter ? 'No open findings match these filters.' : 'No open findings. Check what the scan covered.'),
      severity && !controls ? link(base, 'View all observations') : null));
    if (!filter && resolved.length) list.append(card(title(`Resolved (${resolved.length})`), resolved.map(row)));
  } else {
    list.append(card(title(latest ? 'Findings unavailable' : 'Awaiting first scan'),
      text('Tracking starts with a completed review that has usable pinned evidence.')));
  }
  activity.append(link(historyPath(slug), 'Run history', icon('arrow')));
  main.replaceChildren(heading, el('div', 'layout findings', list, el('aside', '', activity)));
  breadcrumbs(name);
}

function findingDetail(view, item, runs) {
  const { slug } = page;
  const assessment = el('div', '', 'Loading last observation…');
  const overview = card(findingStatus(item, view.runId), findingDates(item), assessment);
  if (!item.resolution) overview.firstChild.prepend(chip('open'));
  if (item.possibleMatches.length) overview.append(fields({ 'Possible matches': item.possibleMatches.map(id =>
    link(findingPath(slug, id), id.slice(0, 10))) }));
  // Only fetch source for the last sighting and verified resolutions. Older
  // sightings link straight to the original observation and its evidence.
  async function showEvidence(target, event) {
    try {
      const { scan, report } = await get(`runs/${encodeURIComponent(event.runId)}?project=${slug}`);
      const source = report.find(d => d.ref.key === 'observation-register').content.source;
      const references = evidenceReferences(scan, source);
      const evidence = evidenceList(references, event.evidenceIds);
      const observation = report.find(d => d.ref.key === '11-observation-index').content.items
        .find(i => i.observation.id === event.observationId)?.observation;
      const commit = scan.request.repository?.commit;
      const pin = commit ? el('code', '', `Commit ${commit.slice(0, 8)}`) : null;
      if (pin) pin.title = commit;
      target.replaceChildren(el('div', 'stack', observation ? fields({
        'Last observed': prose(observation.current), Expected: prose(observation.expected),
        Recommendation: prose(observation.recommendation),
      }) : null, pin, evidence ?? text('Evidence unavailable.')));
    } catch {
      target.replaceChildren(text('Original report unavailable.'));
    }
  }
  showEvidence(assessment, item.lastSeen);
  const history = card(title('Finding history'));
  const events = new Map(view.events.map((e, i) => [e.runId, { ...e, reopened: !!view.events[i - 1]?.reason }]));
  const checks = new Map(Object.entries(item.inconclusive));
  for (const scan of runs) {
    const event = events.get(scan.runId);
    const check = checks.get(scan.runId);
    if (!event && !check) continue;
    const entry = el('article', 'action', el('div', 'row', eventLink(event ?? { runId: scan.runId, at: scan.finishedAt }),
      event?.observationId ? link(`${runPath(slug, scan.runId)}/observations/${event.observationId}`, event.observationId, icon('arrow')) : null));
    if (event?.reason) {
      const proof = el('div', '', 'Loading evidence…');
      entry.append(el('h3', '', `Resolved · ${label(event.reason)}`), prose(event.explanation, 4), proof);
      showEvidence(proof, event);
    } else if (event) {
      const status = event.reopened ? 'Reopened' : event.runId === item.firstSeen.runId ? 'First seen' : 'Still present';
      entry.append(el('h3', '', `${status} · ${label(event.severity)}`));
    }
    if (check) entry.append(text(`Inconclusive recheck: ${label(check.blocker)}.`));
    history.append(entry);
  }
  return el('div', 'layout findings', overview, el('aside', '', history));
}

async function get(path, options) {
  const response = await fetch(`/v1/${path}`, options);
  development = response.headers.get('X-Codesec-Development') === '1';
  debugMode.hidden = !development;
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(typeof body?.detail === 'string' ? body.detail : `Could not read the review (${response.status}).`);
  }
  return response.json();
}

let timer;
let polling = false;
let retry = 5000;
let current;
let selected;
let queue;
let generation = 0;

async function load() {
  const request = ++generation;
  const filterId = document.activeElement.closest('.observation-filters') && document.activeElement.id;
  clearTimeout(timer);
  main.classList.toggle('home', !!page.home);
  document.querySelector('.project').hidden = !page.slug;
  if (page.queue) queueLink.setAttribute('aria-current', 'page');
  else queueLink.removeAttribute('aria-current');
  if (page.configuration) settings.setAttribute('aria-current', 'true');
  else settings.removeAttribute('aria-current');
  try {
    const { slug } = page;
    if (!slug || slug !== selected || projects.value !== selected) {
      // A slow project switch must not leave the previous report or actions under the new URL.
      selected = current = manual = null;
      menu.hidden = historyLink.hidden = fixture.hidden = true;
      runControls();
      nav.replaceChildren();
      projects.replaceChildren();
      if (page.queue) {
        polling = true;
        queue ??= renderQueue(main, icon, load);
        const scans = await get('queue', { signal: AbortSignal.timeout(15000) });
        if (request !== generation) return;
        queue.update(scans);
        retry = 5000;
        return;
      }
      queue = null;
      if (page.configuration) {
        await renderSettings();
        return;
      }
      main.replaceChildren(text('Loading…'));
      if (page.home) {
        const summaries = await get('project-summaries');
        if (request === generation) renderHome(main, summaries);
        return;
      }
      const options = (await get('projects')).filter(p => !p.archived || p.id === slug);
      if (request !== generation) return;
      projects.replaceChildren(...options.map(p => {
        const name = p.name ?? p.repository;
        return new Option(p.archived ? `Archived: ${name}` : name, p.id);
      }));
      projects.disabled = !options.length;
      if (projects.disabled) projects.add(new Option('No active projects', ''));
      projects.value = slug;
      selected = projects.value;
      historyLink.hidden = !selected;
      historyLink.href = historyPath(selected);
      newRun.href = `${historyPath(selected)}/new`;
      manual = options[projects.selectedIndex]?.manual;
      runControls();
    }
    if (!selected) throw new Error('Project not found.');
    if (!page.run || (manual && !current)) {
      const runs = await get(`projects/${selected}/runs`);
      if (request !== generation) return;
      runControls(runs.find(active));
      retry = 5000;
      if (page.history) {
        polling = runs.some(active);
        nav.replaceChildren();
        historyNav();
        fixture.hidden = !runs.length || !runs.every(s => s.request.config.provider === 'fixture');
        main.replaceChildren(el('h1', '', 'Run history'), card(runs.length ? runs.map(scan => {
          const cost = scan.cost;
          const status = costLabel(scan, cost);
          const amount = el('span', 'run-cost', cost?.estimatedNanodollars == null ?
            `Cost: ${status.toLowerCase()}` : [el('small', '', status), price(cost)]);
          const time = el('span', 'run-duration', el('small', '', scan.state === 'running' ? 'Elapsed' : 'Duration'),
            duration(scan.startedAt, scan.finishedAt));
          const a = link(runPath(selected, scan.runId), el('div', '', scan.runId, metadata(scan, scan.engine, scan.projectScope)),
            time, amount, chip(scanStatus(scan)), icon('arrow'));
          a.className = 'run';
          return a;
        }) : text('Awaiting first scan.')));
        breadcrumbs('Run history');
        if (page.confirm) {
          if (pendingRun) navigate(`${runPath(selected, pendingRun)}/progress`, true);
          else if (manual) confirmRun();
          else replacePath(historyPath(selected));
        }
        return;
      }
      if (!page.run) {
        polling = runs.some(active);
        const query = page.finding ? `?finding=${encodeURIComponent(page.finding)}` : '';
        const view = await get(`projects/${selected}/findings${query}`);
        if (request !== generation) return;
        renderFindings(view, runs);
        return;
      }
    }
    const run = page.run;
    if (!current || current.scan.runId !== run || active(current.scan)) {
      const review = await get(`runs/${encodeURIComponent(run)}?project=${encodeURIComponent(selected)}`);
      if (request !== generation) return;
      const index = review.report?.find(doc => doc.ref.key === '11-observation-index');
      if (index?.content.items.some(item => item.cwe)) {
        review.local = await get(`runs/${encodeURIComponent(run)}/cwe`).catch(() => null);
        if (request !== generation) return;
      }
      current = review;
    }
    polling = active(current.scan);
    if (polling || pendingRun === run) runControls(polling ? current.scan : null);
    retry = 5000;
    renderReview(current);
  } catch (error) {
    if (request !== generation) return;
    retry = Math.min(60000, retry * 2);
    if (queue) return queue.failed();
    nav.replaceChildren();
    historyNav();
    const retryLink = link(location.href, 'Retry');
    retryLink.onclick = event => { event.preventDefault(); load(); };
    main.replaceChildren(card(title(page.home ? 'Projects unavailable' : 'Review unavailable'), text(error.message), retryLink));
  } finally {
    menu.hidden = !nav.childElementCount;
    if (request === generation && filterId) document.getElementById(filterId)?.focus({ preventScroll: true });
    if (request === generation && polling && !document.hidden) timer = setTimeout(load, retry);
  }
}

function replacePath(path) {
  history.replaceState(null, '', path);
  page = parsePath(path);
}

function showPath(path) {
  const switchingTabs = document.activeElement.closest('.settings-tabs');
  const filtering = document.activeElement.closest('.observation-filters') && document.activeElement.id;
  page = parsePath(path);
  if (dialog.open) dialog.close();
  toggleMenu(false);
  if (!filtering) window.scrollTo(0, 0);
  polling = false;
  load();
  if (filtering) return;
  const target = switchingTabs && main.querySelector('.settings-tabs [aria-current]');
  (target || main).focus({ preventScroll: true });
}

function navigate(path, replace = false) {
  if (replace) history.replaceState(null, '', path);
  else if (path !== browserPath()) history.pushState({ project: selected }, '', path);
  showPath(path);
}

projects.onchange = () => navigate(projectPath(projects.value));
window.onpopstate = () => showPath(browserPath());
document.addEventListener('click', event => {
  if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  const a = event.target.closest('a[href]');
  if (!a || a.target || a.hasAttribute('download') || a.origin !== location.origin) return;
  if (!['/', '/queue'].includes(a.pathname) && !a.pathname.startsWith('/projects/') && !a.pathname.startsWith('/configuration/')) return;
  event.preventDefault();
  navigate(a.pathname + a.search);
});
document.onvisibilitychange = () => {
  clearTimeout(timer);
  if (polling && !document.hidden) load();
};
load();
