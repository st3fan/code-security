const main = document.querySelector('main');
const nav = document.querySelector('nav');
const menu = document.querySelector('#menu');
const projects = document.querySelector('#projects');
const fixture = document.querySelector('#fixture');
const params = new URLSearchParams(location.search);

// Only text nodes receive report content, including Markdown and source excerpts.
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  node.className = className;
  node.append(...children.flat().filter(child => child != null));
  return node;
}

function link(href, ...children) {
  const a = el('a', '', ...children);
  a.href = href;
  return a;
}

const paths = {
  menu: 'M3 5h18M3 12h18M3 19h18',
  repo: 'M6 2h13v20H6a3 3 0 0 1-3-3V5a3 3 0 0 1 3-3ZM3 19q0-3 3-3h13M8 6v6',
  down: 'm7 10 5 5 5-5',
  flask: 'M9 3h6M10 3v7L4 20q0 1 1 1h14q1 0 1-1l-6-10V3M8 14h8',
  history: 'M3 5v5h5M3 10a9 9 0 1 1 1 7M12 7v5l3 2',
  summary: 'M4 3h6v7H4zM14 3h6v4h-6zM4 14h6v7H4zM14 11h6v10h-6z',
  actions: 'M9 18h6m-5 3h4M9 15c0-3-4-3-4-7a7 6.5 0 0 1 14 0c0 4-4 4-4 7Z',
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
document.querySelector('#history').prepend(icon('history'));
fixture.prepend(icon('flask'));
menu.append(icon('menu'));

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

const label = value => value[0].toUpperCase() + value.slice(1).replaceAll('-', ' ');
const title = text => el('h2', '', text);
const text = value => el('p', '', value);
const card = (...content) => el('section', 'card', ...content);
const more = (route, caption) => link(`#${route}`, caption, icon('arrow'));
const lines = values => values.map(text);
const chip = value => el('span', `chip ${value}`, label(value));
const chapters = ['01-project-overview', '02-source-inventory', '03-security-architecture',
  '04-security-controls', '05-dependencies', '06-deployment', '07-test-coverage'];
const chapterName = key => label(key.slice(3));
const chapterLink = key => link(`#${key}`, chapterName(key));
const observationLink = id => link(`#observations/${id}`, id);

function fields(values) {
  const list = el('dl', '');
  for (const [key, value] of Object.entries(values)) {
    if (value != null && value.length !== 0) list.append(el('dt', '', key), el('dd', '', value));
  }
  return list;
}

function metadata(scan) {
  const date = new Date(scan.requestedAt).toLocaleString('en-US', {
    dateStyle: 'medium', timeStyle: 'short',
  });
  const { repository, config } = scan.request;
  const commit = el('code', '', repository.commit.slice(0, 8));
  commit.title = repository.commit;
  return el('div', 'meta', el('span', '', icon('clock'), date),
    el('span', '', icon('commit'), commit), el('span', '', icon('scope'), `${label(config.scope)} scan`));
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

function renderReport(report) {
  const docs = Object.fromEntries(report.map(doc => [doc.ref.key, doc.content]));
  const { '09-executive-summary': summary, '00-progress': progress, '08-recommendations': backlog,
    '10-groups': groups, '11-observation-index': index, 'observation-register': register,
    '12-reconciliation': reconciliation, '13-validation': validation } = docs;
  const [route, id] = (location.hash.slice(1) || 'summary').split('/');
  const itemFor = id => index.items.find(item => item.observation.id === id);
  const assessed = key => !progress.unassessed.includes(key);

  function section(heading, entries) {
    nav.append(el('h2', '', heading));
    for (const [key, name, suffix] of entries) {
      const prefix = chapters.includes(key) ? el('small', '', key.slice(0, 2)) : icon(key);
      const a = link(`#${key}`, prefix, name, typeof suffix === 'number' ? el('b', '', suffix) : suffix);
      if (key === route) a.setAttribute('aria-current', 'page');
      nav.append(a);
    }
  }

  section('Review', [['summary', 'Executive summary'], ['actions', 'Recommendations', backlog.recommendations.length],
    ['observations', 'Observations', summary.observations], ['groups', 'Groups', summary.groups]]);
  section('Assessment', chapters.map(key => {
    const state = el('span', 'indicator', icon(assessed(key) ? 'tick' : 'dash'));
    state.title = assessed(key) ? 'Assessed' : 'Unassessed';
    return [key, chapterName(key), state];
  }));
  section('Records', [['progress', 'Progress'], ['register', 'Observation register'],
    ['reconciliation', 'Reconciliation'], ['validation', 'Validation']]);

  function evidence(ids) {
    return register.source.evidence.filter(e => ids.includes(e.id)).map(e =>
      el('blockquote', '', el('code', '', `${e.id} · ${e.path}:${e.line}`), el('pre', '', e.excerpt)));
  }

  function action(rec) {
    const { observation, rating } = itemFor(rec.observationId);
    return el('article', 'action', el('div', 'row', observationLink(observation.id), chip(rating.severity)),
      el('h3', '', link(`#observations/${observation.id}`, observation.title, icon('arrow'))),
      text(observation.recommendation), route === 'actions' ? fields({
        'Next step': rec.nextStep, Benefit: rec.benefit, Priority: rec.priorityReason,
      }) : null);
  }

  function overview() {
    const strengths = chapters.flatMap(key => docs[key].strengths);
    const gaps = [...progress.missing];
    if (progress.unassessed.length) gaps.push(`${progress.unassessed.length} of 7 chapters lack evidence.`);
    const intro = el('section', 'card overview',
      el('div', 'hero', title('Executive summary'), text(summary.summary)),
      el('div', 'notes', el('div', '', el('h3', '', icon('validation'), 'Strengths'),
        lines(strengths.length ? strengths : ['No strengths recorded.'])),
      el('div', '', el('h3', '', icon('gap'), 'Coverage gaps'), lines(gaps.length ? gaps : ['No gaps recorded.']))));
    const actions = card(el('div', 'spread', title('Recommendations'), more('actions', 'View all')),
      backlog.recommendations.length ? backlog.recommendations.slice(0, 3).map(action) : text('No recommendations recorded.'));
    const checks = card(title('Report checks'), validation.checks.map(check =>
      el('div', 'check', icon(check.result === 'pass' ? 'tick' : 'gap'), label(check.category),
        el('span', check.result, check.result === 'pass' ? 'Passed' : label(check.result)))),
      more('validation', 'View validation'));
    return el('div', 'layout', el('div', 'stack', intro, actions),
      el('aside', 'stack', coverage(progress.unassessed), checks));
  }

  function observationDetail({ observation: o, rating: r, groupId, related, dependsOn }) {
    const entries = register.entries.filter(entry => o.registerIds.includes(entry.id));
    return [card(el('div', 'row', link('#observations', 'Observations'), '/', o.id, chip(r.severity)),
      title(o.title), text(r.rationale), fields({ Expected: o.expected, Current: o.current,
        Applicability: o.applicability,
        'Deployment dependent': o.deploymentDependent == null ? 'Unknown' : o.deploymentDependent ? 'Yes' : 'No',
        Mitigations: lines(o.mitigations), Limitations: lines(o.limitations),
        Recommendation: o.recommendation, Verification: o.verification })),
      card(title('Evidence'), evidence(entries.flatMap(e => e.evidenceIds)), fields({
        Chapters: [...new Set(entries.flatMap(e => e.chapters))].map(chapterLink),
        Register: o.registerIds.map(key => link('#register', key)),
      })), card(title('Classification'), fields({ Type: label(r.type), Area: r.area,
        Confidence: label(r.confidence), 'Engineering value': label(r.engineeringValue), Effort: label(r.effort),
        Group: groupId && link('#groups', groupId), Related: related.map(observationLink),
        'Depends on': dependsOn.map(observationLink) }))];
  }

  function documentView() {
    if (chapters.includes(route)) {
      const chapter = docs[route];
      return card(title(chapterName(route)), text(assessed(route) ? 'Assessed' : 'Unassessed'),
        fields({ Strengths: lines(chapter.strengths), Limitations: lines(chapter.limitations),
          Register: register.entries.filter(e => e.chapters.includes(route)).map(e => link('#register', e.id)) }),
        evidence(chapter.evidenceIds));
    }
    switch (route) {
      case 'summary': return overview();
      case 'actions': return card(title('Recommendations'), backlog.recommendations.length ?
        backlog.recommendations.map(action) : text('No recommendations recorded.'));
      case 'observations':
        if (id) return itemFor(id) ? observationDetail(itemFor(id)) : card(title('Observation not found'));
        return card(title('Observations'), text(`${summary.observations} canonical · ${summary.duplicates} duplicates`),
          index.items.map(({ observation: o, rating: r }) => el('article', 'action',
            el('div', 'row', observationLink(o.id), chip(r.severity)),
            el('h3', '', link(`#observations/${o.id}`, o.title, icon('arrow'))), text(r.rationale))),
          index.relationships.map(r => text(`${r.source} ${label(r.kind)} ${r.target}: ${r.rationale}`)));
      case 'groups': return card(title('Groups'), groups.groups.length ? groups.groups.map(group =>
        fields({ [group.id]: group.goal, Members: group.members.map(observationLink) })) : text('No grouped observations.'),
        fields({ Ungrouped: groups.ungrouped.map(observationLink) }));
      case 'progress': return [card(title('Assessment progress'), lines(progress.missing),
        fields({ 'Next step': progress.nextStep }), chapters.map(key => el('div', 'check', chapterLink(key),
          el('span', '', assessed(key) ? 'Assessed' : 'Unassessed')))),
        card(title('Review details'), fields({ Commit: progress.request.repository.commit,
          Provider: progress.request.config.provider, Model: progress.request.config.model,
          'Prompt revision': progress.promptRevision, 'Knowledge base': progress.knowledgeBase, Stage: progress.stage }))];
      case 'register': return card(title('Observation register'), register.entries.length ? register.entries.map(e =>
        el('article', 'action', el('h3', '', `${e.id} · ${e.concern}`), e.limitation && text(e.limitation),
          fields({ Chapters: e.chapters.map(chapterLink) }), evidence(e.evidenceIds))) : text('No concerns recorded.'),
        more('reconciliation', 'View reconciliation'));
      case 'reconciliation': return card(title('Reconciliation'), reconciliation.rows.length ? reconciliation.rows.map(row =>
        fields({ [row.registerId]: label(row.disposition), Rationale: row.rationale,
          Observations: row.observationIds.map(observationLink), 'Follow-up': row.followUp })) : text('No concerns to reconcile.'));
      case 'validation': return card(title('Report checks'), text('These checks verify the report records. They do not establish security or full coverage.'),
        validation.checks.map(c => fields({ [label(c.category)]: label(c.result), Method: c.method, Checked: c.checked })),
        more('progress', 'View coverage'));
      default: return card(title('Document not found'), more('summary', 'Executive summary'));
    }
  }
  main.append(el('div', 'stack', documentView()));
}

const active = scan => ['queued', 'running'].includes(scan.state);
const urlFor = run => `?${new URLSearchParams({ project: projects.value, run })}`;

function renderReview({ scan, report, execution }) {
  const details = metadata(scan);
  if (execution) {
    const { model } = scan.request.config;
    const { budget } = execution.job.plan;
    const count = execution.attempts.length;
    const attempts = budget === 'development'
      ? `${count} ${count === 1 ? 'attempt' : 'attempts'}`
      : `${count} of ${budget.requests} attempts`;
    details.append(el('span', '', icon('progress'), `${model} · ${attempts}`));
  }
  const heading = el('div', 'heading', el('div', '', el('div', 'row', el('h1', '', 'Security review'),
    chip(scan.state)), details));
  main.replaceChildren(heading);
  nav.replaceChildren();
  fixture.hidden = scan.request.config.provider !== 'fixture' && !execution?.simulated;
  if (report) {
    const download = link(`/v1/runs/${scan.runId}`, icon('download'), 'Export JSON');
    download.download = `${scan.runId}.json`;
    download.className = 'button';
    heading.append(download);
    renderReport(report);
  } else {
    const message = {
      queued: 'Waiting for the scan to start.', running: 'Waiting for the review to finish.',
      partial: 'Review interrupted before publication.', failed: 'The scan failed before publication.',
      skipped: 'The scan was skipped.', complete: 'This scan has no published report.',
    };
    main.append(card(title(message[scan.state]), execution?.problem && text(execution.problem),
      text(`Run ${scan.runId} · ${scan.documents.length} saved records`),
      active(scan) ? text('Checking for updates every 5 seconds.') : more('history', 'Run history')));
  }
  menu.hidden = !report;
}

async function get(path) {
  const response = await fetch(`/v1/${path}`);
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
let generation = 0;

async function load() {
  const request = ++generation;
  clearTimeout(timer);
  try {
    if (!projects.length) {
      const options = await get('projects');
      if (request !== generation) return;
      projects.replaceChildren(...options.map(p => new Option(p.repository, p.id)));
      if (params.has('project')) projects.value = params.get('project');
    }
    if (!projects.value) throw new Error(projects.length ? 'Project not found.' : 'No projects configured.');
    const showHistory = location.hash === '#history';
    let run = params.get('run');
    if (showHistory || !run) {
      const runs = await get(`projects/${projects.value}/runs`);
      if (request !== generation) return;
      retry = 5000;
      if (showHistory || !runs.length) {
        polling = runs.some(active);
        menu.hidden = true;
        nav.replaceChildren();
        fixture.hidden = !runs.length || !runs.every(s => s.request.config.provider === 'fixture');
        main.replaceChildren(el('h1', '', 'Run history'), card(runs.length ? runs.map(scan => {
          const a = link(urlFor(scan.runId), el('div', '', scan.runId, metadata(scan)), chip(scan.state), icon('arrow'));
          a.className = 'run';
          return a;
        }) : text('Awaiting first scan.')));
        return;
      }
      polling = active(runs[0]);
      run = runs[0].runId;
      params.set('run', run);
      window.history.replaceState(null, '', urlFor(run) + location.hash);
    }
    if (!current || current.scan.runId !== run || active(current.scan)) {
      const review = await get(`runs/${encodeURIComponent(run)}`);
      if (request !== generation) return;
      if (review.scan.request.repository.name !== projects.selectedOptions[0].text) throw new Error('Run not found.');
      current = review;
    }
    polling = active(current.scan);
    retry = 5000;
    renderReview(current);
  } catch (error) {
    if (request !== generation) return;
    retry = Math.min(60000, retry * 2);
    nav.replaceChildren();
    menu.hidden = true;
    const retryLink = link(location.href, 'Retry');
    retryLink.onclick = event => { event.preventDefault(); load(); };
    main.replaceChildren(card(title('Review unavailable'), text(error.message), retryLink));
  } finally {
    if (request === generation && polling && !document.hidden) timer = setTimeout(load, retry);
  }
}

projects.onchange = () => { location.href = `?${new URLSearchParams({ project: projects.value })}`; };
window.onhashchange = () => {
  toggleMenu(false);
  window.scrollTo(0, 0);
  main.focus({ preventScroll: true });
  load();
};
document.onvisibilitychange = () => {
  clearTimeout(timer);
  if (polling && !document.hidden) load();
};
load();
