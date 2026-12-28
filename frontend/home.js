import { button, el } from './content.js';
import { historyPath, runPath } from './routes.js';

const levels = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', informational: 'Info' };
const columns = { name: 'Project', date: 'Last completed scan', ...levels, total: 'Total' };
const statuses = {
  running: 'In progress', queued: 'Queued', cancelling: 'Cancelling', cancelled: 'Cancelled',
  failed: 'Failed', skipped: 'Skipped',
  complete: 'Completed', never: 'Never scanned', archived: 'Archived',
};
const defaults = { search: '', status: '', severity: '', sort: 'name', ascending: true };
// Keep the view when returning from a review, without caching its results.
const view = { ...defaults };

function select(options) {
  return el('select', '', Object.entries(options).map(([key, label]) => new Option(label, key)));
}

function summary(project) {
  const { review, name, repositories } = project;
  const counts = review?.counts;
  return {
    ...project, ...counts,
    date: review ? new Date(review.finishedAt) : null,
    total: counts ? Object.values(counts).reduce((sum, n) => sum + (n ?? 0), 0) : null,
    search: [name, ...repositories].join('\n').toLowerCase(),
  };
}

function compare(a, b) {
  const { sort, ascending } = view;
  const names = a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
  const direction = ascending ? 1 : -1;
  if (sort === 'name') return a.archived - b.archived || names * direction;
  const left = a[sort], right = b[sort];
  if (left == null || right == null) return (left == null) - (right == null) || names;
  return (left - right) * direction || names;
}

function projectRow(project) {
  const { id, name, archived, date, state, review } = project;
  const link = el('a', '', name);
  link.href = review ? runPath(id, review.runId) : historyPath(id);
  const notes = [];
  if (archived) notes.push('Archived');
  if (state && state !== 'complete') {
    notes.push(review ? `Newer scan ${statuses[state].toLowerCase()}` : statuses[state]);
  }
  if (review?.scopeChanged) notes.push('Scope changed since scan');
  if (review?.fixture) notes.push('Synthetic data');
  const heading = el('th', '', link, notes.length ? el('small', '', notes.join(' · ')) : null);
  heading.scope = 'row';
  const when = el('td', 'scan-date');
  if (date) {
    const time = el('time', '', date.toLocaleDateString('en-US', { dateStyle: 'medium' }));
    time.dateTime = review.finishedAt;
    when.append(time);
  } else {
    when.textContent = state ? 'No completed review' : 'Never scanned';
  }
  const row = el('tr', '', heading, when);
  if (!review) {
    const empty = el('td', 'no-report', !state ? 'Awaiting first scan' : state === 'complete' ? 'Report unavailable' : 'View run history');
    empty.colSpan = 6;
    row.append(empty);
    return row;
  }
  for (const key of [...Object.keys(levels), 'total']) {
    const count = project[key];
    const badge = el('span', count && key !== 'total' ? `chip ${key}` : '', count ?? '–');
    row.append(el('td', key === 'total' ? 'sum' : '', el('small', '', columns[key]), badge));
  }
  return row;
}

export function renderHome(main, summaries) {
  main.replaceChildren(el('h1', '', 'Projects'));
  if (!summaries.length) {
    main.append(el('p', 'card', 'No projects configured. Open Global settings → Projects to view the catalog.'));
    return;
  }
  const projects = summaries.map(summary);
  const search = el('input', '');
  search.type = 'search';
  search.placeholder = 'Project or repository';
  const status = select({ '': 'All statuses', ...statuses });
  const severity = select({ '': 'Any severity', ...levels, none: 'None found' });
  const sort = select({ ...columns, total: 'Total observations' });
  const direction = button('', () => sortBy(view.sort));
  const matchCount = el('output', '');
  const reset = button('Reset view', () => {
    Object.assign(view, defaults);
    update();
    search.focus();
  });
  const headers = Object.entries(columns).map(([key, caption]) => {
    const control = button(caption, () => sortBy(key));
    const cell = el('th', '', control);
    cell.scope = 'col';
    return { key, caption, cell, control };
  });
  const body = el('tbody', '');
  const table = el('table', '', el('thead', '', el('tr', '', headers.map(h => h.cell))), body);
  table.setAttribute('aria-label', 'Project observations by severity');
  const results = el('div', 'project-results', table,
    el('p', '', '0 means no observations at that severity. A dash means the review didn’t use that level.'));
  const empty = el('p', 'card', 'No matching projects. Try another name or reset the filters.');
  main.append(el('p', '', 'Open a project to see its latest completed review. Counts show observations by severity.'),
    el('div', 'editor-fields project-filters', el('label', '', 'Search', search),
      el('label', '', 'Status', status), el('label', '', 'Observations', severity),
      el('div', 'mobile-sort', el('label', '', 'Sort by', sort), direction)),
    el('div', 'spread match-count', matchCount, reset), results, empty);

  function sortBy(key) {
    view.ascending = key === view.sort ? !view.ascending : key === 'name';
    view.sort = key;
    update();
  }

  function update() {
    const term = view.search.trim().toLowerCase();
    const matches = projects.filter(p => p.search.includes(term) &&
      (!view.status || view.status === (p.archived ? 'archived' : p.state ?? 'never')) &&
      (!view.severity || (view.severity === 'none' ? p.total === 0 : p[view.severity] > 0)));
    body.replaceChildren(...matches.sort(compare).map(projectRow));
    matchCount.textContent = `${matches.length} of ${projects.length} projects`;
    results.hidden = !matches.length;
    empty.hidden = !!matches.length;
    reset.hidden = Object.keys(defaults).every(key => view[key] === defaults[key]);
    search.value = view.search;
    status.value = view.status;
    severity.value = view.severity;
    sort.value = view.sort;
    direction.textContent = view.ascending ? '↑' : '↓';
    direction.setAttribute('aria-label', view.ascending ? 'Ascending. Sort descending' : 'Descending. Sort ascending');
    for (const { key, caption, cell, control } of headers) {
      const active = key === view.sort;
      if (active) cell.setAttribute('aria-sort', view.ascending ? 'ascending' : 'descending');
      else cell.removeAttribute('aria-sort');
      control.textContent = `${caption} ${active ? direction.textContent : '↕'}`;
    }
  }

  search.oninput = () => { view.search = search.value; update(); };
  status.onchange = () => { view.status = status.value; update(); };
  severity.onchange = () => { view.severity = severity.value; update(); };
  sort.onchange = () => sortBy(sort.value);
  update();
}
