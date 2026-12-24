import { button, el, prose } from './content.js';

async function request(method, project, data) {
  const url = '/v1/project-settings' + (project ? `/${encodeURIComponent(project.slug)}` : '');
  const headers = {};
  if (data) headers['Content-Type'] = 'application/json';
  if (data && project) headers['If-Match'] = `"${project.revision}"`;
  const response = await fetch(url, { method, headers, body: JSON.stringify(data), signal: AbortSignal.timeout(30000) });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(typeof error?.detail === 'string' ? error.detail : `Project request failed (${response.status}).`);
  }
  if (method === 'GET') return response.json();
}

function field(name, value, placeholder, rows) {
  const node = el(rows ? 'textarea' : 'input', '');
  node.name = name;
  node.value = value ?? '';
  node.placeholder = placeholder;
  node.autocomplete = 'off';
  node.spellcheck = false;
  if (rows) node.rows = rows;
  return node;
}

function repositoryFields(icon, saved = [{}]) {
  const list = el('div', 'repo-list');
  const add = button('Add repository', () => append({}).focus());
  add.prepend(icon('plus'));
  function refresh() {
    add.disabled = list.childElementCount >= 32;
    Array.from(list.children).forEach((row, i) => {
      row.setAttribute('aria-label', `Repository ${i + 1}`);
      const remove = row.querySelector('button');
      remove.disabled = list.childElementCount === 1;
      remove.setAttribute('aria-label', `Remove repository ${i + 1}`);
    });
  }
  function append(repo) {
    const name = field('repository', repo.repository, 'owner/name');
    name.required = true;
    name.pattern = '[A-Za-z0-9][A-Za-z0-9\\-]*/\\.*[A-Za-z0-9_\\-][A-Za-z0-9._\\-]*';
    name.title = 'Enter a public GitHub repository as owner/name.';
    const branch = field('branch', repo.branch, 'Default branch');
    const mode = el('select', '', new Option('Scan', 'scan'), new Option('Context', 'context'));
    mode.name = 'mode';
    mode.value = repo.mode ?? 'scan';
    const remove = button('Remove', () => { row.remove(); refresh(); add.focus(); });
    const patterns = (key, label, hint) => el('label', '', label, field(key, repo[key]?.join('\n'), hint, 2));
    const filters = el('details', 'repo-filters', el('summary', '', icon('down'), 'File filters'),
      el('p', 'model-status', 'One pattern per line. * matches within a folder. ** spans folders. Exclusions win.'),
      el('div', 'project-pair', patterns('include', 'Include', 'All eligible files'), patterns('exclude', 'Exclude', 'e.g. src/generated/**')));
    filters.open = !!(repo.include?.length || repo.exclude?.length);
    const row = el('fieldset', 'repo-fields', el('div', 'repo-info', el('label', '', 'GitHub repository', name),
      el('label', '', 'Branch', branch), el('label', '', 'Mode', mode)), el('div', 'spread', filters, remove));
    list.append(row);
    refresh();
    return name;
  }
  saved.forEach(append);
  return el('div', 'repo-section', el('div', 'spread', el('h3', '', 'Repositories'), add),
    el('p', 'model-status', 'Choose Scan for at least one public repository. Context provides background only.'), list);
}

function threatEditor(value) {
  const source = field('threatModel', value, 'Describe assets, trust boundaries and assumptions in Markdown…', 5);
  source.maxLength = 100000;
  source.setAttribute('aria-label', 'Threat model');
  const preview = el('div', 'threat-preview');
  preview.hidden = true;
  const toggle = button('Preview', () => {
    preview.hidden = !preview.hidden;
    source.hidden = !preview.hidden;
    toggle.textContent = preview.hidden ? 'Preview' : 'Write';
    if (preview.hidden) source.focus();
    else preview.replaceChildren(prose(source.value) ?? 'Nothing to preview.');
  });
  return el('div', 'threat-editor', el('div', 'spread', el('h3', '', 'Threat model ', el('small', '', '(optional)')), toggle),
    el('p', 'model-status', 'Stored locally with this project. Reviews do not use or share this text.'), source, preview);
}

function projectFields(icon, project) {
  const name = field('name', project?.name, 'Weather Station');
  const slug = field('slug', project?.slug, 'weather-station');
  name.required = slug.required = true;
  name.maxLength = 160;
  slug.maxLength = 63;
  slug.pattern = '[a-z0-9]+(-[a-z0-9]+)*';
  slug.title = 'Use lowercase letters, numbers and single hyphens.';
  slug.readOnly = !!project;
  if (!project) {
    let custom = false;
    slug.oninput = () => { custom = !!slug.value; };
    name.oninput = () => {
      if (!custom) slug.value = name.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 63).replace(/^-|-$/g, '');
    };
  }
  return el('fieldset', 'editor-fields',
    el('div', 'project-pair', el('label', '', 'Project name', name),
      el('label', '', 'Slug', slug, el('small', '', 'Permanent identifier used in links.'))),
    repositoryFields(icon, project?.repositories), threatEditor(project?.threatModel));
}

function settings(fields) {
  const patterns = node => node.value.split('\n').filter(line => line.trim());
  const repositories = Array.from(fields.querySelectorAll('.repo-fields'), ({ elements: row }) => ({
    repository: row.repository.value.trim(), branch: row.branch.value.trim() || null, mode: row.mode.value,
    include: patterns(row.include), exclude: patterns(row.exclude),
  }));
  const { name, slug, threatModel } = fields.elements;
  return { name: name.value.trim(), slug: slug.value, repositories, threatModel: threatModel.value || null };
}

function showError(fields, feedback, error) {
  const match = /^(?:repositories\.(\d+)\.)?(\w+)(?:\.\d+)?: (?:Value error, )?(.*)$/.exec(error.message);
  const row = match?.[1];
  const group = row == null ? fields : fields.querySelectorAll('.repo-fields')[row];
  const input = match && group?.elements?.namedItem(match[2]);
  feedback.textContent = match ? `${row == null ? '' : `Repository ${Number(row) + 1}: `}${match[3]}` : error.message;
  if (input) {
    const details = input.closest('details');
    if (details) details.open = true;
    input.setAttribute('aria-invalid', 'true');
    input.focus();
  }
}

export function repositoryList(repositories) {
  return el('ul', 'repo-summary', repositories.map(repo => el('li', '',
    el('span', 'chip', repo.mode === 'scan' ? 'Scan' : 'Context'),
    el('strong', '', repo.repository), el('span', '', repo.branch || 'Default branch'),
    ...['include', 'exclude'].filter(key => repo[key].length).map(key =>
      el('div', '', key === 'include' ? 'Include: ' : 'Exclude: ', repo[key].map(p => el('code', '', p)))))));
}

export async function renderProjects(main, icon, result, saved) {
  const heading = el('div', 'spread', el('h1', '', 'Projects'));
  const message = el('p', 'model-status', 'Loading projects…');
  message.setAttribute('role', 'status');
  const root = el('div', 'stack catalog project-catalog', heading, message);
  main.replaceChildren(root);

  function dialog(title, fields, submit, action = 'Save project') {
    const editing = fields.matches('fieldset');
    const cancel = button('Cancel', () => modal.close());
    const save = el('button', 'button primary', action);
    const feedback = el('p', 'model-status');
    feedback.setAttribute('role', 'status');
    const form = el('form', '', el('h2', '', title), editing ? el('div', 'project-scroll', fields) : fields,
      el('div', 'project-footer', feedback, el('div', 'row', cancel, save)));
    const modal = el('dialog', editing ? 'project-editor' : 'project-confirm', form);
    modal.setAttribute('aria-label', title);
    modal.onclose = () => modal.remove();
    modal.oncancel = event => { if (save.disabled) event.preventDefault(); };
    form.onsubmit = async event => {
      event.preventDefault();
      fields.querySelector('[aria-invalid]')?.removeAttribute('aria-invalid');
      save.disabled = cancel.disabled = fields.disabled = true;
      feedback.textContent = editing ? 'Checking GitHub repositories…' : 'Saving…';
      try {
        await submit();
      } catch (error) {
        save.disabled = cancel.disabled = fields.disabled = false;
        showError(fields, feedback, error);
        return;
      }
      modal.close();
      if (root.isConnected) saved(action === 'Save project' ? 'Project saved.' : `Project ${action.toLowerCase()}d.`);
    };
    root.append(modal);
    modal.showModal();
  }

  async function edit(item) {
    let project;
    if (item) {
      message.textContent = 'Loading project settings…';
      try {
        project = await request('GET', item);
      } catch (error) {
        message.textContent = error.message;
        return;
      }
      if (!root.isConnected || root.querySelector('dialog')) return;
    }
    message.textContent = '';
    const fields = projectFields(icon, project);
    dialog(project ? 'Edit project' : 'Add project', fields,
      () => request(project ? 'PUT' : 'POST', project, settings(fields)));
  }

  function projectRow(item, editable) {
    const { slug, name, repositories, archived, enabled, manualPermission } = item;
    const action = archived ? 'Restore' : 'Archive';
    function archive() {
      const question = archived ? `Show ${name} in the project picker again?` :
        `Hide ${name} from the project picker? Its slug stays reserved and saved reviews remain available.`;
      dialog(`${action} project?`, el('p', '', question), () => request('PATCH', item, { archived: !archived }), action);
    }
    const history = el('a', '', 'Run history', icon('arrow'));
    history.href = `?project=${encodeURIComponent(slug)}#history`;
    const start = el('a', '', 'New run', icon('arrow'));
    start.href = `?project=${encodeURIComponent(slug)}#new-run`;
    const count = repositories.length;
    const details = el('details', '', el('summary', '', icon('down'),
      el('span', 'project-name', el('strong', '', name), el('code', '', slug)),
      el('span', 'repo-count', icon('repo'), `${count} ${count === 1 ? 'repository' : 'repositories'}`)),
    repositoryList(repositories),
    !enabled && !archived ? el('p', 'model-status', 'Manual runs are off. To approve these repositories and filters, add ',
      el('code', 'permission', manualPermission), ' to ', el('code', '', 'CODESEC_MANUAL_PROJECTS'), ' on the server and worker.') : null,
    el('div', 'row', enabled ? start : null, history));
    return el('div', 'project-row', details, editable ? el('div', 'row',
      button('Edit', () => edit(item), `Edit ${name}`), button(action, archive, `${action} ${name}`)) : null);
  }

  try {
    const { projects, editable } = await request('GET');
    if (editable) {
      const add = button('Add project', () => edit());
      add.prepend(icon('plus'));
      add.classList.add('primary');
      heading.append(add);
    } else heading.append(el('span', 'chip', 'Read-only'));
    message.textContent = result ?? '';
    for (const archived of [false, true]) {
      const group = projects.filter(p => p.archived === archived);
      if (archived && !group.length) continue;
      root.append(el('section', 'card project-group',
        el('h2', 'row', archived ? 'Archived' : 'Active', el('span', 'chip', group.length)),
        group.length ? group.map(item => projectRow(item, editable)) : el('p', '', 'No active projects.')));
    }
  } catch (error) {
    message.textContent = `Could not load projects. ${error.message}`;
    root.append(button('Retry', () => renderProjects(main, icon, result, saved)));
  }
}
