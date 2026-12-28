import { button, el } from './content.js';

export function modelLabel(id) {
  return id.split(/[-_]+/).filter(Boolean).map(word => {
    if (/^gpt$/i.test(word)) return 'GPT';
    if (/^deepseek$/i.test(word)) return 'DeepSeek';
    return word[0].toUpperCase() + word.slice(1);
  }).join(' ') || id;
}

function unavailable(reasons, id) {
  return Object.hasOwn(reasons, id) ? reasons[id] || 'Unavailable' : null;
}

function providerProblem(provider, discoveryEnabled) {
  if (provider.problem) return provider.problem;
  if (provider.source === 'dynamic' && !discoveryEnabled) return 'Model discovery is disabled on this server.';
  return null;
}

async function request(method, provider, data, path = '') {
  const url = '/v1/providers' + (provider ? `/${encodeURIComponent(provider.id)}` : '') + path;
  const headers = {};
  if (provider) headers['If-Match'] = `"${provider.revision}"`;
  if (data) headers['Content-Type'] = 'application/json';
  const response = await fetch(url, {
    method, headers, body: JSON.stringify(data), signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(typeof error?.detail === 'string' ? error.detail : `Provider request failed (${response.status}).`);
  }
  if (method === 'GET' || path) return response.json();
}

function status(message) {
  const node = el('p', 'model-status', message);
  node.setAttribute('role', 'status');
  return node;
}

function discovery(root, provider, show) {
  const message = status();
  const refresh = button('Refresh', load);
  root.replaceChildren(el('div', 'spread discovery', message, refresh));
  async function load() {
    refresh.disabled = true;
    message.textContent = `Loading models from ${provider.name}…`;
    show([], {}, message.textContent);
    try {
      const { models, unavailable: reasons } = await request('POST', provider, {}, '/discover');
      // The provider changed, the dialog closed or the group collapsed.
      if (!message.isConnected) return;
      if (!Array.isArray(models) || !models.every(m => typeof m?.id === 'string' && m.id)) {
        throw new Error('The provider returned an invalid model list.');
      }
      show(models, reasons ?? provider.unavailable);
      message.textContent = models.length ? `${models.length} ${models.length === 1 ? 'model' : 'models'} discovered.` :
        'The provider returned no models.';
      refresh.textContent = 'Refresh';
    } catch (error) {
      if (!message.isConnected) return;
      message.textContent = `Could not load models. ${error.message}`;
      show([], {}, 'Could not load models. Retry or choose another provider.');
      refresh.textContent = 'Retry';
    }
    refresh.disabled = false;
  }
  load();
}

function option(label, value, reason) {
  const item = new Option(reason ? `${label} — ${reason}` : label, value);
  item.disabled = !!reason;
  return item;
}

const builtInModel = 'gpt-6.2-sol';
const noProviders = 'No providers configured. See Global settings → Providers.';

function reviewDefault({ providers, reviewPreference }) {
  if (reviewPreference?.choice) return resolvePreference(providers, reviewPreference);
  const provider = providers.find(p => p.name.toLowerCase() === 'openai' && p.source === 'static' &&
    !p.problem && p.models.some(m => m.id === builtInModel) && !unavailable(p.unavailable, builtInModel));
  return {
    provider, choice: provider && { providerId: provider.id, providerRevision: provider.revision, model: builtInModel },
    problem: provider ? null : `The built-in default OpenAI · ${builtInModel} is unavailable.`,
  };
}

export async function modelPicker(root, summary, select) {
  const message = status('Loading providers…');
  summary.textContent = message.textContent;
  root.replaceChildren(message);
  let catalog;
  try {
    catalog = await request('GET');
  } catch (error) {
    if (!message.isConnected) return;
    message.textContent = `Could not load providers. ${error.message}`;
    summary.textContent = 'Could not load providers. Expand to retry.';
    root.append(button('Retry', () => modelPicker(root, summary, select)));
    return;
  }
  if (!message.isConnected) return;
  if (!catalog.providers.length) summary.textContent = noProviders;
  const { choice, provider, problem } = reviewDefault(catalog);
  const hint = status();
  function start() {
    populatePicker(root, catalog, (record, model, message) => {
      summary.textContent = model ? `${record.name} · ${model}` : message ||
        (problem ? 'Default unavailable. Choose a model.' : 'Choose a model.');
      select(record, model, catalog);
      hint.replaceChildren();
      if (!model || problem) return;
      if (record.id === choice.providerId && model === choice.model) {
        hint.append('Default review model. You can change it for this run.');
      } else {
        const revert = button('Use default', () => {
          start();
          root.querySelector('select').focus();
        });
        revert.className = 'model-link';
        hint.append(`This run only. Default: ${provider.name} · ${choice.model}. `, revert);
      }
    }, problem ? null : choice, true);
    if (problem && catalog.providers.length) {
      const reason = choice ? `The default model ${choice.model} is unavailable or its provider changed.` : problem;
      root.prepend(el('p', 'notice', `${reason} Choose a model for this run.`));
    }
    root.append(hint);
  }
  start();
}

function populatePicker(root, catalog, select, initial, compact = false) {
  const { providers, discoveryEnabled } = catalog;
  if (!providers.length) {
    root.replaceChildren(status(noProviders));
    return;
  }
  const provider = el('select', '', new Option('Choose a provider', ''),
    providers.map(p => option(p.name, p.id, providerProblem(p, discoveryEnabled))));
  const model = el('select', '');
  const info = el('div', '');
  const warnings = el('div', '');
  root.replaceChildren(el('div', 'picker-fields', el('label', '', 'Provider', provider),
    el('label', '', 'Model', model)), info, warnings);

  function choose(preselect) {
    const record = providers.find(p => p.id === provider.value && !providerProblem(p, discoveryEnabled));
    info.replaceChildren();
    // Remember the selection only for this provider, even while discovery clears the list.
    model.onchange = () => {
      preselect = model.selectedOptions[0]?.disabled ? '' : model.value;
      select(record, preselect);
    };
    function show(models, reasons, message) {
      warnings.replaceChildren();
      const uniqueLabels = compact && new Set(models.map(m => modelLabel(m.id))).size === models.length;
      model.replaceChildren(new Option('Choose a model', ''), ...models.map(({ id }) => {
        const reason = unavailable(reasons, id);
        const label = uniqueLabels ? modelLabel(id) : `${modelLabel(id)} · ${id}`;
        if (reason) warnings.append(status(`${label}: ${reason}`));
        return option(label, id, reason);
      }));
      model.disabled = !models.length;
      if (preselect && !message) {
        if (models.some(m => m.id === preselect) && !unavailable(reasons, preselect)) model.value = preselect;
        else {
          warnings.append(el('p', 'notice', `${preselect} is unavailable. Choose another model.`));
          message = 'Model unavailable. Choose another model.';
          preselect = null;
        }
      }
      select(record, model.value, message);
    }
    if (!record) {
      show([]);
      for (const p of providers) {
        const problem = providerProblem(p, discoveryEnabled);
        if (problem) info.append(status(`${p.name}: ${problem}`));
      }
    } else if (record.source === 'dynamic') {
      discovery(info, record, show);
    } else {
      show(record.models, record.unavailable);
      if (!record.models.length) info.append(status('No models configured for this provider.'));
    }
  }

  provider.onchange = () => choose();
  if (initial) provider.value = initial.providerId;
  choose(initial?.model);
}

export function classifier({ cwePreference, providers }) {
  return resolvePreference(providers, cwePreference);
}

function resolvePreference(providers, preference = { revision: 'initial', choice: null, problem: null }) {
  const { choice, problem } = preference;
  if (!choice) return preference;
  const provider = providers.find(p => p.id === choice.providerId);
  const stale = !provider || provider.revision !== choice.providerRevision ||
    (provider.source === 'static' && !provider.models.some(m => m.id === choice.model));
  const reason = stale ? 'The saved provider or model has changed.' : provider.problem || unavailable(provider.unavailable, choice.model);
  return { ...preference, provider, problem: problem || reason };
}

function rate(provider, model) {
  if (provider.noApiCharge) return 'No API charge';
  return Object.hasOwn(provider.rates ?? {}, model) ? provider.rates[model] : 'Price unknown';
}

function preferencePicker(section, data, update) {
  const picker = el('div', '');
  const preview = status();
  const warning = el('p', 'notice');
  section.append(warning, picker, preview);
  const state = { picker, touched: false, choice: null, show, differs };

  // Discovery updates the selection too. An unavailable saved model is not a request to reset it.
  picker.addEventListener('change', () => { state.touched = true; }, true);
  function differs({ choice, problem }) {
    const selected = state.choice;
    return state.touched && (problem || selected?.providerId !== choice?.providerId ||
      selected?.providerRevision !== choice?.providerRevision || selected?.model !== choice?.model);
  }
  function show({ choice, problem }) {
    state.touched = false;
    warning.hidden = !problem;
    warning.textContent = problem ? `${choice ? choice.model + ': ' : ''}${problem}` : '';
    populatePicker(picker, data, (provider, model) => {
      state.choice = model ? { providerId: provider.id, providerRevision: provider.revision, model } : null;
      if (model) warning.hidden = true;
      preview.textContent = model ? `${provider.endpoint} · ${rate(provider, model)}` : '';
      update();
    }, problem ? null : choice);
  }
  return state;
}

function modelSettings(data, discardChanges) {
  let review = reviewDefault(data);
  let cwe = classifier(data);
  const reviewTitle = el('h2', '', 'Default review model');
  const cweTitle = el('h2', '', 'CWE classification model');
  const description = el('p', '', 'Preselected for manual runs across all projects. You can override it for a single run.');
  const reviewSection = el('section', 'review-default', el('div', 'spread', reviewTitle), description);
  const classification = el('section', 'classification', cweTitle);
  reviewSection.setAttribute('aria-label', reviewTitle.textContent);
  classification.setAttribute('aria-label', cweTitle.textContent);
  if (!data.editable) {
    for (const [section, { choice, provider, problem }] of [[reviewSection, review], [classification, cwe]]) {
      if (choice) section.append(el('p', '', el('strong', '', provider?.name ?? choice.providerId), ' · ', el('code', '', choice.model)));
      if (problem) section.append(el('p', 'notice', problem));
      else if (choice) section.append(status(`${provider.endpoint} · ${rate(provider, choice.model)}`));
      else section.append(el('p', '', 'Use review model'), status('Follows the model chosen for each run, including overrides.'));
    }
    return el('div', 'card model-settings', reviewSection, classification);
  }

  const feedback = status();
  const save = el('button', 'button primary', 'Save changes');
  const discard = button('Discard', discardChanges);
  const actions = el('div', 'row model-actions', feedback, discard, save);
  const controls = el('fieldset', '', reviewSection, classification, actions);
  const form = el('form', 'card model-settings', controls);
  const inherit = el('input', '');
  const dedicated = el('input', '');
  inherit.type = dedicated.type = 'radio';
  inherit.name = dedicated.name = 'classifier';
  inherit.checked = !cwe.choice;
  dedicated.checked = !!cwe.choice;
  const mode = el('div', 'row classifier-mode', el('label', '', inherit, 'Use review model'),
    el('label', '', dedicated, 'Use a dedicated model'));
  const hint = status();
  const fields = el('div', '');
  classification.append(mode, hint, fields);
  const primary = preferencePicker(reviewSection, data, update);
  const mapping = preferencePicker(fields, data, update);
  let resetting = false;
  let changes;
  const reset = button(`Reset to ${modelLabel(builtInModel)}`, () => {
    resetting = !!data.reviewPreference.choice;
    primary.show(reviewDefault({ providers: data.providers }));
    update();
    showEdits();
    primary.picker.querySelector('select')?.focus();
  });
  reset.className = 'model-link';
  reviewTitle.after(reset);

  function update() {
    if (primary.touched) resetting = false;
    const source = primary.choice;
    const target = mapping.choice;
    fields.hidden = inherit.checked;
    hint.textContent = dedicated.checked ? 'This provider receives observations and cited evidence on future runs, even when the review model is local.' :
      source ? `Uses ${modelLabel(source.model)} unless you choose another review model for that run.` :
      'Uses the review model you choose for each run.';
    changes = {};
    if (resetting || primary.differs(review)) {
      changes.review = { revision: data.reviewPreference.revision, choice: resetting ? null : source };
    }
    if (dedicated.checked !== !!cwe.choice || (dedicated.checked && mapping.differs(cwe))) {
      changes.cwe = { revision: cwe.revision, choice: inherit.checked ? null : target };
    }
    reset.hidden = resetting || (!data.reviewPreference.choice && !changes.review);
    discard.hidden = !changes.review && !changes.cwe;
    save.disabled = discard.hidden || (changes.review && !resetting && !source) || (changes.cwe && dedicated.checked && !target);
  }

  // Only an edit, not a discovery response, supersedes the last save result.
  function showEdits() {
    feedback.className = 'model-status';
    feedback.textContent = discard.hidden ? '' : 'Unsaved changes';
  }
  form.onchange = showEdits;

  function changeMode() {
    if (dedicated.checked && !mapping.picker.hasChildNodes()) mapping.show(cwe);
    update();
  }
  inherit.onchange = dedicated.onchange = changeMode;
  primary.show(review);
  changeMode();
  form.onsubmit = async event => {
    event.preventDefault();
    if (save.disabled || controls.disabled) return;
    controls.disabled = true;
    feedback.className = 'model-status';
    feedback.textContent = 'Saving…';
    try {
      const saved = await request('POST', null, changes, '/selections');
      if (saved.review) {
        data.reviewPreference = saved.review;
        review = reviewDefault(data);
        resetting = primary.touched = false;
      }
      if (saved.cwe) {
        data.cwePreference = saved.cwe;
        cwe = classifier(data);
        mapping.touched = false;
        if (!cwe.choice) mapping.picker.replaceChildren();
      }
      update();
      feedback.classList.add('saved');
      feedback.textContent = 'Changes saved.';
    } catch (error) {
      feedback.classList.add('error');
      feedback.textContent = error.message;
    } finally {
      controls.disabled = false;
    }
  };
  return form;
}

function input(value = '') {
  const node = el('input', '');
  node.required = true;
  node.autocomplete = 'off';
  node.spellcheck = false;
  node.value = value;
  return node;
}

function settings({ name, endpoint, flavour, tokenEnv, maxConcurrentRequests, source, models }) {
  return { name, endpoint, flavour, tokenEnv, maxConcurrentRequests, source, ...(source === 'static' && { models }) };
}

export function renderCatalog(catalog, icon, setAction, tab) {
  function editor(title, fields, submit, { remove = false } = {}) {
    const cancel = button('Cancel', () => dialog.close());
    const save = el('button', remove ? 'button danger' : 'button primary', remove ? 'Delete' : 'Save');
    const feedback = status();
    const controls = el('fieldset', 'editor-fields', fields);
    const actions = el('fieldset', 'row', cancel, save);
    const form = el('form', '', el('h2', '', title), controls, feedback, actions);
    const dialog = el('dialog', 'model-editor', form);
    dialog.setAttribute('aria-label', title);
    dialog.onclose = () => dialog.remove();
    dialog.oncancel = event => { if (controls.disabled) event.preventDefault(); };
    cancel.autofocus = remove;
    form.onsubmit = async event => {
      event.preventDefault();
      controls.disabled = actions.disabled = true;
      feedback.textContent = remove ? 'Deleting…' : 'Saving…';
      try {
        await submit();
      } catch (error) {
        controls.disabled = actions.disabled = false;
        feedback.textContent = error.message;
        return;
      }
      dialog.close();
      load(remove ? 'Deleted.' : 'Saved.');
    };
    catalog.append(dialog);
    dialog.showModal();
  }

  function editProvider(provider) {
    const name = input(provider?.name);
    const endpoint = input(provider?.endpoint);
    endpoint.type = 'url';
    const flavour = el('select', '', new Option('OpenAI', 'openai'), new Option('Anthropic', 'anthropic'));
    flavour.value = provider?.flavour ?? 'openai';
    const tokenEnv = input(provider?.tokenEnv);
    tokenEnv.pattern = '[A-Za-z_][A-Za-z0-9_]*';
    tokenEnv.title = 'Enter an environment variable name, not a token.';
    const limit = input(provider?.maxConcurrentRequests ?? 1);
    limit.name = 'maxConcurrentRequests';
    limit.type = 'number';
    limit.min = '1';
    limit.max = String(Number.MAX_SAFE_INTEGER);
    limit.step = '1';
    const source = el('select', '', new Option('Static', 'static'), new Option('Dynamic', 'dynamic'));
    source.value = provider?.source ?? 'static';
    const note = status();
    source.onchange = () => {
      note.textContent = source.value === 'static' ? 'Manage individual model IDs after saving.' :
        provider?.models.length ? 'Switching to dynamic removes the saved model IDs and discovers models on demand.' :
          'Discover read-only model IDs from the provider on demand.';
    };
    source.onchange();
    editor(provider ? 'Edit provider' : 'Add provider', [
      el('label', '', 'Provider name', name), el('label', '', 'Base URL', endpoint),
      el('label', '', 'API flavour', flavour), el('label', '', 'Token environment variable', tokenEnv,
        el('small', '', 'Variable name only. Never enter a token.')),
      el('label', '', 'Max concurrent requests', limit),
      el('label', '', 'Model source', source), note,
    ], () => {
      if (!name.value.trim()) throw new Error('Enter a provider name.');
      const data = settings({ name: name.value, endpoint: endpoint.value, flavour: flavour.value,
        tokenEnv: tokenEnv.value, maxConcurrentRequests: limit.valueAsNumber,
        source: source.value, models: provider?.models ?? [] });
      return request(provider ? 'PUT' : 'POST', provider, data);
    });
  }

  function editModel(provider, model) {
    const id = input(model?.id);
    editor(model ? 'Edit model' : 'Add model', [el('p', '', provider.name),
      el('label', '', 'Model ID', id, el('small', '', 'Use the exact, case-sensitive API ID.'))], () => {
      if (!id.value || id.value.trim() !== id.value) throw new Error('Enter an ID without leading or trailing spaces.');
      if (provider.models.some(m => m !== model && m.id === id.value)) {
        throw new Error('This provider already has a model with that ID.');
      }
      const next = { id: id.value };
      const models = model ? provider.models.map(m => m === model ? next : m) : [...provider.models, next];
      return request('PUT', provider, { ...settings(provider), models });
    });
  }

  function group(provider, { editable, discoveryEnabled, providers }) {
    const { name, endpoint, tokenEnv, flavour, source, models } = provider;
    const problem = providerProblem(provider, discoveryEnabled);
    const dynamic = source === 'dynamic';
    function deleteProvider() {
      editor('Delete provider?', [el('p', '', `Remove ${name} and its models? Earlier runs will not change.`),
        providers.length === 1 ? el('p', 'notice', 'This is the last provider. The catalog will stay empty until the next startup, when the initial providers will be loaded again.') : null],
      () => request('DELETE', provider), { remove: true });
    }
    function row(model, reasons) {
      const { id } = model;
      const reason = unavailable(reasons, id);
      function deleteModel() {
        editor('Delete model?', el('p', '', `Remove ${modelLabel(id)} (`, el('code', '', id), `) from ${name}? Earlier runs will not change.`),
          () => request('PUT', provider, { ...settings(provider), models: models.filter(m => m !== model) }), { remove: true });
      }
      return el('li', 'spread model-entry', el('div', '', el('strong', '', modelLabel(id)), el('code', '', id),
        reason ? el('p', 'model-warning', reason) : null),
      editable && !dynamic ? el('div', 'row',
        button('Edit', () => editModel(provider, model), `Edit model ${id} for ${name}`),
        button('Delete', deleteModel, `Delete model ${id} for ${name}`)) : null);
    }
    const list = el('ul', 'model-list');
    function show(results, reasons) {
      list.replaceChildren(...results.map(model => row(model, reasons)));
    }
    const card = el('section', 'card provider', el('div', 'spread',
      el('div', 'row', el('h2', '', name), el('span', 'chip', dynamic ? 'Dynamic' : 'Static')),
      editable ? el('div', 'row', button('Edit', () => editProvider(provider), `Edit provider ${name}`),
        button('Delete', deleteProvider, `Delete provider ${name}`)) : null),
    el('dl', 'provider-details', el('dt', '', 'Base URL'), el('dd', '', endpoint),
      el('dt', '', 'API flavour'), el('dd', '', flavour), el('dt', '', 'Token variable'), el('dd', '', el('code', '', tokenEnv)),
      el('dt', '', 'Max concurrent requests'), el('dd', '', provider.maxConcurrentRequests)),
    problem ? el('p', 'notice', `Unavailable for runs: ${problem}`) : null);
    if (dynamic) {
      if (problem) return card;
      const info = el('div', '');
      const details = el('details', '', el('summary', '', icon('down'), 'Discover models', el('small', '', 'Read-only')), info, list);
      details.ontoggle = () => {
        if (details.open) discovery(info, provider, show);
        else info.replaceChildren();
      };
      card.append(details);
    } else {
      show(models, provider.unavailable);
      card.append(el('div', 'spread model-heading', el('h3', '', `Models (${models.length})`),
        editable ? button('Add model', () => editModel(provider), `Add model to ${name}`) : null),
      models.length ? list : status('No models configured.'));
    }
    return card;
  }

  async function load(result) {
    const message = status('Loading providers…');
    setAction();
    catalog.replaceChildren(message);
    try {
      const data = await request('GET');
      const { editable, providers } = data;
      message.textContent = result || '';
      if (!editable) setAction(null);
      if (tab !== 'providers') {
        catalog.append(modelSettings(data, () => load()));
        if (tab === 'cwe') catalog.querySelector('.classification').scrollIntoView({ block: 'nearest' });
        return;
      }
      if (editable) setAction(button('Add provider', () => editProvider()));
      if (!providers.length) {
        catalog.append(el('section', 'card', el('h2', '', 'No providers configured'),
          el('p', '', editable ? 'Add a provider to configure review models.' : 'The model catalog is read-only.')));
      }
      catalog.append(...providers.map(p => group(p, data)));
    } catch (error) {
      message.textContent = `Could not load providers. ${error.message}`;
      catalog.append(button('Retry', () => load()));
    }
  }
  load();
}
