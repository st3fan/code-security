import { button, cweLabel, cweMapping, el } from './content.js';

export async function cweConfiguration() {
  try {
    const response = await fetch('/v1/cwe/configuration', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (response.ok) {
      const { endpoint, problem } = await response.json();
      return { endpoint: problem ? null : endpoint, problem };
    }
  } catch {
    // Use the same message for network failures and unsuccessful responses.
  }
  return { endpoint: null, problem: 'Could not load the worker’s CWE MCP settings.' };
}

async function lookup(query) {
  const response = await fetch(`/v1/cwe?q=${encodeURIComponent(query)}`, { cache: 'no-store' });
  if (!response.ok) throw new Error();
  return response.json();
}

export function effectiveCwe(original, correction) {
  if (!original || !correction || correction.action === 'restore') return original;
  return { ...correction, original, status: correction.action === 'clear' ? 'cleared' : 'matched' };
}

export function editableMapping(cwe, runId, observationId, local, refresh) {
  const mapping = cweMapping(cwe);
  if (!mapping || !local?.editable) return mapping;
  const change = button('Change CWE', open);
  mapping.append(change);
  return mapping;

  async function open() {
    const input = el('input');
    input.type = 'search';
    input.placeholder = 'ID or keyword, e.g. CWE-862';
    input.maxLength = 120;
    input.setAttribute('aria-label', 'Search CWE catalog');
    const submitSearch = el('button', 'button', 'Search');
    const search = el('form', 'row', input, submitSearch);
    input.disabled = submitSearch.disabled = true;
    const availability = el('small', '', 'Checking CWE MCP settings…');
    const status = el('p', '');
    status.role = 'status';
    const results = el('div', 'cwe-results');
    const preview = el('p', 'cwe-preview');
    const save = button('Save CWE', () => submit('replace', selected));
    save.classList.add('primary');
    save.disabled = true;
    const cancel = button('Cancel', () => dialog.close());
    cancel.autofocus = true;
    const actions = el('div', 'row',
      cwe.status !== 'cleared' ? button('Clear CWE', () => submit('clear')) : null,
      cwe.original && button('Restore original', () => submit('restore')),
      cancel, save);
    const dialog = el('dialog', 'cwe-editor', el('h2', '', 'Change CWE'),
      el('p', '', 'Current: ', cweLabel(cwe)), availability, search, status, results, preview,
      el('small', '', 'Changes apply to this observation only. The original JSON export stays unchanged.'), actions);
    dialog.setAttribute('aria-label', 'Change CWE');
    mapping.append(dialog);
    dialog.onclose = () => dialog.remove();
    dialog.showModal();
    let selected;
    let request = 0;
    const { endpoint } = await cweConfiguration();
    if (!dialog.open || request) return;
    if (!endpoint) {
      availability.textContent = 'CWE MCP is unavailable. Search and replacement are disabled.';
      return;
    }
    availability.textContent = `Search sends only your query or CWE ID to ${endpoint}.`;
    input.disabled = submitSearch.disabled = false;
    if (document.activeElement === cancel) input.focus();
    function reset() {
      request++;
      selected = undefined;
      save.disabled = true;
      results.replaceChildren();
      preview.textContent = status.textContent = '';
    }
    input.oninput = reset;
    search.onsubmit = async event => {
      event.preventDefault();
      reset();
      const query = input.value.trim();
      if (!query) return input.focus();
      const token = request;
      status.textContent = 'Searching…';
      try {
        const matches = await lookup(query);
        if (token !== request) return;
        status.textContent = matches.length ? 'Select a definition to preview it.' : 'No matches. Try another ID or keyword.';
        for (const match of matches) {
          const radio = el('input');
          radio.type = 'radio';
          radio.name = 'weakness';
          radio.onchange = async () => {
            const token = ++request;
            save.disabled = true;
            preview.textContent = 'Loading definition…';
            try {
              const definition = match.description ? match : (await lookup(match.id))[0];
              if (token !== request) return;
              if (definition?.id !== match.id || !definition.description) throw new Error();
              selected = match.id;
              preview.textContent = definition.description;
              save.disabled = false;
            } catch {
              if (token === request) {
                radio.checked = false;
                preview.textContent = 'Could not load this definition. Select again to retry.';
              }
            }
          };
          results.append(el('label', '', radio, cweLabel({ ...match, status: 'matched' })));
        }
        results.querySelector('input')?.focus();
      } catch {
        if (token === request) status.textContent = 'Could not search the catalog. Try again.';
      }
    };

    async function submit(action, id) {
      request++;
      const revision = local.corrections[observationId]?.revision ?? 0;
      const controls = [...dialog.querySelectorAll('button, input')].filter(node => !node.disabled);
      controls.forEach(node => node.disabled = true);
      dialog.oncancel = event => event.preventDefault();
      status.textContent = 'Saving…';
      try {
        const response = await fetch(`/v1/runs/${encodeURIComponent(runId)}/cwe/${encodeURIComponent(observationId)}`, {
          method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ revision, action, id }),
        });
        if (response.status === 409) {
          status.textContent = 'This CWE changed elsewhere. Reload the page before editing again.';
          return;
        }
        if (!response.ok) throw new Error();
        local.corrections[observationId] = await response.json();
        dialog.close();
        refresh();
      } catch {
        status.textContent = 'Could not confirm the change. Reload to check the saved CWE.';
      } finally {
        controls.forEach(node => node.disabled = false);
        dialog.oncancel = null;
      }
    }
  }
}
