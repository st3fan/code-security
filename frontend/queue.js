import { button, duration, el, engineName, label, scanStatus, scanTime, stageProgress } from './content.js';
import { runPath } from './routes.js';

const eligible = scan => scan.cancellable && !scan.cancelling;
const key = scan => `${scan.project}:${scan.runId}`;

function runList(scans) {
  const list = el('ul', 'queue-targets', scans.map(scan =>
    el('li', '', el('strong', '', scan.name), el('code', '', scan.runId))));
  list.tabIndex = 0;
  return list;
}

export function renderQueue(main, icon, refresh) {
  let scans;
  let submitting = false;
  let unresolved = [];
  let counts;
  const all = button('Cancel all', () => confirm(scans.filter(eligible), true));
  all.disabled = true;
  all.setAttribute('aria-haspopup', 'dialog');
  const results = el('section', 'card queue-results');
  results.tabIndex = -1;
  results.setAttribute('role', 'status');
  const message = el('strong', '');
  const retry = button('Retry', async () => {
    retry.textContent = 'Refreshing…';
    await refresh();
    retry.textContent = 'Retry';
  });
  const warning = el('div', 'notice', icon('gap'), message, retry);
  warning.hidden = results.hidden = true;
  const list = el('div', 'stack', el('p', 'card', 'Loading scan queue…'));
  let recent = [];
  let failedOnly = false;
  const showAll = button('All', () => showRecent(false));
  const showFailed = button('Failed', () => showRecent(true));
  const rows = el('div', 'recent-rows');
  const history = el('section', 'card queue-recent',
    el('div', 'spread', el('h2', 'row', icon('history'), 'Recently finished'),
      el('div', 'row', showAll, showFailed)), rows);
  const unavailable = el('p', 'notice', icon('gap'), 'Could not refresh recently finished scans. Retrying automatically.');
  history.hidden = unavailable.hidden = true;
  main.replaceChildren(el('div', 'spread queue-heading', el('h1', '', 'Scan queue'), all),
    el('p', 'queue-note', 'Running and queued scans show oldest requests first. Scans may start in a different order.'),
    el('div', 'stack queue-content', warning, results, list, unavailable, history));

  function showRecent(onlyFailures) {
    failedOnly = onlyFailures;
    const failures = recent.filter(scan => scanStatus(scan) === 'failed');
    showAll.textContent = `All ${recent.length}`;
    showFailed.textContent = `Failed ${failures.length}`;
    showAll.setAttribute('aria-pressed', !failedOnly);
    showFailed.setAttribute('aria-pressed', failedOnly);
    const focused = document.activeElement;
    const path = rows.contains(focused) && focused.href;
    rows.replaceChildren(...(failedOnly ? failures : recent).map(scan => {
      const status = scanStatus(scan);
      const report = status === 'complete' && scan.published;
      const action = report ? 'Report' : 'Progress';
      const link = el('a', 'row', action, icon('arrow'));
      link.href = runPath(scan.project, scan.runId) + (report ? '' : '/progress');
      const time = scanTime(scan.finishedAt);
      link.setAttribute('aria-label', `${action} for ${scan.name}, finished ${time.textContent}`);
      return el('article', 'recent-scan',
        el('div', '', el('h3', '', scan.name), scan.startedAt ?
          el('p', '', 'Duration ', duration(scan.startedAt, scan.finishedAt)) : null),
        el('span', `chip ${status}`, label(status)), time, link);
    }));
    if (!rows.childElementCount) rows.append(el('p', '', 'No failures among the most recent scans.'));
    history.hidden = !recent.length;
    if (path) {
      const link = [...rows.querySelectorAll('a')].find(a => a.href === path);
      (link ?? (history.hidden ? main : showAll)).focus({ preventScroll: true });
    }
  }

  function controls() {
    const disabled = submitting || !warning.hidden;
    all.disabled = disabled || !scans?.some(eligible);
    for (const cancel of list.querySelectorAll('button')) cancel.disabled = disabled;
  }

  function row(scan) {
    const progress = el('a', '', 'Progress', icon('arrow'));
    progress.href = `${runPath(scan.project, scan.runId)}/progress`;
    progress.setAttribute('aria-label', `Progress for ${scan.name}`);
    const actions = el('div', 'row', progress);
    if (eligible(scan)) {
      const cancel = button('Cancel scan', () => confirm([scan]), `Cancel scan for ${scan.name}`);
      cancel.setAttribute('aria-haspopup', 'dialog');
      actions.append(cancel);
    }
    const heading = el('div', 'row', el('h3', '', scan.name),
      scan.cancelling ? el('span', 'chip cancelling', 'Cancelling') : null);
    const meta = el('div', 'meta', el('span', '', icon('clock'), 'Requested ', scanTime(scan.requestedAt)),
      el('span', '', icon('engine'), engineName(scan.engine) ?? 'Engine unavailable'),
      el('span', '', icon('models'), `${scan.provider} · ${scan.model}`));
    const info = el('div', '', heading, meta);
    if (scan.state === 'running') {
      const { rail, phase, wait } = stageProgress(scan);
      const current = scan.progress?.current;
      // The adjacent stage name and count describe the compact rail.
      rail?.setAttribute('aria-hidden', 'true');
      const activity = wait ?? (!scan.progress ? 'Waiting for the first review checkpoint.' :
        current ? scan.progress.updates[0]?.message : null);
      const elapsed = scan.startedAt ? el('span', 'elapsed') : null;
      if (elapsed) elapsed.dataset.start = scan.startedAt;
      info.append(el('div', `queue-progress${wait ? ' waiting' : ''}`,
        el('div', 'row', current ? rail : null, current ? el('strong', '', label(current)) : null,
          phase ? el('span', '', phase) : null, elapsed),
        activity ? el('p', '', activity) : null));
    }
    return el('article', 'spread queue-scan', info, actions);
  }

  function group(state, title, image) {
    const items = scans.filter(scan => scan.state === state);
    if (!items.length) return null;
    return el('section', 'card queue-group', el('h2', 'row', icon(image), title,
      el('span', `chip ${state}`, items.length)), items.map(row));
  }

  function update(next, finished) {
    if (!Array.isArray(next)) return failed();
    const loaded = Array.isArray(finished);
    unavailable.hidden = loaded;
    // The two reads can straddle a finish. Never show a run in both lists.
    const active = new Set(next.map(key));
    const visible = (loaded ? finished : recent).filter(scan => !active.has(key(scan)));
    if (JSON.stringify(visible) !== JSON.stringify(recent)) {
      recent = visible;
      showRecent(failedOnly);
    }
    if (document.activeElement === retry) main.focus({ preventScroll: true });
    warning.hidden = true;
    list.hidden = false;
    // A refresh can confirm a pending stop after a lost POST response.
    if (!submitting && unresolved.length) {
      const pending = new Map(next.filter(scan => scan.cancelling).map(scan => [key(scan), 'cancelling']));
      if (unresolved.some(scan => pending.has(key(scan)))) report(pending);
    }
    // Don't interrupt keyboard navigation or announce unchanged rows on every poll.
    if (JSON.stringify(next) !== JSON.stringify(scans)) {
      const focused = document.activeElement;
      const path = focused.closest('.queue-scan')?.querySelector('a').href;
      scans = next;
      if (scans.length) list.replaceChildren(...[
        group('running', 'Running', 'progress'), group('queued', 'Queued', 'clock'),
      ].filter(Boolean));
      else list.replaceChildren(el('section', 'card queue-empty', icon('queue'),
        el('h2', '', 'No active scans'), el('p', '', 'New scans will appear here automatically.')));
      if (path) {
        const progress = [...list.querySelectorAll('a')].find(link => link.href === path);
        const target = progress?.parentElement.querySelector(focused.tagName);
        (target ?? progress ?? main).focus();
      }
    }
    // Time advances even when the checkpoint and the rest of the row haven't changed.
    for (const elapsed of list.querySelectorAll('.elapsed')) {
      elapsed.textContent = `${duration(elapsed.dataset.start)} elapsed`;
    }
    controls();
  }

  function failed() {
    if (warning.hidden) message.textContent = scans ? 'Refresh failed. The queue may be out of date.' : 'Could not load the scan queue.';
    warning.hidden = false;
    list.hidden = !scans?.length;
    if (document.activeElement === all || list.contains(document.activeElement) && document.activeElement.matches('button')) retry.focus();
    controls();
  }

  // Polling replaces the visible rows, never the selection captured by this dialog.
  function confirm(targets, bulk = false) {
    const title = bulk ? 'Cancel all eligible scans?' : 'Cancel scan?';
    const queued = targets.filter(scan => scan.state === 'queued').length;
    const keep = button('Keep scanning', () => dialog.close());
    keep.autofocus = true;
    const cancel = button(bulk && targets.length > 1 ? `Cancel all ${targets.length} scans` : 'Cancel scan', () => {
      dialog.close();
      counts = { cancelled: 0, cancelling: 0, finished: 0 };
      unresolved = targets;
      submit();
    });
    cancel.classList.add('danger');
    const explanation = el('div', '',
      el('p', '', bulk ? 'Only the listed scans will be stopped, even if they start while this dialog is open.' :
        queued ? 'This scan will be stopped even if it starts while this dialog is open.' :
          'The worker will stop this scan. Saved work will remain in Run history.'),
      el('div', 'notice', icon('gap'), 'Requests already sent may still incur charges.'));
    explanation.id = 'cancel-explanation';
    const dialog = el('dialog', 'queue-dialog', el('h2', '', title),
      bulk ? el('p', '', `${queued} queued · ${targets.length - queued} running`) : null,
      runList(targets), explanation, el('div', 'row', keep, cancel));
    dialog.setAttribute('aria-label', title);
    dialog.setAttribute('aria-describedby', explanation.id);
    dialog.onclose = () => {
      dialog.remove();
      if (list.isConnected && document.activeElement === document.body) main.focus();
    };
    main.append(dialog);
    dialog.showModal();
  }

  async function submit() {
    submitting = true;
    controls();
    results.hidden = false;
    results.replaceChildren(el('p', '', 'Requesting cancellation…'));
    results.focus();
    const runs = unresolved.map(({ project, runId }) => ({ project, runId }));
    const outcomes = new Map();
    try {
      const response = await fetch('/v1/queue/cancel', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ runs }), signal: AbortSignal.timeout(30000),
      });
      if (response.ok) {
        for (const item of await response.json()) outcomes.set(key(item), item.outcome);
      }
    } catch {
      // A lost response doesn't mean the operation failed. Retry the same IDs.
    }
    if (!results.isConnected) return;
    submitting = false;
    report(outcomes);
    refresh();
  }

  function report(outcomes) {
    unresolved = unresolved.filter(scan => {
      const outcome = outcomes.get(key(scan));
      if (!Object.hasOwn(counts, outcome)) return true;
      counts[outcome]++;
      return false;
    });
    if (results.contains(document.activeElement)) results.focus();
    results.replaceChildren(el('h2', '', 'Status at cancellation request'), el('p', '',
      `${counts.cancelled} cancelled · ${counts.cancelling} cancelling · ${counts.finished} already finished · ${unresolved.length} unconfirmed`));
    if (unresolved.length) results.append(runList(unresolved), button('Retry unconfirmed', submit));
  }

  return { update, failed };
}
