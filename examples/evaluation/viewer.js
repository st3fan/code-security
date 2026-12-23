
const { digest, reports } = JSON.parse(document.querySelector('#data').textContent);
const setId = document.querySelector('#set');
setId.textContent = 'Set ' + digest.slice(0, 10);
setId.title = digest;

// Keep each pane mounted so its reading position and notes follow the report.
const panes = document.querySelector('main');
const missing = [];
for (const [key, markdown] of Object.entries(reports)) {
  const body = prose(markdown) ?? el('div', 'prose');
  const note = el('textarea', '');
  note.name = key;
  note.rows = 2;
  note.placeholder = 'Give a specific example from report ' + key + '…';
  if (!body.textContent.trim()) {
    missing.push(key);
    body.textContent = 'Report unavailable.';
    note.disabled = true;
  }
  body.tabIndex = 0;
  const pane = el('article', '', el('h2', '', 'Report ', el('span', '', key)), body,
    el('label', '', 'Notes on ' + key, note));
  pane.id = key;
  panes.append(pane);
}

const pairs = document.querySelector('#pairs');
function compare(pair) {
  for (const pane of panes.children) pane.hidden = !pair.includes(pane.id);
  for (const button of pairs.children) button.setAttribute('aria-pressed', button.value === pair);
}
for (const pair of ['AB', 'AC', 'AD', 'BC', 'BD', 'CD']) {
  const button = el('button', '', pair[0] + ' / ' + pair[1]);
  button.value = pair;
  button.onclick = () => compare(pair);
  pairs.append(button);
}
compare('AB');

const status = document.querySelector('#status');
const download = document.querySelector('#download');
const choices = document.querySelector('fieldset');
if (missing.length) {
  status.textContent = 'Cannot score — missing report: ' + missing.join(', ');
} else {
  const fields = [...panes.querySelectorAll('textarea')];
  choices.disabled = false;
  document.oninput = () => {
    const count = fields.filter(note => note.value.trim()).length;
    status.textContent = count + ' of 4 notes';
    download.disabled = count !== 4 || !choices.querySelector(':checked');
  };
  download.onclick = () => {
    const preference = choices.querySelector(':checked').value;
    const notes = Object.fromEntries(fields.map(note => [note.name, note.value.trim()]));
    const json = JSON.stringify({ digest, preference, notes }, null, 2);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
    link.download = 'preference.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
}
