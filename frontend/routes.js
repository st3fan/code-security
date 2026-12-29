export const projectPath = slug => `/projects/${slug}`;
export const historyPath = slug => `${projectPath(slug)}/runs`;
export const findingPath = (slug, id) => `${projectPath(slug)}/findings/${id}`;

const uuid = /^[0-9a-f]{32}$/;

export function runPath(slug, runId) {
  const prefix = `${slug}-`;
  let id = runId;
  if (runId.startsWith(prefix) && uuid.test(runId.slice(prefix.length))) {
    id = runId.slice(prefix.length);
  } else if (runId === 'new' || uuid.test(runId)) {
    // A literal historical ID can collide with the dialog or a shortened manual ID.
    id = `~${runId}`;
  }
  return `${historyPath(slug)}/${id}`;
}

export function parsePath(path) {
  const url = new URL(path, location.href);
  const [, root, slug, collection, id, ...parts] = decodeURI(url.pathname).split('/');
  if (root === 'queue') return { queue: true };
  if (root === 'configuration') return { configuration: slug };
  if (root !== 'projects') return { home: true };
  if (!collection || collection === 'findings') return { slug, finding: id, severity: url.searchParams.get('severity') };
  if (!id || id === 'new') return { slug, history: true, confirm: id === 'new' };
  const run = uuid.test(id) ? `${slug}-${id}` : id.replace(/^~/, '');
  const section = parts[0] === 'chapters' ? parts[1] : parts.join('/') || 'summary';
  const severity = parts[0] === 'observations' ? url.searchParams.get('severity') : null;
  return { slug, run, section, severity };
}
