export const projectPath = slug => `/projects/${slug}`;
export const historyPath = slug => `${projectPath(slug)}/runs`;
export const findingPath = (slug, id) => `${projectPath(slug)}/findings/${id}`;

export const observationTags = {
  security: 'Security', 'ci-cd': 'CI/CD', 'test-coverage': 'Test Coverage', hardening: 'Hardening',
};

export function observationQuery(severity, tags) {
  const params = new URLSearchParams();
  if (severity) params.set('severity', severity);
  for (const tag of tags) params.append('tag', tag);
  return params.size ? `?${params}` : '';
}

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
  const severity = url.searchParams.get('severity');
  const tags = Object.keys(observationTags).filter(tag => url.searchParams.has('tag', tag));
  if (!collection || collection === 'findings') return { slug, finding: id, severity, tags };
  if (!id || id === 'new') return { slug, history: true, confirm: id === 'new' };
  const run = uuid.test(id) ? `${slug}-${id}` : id.replace(/^~/, '');
  const section = parts[0] === 'chapters' ? parts[1] : parts.join('/') || 'summary';
  const observations = parts[0] === 'observations' || parts[0] === 'recommendations';
  return { slug, run, section, severity: observations ? severity : null, tags: observations ? tags : [] };
}
