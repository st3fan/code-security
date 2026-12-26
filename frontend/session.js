let session;

// A different identity or role invalidates the entire reader, including cached
// reviews, open editors and confirmations. Never replay a write after login.
export async function checkSession() {
  const response = await fetch('/v1/session');
  if (!response.ok) {
    if ([401, 403, 503].includes(response.status)) location.reload();
    throw new Error('Could not verify access.');
  }
  const next = await response.json();
  if (session && ['subject', 'role', 'run', 'development'].some(key => session[key] !== next[key])) {
    location.reload();
    throw new Error('Your access changed.');
  }
  session = next;
  return session;
}

export async function api(url, options) {
  const response = await fetch(url, options);
  if (response.status === 401 || (response.status === 503 && response.headers.get('content-type')?.startsWith('text/html'))) {
    location.reload();
  } else if (response.status === 403) {
    await checkSession();
  }
  return response;
}
