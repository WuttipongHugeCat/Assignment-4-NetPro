export async function api(path, body, method) {
  const url = path.startsWith('http') ? path : `/api${path.startsWith('/') ? path : `/${path}`}`;
  const r = await fetch(url, {
    method: method || (body ? 'POST' : 'GET'),
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  let d = null;
  try {
    d = await r.json();
  } catch {}
  if (!r.ok) {
    throw new Error(
      d && d.detail
        ? typeof d.detail === 'string'
          ? d.detail
          : JSON.stringify(d.detail)
        : r.statusText
    );
  }
  return d;
}
