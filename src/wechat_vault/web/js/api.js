export async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  if (res.status === 401) {
    location.href = '/login';
    throw new Error('401 需要登录');
  }
  if (!res.ok) {
    let msg = '';
    try {
      const data = await res.json();
      msg = data.detail ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)) : '';
    } catch {
      msg = await res.text().catch(() => '');
    }
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json();
}

export async function postJson(path, body = {}) {
  return api(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}
