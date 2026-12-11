export async function fetchSource(url, request = fetch) {
  const response = await request(url, {
    cache: 'no-store',
    signal: AbortSignal.timeout(10_000),
    headers: { 'User-Agent': 'Technology Release Watch/1.0' },
  });
  if (!response.ok) throw new Error(`Source returned HTTP ${response.status}`);
  return response;
}

export function publicUrl(value, base) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const url = new URL(value, base);
    if (url.protocol !== 'https:' || url.username || url.password) return null;
    url.hash = '';
    return url.href;
  } catch {
    return null;
  }
}
