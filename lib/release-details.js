import { fetchSource } from './http.js';
import { advisory, osvPackage, readOsv, uniqueAdvisories } from './release-advisories.js';
import { vendorReleaseDetails } from './vendor-release-details.js';

const refreshInterval = 24 * 60 * 60 * 1000;

function detailReader(request, deadline) {
  const responses = new Map();
  return (url, format, payload) => {
    const body = payload ? JSON.stringify(payload) : undefined;
    const key = body ? `${url} ${body}` : url;
    if (!responses.has(key)) {
      responses.set(key, (async () => {
        deadline.throwIfAborted();
        const signal = AbortSignal.any([deadline, AbortSignal.timeout(4_000)]);
        const response = await fetchSource(url, (target, options) => request(target, {
          ...options, signal,
          ...(body && { method: 'POST', body, headers: { ...options.headers, 'Content-Type': 'application/json' } }),
        }));
        if (format === 'json') return response.json();
        const text = await response.text();
        signal.throwIfAborted();
        if (format === 'text') return text;
        const { JSDOM } = await import('jsdom');
        signal.throwIfAborted();
        return JSDOM.fragment(text);
      })());
    }
    return responses.get(key);
  };
}

async function readDetails(item, entry, read, checkedAt) {
  const { version } = entry.release;
  const prior = entry.details?.version === version ? entry.details : null;
  const vendor = vendorReleaseDetails(item, version, read);
  const pkg = osvPackage(item);
  const githubNotes = entry.release.notes;
  const notesFixes = githubNotes?.fixedCves?.length
    ? Promise.resolve(githubNotes.fixedCves.map((id) => advisory(id, githubNotes.url))) : undefined;
  const tasks = {
    notes: vendor.notes,
    fixed: pkg ? readOsv(read, pkg, version, item.source, 'fixed') : vendor.fixed ?? notesFixes,
    affected: pkg ? readOsv(read, pkg, version, item.source, 'affected') : vendor.affected,
  };
  const results = await Promise.allSettled(Object.values(tasks));
  const [notes, fixed, affected] = results;
  const group = (key, result) => {
    if (!tasks[key]) return { status: 'unsupported', advisories: [] };
    if (result.status === 'rejected') return { advisories: [], ...prior?.[key], status: 'unavailable' };
    return { status: 'checked', advisories: uniqueAdvisories(result.value), checkedAt };
  };
  const failed = results.some((result) => result.status === 'rejected');
  return {
    version, attemptedAt: checkedAt, failed,
    notes: notes.status === 'fulfilled' ? notes.value ?? null : prior?.notes ?? null,
    fixed: group('fixed', fixed), affected: group('affected', affected),
  };
}

export async function refreshReleaseDetails({ entries, previousEntries, catalog, checkedAt, signal, request = fetch }) {
  const timestamp = Date.parse(checkedAt);
  const due = catalog.flatMap((item) => {
    const entry = entries[item.id];
    if (!entry?.release) return [];
    const detail = entry.details?.version === entry.release.version ? entry.details : null;
    const attemptedAt = Date.parse(detail?.attemptedAt ?? '') || 0;
    if (!detail?.failed && timestamp - attemptedAt < refreshInterval) return [];
    return [{ item, entry, attemptedAt, changed: previousEntries[item.id]?.release?.version !== entry.release.version }];
  }).sort((a, b) => Number(b.changed) - Number(a.changed) || a.attemptedAt - b.attemptedAt);

  const read = detailReader(request, signal);
  const details = {};
  let next = 0;
  async function worker() {
    while (!signal.aborted && next < due.length) {
      const { item, entry } = due[next++];
      details[item.id] = await readDetails(item, entry, read, checkedAt);
    }
  }
  await Promise.all(Array.from({ length: Math.min(6, due.length) }, worker));
  return details;
}
