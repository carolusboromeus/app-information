import assert from 'node:assert/strict';
import { test } from 'node:test';
import { dashboardList, listOptions, releaseDetail, releaseOverview } from '../lib/dashboard-data.js';
import { emptySecurityAlerts, updateSecurityAlerts } from '../lib/security-alert-sync.js';
import { contentJob, createStore, releaseJob, securityAlertJob, SnapshotConflict } from '../lib/storage.js';
import { emptyReleases } from '../lib/sync.js';

const checkedAt = '2026-12-30T03:00:00.000Z';
const cve = 'CVE-2026-12345';
const release = { version: '8.5.2', url: 'https://www.php.net/' };
const details = { version: release.version, fixed: { advisories: [{ id: cve }, { id: 'GHSA-xxxx' }] } };

test('only a sync initializes a missing schema, then retries the read', async () => {
  const calls = [];
  const run = async (queries, options) => {
    calls.push({ queries, options });
    if (calls.length === 1) throw Object.assign(new Error(), { code: '42P01' });
    if (calls.length === 2) return [];
    return [[{ revision: 0, sources: {}, lease: null, checked_at: null }], [], [], []];
  };
  const state = await createStore(run).read(releaseJob, emptyReleases);
  assert.equal(state.revision, 0);
  assert.equal(calls.length, 3);
  assert.equal(calls[0].options.readOnly, true);
  assert.deepEqual(calls[0], calls[2]);
  assert.match(calls[1].queries[0][0], /pg_advisory_xact_lock/);
  assert.equal(calls[1].queries.filter(([sql]) => sql.includes('CREATE TABLE IF NOT EXISTS')).length, 10);
  calls.length = 0;
  assert.equal((await releaseOverview(run)).unavailable, false);
  assert.equal(calls.length, 1);
  const offline = createStore(async () => { throw new Error('offline'); });
  await assert.rejects(offline.read(releaseJob, emptyReleases), /offline/);
});

test('saves releases, CVE links and outbox under the same revision and limits lease and ack writes', async () => {
  let batch;
  const store = createStore(async (queries) => {
    batch = queries;
    return [[{ revision: 8 }]];
  });
  const state = {
    checkedAt, lock: { id: 'worker' }, entries: { php: { release, details, baseline: release.version, successfulAt: checkedAt } },
    cveRecords: { [cve]: { record: { summary: 'Details' }, checkedAt, attemptedAt: checkedAt } },
    pending: [{ id: 'php:8.5.2' }],
  };
  const data = (table) => JSON.parse(batch.find(([sql]) => sql.startsWith('INSERT INTO bulletin.' + table))[1][0]);
  assert.equal(await store.write(releaseJob, state, 7), 8);
  assert.match(batch[0][0], /bulletin.advance/);
  assert.deepEqual(batch[0][1], ['releases', 7, JSON.stringify(state.lock)]);
  assert.equal(data('release_history')[0].version, release.version);
  assert.deepEqual(data('release_cves'), [{ id: 'php', version: release.version, relation: 'fixed', cve }]);
  assert.equal(data('cve_records')[0].record.summary, 'Details');
  assert.ok(batch.some(([sql]) => sql.includes('telegram_outbox')));
  await store.write(releaseJob, state, 7, 'lease');
  assert.equal(batch.length, 1);
  await store.write(releaseJob, { ...state, pending: [] }, 7, 'ack');
  assert.ok(batch.slice(1).every(([sql]) => sql.includes('telegram_outbox')));
  const stale = createStore(async () => { throw Object.assign(new Error(), { code: 'P4010' }); });
  await assert.rejects(stale.write(releaseJob, state, 7), SnapshotConflict);
});

test('sync reads only CVE refresh metadata, release detail reads the selected records', async () => {
  const store = createStore(async (queries) => {
    assert.match(queries.at(-1)[0], /record IS NOT NULL AS cached/);
    return [[{ revision: 4, sources: { php: { delayed: true } } }], [{ payload: { id: 'retry' } }],
      [{ id: 'php', payload: { release, details } }], [{ id: cve, cached: true, checked_at: checkedAt }]];
  });
  const { value } = await store.read(releaseJob, emptyReleases);
  assert.equal(value.entries.php.delayed, true);
  assert.equal(value.cveRecords[cve].hasRecord, true);
  assert.deepEqual(value.pending, [{ id: 'retry' }]);
  const overview = await releaseOverview(async ([[sql]]) => {
    assert.doesNotMatch(sql, /cve_records|details/);
    return [[{ program_id: 'php', version: release.version, url: release.url }]];
  });
  assert.equal(overview.entries.php.version, release.version);
  const detail = await releaseDetail('php', async (queries) => {
    assert.ok(queries.every(([, params]) => params[0] === 'php'));
    return [[{ payload: { release, details } }], [{ id: cve, record: { summary: 'Details' } }]];
  });
  assert.equal(detail.cveRecords[cve].record.summary, 'Details');
});

test('deferred sources seed silently even when an announcement is newer than the global baseline', async () => {
  const initial = updateSecurityAlerts(emptySecurityAlerts, {
    php: { items: [] }, node: { items: null, deferred: true },
  }, checkedAt);
  const item = { id: 'node-alert', programs: ['node'], category: 'Security Advisory', title: 'Notice',
    publishedAt: '2026-12-30T04:00:00Z' };
  const first = updateSecurityAlerts(initial, { node: { items: [item] } }, '2026-12-30T05:00:00Z');
  assert.equal(first.pending.length, 0);
  const next = updateSecurityAlerts(first, { node: { items: [
    { ...item, id: 'late-history' }, { ...item, id: 'another', publishedAt: '2026-12-30T05:30:00Z' },
  ] } }, '2026-12-30T06:00:00Z');
  assert.equal(next.pending.length, 1);
  assert.match(next.pending[0].id, /^another:/);
  const store = createStore(async (batch) => {
    const [saved] = JSON.parse(batch.find(([sql]) => sql.startsWith('INSERT INTO bulletin.security_alerts'))[1][0]);
    assert.equal(saved.payload.programNames, 'Node.js');
    assert.equal(saved.payload.lastSeenAt, undefined);
    assert.equal(saved.expires, '2027-03-30T04:00:00.000Z');
    return [[{ revision: 1 }]];
  });
  await store.write(securityAlertJob, first, 0);
});

test('separates news and events, including distinct events with a shared calendar link', async () => {
  const event = { url: 'https://www.first.org/events/', startDate: '2027-01-01', endDate: '2027-01-02' };
  const sources = {
    first: { name: 'FIRST', type: 'events', items: ['One', 'Two'].map((title) => ({ ...event, title })) },
    nist: { name: 'NIST', type: 'news', items: [{ title: 'Policy', url: 'https://www.nist.gov/' }] },
  };
  const store = createStore(async (batch) => {
    const saved = (table) => JSON.parse(batch.find(([sql]) => sql.startsWith('INSERT INTO bulletin.' + table))[1][0]);
    assert.equal(new Set(saved('events').map((row) => row.id)).size, 2);
    assert.equal(saved('news')[0].source_id, 'nist');
    assert.equal(JSON.parse(batch[1][1][3]).first.items, undefined);
    return [[{ revision: 1 }]];
  });
  await store.write(contentJob, { checkedAt, sources }, 0);
});

test('validates URL filters, binds literal search text and returns only the requested page', async () => {
  assert.deepEqual(listOptions('news', { filter: 'Unknown', program: 'php', page: '-5', q: ['a'] }),
    { filter: '', selectedPrograms: [], page: 1, query: '' });
  const q = "100%_ O'Reilly";
  const result = await dashboardList('security-alerts', {
    q, program: ['php', 'unknown', 'php', 'go'], filter: 'Security Advisory', page: '18',
  }, async ([, [sql, values]], options) => {
    assert.equal(options.readOnly, true);
    assert.equal(sql.includes(q), false);
    assert.match(sql, /LIMIT 20 OFFSET/);
    assert.deepEqual(values, [q, 'Security Advisory', '["php","go"]', 18]);
    return [[{ checked_at: checkedAt, sources: {} }], [{ total: 21, page: 2, items: [{ id: 'last' }] }]];
  });
  assert.equal(result.count, 21);
  assert.equal(result.options.page, 2);
  assert.deepEqual(result.items, [{ id: 'last' }]);
});
