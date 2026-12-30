import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { initializeDatabase, transaction } from '../lib/database.js';
import { dashboardList, releaseDetail, releaseOverview } from '../lib/dashboard-data.js';
import { runSecurityAlertSync } from '../lib/security-alert-sync.js';
import { createStore, releaseJob, SnapshotConflict } from '../lib/storage.js';
import { runContentSync, runReleaseSync } from '../lib/sync.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

test('Neon round trip for all jobs and dashboard reads', { skip: !databaseUrl && 'Set TEST_DATABASE_URL to a test Neon branch' }, async (t) => {
  if (databaseUrl === process.env.DATABASE_URL) throw new Error('Use a separate test database');
  const schema = 'test_bulletin_' + randomUUID().replaceAll('-', '');
  const run = (queries, options) => transaction(queries.map(([text, params]) =>
    [text.replace(/\bbulletin\b/g, schema), params]), { ...options, databaseUrl });
  t.after(() => transaction([[`DROP SCHEMA IF EXISTS ${schema} CASCADE`]], { databaseUrl }));
  const store = createStore(run);
  const sent = [];
  const send = async (text) => sent.push(text);
  const cve = 'CVE-2026-12345';
  let version = '8.5.1';
  const check = () => runReleaseSync({
    store, send, collect: async () => [{ id: 'php', release: { version, url: 'https://www.php.net/' } }],
    enrich: async () => ({ php: { version, fixed: { advisories: [{ id: cve }] } } }),
    enrichCves: async ({ checkedAt }) => ({ [cve]: { attemptedAt: checkedAt, checkedAt, record: { summary: 'test' } } }),
  });
  assert.equal((await check()).sent, 0);
  await initializeDatabase(run);
  const old = await store.read(releaseJob);
  assert.equal((await releaseDetail('php', run)).cveRecords[cve].record.summary, 'test');
  version = '8.5.2';
  assert.equal((await check()).sent, 1);
  await assert.rejects(store.write(releaseJob, old.value, old.revision), SnapshotConflict);
  assert.equal((await releaseOverview(run)).entries.php.version, version);
  assert.equal((await store.read(releaseJob)).value.pending.length, 0);
  const [history] = await run([['SELECT version FROM bulletin.release_history ORDER BY version']]);
  assert.deepEqual(history.map((row) => row.version), ['8.5.1', '8.5.2']);

  const items = Array.from({ length: 21 }, (_, i) => ({
    id: String(i), title: 'Notice ' + i, programs: ['php'], category: 'Security Advisory',
    url: 'https://www.php.net/' + i, publishedAt: new Date().toISOString(),
  }));
  await runSecurityAlertSync({ store, send, collect: async () => ({ php: { items } }) });
  const alerts = await dashboardList('security-alerts', { q: 'PHP', program: ['php', 'go'], page: '5' }, run);
  assert.equal(alerts.count, 21);
  assert.equal(alerts.options.page, 2);
  assert.equal(alerts.items.length, 1);
  assert.equal(sent.length, 1);

  await runContentSync({ store, collect: async () => ({
    nist: { name: 'NIST', type: 'news', items: [{ title: 'Policy', category: 'Policy', url: 'https://www.nist.gov/' }] },
    first: { name: 'FIRST', type: 'events', items: [{ title: 'Workshop', url: 'https://www.first.org/',
      online: true, startDate: '2099-01-01', endDate: '2099-01-02' }] },
  }) });
  assert.equal((await dashboardList('events', { filter: 'Online' }, run)).count, 1);
  assert.equal((await dashboardList('news', { filter: 'Policy' }, run)).count, 1);
});
