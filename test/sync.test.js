import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectContent } from '../lib/content.js';
import { runContentSync, runReleaseSync, telegramMessages } from '../lib/sync.js';
import { contentFile, releaseFile, SnapshotConflict } from '../lib/storage.js';

function memoryStore() {
  const entries = new Map();
  let sequence = 1;
  return {
    async read(path, initial) {
      return structuredClone(entries.get(path) ?? { value: initial, etag: null });
    },
    async write(path, value, etag) {
      if ((entries.get(path)?.etag ?? null) !== etag) throw new SnapshotConflict();
      const next = String(sequence++);
      entries.set(path, { value: structuredClone(value), etag: next });
      return next;
    },
  };
}

const catalog = [{ id: 'php', name: 'PHP', source: 'php' }];
const url = 'https://www.php.net/releases/';

test('establishes a baseline, queues before sending, retries, and suppresses repeated versions', async () => {
  const store = memoryStore();
  let version = '8.5.1';
  let shouldFail = false;
  const delivered = [];
  const run = () => runReleaseSync({
    store, catalog,
    collect: async () => [{ id: 'php', release: version ? { version, url } : null }],
    send: async (message) => {
      assert.equal((await store.read(releaseFile)).value.pending.length, 1);
      if (shouldFail) throw new Error('Network failure');
      delivered.push(message);
    },
  });
  assert.equal((await run()).sent, 0);
  version = '8.5.2';
  shouldFail = true;
  assert.equal((await run()).deliveryFailed, true);
  assert.equal((await store.read(releaseFile)).value.pending.length, 1);
  version = null;
  shouldFail = false;
  assert.equal((await run()).sent, 1);
  assert.match(delivered[0], /PHP.*8\.5\.1 → 8\.5\.2/);
  const { value } = await store.read(releaseFile);
  assert.equal(value.entries.php.release.version, '8.5.2');
  assert.equal(value.entries.php.delayed, true);
  assert.equal(value.pending.length, 0);
  version = '8.5.1';
  await run();
  version = '8.5.2';
  await run();
  assert.equal(delivered.length, 1);
});

test('concurrent release checks acquire at most one lease', async () => {
  const store = memoryStore();
  let release;
  const wait = new Promise((resolve) => { release = resolve; });
  let entered;
  const active = new Promise((resolve) => { entered = resolve; });
  const job = {
    store, catalog,
    collect: async () => {
      entered();
      await wait;
      return [{ id: 'php', release: { version: '8.5.1', url } }];
    },
    send: async () => assert.fail('Initial releases should not send'),
  };
  const original = runReleaseSync(job);
  await active;
  assert.deepEqual(await runReleaseSync(job), { busy: true });
  release();
  await original;
  assert.equal((await store.read(releaseFile)).value.lock, null);
});

test('merges duplicate channels and sends every pending item within message limits', () => {
  const pending = [
    { id: 'node', channel: 'Stable', name: 'Node.js', previousVersion: '25.0.0', version: '26.0.0', url },
    { id: 'node-lts', channel: 'LTS', name: 'Node.js', previousVersion: '24.0.0', version: '26.0.0', url },
    { id: 'php', channel: 'Stable', name: 'PHP', previousVersion: '8.5.0', version: '8.5.1', url },
  ];
  const messages = telegramMessages(pending, 140);
  assert.deepEqual(messages.map((message) => message.ids), [['node', 'node-lts'], ['php']]);
  assert.match(messages[0].text, /Stable dari 25\.0\.0, LTS dari 24\.0\.0/);
  assert.ok(messages.every((message) => message.text.length <= 140));
});

test('adds details to a legacy snapshot and queues version-specific Telegram links', async () => {
  const store = memoryStore();
  const origin = 'https://app-information.vercel.app';
  const sent = [];
  const storedAt = '2026-12-14T02:00:00.000Z';
  const now = () => new Date('2026-12-14T03:00:00.000Z');
  let version = '8.5.4';
  let sourceFailed = false;
  let cveSourceFailed = false;
  const cached = { record: { status: 'published', summary: 'Stored vulnerability overview.' } };
  const legacy = { entries: { php: { baseline: version, release: { version, url }, successfulAt: storedAt } }, pending: [], lock: null };
  await store.write(releaseFile, legacy, null);
  const run = () => runReleaseSync({
    store, catalog, origin, now,
    collect: async () => [{ id: 'php', release: { version, url } }],
    enrich: async ({ entries, signal }) => {
      assert.equal(entries.php.release.version, version);
      assert.equal(signal.aborted, false);
      if (sourceFailed) throw new Error('Advisories unavailable');
      return { php: { version, fixed: { checkedAt: now().toISOString(), advisories: [{ id: 'CVE-2026-1000' }] },
        affected: { checkedAt: now().toISOString(), advisories: [{ id: 'CVE-2026-2000' }] } } };
    },
    enrichCves: async ({ entries, previous, signal }) => {
      assert.equal(signal.aborted, false);
      if (cveSourceFailed) throw new Error('CVE source unavailable');
      assert.equal(previous, undefined);
      assert.equal(entries.php.details.version, version);
      return { 'CVE-2026-1000': cached };
    },
    send: async (message) => {
      const { value } = await store.read(releaseFile);
      assert.equal(value.pending[0].version, version);
      sent.push(message);
    },
  });
  const backfill = await run();
  assert.equal(backfill.detailsChecked, 1);
  assert.equal(backfill.sent, 0);
  assert.equal((await store.read(releaseFile)).value.entries.php.details.version, version);
  assert.deepEqual((await store.read(releaseFile)).value.cveRecords, { 'CVE-2026-1000': cached });
  cveSourceFailed = true;
  version = '8.5.5';
  await run();
  assert.match(sent[0], /1 CVE diperbaiki · 1 CVE masih memengaruhi \(CVE-2026-1000, CVE-2026-2000\)/);
  assert.match(sent[0], /https:\/\/app-information\.vercel\.app\/releases\/php\?version=8\.5\.5/);

  assert.doesNotMatch(sent[0], /Stored vulnerability overview/);
  assert.deepEqual((await store.read(releaseFile)).value.cveRecords, { 'CVE-2026-1000': cached });

  version = '8.5.6';
  sourceFailed = true;
  const delayed = await run();
  assert.equal(delayed.failed, 0);
  assert.equal(delayed.detailsFailed, 1);
  assert.match(sent[1], /version=8\.5\.6/);
  assert.doesNotMatch(sent[1], /CVE-2026/);
  assert.equal((await store.read(releaseFile)).value.entries.php.details, undefined);

  const [queued] = telegramMessages([{ id: 'php:8.5.2', channel: 'Stable', name: 'PHP', previousVersion: '8.5.1', version: '8.5.2', url }], 4096, origin);
  assert.match(queued.text, /\/releases\/php\?version=8\.5\.2/);
});

test('failed content sync keeps the prior result for only the failed source', async () => {
  const store = memoryStore();
  const previous = [{ title: 'Policy' }];
  await runContentSync({ store, collect: async () => ({
    jdih: { type: 'news', name: 'JDIH', items: previous },
    komdigi: { type: 'news', name: 'CSIRT', items: [{ title: 'Advisory' }] },
  }) });
  const result = await runContentSync({ store, collect: async () => ({
    jdih: { type: 'news', name: 'JDIH', items: null },
    nist: { type: 'news', name: 'NIST', items: [{ title: 'Draft' }] },
  }) });
  const { value } = await store.read(contentFile);
  assert.equal(result.failed, 1);
  assert.deepEqual(value.sources.jdih.items, previous);
  assert.equal(value.sources.jdih.delayed, true);
  assert.equal(value.sources.komdigi, undefined);
  assert.equal(value.sources.nist.delayed, false);
});

test('retains CISA articles and records a delay when both official endpoints return 403', async () => {
  const store = memoryStore();
  const previous = [{ title: 'Stored announcement', url: 'https://www.cisa.gov/news-events/news/announcement',
    publishedOn: '2026-12-09', category: 'News', region: 'International' }];
  const savedAt = '2026-12-10T00:00:00.000Z';
  await runContentSync({ store, now: () => new Date(savedAt), collect: async () => ({
    cisa: { type: 'news', name: 'CISA', items: previous },
  }) });

  const requests = [];
  const report = await runContentSync({ store, now: () => new Date('2026-12-11T00:00:00.000Z'), collect: async () => {
    const { cisa } = await collectContent(async (url) => {
      if (new URL(url).hostname === 'www.cisa.gov') requests.push(url);
      return new Response(null, { status: 403 });
    });
    return { cisa };
  } });
  assert.deepEqual(requests, ['https://www.cisa.gov/news.xml', 'https://www.cisa.gov/news-events/news']);
  assert.deepEqual(report, { checked: 1, failed: 1 });
  const { value } = await store.read(contentFile);
  assert.deepEqual(value.sources.cisa.items, previous);
  assert.equal(value.sources.cisa.delayed, true);
  assert.equal(value.sources.cisa.successfulAt, savedAt);
});

test('partial content sync merges new policies and preserves the last complete check time', async () => {
  const store = memoryStore();
  const historical = { url: 'https://jdih.komdigi.go.id/produk_hukum/view/id/1', title: 'Historical policy' };
  const previous = { url: 'https://jdih.komdigi.go.id/produk_hukum/view/id/2', title: 'Previous title' };
  const updated = { ...previous, title: 'Updated title' };
  const added = { url: 'https://jdih.komdigi.go.id/produk_hukum/view/id/3', title: 'New policy' };
  const run = (items, partial, timestamp) => runContentSync({
    store, now: () => new Date(timestamp),
    collect: async () => ({ jdih: { type: 'news', name: 'JDIH Komdigi', items, partial } }),
  });

  const baseline = '2026-12-10T00:00:00.000Z';
  const attempted = '2026-12-11T00:00:00.000Z';
  await run([historical, previous], false, baseline);
  assert.deepEqual(await run([updated, added], true, attempted), { checked: 1, failed: 1 });
  const partial = (await store.read(contentFile)).value;
  assert.equal(partial.checkedAt, attempted);
  assert.equal(partial.sources.jdih.successfulAt, baseline);
  assert.equal(partial.sources.jdih.delayed, true);
  assert.deepEqual(partial.sources.jdih.items, [historical, updated, added]);

  const completed = '2026-12-12T00:00:00.000Z';
  assert.deepEqual(await run([updated, added], false, completed), { checked: 1, failed: 0 });
  const full = (await store.read(contentFile)).value.sources.jdih;
  assert.equal(full.successfulAt, completed);
  assert.equal(full.delayed, false);
  assert.deepEqual(full.items, [updated, added]);
});

test('scheduled endpoints require the deployment secret and skip preview writes', async (t) => {
  const { runScheduled } = await import('../lib/schedule.js');
  const secret = process.env.CRON_SECRET;
  const environment = process.env.VERCEL_ENV;
  t.after(() => {
    if (secret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = secret;
    if (environment === undefined) delete process.env.VERCEL_ENV;
    else process.env.VERCEL_ENV = environment;
  });
  process.env.CRON_SECRET = 'fixture-secret';
  process.env.VERCEL_ENV = 'preview';
  let calls = 0;
  const job = async () => {
    calls++;
    return { checked: 2, failed: 0 };
  };
  const request = new Request('https://example.test/api/check-releases', {
    method: 'POST', headers: { authorization: 'Bearer fixture-secret' },
  });
  assert.equal((await runScheduled(new Request(request.url), job)).status, 401);
  assert.deepEqual(await (await runScheduled(request, job)).json(), { skipped: true });
  assert.equal(calls, 0);
  process.env.VERCEL_ENV = 'production';
  assert.equal((await runScheduled(request, job)).status, 200);
  assert.equal(calls, 1);
});
