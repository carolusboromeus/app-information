import assert from 'node:assert/strict';
import { test } from 'node:test';
import { releases } from '../lib/catalog.js';
import { collectSecurityAlerts } from '../lib/security-alerts.js';
import { securityPrograms, securitySources } from '../lib/security-alert-sources.js';
import { emptySecurityAlerts, runSecurityAlertSync, updateSecurityAlerts, securityAlertMessages } from '../lib/security-alert-sync.js';
import { securityAlertFile, SnapshotConflict } from '../lib/storage.js';

const timestamp = '2026-12-16T22:00:00.000Z';
const later = '2026-12-17T16:00:00.000Z';
const byId = (id) => securitySources.find((source) => source.id === id);
const collect = (ids, request, time = timestamp, previous = {}) => collectSecurityAlerts({
  sources: ids.map(byId), request, previous, now: new Date(time), signal: AbortSignal.timeout(6_000),
});
const phpArchive = '<main><article><h2><a href="#2026-12-16-1">Upcoming Critical PHP Security Release</a></h2>'
  + '<p>Security fixes are scheduled for Thursday, 17 December 2026, between 14:00 and 14:30 UTC.</p>'
  + '<p>Highest severity is CRITICAL.</p></article>'
  + '<article><h2><a href="#2026-11-18-1">Upcoming Critical PHP Security Release</a></h2>'
  + '<p>A security release is scheduled for 19 November 2026 at 14:00 UTC.</p></article>'
  + '<article><h2><a href="#2026-12-08-1">PHP conference</a></h2><p>Security training and conference talks.</p></article></main>';

test('covers every currently tracked product with public security sources and combines channel duplicates', () => {
  assert.equal(securityPrograms.length, new Set(releases.map(({ name }) => name)).size);
  assert.equal(new Set(securityPrograms.map(({ id }) => id)).size, securityPrograms.length);
  const covered = new Set(securitySources.flatMap(({ programs }) => programs));
  assert.deepEqual([...covered].sort(), securityPrograms.map(({ id }) => id).sort());
  assert.equal(new Set(securitySources.map(({ id }) => id)).size, securitySources.length);
  assert.ok(securitySources.every((source) => source.url.startsWith('https://')));
  assert.ok(!covered.has('node-lts'));
  assert.deepEqual(byId('bundler-github-advisories').programs, ['bundler', 'rubygems']);
});

test('reads PHP advance announcements by distinct archive anchor with dates and severity', async () => {
  const result = await collect(['php-news'], async (url) => {
    assert.equal(url, 'https://www.php.net/archive/2026.php');
    return new Response(phpArchive);
  });
  const items = result['php-news'].items;
  assert.equal(items.length, 2);
  assert.notEqual(items[0].id, items[1].id);
  assert.equal(items[0].category, 'Upcoming Security Release');
  assert.equal(items[0].publishedAt, '2026-12-16');
  assert.equal(items[0].scheduledAt, '2026-12-17T14:00:00.000Z');
  assert.equal(items[0].scheduledEndAt, '2026-12-17T14:30:00.000Z');
  assert.equal(items[0].severity, 'critical');
  assert.deepEqual(items[0].cves, []);
  assert.match(items[0].summary, /Security fixes/);
  assert.equal(items[0].url, 'https://www.php.net/archive/2026.php#2026-12-16-1');
});

test('falls back to the PHP feed and canonicalizes its homepage article links', async () => {
  const response = await collect(['php-news'], async (url) => {
    if (url.includes('/archive/')) return new Response(null, { status: 403 });
    return new Response('<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Upcoming Critical PHP Security Release</title>'
      + '<link href="https://www.php.net/index.php#2026-12-16-1"/><updated>2026-12-16T23:00:00Z</updated>'
      + '<published>2026-12-16T18:00:00Z</published><summary>Security release scheduled for 17 December 2026 at 14:00 UTC.</summary></entry></feed>');
  }, later);
  assert.equal(response['php-news'].items[0].publishedAt, '2026-12-16T18:00:00.000Z');
  assert.equal(response['php-news'].items[0].url, 'https://www.php.net/archive/2026.php#2026-12-16-1');
});

test('detects a Node.js announcement changing into a confirmed release at the same URL', async () => {
  const url = 'https://nodejs.org/en/blog/vulnerability/december-security-releases';
  let available = false;
  const request = async (target) => target === byId('node-news').url
    ? new Response('<main><article><h2><a href="' + url + '">December 17, 2026 Security Releases</a></h2>'
      + '<time datetime="2026-12-16">Dec 16, 2026</time></article></main>')
    : new Response('<main><article><h1>December 17, 2026 Security Releases</h1>'
      + (available ? '<h2>Security releases available</h2><p>Updates are now available to address security issues.</p>'
        : '<p>The Node.js project will release new versions on or shortly after Thursday, December 17, 2026.</p>') + '</article></main>');
  const first = await collect(['node-news'], request);
  assert.equal(first['node-news'].items[0].category, 'Upcoming Security Release');
  const baseline = updateSecurityAlerts(emptySecurityAlerts, first, timestamp);
  assert.equal(baseline.pending.length, 0);
  available = true;
  const next = await collect(['node-news'], request, later);
  assert.equal(next['node-news'].items[0].category, 'Security Release');
  assert.equal(next['node-news'].items[0].id, first['node-news'].items[0].id);
  const refreshed = updateSecurityAlerts(baseline, next, later);
  assert.equal(refreshed.pending.length, 1);
  const notification = securityAlertMessages(refreshed.pending, 'https://app-information.vercel.app')[0].text;
  assert.match(notification, /Node\.js · Rilis keamanan/);
  assert.match(notification, /https:\/\/app-information\.vercel\.app\/security-alerts/);
  assert.equal(updateSecurityAlerts(refreshed, first, '2026-12-17T17:00:00Z').pending.length, 1);
});

test('reads public GitHub advisories and security release notes while excluding ordinary releases', async () => {
  const ids = ['react-github-advisories', 'pnpm-github-releases'];
  const result = await collect(ids, async (url) => {
    if (url === byId(ids[0]).url) return Response.json([
      { state: 'published', html_url: 'https://github.com/facebook/react/security/advisories/GHSA-abcd-1234-efgh',
        published_at: '2026-12-15T16:00:00Z', summary: 'Security issue in a React component', cve_id: 'CVE-2026-1000', severity: 'high' },
      { state: 'draft', html_url: 'https://github.com/facebook/react/security/advisories/GHSA-draft', summary: 'Unpublished' },
    ]);
    return new Response('<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>v12.0.0</title><link href="https://github.com/pnpm/pnpm/releases/tag/v12.0.0"/>'
      + '<updated>2026-12-15T14:00:00Z</updated><content type="html">&lt;p&gt;Security fixes for package validation.&lt;/p&gt;</content></entry>'
      + '<entry><title>v11.9.0</title><link href="https://github.com/pnpm/pnpm/releases/tag/v11.9.0"/><updated>2026-12-10T14:00:00Z</updated><content>New feature.</content></entry></feed>');
  });
  assert.equal(result[ids[0]].items.length, 1);
  assert.equal(result[ids[0]].items[0].severity, 'high');
  assert.equal(result[ids[0]].items[0].category, 'Security Advisory');
  assert.equal(result[ids[1]].items.length, 1);
  assert.equal(result[ids[1]].items[0].category, 'Security Release');
});

test('preserves source results on outages, notifies schedule changes once, and seeds historical entries', async () => {
  const { 'php-news': update } = await collect(['php-news'], () => Promise.resolve(new Response(phpArchive)));
  const first = updateSecurityAlerts(emptySecurityAlerts, { php: update }, timestamp);
  const original = update.items[0];
  assert.equal(first.pending.length, 0);
  const changed = { ...original, scheduledAt: '2026-12-17T15:00:00.000Z', scheduledEndAt: '2026-12-17T15:30:00.000Z' };
  const current = updateSecurityAlerts(first, { php: { ...update, items: [changed] } }, '2026-12-17T08:00:00Z');
  assert.equal(current.pending.length, 1);
  assert.match(securityAlertMessages(current.pending, null)[0].text, /22\.00 WIB/);
  const same = updateSecurityAlerts(current, { php: { ...update, items: [changed] } }, '2026-12-17T09:00:00Z');
  assert.equal(same.pending.length, 1);
  const failed = updateSecurityAlerts(same, { php: { ...update, items: null } }, '2026-12-17T10:00:00Z');
  assert.equal(failed.sources.php.delayed, true);
  assert.deepEqual(failed.entries, same.entries);
  assert.equal(failed.pending.length, 1);
});

function memoryStore() {
  let snapshot;
  let sequence = 0;
  return {
    async read(path, initial) {
      assert.equal(path, securityAlertFile);
      return structuredClone(snapshot ?? { value: initial, etag: null });
    },
    async write(path, value, etag) {
      assert.equal(path, securityAlertFile);
      if ((snapshot?.etag ?? null) !== etag) throw new SnapshotConflict();
      const nextEtag = String(++sequence);
      snapshot = { value: structuredClone(value), etag: nextEtag };
      return nextEtag;
    },
  };
}

test('persists the alert outbox before Telegram, retries delivery, and avoids repeated runs', async () => {
  const store = memoryStore();
  const fixture = (await collect(['php-news'], () => Promise.resolve(new Response(phpArchive))))['php-news'];
  let time = timestamp;
  let items = fixture.items;
  let fail = true;
  const messages = [];
  const job = {
    store, now: () => new Date(time),
    collect: async () => ({ php: { ...fixture, items } }),
    send: async (message) => {
      assert.equal((await store.read(securityAlertFile)).value.pending.length, 1);
      if (fail) throw new Error('Telegram unavailable');
      messages.push(message);
    },
  };
  assert.equal((await runSecurityAlertSync(job)).sent, 0);
  time = later;
  items = [...items, { ...items[0], id: 'new-announcement', publishedAt: '2026-12-17T14:00:00Z', category: 'Security Release',
    scheduledAt: undefined, scheduledEndAt: undefined }];
  const failed = await runSecurityAlertSync(job);
  assert.equal(failed.deliveryFailed, true);
  assert.equal(failed.pending, 1);
  assert.equal((await store.read(securityAlertFile)).value.lock, null);
  fail = false;
  items = null;
  assert.equal((await runSecurityAlertSync(job)).sent, 1);
  assert.equal((await runSecurityAlertSync(job)).sent, 0);
  assert.equal(messages.length, 1);
  assert.equal((await store.read(securityAlertFile)).value.pending.length, 0);
});

test('bounds concurrent lookups and rotates public repository advisory requests', async () => {
  const sources = securitySources.filter(({ type }) => type === 'github-advisories');
  const called = [];
  let active = 0;
  let peak = 0;
  const request = async (url) => {
    active++;
    peak = Math.max(peak, active);
    called.push(url);
    await new Promise(setImmediate);
    active--;
    return Response.json([]);
  };
  const first = await collectSecurityAlerts({ sources, request, now: new Date(timestamp), signal: AbortSignal.timeout(6_000) });
  assert.equal(called.length, 24);
  assert.ok(peak <= 8);
  const previous = Object.fromEntries(Object.keys(first).map((id) => [id, { attemptedAt: timestamp }]));
  const second = await collectSecurityAlerts({ sources, request, previous, now: new Date(later), signal: AbortSignal.timeout(6_000) });
  assert.ok(sources.every(({ id }) => id in first || id in second));
});

test('collects additional database and web server announcements from the vendor pages', async () => {
  const result = await collect(['nginx-news', 'apache-httpd-news', 'mysql-community'], async (url) => {
    if (url === byId('nginx-news').url) return new Response('<table><tr><td>2026-12-09</td><td>nginx-1.30.9 stable and nginx-1.31.11 mainline versions have been released with vulnerability fixes (CVE-2026-1001).</td></tr>'
      + '<tr><td>2026-12-10</td><td>njs-1.0.3 version has been released with new features.</td></tr></table>');
    if (url === byId('apache-httpd-news').url) return new Response('<main><h1 id="v2472">Fixed in Apache HTTP Server 2.4.72</h1>'
      + '<p>Released 2026-12-09 · 2 CVEs: 1 critical, 1 low</p><h3>CVE-2026-1002: Security issue</h3><h3>CVE-2026-1003: Security issue</h3>'
      + '<h1 id="v2473">Fixed in Apache HTTP Server 2.4.73-dev</h1><h3>CVE-2026-1004: Security issue</h3></main>');
    if (url === byId('mysql-community').url) return new Response('<a href="/community/security/advisories/2026-12-15/">December advisory</a>');
    return new Response('<table><tr><th>Reference</th><th>Product</th><th>Supported Versions Affected</th></tr>'
      + '<tr><td>CVE-2026-1005</td><td>MySQL Server</td><td>8.4</td></tr>'
      + '<tr><td>CVE-2026-1006</td><td>MySQL Cluster</td><td>8.4</td></tr></table>');
  });
  assert.equal(result['nginx-news'].items.length, 1);
  assert.deepEqual(result['nginx-news'].items[0].programs, ['nginx']);
  assert.equal(result['apache-httpd-news'].items.length, 2);
  assert.equal(result['apache-httpd-news'].items[0].severity, 'critical');
  assert.equal(result['apache-httpd-news'].items[1].category, 'Upcoming Security Release');
  assert.deepEqual(result['mysql-community'].items[0].cves, ['CVE-2026-1005']);
});

test('reads an advance notice from an official mailing list feed and resolves a schedule from the publication year', async () => {
  const result = await collect(['django-announce'], async (url) => {
    assert.ok(url.includes('/g/django-announce/feed/'));
    return new Response('<rss version="2.0"><channel><item>'
      + '<title>Notice of upcoming Django security releases</title>'
      + '<link>https://groups.google.com/g/django-announce/c/fixture/m/response</link>'
      + '<pubDate>Wed, 25 Nov 2026 12:00:00 +0000</pubDate>'
      + '<description>Django versions will be released on Wednesday, December 2 around 13:00 UTC. The releases address security issues.</description>'
      + '</item></channel></rss>');
  });
  assert.equal(result['django-announce'].items[0].url, 'https://groups.google.com/g/django-announce/c/fixture');
  assert.equal(result['django-announce'].items[0].scheduledAt, '2026-12-02T13:00:00.000Z');
  assert.equal(result['django-announce'].items[0].publishedAt, '2026-11-25T12:00:00.000Z');
});

test('only establishes the initial baseline after a usable source response', async () => {
  const failed = updateSecurityAlerts(emptySecurityAlerts, { php: { name: 'PHP News', programs: ['php'], items: null } }, timestamp);
  assert.equal(failed.startedAt, null);
  const announcements = await collect(['php-news'], () => Promise.resolve(new Response(phpArchive)), later);
  const initialized = updateSecurityAlerts(failed, { php: announcements['php-news'] }, later);
  assert.equal(initialized.startedAt, later);
  assert.equal(initialized.pending.length, 0);
});

test('concurrent security checks acquire one Blob lease before pulling and delivering', async () => {
  const store = memoryStore();
  let release;
  let entered;
  const ready = new Promise((resolve) => { entered = resolve; });
  const waiting = new Promise((resolve) => { release = resolve; });
  const job = { store, now: () => new Date(timestamp), collect: async () => {
    entered();
    await waiting;
    return {};
  }, send: async () => assert.fail('Nothing queued') };
  const running = runSecurityAlertSync(job);
  await ready;
  assert.deepEqual(await runSecurityAlertSync(job), { busy: true });
  release();
  await running;
  assert.equal((await store.read(securityAlertFile)).value.lock, null);
});

test('does not notify an older article discovered after a completed baseline', async () => {
  const fixture = (await collect(['php-news'], () => Promise.resolve(new Response(phpArchive))))['php-news'];
  const first = updateSecurityAlerts(emptySecurityAlerts, { php: { ...fixture, items: [fixture.items[0]] } }, timestamp);
  const expanded = updateSecurityAlerts(first, { php: fixture }, later);
  assert.equal(Object.keys(expanded.entries).length, 2);
  assert.equal(expanded.pending.length, 0);
});

test('keeps batches within Telegram limits and guards the security schedule endpoint', async (t) => {
  const many = Array.from({ length: 30 }, (_, index) => ({
    id: String(index), programs: ['php'], category: 'Security Advisory', title: 'Security notice ' + index,
    summary: 'Security update information. '.repeat(12), url: 'https://www.php.net/archive/2026.php#2026-12-16-' + index,
  }));
  const messages = securityAlertMessages(many, 'https://app-information.vercel.app');
  assert.ok(messages.length > 1);
  assert.ok(messages.every((message) => message.text.length <= 4096));
  assert.deepEqual(messages.flatMap((message) => message.ids), many.map(({ id }) => id));
  const { POST } = await import('../app/api/sync-security-alerts/route.js');
  const secret = process.env.CRON_SECRET;
  const env = process.env.VERCEL_ENV;
  t.after(() => {
    if (secret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = secret;
    if (env === undefined) delete process.env.VERCEL_ENV;
    else process.env.VERCEL_ENV = env;
  });
  process.env.CRON_SECRET = 'test-secret';
  process.env.VERCEL_ENV = 'preview';
  const url = 'https://example.test/api/sync-security-alerts';
  assert.equal((await POST(new Request(url, { method: 'POST' }))).status, 401);
  assert.deepEqual(await (await POST(new Request(url, {
    method: 'POST', headers: { authorization: 'Bearer test-secret' },
  }))).json(), { skipped: true });
});

test('does not re-notify undated advisories while their official source continues listing them', () => {
  const item = {
    id: 'undated-advisory', programs: ['php'], category: 'Security Advisory', title: 'Security announcement',
    url: 'https://www.php.net/security/', publishedAt: null,
  };
  const update = { php: { name: 'PHP News', programs: ['php'], items: [item] } };
  let snapshot = updateSecurityAlerts(emptySecurityAlerts, update, timestamp);
  for (const elapsed of [30, 60, 90, 120]) {
    snapshot = updateSecurityAlerts(snapshot, update, new Date(Date.parse(timestamp) + elapsed * 86_400_000).toISOString());
  }
  assert.equal(snapshot.pending.length, 0);
  assert.equal(snapshot.entries[item.id].firstSeenAt, timestamp);
});

test('deduplicates a Go security release across the announcement list and release history', async () => {
  const response = await collect(['go-announce', 'go-security-history'], async (url) => {
    if (url.includes('groups.google.com')) return new Response('<rss><channel><item>'
      + '<title>[security] Go 1.27.5 and Go 1.26.12 are released</title><link>https://groups.google.com/g/golang-announce/c/example</link>'
      + '<pubDate>Tue, 8 Dec 2026 15:00:00 GMT</pubDate><description>These versions include security fixes.</description></item></channel></rss>');
    return new Response('<main><p>go1.27.5 (released 2026-12-08) includes security fixes.</p>'
      + '<p>go1.26.12 (released 2026-12-08) includes security fixes.</p></main>');
  });
  const announcement = response['go-announce'].items[0];
  const history = response['go-security-history'].items[0];
  assert.equal(history.id, announcement.id);
  assert.equal(history.category, 'Security Release');
});

test('uses the official PostgreSQL security archive publication date and article link', async () => {
  const result = await collect(['postgresql-news'], () => Promise.resolve(new Response('<main>'
    + '<h2><a href="/about/news/postgresql-security-release-123/">PostgreSQL 19.1 Released</a></h2>'
    + '<p>Posted on 2026-12-10 by PostgreSQL Global Development Group Security</p><p>The release addresses security vulnerabilities.</p>'
    + '<h2><a href="/about/news/advance-notice-124/">Upcoming PostgreSQL security release</a></h2>'
    + '<p>Posted on 2026-12-15 by PostgreSQL Global Development Group Security</p><p>Release scheduled for December 17, 2026 at 14:00 UTC.</p></main>')));
  assert.equal(result['postgresql-news'].items[0].publishedAt, '2026-12-10');
  assert.equal(result['postgresql-news'].items[0].category, 'Security Release');
  assert.equal(result['postgresql-news'].items[1].scheduledAt, '2026-12-17T14:00:00.000Z');
});

test('includes Oracle pre-release announcements only when MySQL is explicitly in scope', async () => {
  const result = await collect(['mysql-alerts'], async (url) => {
    if (url === byId('mysql-alerts').url) return new Response('<table><tr><td><a href="/security-alerts/dec-pre.html">Critical Patch Update Pre-Release Announcement</a></td><td>15 December 2026</td></tr>'
      + '<tr><td><a href="/security-alerts/other.html">Critical Security Patch Update - December 2026</a></td><td>15 December 2026</td></tr></table>');
    if (url.endsWith('/dec-pre.html')) return new Response('<main><h1>Critical Patch Update Pre-Release Announcement</h1>'
      + '<p>Security updates are scheduled for 17 December 2026 at 16:00 UTC.</p><ul><li>Oracle MySQL</li></ul></main>');
    return new Response('<main><h1>Critical Security Patch Update</h1><ul><li>Oracle Database</li></ul></main>');
  });
  assert.equal(result['mysql-alerts'].items.length, 1);
  assert.equal(result['mysql-alerts'].items[0].category, 'Upcoming Security Release');
  assert.equal(result['mysql-alerts'].items[0].scheduledAt, '2026-12-17T16:00:00.000Z');
});
