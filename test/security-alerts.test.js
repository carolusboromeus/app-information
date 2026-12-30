import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { releases } from '../lib/catalog.js';
import { collectSecurityAlerts } from '../lib/security-alerts.js';
import { securityPrograms, securitySources } from '../lib/security-alert-sources.js';
import { emptySecurityAlerts, runSecurityAlertSync, updateSecurityAlerts, securityAlertMessages } from '../lib/security-alert-sync.js';
import { securityAlertJob, SnapshotConflict } from '../lib/storage.js';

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
      assert.equal(path, securityAlertJob);
      return structuredClone(snapshot ?? { value: initial, revision: null });
    },
    async write(path, value, revision) {
      assert.equal(path, securityAlertJob);
      if ((snapshot?.revision ?? null) !== revision) throw new SnapshotConflict();
      const nextRevision = ++sequence;
      snapshot = { value: structuredClone(value), revision: nextRevision };
      return nextRevision;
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
      assert.equal((await store.read(securityAlertJob)).value.pending.length, 1);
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
  assert.equal((await store.read(securityAlertJob)).value.lock, null);
  fail = false;
  items = null;
  assert.equal((await runSecurityAlertSync(job)).sent, 1);
  assert.equal((await runSecurityAlertSync(job)).sent, 0);
  assert.equal(messages.length, 1);
  assert.equal((await store.read(securityAlertJob)).value.pending.length, 0);
});

test('bounds concurrent lookups and checks all public repository advisories when capacity is available', async () => {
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
  assert.equal(called.length, sources.length);
  assert.equal(Object.values(first).filter((update) => update.deferred).length, 0);
  assert.equal(peak, 10);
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

test('concurrent security checks acquire one database lease before pulling and delivering', async () => {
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
  assert.equal((await store.read(securityAlertJob)).value.lock, null);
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
    if (url === byId('go-announce').url) return new Response('<main><div><time datetime="2026-12-08"></time>'
      + '<a href="/g/golang-announce/c/example">[security] Go 1.27.5 and Go 1.26.12 are released</a></div></main>');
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

test('uses the official Node.js vulnerability RSS and raw publisher article when the HTML article is blocked', async () => {
  const post = 'https://nodejs.org/en/blog/vulnerability/december-fixture';
  const result = await collect(['node-news'], async (url) => {
    if (url === 'https://nodejs.org/en/feed/vulnerability.xml') return new Response('<rss><channel><item><title>December security releases</title>'
      + '<link>https://nodejs.org/blog/vulnerability/december-fixture</link><pubDate>Wed, 16 Dec 2026 12:00:00 GMT</pubDate>'
      + '<description>Upcoming security release scheduled for December 17, 2026.</description></item></channel></rss>');
    if (url === post) return new Response(null, { status: 403 });
    assert.match(url, /raw\.githubusercontent\.com\/nodejs\/nodejs\.org\/.*\/december-fixture\.md$/);
    return new Response('---\ntitle: December security releases\ndate: 2026-12-16\n---\n## Security releases available\n\nUpdates are now available to address security vulnerabilities.');
  });
  const update = result['node-news'];
  assert.equal(update.partial, false);
  assert.equal(update.items[0].category, 'Security Release');
  assert.equal(update.items[0].url, post);
});

test('reads Go pre-announcements directly from the public discussion archive', async () => {
  const group = byId('go-announce').url;
  const result = await collect(['go-announce'], async (url) => {
    if (url === group) return new Response('<main><div><a href="/g/golang-announce/c/message">Go Team</a>'
      + '<a href="/g/golang-announce/c/message">[security] Go 1.27.6 pre-announcement</a>'
      + '<time datetime="2026-12-16T14:00:00Z">Dec 16</time><p>We will release security fixes.</p></div></main>');
    assert.equal(url, group + '/c/message');
    return new Response('<main><article><h1>[security] Go 1.27.6 pre-announcement</h1><time datetime="2026-12-16T14:00:00Z"></time>'
      + '<p>We will release security fixes on December 17, 2026 at 14:00 UTC.</p></article></main>');
  });
  assert.equal(result['go-announce'].items[0].category, 'Upcoming Security Release');
  assert.equal(result['go-announce'].items[0].scheduledAt, '2026-12-17T14:00:00.000Z');
  assert.equal(result['go-announce'].partial, false);
});

test('uses the public Django mailing archive after the primary feed and group are blocked', async () => {
  const mirror = 'https://www.mail-archive.com/django-announce@googlegroups.com/';
  const result = await collect(['django-announce'], async (url) => {
    if (url.startsWith('https://groups.google.com/')) return new Response(null, { status: 403 });
    if (url === mirror) return new Response('<main><ul><li><a href="msg00001.html">[django-announce] Notice of upcoming Django security releases (6.1.4)</a></li></ul></main>');
    assert.equal(url, mirror + 'msg00001.html');
    return new Response('<article><h1>[django-announce] Notice of upcoming Django security releases (6.1.4)</h1>'
      + '<span class="date">Wed, 16 Dec 2026 12:00:00 UTC</span>'
      + '<div class="msgBody">Django will release security fixes on Thursday, December 17, 2026 at 14:00 UTC.</div></article>');
  });
  const alert = result['django-announce'].items[0];
  assert.equal(alert.source, 'django-announce (public archive)');
  assert.equal(alert.scheduledAt, '2026-12-17T14:00:00.000Z');
  assert.equal(alert.publishedAt, '2026-12-16T12:00:00.000Z');
  assert.equal(result['django-announce'].partial, false);

  const existing = { ...alert, id: 'original-google-group-id', url: 'https://groups.google.com/g/django-announce/c/message', source: 'django-announce' };
  const baseline = updateSecurityAlerts(emptySecurityAlerts, { 'django-announce': { ...result['django-announce'], items: [existing] } }, timestamp);
  const next = updateSecurityAlerts(baseline, result, later);
  assert.equal(Object.keys(next.entries).length, 1);
  assert.equal(next.pending.length, 0);
});

test('uses the public Ubuntu security notices listing when both XML feeds fail', async () => {
  const result = await collect(['ubuntu-notices'], async (url) => {
    if (url.endsWith('.xml')) return new Response(null, { status: 403 });
    assert.equal(url, 'https://ubuntu.com/security/notices');
    return new Response('<main><article><h2><a href="/security/notices/USN-9999-1">USN-9999-1: Package vulnerabilities</a></h2>'
      + '<time datetime="2026-12-15">15 December 2026</time><p>A security update is available.</p></article></main>');
  });
  assert.equal(result['ubuntu-notices'].items[0].url, 'https://ubuntu.com/security/notices/USN-9999-1');
  assert.equal(result['ubuntu-notices'].items[0].category, 'Security Advisory');
  assert.equal(result['ubuntu-notices'].partial, false);
});

test('MySQL accepts combined product rows and does not request old advisories', async () => {
  const index = byId('mysql-community').url;
  const calls = [];
  const result = await collect(['mysql-community'], async (url) => {
    calls.push(url);
    if (url === index) return new Response('<a href="2026-11-24/">2026/11/24</a><a href="2026-06-16/">2026/06/16</a>');
    return new Response('<table><tr><th>CVE ID</th><th>Product</th><th>Supported Versions Affected</th></tr>'
      + '<tr><td>CVE-2026-1001</td><td>MySQL Server, MySQL Cluster</td><td>8.4</td></tr>'
      + '<tr><td>CVE-2026-1002</td><td>MySQL Cluster</td><td>8.4</td></tr></table>');
  });
  assert.deepEqual(result['mysql-community'].items[0].cves, ['CVE-2026-1001']);
  assert.equal(calls.length, 2);
  assert.equal(result['mysql-community'].partial, false);
});

test('reads the MariaDB security category HTML when feeds are unavailable', async () => {
  const result = await collect(['mariadb-news'], async (url) => {
    if (url.includes('/feed/')) return new Response(null, { status: 403 });
    assert.equal(url, 'https://mariadb.org/category/security/');
    return new Response('<main><article><h3><a href="/server-security-release/">MariaDB Server Security Release</a></h3>'
      + '<time datetime="2026-12-15">2026-12-15</time><p>Security updates for MariaDB Server.</p></article></main>');
  });
  assert.equal(result['mariadb-news'].items[0].category, 'Security Release');
  assert.equal(result['mariadb-news'].items[0].url, 'https://mariadb.org/server-security-release/');
});

test('identifies the Adoptium read-more cards and collects the security article', async () => {
  const url = 'https://adoptium.net/news/2026/12/temurin-security';
  const result = await collect(['java-news'], async (target) => {
    if (target.includes('/news?')) return new Response('<main><article><time datetime="2026-12-15"></time>'
      + '<h3>Temurin Security Advisory</h3><p>A security update is available.</p><a href="' + url + '">Read more</a></article></main>');
    assert.equal(target, url);
    return new Response('<main><article><h1>Temurin Security Advisory</h1><time datetime="2026-12-15"></time><p>Published security advisory.</p></article></main>');
  });
  assert.equal(result['java-news'].items[0].url, url);
  assert.equal(result['java-news'].items[0].publishedAt, '2026-12-15');
});

test('reads official NGINX website XML without fetching its DTD', async () => {
  const result = await collect(['nginx-news'], async (url) => {
    assert.equal(url, 'https://raw.githubusercontent.com/nginx/nginx.org/master/xml/index.xml');
    return new Response('<!DOCTYPE news SYSTEM "../dtd/news.dtd"><news><years><year href="2026.html" year="2026"/></years>'
      + '<event date="2026-12-09"><para><link doc="en/download.xml">nginx-1.30.9</link> stable release with vulnerability fixes (CVE-2026-1002).</para></event></news>');
  });
  assert.equal(result['nginx-news'].items[0].url, 'https://nginx.org/news.html');
  assert.equal(result['nginx-news'].items[0].publishedAt, '2026-12-09');
});

test('uses GitHub release JSON for Kotlin and Kubernetes when Atom feeds fail', async () => {
  const ids = ['kotlin-github-releases', 'kubernetes-github-releases'];
  const result = await collect(ids, async (url) => {
    if (url.endsWith('.atom')) return new Response(null, { status: 404 });
    if (url.includes('JetBrains/kotlin')) return Response.json([{ html_url: 'https://github.com/JetBrains/kotlin/releases/tag/v2.3.1',
      tag_name: 'v2.3.1', published_at: '2026-12-15T10:00:00Z', body: 'Security fixes.', draft: false, prerelease: false }]);
    return Response.json([]);
  });
  assert.equal(result[ids[0]].items.length, 1);
  assert.equal(result[ids[1]].partial, false);
  assert.deepEqual(result[ids[1]].items, []);
});

test('records actual failures and keeps rate-limited or deadline-deferred checks queued without losing the previous snapshot', async () => {
  const first = await collect(['php-github-advisories'], async () => new Response(null, { status: 429, headers: { 'retry-after': '60' } }));
  assert.equal(first['php-github-advisories'].deferred, true);
  assert.equal(first['php-github-advisories'].httpStatus, 429);
  const initialized = updateSecurityAlerts(emptySecurityAlerts, first, timestamp);
  assert.equal(initialized.sources['php-github-advisories'].delayed, false);
  assert.equal(initialized.sources['php-github-advisories'].successfulAt, null);
  assert.equal(initialized.startedAt, null);
  const failed = await collect(['php-github-advisories'], async () => new Response(null, { status: 502 }));
  assert.equal(failed['php-github-advisories'].deferred, false);
  assert.equal(failed['php-github-advisories'].reason, 'HTTP 502');
  assert.equal(failed['php-github-advisories'].endpoint, 'https://github.com/php/php-src/security/advisories');
  const attempts = failed['php-github-advisories'].attempts;
  assert.equal(attempts.length, 3);
  assert.match(attempts[0].endpoint, /api\.github\.com\/repos\/php\/php-src/);
  assert.deepEqual(attempts.map((attempt) => attempt.httpStatus), [502, 502, 502]);
  assert.ok(attempts.every((attempt) => attempt.durationMs >= 0 && !attempt.endpoint.includes('?')));
  const delayed = updateSecurityAlerts(initialized, failed, later);
  const waiting = updateSecurityAlerts(delayed, first, later);
  assert.equal(waiting.sources['php-github-advisories'].delayed, true);
  assert.equal(waiting.sources['php-github-advisories'].reason, 'HTTP 502');
  const recovered = await collect(['php-github-advisories'], async () => Response.json([]));
  const next = updateSecurityAlerts(waiting, recovered, later);
  assert.equal(next.sources['php-github-advisories'].delayed, false);
  assert.equal(next.sources['php-github-advisories'].successfulAt, later);
  const skipped = await collectSecurityAlerts({ sources: [byId('php-github-advisories')], now: new Date(later),
    signal: AbortSignal.abort(), request: () => assert.fail('Should not fetch') });
  assert.equal(skipped['php-github-advisories'].deferred, true);
});

test('checks 102 sources with a slow Go archive and prioritizes the 31 deferred GitHub sources', async () => {
  const emptyRss = '<rss version="2.0"><channel></channel></rss>';
  const emptyAtom = '<feed xmlns="http://www.w3.org/2005/Atom"></feed>';
  const noticeFeed = '<rss><channel><item><title>Security release</title><link>https://example.test/announcement</link>'
    + '<pubDate>Tue, 15 Dec 2026 10:00:00 GMT</pubDate><description>Security fixes are available.</description></item></channel></rss>';
  const fixtures = new Map([
    ['https://www.php.net/archive/2026.php', phpArchive],
    ['https://nodejs.org/en/feed/vulnerability.xml', '<rss><channel><item><title>December Security Releases</title><link>https://nodejs.org/en/blog/vulnerability/december-fixture</link><pubDate>Tue, 15 Dec 2026 10:00:00 GMT</pubDate><description>Security releases available. Updates are now available for the supported release lines to address security vulnerabilities.</description></item></channel></rss>'],
    ['https://groups.google.com/g/golang-announce', '<main><div><a href="./g/golang-announce/c/go">[security] Go 1.27.5 and Go 1.26.12 are released</a><time datetime="2026-12-08"></time></div></main>'],
    ['https://groups.google.com/g/django-announce/feed/rss_v2_0_msgs.xml', noticeFeed],
    ['https://go.dev/doc/devel/release', '<main><p>go1.27.5 (released 2026-12-08) includes security fixes.</p></main>'],
    ['https://www.djangoproject.com/rss/weblog/', emptyRss],
    ['https://ubuntu.com/security/notices/atom.xml', noticeFeed],
    ['https://mariadb.org/category/security/feed/', noticeFeed],
    ['https://www.postgresql.org/about/newsarchive/security/', '<main><h2><a href="/about/news/security-release-123/">PostgreSQL 19.1 Released</a></h2><p>Posted on 2026-12-10 Security</p><p>Security fixes included.</p></main>'],
    ['https://www.oracle.com/security-alerts/', '<a href="/security-alerts/cpu-dec.html">Critical Security Patch Update December 2026</a>'],
    ['https://www.oracle.com/security-alerts/cpu-dec.html', '<main><h1>Critical Security Patch Update December 2026</h1><h2>Oracle MySQL</h2><p>MySQL security update.</p></main>'],
    ['https://dev.mysql.com/community/security/advisories/', '<a href="2026-12-15/">December advisory</a>'],
    ['https://dev.mysql.com/community/security/advisories/2026-12-15/', '<table><tr><th>CVE ID</th><th>Product</th><th>Supported Versions Affected</th></tr><tr><td>CVE-2026-1001</td><td>MySQL Server</td><td>8.4</td></tr></table>'],
    ['https://www.sqlite.org/changes.html', '<h3>2026-12-15 (3.55.1)</h3><p>Security fixes.</p>'],
    ['https://blog.python.org/', '<main><article><h2><a href="/2026/12/security-release/">Python security release</a></h2><time datetime="2026-12-15"></time><p>Security fixes.</p></article></main>'],
    ['https://adoptium.net/news?tag=temurin', '<main><article><time datetime="2026-12-15"></time><h3>Temurin Security Advisory</h3><p>Published security advisory with information for maintainers.</p><a href="/news/2026/12/temurin-security">Read more</a></article></main>'],
    ['https://adoptium.net/news/2026/12/temurin-security', '<main><article><h1>Temurin Security Advisory</h1><p>Security advisory for Temurin.</p></article></main>'],
    ['https://raw.githubusercontent.com/nginx/nginx.org/master/xml/index.xml', '<news><event date="2026-12-15"><para>nginx-1.30.9 security fixes CVE-2026-1003.</para></event></news>'],
    ['https://httpd.apache.org/security/vulnerabilities_24.html', '<h1>Fixed in Apache HTTP Server 2.4.72</h1><p>Released 2026-12-09 · 1 CVE: 1 critical</p><h3>CVE-2026-1002</h3>'],
  ]);
  const queued = securitySources.filter(({ repository }) => repository).slice(-31);
  const previous = Object.fromEntries(queued.map(({ id }) => [id, { attemptedAt: timestamp, deferred: true }]));
  const calls = [];
  let active = 0;
  let peak = 0;
  const request = async (url, { signal }) => {
    calls.push(url);
    peak = Math.max(peak, ++active);
    try {
      await delay(url === byId('go-announce').url ? 3_700 : 5, null, { signal });
    } finally {
      active--;
    }
    if (fixtures.has(url)) return new Response(fixtures.get(url));
    if (url.startsWith('https://api.github.com/')) return Response.json([]);
    if (url.endsWith('.atom')) return new Response(emptyAtom);
    if (url.endsWith('.xml') || url.endsWith('.rss') || url.endsWith('/rss') || url.endsWith('/feed/')) return new Response(emptyRss);
    assert.fail('Unexpected source ' + url);
  };
  const updates = await collectSecurityAlerts({ previous, now: new Date(timestamp), signal: AbortSignal.timeout(12_000), request });
  assert.equal(peak, 10);
  assert.equal(calls.filter((url) => url === byId('go-announce').url).length, 1);
  assert.ok(calls.slice(0, 10).includes(byId('go-announce').url));
  const githubCalls = calls.filter((url) => /^https:\/\/(?:api\.)?github\.com\//.test(url));
  assert.deepEqual(githubCalls.slice(0, 31), queued.map(({ url }) => url));
  assert.equal(Object.keys(updates).length, securitySources.length);
  assert.deepEqual(Object.entries(updates).filter(([, update]) => update.items === null || update.partial || update.deferred), []);
});

test('retries transient GitHub errors once and skips retries for permission and rate failures', async () => {
  const id = 'go-github-advisories';
  for (const error of [new DOMException('Timeout', 'TimeoutError'), new TypeError('network'), 503]) {
    let calls = 0;
    const result = await collect([id], async (url) => {
      assert.equal(url, byId(id).url);
      if (calls++) return Response.json([]);
      if (typeof error === 'number') return new Response(null, { status: error });
      throw error;
    });
    assert.equal(calls, 2);
    assert.deepEqual(result[id].items, []);
    assert.equal(result[id].partial, false);
  }
  for (const status of [403, 429]) {
    let calls = 0;
    const result = await collect([id], async () => {
      calls++;
      return new Response(null, { status });
    });
    assert.equal(calls, 1);
    assert.equal(result[id].deferred, status === 429);
  }
});

test('uses GitHub HTML after two timeouts and only accepts explicit repository-specific empty lists', async () => {
  const id = 'go-github-advisories';
  const fallback = (html) => collect([id], async (url) => {
    if (url === byId(id).url) throw new DOMException('Timeout', 'TimeoutError');
    assert.equal(url, 'https://github.com/golang/go/security/advisories');
    return new Response(html);
  });
  const empty = '<h2>There aren&#39;t any published security advisories</h2>';
  assert.deepEqual((await fallback('<main><h1>Security: golang/go</h1>' + empty + '</main>'))[id].items, []);
  assert.equal((await fallback('<h1>Security: different/project</h1>' + empty))[id].items, null);
  const invalid = (await fallback('<main>Sign in</main>'))[id];
  assert.equal(invalid.items, null);
  assert.equal(invalid.attempts.length, 3);
  assert.equal(invalid.attempts[0].reason, 'Request timed out');
  assert.equal(invalid.attempts[2].httpStatus, 200);
});

test('retains PHP advisory identity and CVEs when GitHub alternates between JSON and HTML', async () => {
  const id = 'php-github-advisories';
  const url = 'https://github.com/php/php-src/security/advisories/GHSA-abcd-1234-efgh';
  const api = await collect([id], async () => Response.json([{ state: 'published', html_url: url, summary: 'PHP security fix',
    cve_id: 'CVE-2026-10001', published_at: '2026-12-15T10:00:00Z', description: 'Security fix for PHP.' }]));
  const page = await collect([id], async (target) => target === byId(id).url ? new Response(null, { status: 502 })
    : new Response('<main><li><a href="' + url + '">PHP security fix</a> published '
      + '<relative-time datetime="2026-12-15T10:00:00Z"></relative-time> by maintainer <span>High</span></li></main>'));
  assert.equal(page[id].items[0].severity, 'high');
  assert.equal(page[id].items[0].url, url);
  for (const [first, second] of [[api, page], [page, api]]) {
    const baseline = updateSecurityAlerts(emptySecurityAlerts, first, timestamp);
    const next = updateSecurityAlerts(baseline, second, later);
    assert.deepEqual(Object.keys(next.entries), Object.keys(baseline.entries));
    assert.deepEqual(Object.values(next.entries)[0].cves, ['CVE-2026-10001']);
    assert.equal(next.pending.length, 0);
  }
});

test('parses relative Google Groups links, plain short dates and schedules without fetching complete previews', async () => {
  const id = 'go-announce';
  const calls = [];
  const result = await collect([id], async (url) => {
    calls.push(url);
    return new Response('<main><div><span>Dec 2</span><a href="./g/golang-announce/c/abc">'
      + '<span>[security] Go 1.27.5 and Go 1.26.12 pre-announcement</span>'
      + '<span>We plan to issue Go 1.27.5 and Go 1.26.12 on Tuesday, December 8.</span></a></div></main>');
  });
  assert.deepEqual(calls, [byId(id).url]);
  const alert = result[id].items[0];
  assert.equal(alert.url, 'https://groups.google.com/g/golang-announce/c/abc');
  assert.equal(alert.title, '[security] Go 1.27.5 and Go 1.26.12 pre-announcement');
  assert.equal(alert.publishedAt, '2026-12-02');
  assert.equal(alert.scheduledAt, '2026-12-08');
  assert.equal(result[id].partial, false);
});

test('keeps Go pre-announcement warning if only published release history is readable', async () => {
  const id = 'go-announce';
  const result = await collect([id], async (url) => url.includes('groups.google.com')
    ? new Response('<html><body>Sign in</body></html>')
    : new Response('<main><p>go1.27.5 (released 2026-12-08) includes security fixes.</p></main>'));
  assert.equal(result[id].items.length, 1);
  assert.equal(result[id].partial, true);
  assert.equal(result[id].attempts.length, 1);
  assert.equal(result[id].endpoint, byId(id).url);
  assert.equal(updateSecurityAlerts(emptySecurityAlerts, result, timestamp).sources[id].delayed, true);
});

test('uses Django date index, skips old posts and reads only incomplete previews', async () => {
  const root = 'https://www.mail-archive.com/django-announce@googlegroups.com/';
  const calls = [];
  const result = await collect(['django-announce'], async (url) => {
    if (url.includes('groups.google.com')) return new Response(null, { status: 403 });
    calls.push(url);
    if (url === root + 'maillist.html') return new Response('<ul>'
      + '<li>2026/12/15 <a href="msg00302.html">[django-announce] Django security releases issued: 6.1.4</a></li>'
      + '<li>2026/12/09 <a href="msg00301.html">[django-announce] Notice of upcoming Django security releases (6.1.4)</a></li>'
      + '<li>2026/01/07 <a href="msg00283.html">[django-announce] Notice of upcoming Django security releases (6.0.1)</a></li></ul>');
    return new Response('<pre>Django security releases will be released on December 15, 2026 at 13:00 UTC.</pre>');
  });
  assert.deepEqual(calls, [root + 'maillist.html', root + 'msg00301.html']);
  assert.equal(result['django-announce'].items.length, 2);
  assert.equal(result['django-announce'].items[1].scheduledAt, '2026-12-15T13:00:00.000Z');
});

test('reserves a first GitHub API check for every repository before spending quota on retries', async () => {
  const sources = securitySources.filter((source) => source.type === 'github-advisories');
  const checked = [];
  const request = async (url) => {
    if (url.startsWith('https://api.github.com/')) checked.push(url);
    return new Response(null, { status: 503 });
  };
  await collectSecurityAlerts({ sources, request, now: new Date(timestamp), signal: AbortSignal.timeout(6_000) });
  assert.equal(new Set(checked.slice(0, sources.length)).size, sources.length);
  assert.equal(checked.length, 45);
  assert.equal(new Set(checked).size, sources.length);
});

test('shares Oracle results after MySQL 403 and skips Java-only CVEs and expired advisories', async () => {
  const ids = ['mysql-alerts', 'mysql-community'];
  const urls = [];
  const oracle = byId('mysql-alerts').url;
  const updates = await collect(ids, async (url) => {
    urls.push(url);
    if (url === byId('mysql-community').url) return new Response(null, { status: 403 });
    if (url === oracle) return new Response('<table>'
      + '<tr><td><a href="alert-CVE-2026-91403.html">Alert for CVE-2026-91403</a></td><td>Rev 1, 21 October 2026</td></tr>'
      + '<tr><td><a href="old.html">Critical Patch Update - July 2026</a></td><td>20 August 2026</td></tr>'
      + '<tr><td><a href="cpuoct2026.html">Critical Patch Update - October 2026</a></td><td>20 October 2026</td></tr></table>');
    if (url === 'https://www.oracle.com/a/tech/docs/security-alerts/cve-2026-91403csaf.json') {
      return Response.json({ document: { publisher: { name: 'Oracle' } }, vulnerabilities: [{ cve: 'CVE-2026-91403' }],
        product_tree: { branches: [{ category: 'vendor', name: 'Oracle',
          branches: [{ category: 'product_name', name: 'Oracle Java SE' }] }] } });
    }
    if (url === oracle + 'cpuoct2026.html') return new Response('<main><h1>Critical Patch Update</h1>'
      + '<table><tr><td>MySQL Server, versions 8.4.0-8.4.12</td></tr></table><h3>Risk Matrix Content</h3></main>');
    throw new DOMException('timeout', 'TimeoutError');
  });
  assert.equal(urls.length, 4);
  assert.equal(new Set(urls).size, 4);
  for (const id of ids) {
    assert.equal(updates[id].partial, false);
    assert.deepEqual(updates[id].items.map((item) => item.url), [oracle + 'cpuoct2026.html']);
  }
  const baseline = updateSecurityAlerts(emptySecurityAlerts, updates, timestamp);
  assert.equal(Object.keys(baseline.entries).length, 1);
  assert.equal(updateSecurityAlerts(baseline, updates, later).pending.length, 0);
});

test('uses MySQL CSAF products and falls back to HTML for invalid, missing or mismatched Oracle records', async () => {
  const id = 'mysql-alerts';
  const index = byId(id).url;
  const doc = { document: { publisher: { name: 'Oracle' } }, vulnerabilities: [{ cve: 'CVE-2026-12345' }],
    product_tree: { full_product_names: [{ name: 'Oracle MySQL Server' }] } };
  for (const data of [doc, null, {}, { ...doc, vulnerabilities: [{ cve: 'CVE-2026-99999' }] }]) {
    let detailCalls = 0;
    const updates = await collect([id], async (url) => {
      if (url === index) return new Response('<a href="alert-cve-2026-12345.html">Alert for CVE-2026-12345</a>');
      if (url.endsWith('.json')) return data ? Response.json(data) : new Response(null, { status: 404 });
      detailCalls++;
      return new Response('<h1>Alert for CVE-2026-12345</h1><h2>MySQL Server</h2>');
    });
    assert.equal(detailCalls, data === doc ? 0 : 1);
    assert.equal(updates[id].partial, false);
    assert.deepEqual(updates[id].items[0].cves, ['CVE-2026-12345']);
  }
});

test('retries Go once after a transient failure, without calling the retired RSS endpoint', async () => {
  const calls = [];
  const updates = await collect(['go-announce'], async (url) => {
    calls.push(url);
    if (calls.length === 1) throw new DOMException('timeout', 'TimeoutError');
    return new Response('<main><div><span>Dec 2</span><a href="./g/golang-announce/c/a">'
      + '[security] Go 1.27.5 and Go 1.26.12 are released</a></div></main>');
  });
  assert.deepEqual(calls, [byId('go-announce').url, byId('go-announce').url]);
  assert.equal(updates['go-announce'].partial, false);
});

test('reports separate quota and time deferrals including elapsed time', async () => {
  const quota = await collect(['php-github-advisories'], async () => new Response(null, { status: 429 }));
  const deadline = await collectSecurityAlerts({ sources: [byId('go-announce')], signal: AbortSignal.abort() });
  let time = Date.parse(timestamp);
  const report = await runSecurityAlertSync({
    store: memoryStore(), now: () => new Date(time),
    collect: async () => {
      time += 55_000;
      return { ...quota, ...deadline, ok: { items: [] } };
    },
  });
  assert.equal(report.durationMs, 55_000);
  assert.equal(report.checked, 1);
  assert.equal(report.failed, 0);
  assert.equal(report.deferred, 2);
  assert.deepEqual(report.deferredByReason, { timeBudget: 1, githubRateLimit: 1 });
});

test('reserves time for Telegram and keeps pending messages when the send window closes', async (t) => {
  const store = memoryStore();
  let time = Date.parse(timestamp);
  const budgets = [];
  t.mock.method(AbortSignal, 'timeout', (ms) => {
    budgets.push(ms);
    return new AbortController().signal;
  });
  const job = { store, now: () => new Date(time), collect: async () => ({ initial: { items: [] } }) };
  await runSecurityAlertSync(job);
  const item = { id: 'notice', programs: ['go'], category: 'Security Advisory', title: 'Notice',
    url: 'https://go.dev/', publishedAt: later };
  time = Date.parse(later);
  const late = await runSecurityAlertSync({ ...job, collect: async () => {
    time += 64_000;
    return { initial: { items: [item] } };
  }, send: () => assert.fail('Too late to send') });
  assert.equal(late.pending, 1);
  let sends = 0;
  const delivered = await runSecurityAlertSync({ ...job, send: async () => { sends++; } });
  assert.deepEqual(budgets, [55_000, 55_000, 35_000]);
  assert.equal(sends, 1);
  assert.equal(delivered.pending, 0);
});
