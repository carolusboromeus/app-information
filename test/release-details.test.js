import assert from 'node:assert/strict';
import { test } from 'node:test';
import { releases } from '../lib/catalog.js';
import { osvPackage } from '../lib/release-advisories.js';
import { refreshReleaseDetails } from '../lib/release-details.js';
import { githubReleaseNotes } from '../lib/release-detail-links.js';

const time = '2026-12-14T03:00:00.000Z';
const fetchDetails = (catalog, entries, request, previousEntries = entries, checkedAt = time) => refreshReleaseDetails({
  catalog, entries, previousEntries, request, checkedAt, signal: AbortSignal.timeout(6_000),
});
const versions = (data) => Object.fromEntries(Object.entries(data).map(([id, version]) => [id, { release: { version } }]));
const items = (...ids) => releases.filter(({ id }) => ids.includes(id));
const identifiers = (group) => group.advisories.map(({ id }) => id);

test('checks exact OSV package versions and matches fixes across package pages', async () => {
  const catalog = items('django');
  const entries = versions({ django: '5.2.1' });
  const pkg = { ecosystem: 'PyPI', name: 'django' };
  const record = (id, cve, fixed, target = pkg) => ({ id, aliases: [cve], summary: 'Advisory summary',
    affected: [{ package: target, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
  });
  const discovered = record('GHSA-1', 'CVE-2026-1000', '5.2.2');
  const patched = record('GHSA-2', 'CVE-2026-2000', '5.2.1');
  const unrelated = record('GHSA-3', 'CVE-2026-3000', '5.2.1', { ...pkg, name: 'django-extra' });
  const withdrawn = { ...record('GHSA-4', 'CVE-2026-4000', '5.2.1'), withdrawn: time };
  const calls = [];
  const result = await fetchDetails(catalog, entries, async (url, init) => {
    const query = JSON.parse(init.body);
    assert.equal(url, 'https://api.osv.dev/v1/query');
    assert.equal(init.method, 'POST');
    assert.deepEqual(query.package, { ecosystem: 'PyPI', name: 'Django' });
    calls.push(query);
    if (query.version) {
      assert.equal(query.version, '5.2.1');
      return Response.json({ vulns: [discovered, { ...discovered, id: 'OSV-2' }, unrelated] });
    }
    return query.page_token
      ? Response.json({ vulns: [patched, unrelated, withdrawn] })
      : Response.json({ vulns: [discovered], next_page_token: 'next' });
  });
  assert.equal(calls.length, 3);
  assert.deepEqual(identifiers(result.django.fixed), ['CVE-2026-2000']);
  assert.deepEqual(identifiers(result.django.affected), ['CVE-2026-1000']);
  assert.equal(result.django.affected.advisories[0].url, 'https://osv.dev/vulnerability/GHSA-1');
  assert.deepEqual(osvPackage(items('spring-boot')[0]), { ecosystem: 'Maven', name: 'org.springframework.boot:spring-boot' });
});

test('retries failed checks, preserves same-version results and clears old advisories on a new version', async () => {
  const catalog = items('react');
  const entries = versions({ react: '19.0.0' });
  entries.react.details = {
    version: '19.0.0', attemptedAt: '2026-12-13T03:00:00.000Z',
    affected: { status: 'checked', advisories: [{ id: 'CVE-2026-1000' }], checkedAt: '2026-12-13T03:00:00.000Z' },
  };
  const outages = async (_url, init) => JSON.parse(init.body).version ? Response.json({ unexpected: true }) : Response.json({});
  const failed = await fetchDetails(catalog, entries, outages);
  assert.equal(failed.react.failed, true);
  assert.equal(failed.react.affected.status, 'unavailable');
  assert.deepEqual(identifiers(failed.react.affected), ['CVE-2026-1000']);
  assert.equal(failed.react.fixed.status, 'checked');
  assert.deepEqual(identifiers(failed.react.fixed), []);

  entries.react.details = failed.react;
  const later = '2026-12-14T04:00:00.000Z';
  const recovered = await fetchDetails(catalog, entries, async () => Response.json({}), entries, later);
  assert.equal(recovered.react.failed, false);
  assert.equal(recovered.react.affected.checkedAt, later);
  entries.react.details = recovered.react;
  assert.deepEqual(await fetchDetails(catalog, entries, () => assert.fail('Result is recent'), entries, '2026-12-14T05:00:00.000Z'), {});

  entries.react.release.version = '19.1.0';
  const upgraded = await fetchDetails(catalog, entries, outages, versions({ react: '19.0.0' }), '2026-12-14T05:00:00.000Z');
  assert.equal(upgraded.react.version, '19.1.0');
  assert.deepEqual(identifiers(upgraded.react.affected), []);
});

test('parses version-scoped official notes and security advisories', async () => {
  const entries = versions({ php: '8.5.4', 'node-lts': '24.24.0', postgresql: '18.6', nginx: '1.30.9', 'dotnet-sdk': '10.0.405' });
  const fixtures = new Map([
    ['https://www.php.net/ChangeLog-8.php', `<h3 id="v8.5.5">Version 8.5.5</h3><ul><li>Fixed CVE-2026-1001</li></ul>
      <h3 id="v8.5.4">Version 8.5.4</h3><ul><li>Core:<ul><li>Fixed a regression (bypass of CVE-2026-2001). (CVE-2026-1002)</li></ul></li></ul>
      <h3 id="v8.5.3">Version 8.5.3</h3><ul><li>Fixed CVE-2026-1003</li></ul>`],
    ['https://nodejs.org/en/blog/release/v24.24.0', `<main><h1>Node.js 24.24.0 (LTS)</h1><article>
      <p>This is a security release.</p><h3>Notable Changes</h3><ul><li>(CVE-2026-1100) Security update – High</li></ul></article></main>`],
    ['https://www.postgresql.org/docs/release/', '<a href="/docs/18/release-18-6.html">18.6</a>'],
    ['https://www.postgresql.org/support/security/', `<table><tr><th>Reference</th><th>Affected</th><th>Fixed</th><th>Component</th><th>Description</th></tr>
      <tr><td><a href="/support/security/CVE-2026-2000/">CVE-2026-2000</a></td><td>18, 17</td><td>18.7, 17.12</td><td><a href="https://nvd.nist.gov/">7.2</a></td><td>Issue A</td></tr>
      <tr><td><a href="/support/security/CVE-2026-2001/">CVE-2026-2001</a></td><td>18, 17</td><td>18.6, 17.10</td><td>core server</td><td>Issue B</td></tr></table>`],
    ['https://nginx.org/en/security_advisories.html', `<ul><li>Issue<br><a href="https://cve.org/">CVE-2026-3000</a><br>Not vulnerable: 1.31.11+, 1.30.9+<br>Vulnerable: 1.13.0-1.30.8</li>
      <li>Issue<br><a href="https://cve.org/">CVE-2026-4000</a><br>Not vulnerable: 1.31.12+, 1.30.10+<br>Vulnerable: 1.13.0-1.31.11</li></ul>`],
    ['https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json', { releases: [
      { sdk: { version: '10.0.406' }, 'cve-list': [{ 'cve-id': 'CVE-2026-1001' }] },
      { sdks: [{ version: '10.0.405' }], 'release-notes': 'https://github.com/dotnet/core/releases/tag/v10.0.16',
        'cve-list': [{ 'cve-id': 'CVE-2026-5000', 'cve-url': 'https://github.com/dotnet/runtime/security/advisories/GHSA-example' }] },
    ] }],
  ]);
  const details = await fetchDetails(items(...Object.keys(entries)), entries, async (url) => {
    const data = fixtures.get(url);
    assert.ok(data, url);
    return typeof data === 'string' ? new Response(data) : Response.json(data);
  });
  assert.ok(Object.values(details).every((detail) => !detail.failed));
  assert.deepEqual(identifiers(details.php.fixed), ['CVE-2026-1002']);
  assert.equal(details.php.notes.url, 'https://www.php.net/ChangeLog-8.php#v8.5.4');
  assert.equal(details.php.affected.status, 'unsupported');
  assert.deepEqual(identifiers(details['node-lts'].fixed), ['CVE-2026-1100']);
  assert.equal(details['node-lts'].fixed.advisories[0].severity, 'high');
  assert.deepEqual(identifiers(details.postgresql.affected), ['CVE-2026-2000']);
  assert.deepEqual(identifiers(details.postgresql.fixed), ['CVE-2026-2001']);
  assert.deepEqual(identifiers(details.nginx.fixed), ['CVE-2026-3000']);
  assert.deepEqual(identifiers(details.nginx.affected), ['CVE-2026-4000']);
  assert.deepEqual(identifiers(details['dotnet-sdk'].fixed), ['CVE-2026-5000']);
});

test('matches MySQL Server and Apache version ranges while sharing source responses', async () => {
  const entries = versions({ mysql: '9.7.4', 'mysql-lts': '8.4.13', 'apache-httpd': '2.4.68' });
  const calls = [];
  const details = await fetchDetails(items(...Object.keys(entries)), entries, async (url) => {
    calls.push(url);
    const release = url.match(/\/news-([\d-]+)\.html$/)?.[1].replaceAll('-', '.');
    if (release) return new Response(`<h2>Changes in MySQL ${release} (2026-10-20)</h2><h3>Security Notes</h3><p>Fixed CVE-2026-1010.</p>`);
    if (url.endsWith('/advisories/')) return new Response('<a href="/community/security/advisories/2026-11-24/">2026/11/24</a>');
    if (url.includes('mysql.com')) return new Response(`<table><tr><th>Supported Versions Affected</th></tr>
      <tr><td>CVE-2026-2020</td><td>MySQL Server</td><td>Server</td><td></td><td></td><td>8.2</td><td>8.4.0-8.4.13, 9.7.0-9.7.3</td></tr>
      <tr><td>CVE-2026-3030</td><td>MySQL Cluster</td><td>Cluster</td><td></td><td></td><td>8.2</td><td>8.4.0-8.4.13</td></tr></table>`);
    assert.match(url, /httpd\.apache\.org/);
    return new Response(`<h1>Fixed in Apache HTTP Server 2.4.69-dev</h1><h3>low: Issue A (CVE-2026-4040)</h3>
      <table><tr><th>Affects</th><td>2.4.0 through 2.4.68</td></tr></table>
      <h1>Fixed in Apache HTTP Server 2.4.68</h1><h3>low: Issue B (CVE-2026-5050)</h3>
      <table><tr><th>Affects</th><td>2.4.0 through 2.4.67</td></tr></table>`);
  });
  assert.deepEqual(identifiers(details.mysql.affected), []);
  assert.deepEqual(identifiers(details['mysql-lts'].affected), ['CVE-2026-2020']);
  assert.deepEqual(identifiers(details['mysql-lts'].fixed), ['CVE-2026-1010']);
  assert.equal(calls.filter((url) => url.endsWith('/advisories/')).length, 1);
  assert.deepEqual(identifiers(details['apache-httpd'].affected), ['CVE-2026-4040']);
  assert.deepEqual(identifiers(details['apache-httpd'].fixed), ['CVE-2026-5050']);
});

test('uses explicit fixes from the selected GitHub release without using unrelated CVE mentions', async () => {
  const url = 'https://github.com/redis/redis/releases/tag/8.6.0';
  const notes = githubReleaseNotes({ html_url: url,
    body: '## Security fixes\n- (CVE-2026-1010) Security update\n## Bug fixes\n- References CVE-2026-2020\n- Fixed CVE-2026-3030',
  }, 'redis/redis');
  const entries = { redis: { release: { version: '8.6.0', url, notes } } };
  const { redis } = await fetchDetails(items('redis'), entries, () => assert.fail('Uses notes from version check'));
  assert.deepEqual(identifiers(redis.fixed), ['CVE-2026-1010', 'CVE-2026-3030']);
  assert.equal(redis.affected.status, 'unsupported');
});
