import assert from 'node:assert/strict';
import { test } from 'node:test';
import { releases } from '../lib/catalog.js';
import { collectReleases, compareVersions, ubuntuRelease } from '../lib/releases.js';
import { emptyReleases, telegramMessages, updateReleases } from '../lib/sync.js';

test('catalog entries have a canonical HTTPS website shared across channels', () => {
  const websites = new Map();
  for (const { id, name, officialUrl } of releases) {
    const url = new URL(officialUrl);
    assert.equal(url.protocol, 'https:', id);
    assert.equal(url.href, officialUrl, id);
    assert.equal(url.username + url.password + url.search + url.hash, '', id);
    if (websites.has(name)) assert.equal(officialUrl, websites.get(name), id);
    websites.set(name, officialUrl);
  }
  assert.equal(websites.get('MySQL Community Server'), 'https://www.mysql.com/products/community/');
});

test('compares version numbers, point releases, and stable Python post releases', () => {
  assert.equal(compareVersions('v2.10.0', '2.9.9'), 1);
  assert.equal(compareVersions('26.04.1', '26.04'), 1);
  assert.equal(compareVersions('26.04.0', '26.04'), 0);
  assert.equal(compareVersions('26.10.0.10', '26.10.0.2'), 1);
  assert.equal(compareVersions('2.0.post1', '2.0', true), 1);
  assert.equal(compareVersions('1!1.0', '10.0', true), 1);
  assert.throws(() => compareVersions('3.0.0-rc.1', '2.0.0'));
});

test('Ubuntu skips unsupported releases and does not pass off series dates as patch dates', () => {
  const data = 'Dist: newer\nVersion: 27.04\nSupported: 0\n\nDist: current\nVersion: 26.04.2 LTS\nDate: 2026-04-01\nSupported: 1';
  assert.deepEqual(ubuntuRelease(data), {
    version: '26.04.2', releasedAt: null, url: 'https://ubuntu.com/download',
  });
});

test('selects stable versions from all configured providers and reports source errors', async () => {
  const endpoints = new Map([
    ['www.php.net', { 8: { version: '8.5.2' }, 7: { version: '7.4.33' } }],
    ['nodejs.org', [{ version: 'v26.2.0', lts: false }, { version: 'v24.11.0', lts: 'Krypton' }, { version: 'v22.18.0', lts: 'Jod' }]],
    ['changelogs.ubuntu.com/meta-release', 'Version: 26.10\nSupported: 1'],
    ['changelogs.ubuntu.com/meta-release-lts', 'Version: 26.04.1 LTS\nSupported: 1'],
    ['go.dev', [{ version: 'go1.29rc1', stable: false }, { version: 'go1.28.2', stable: true }]],
    ['static.rust-lang.org', 'date = "2026-08-01"\n[pkg.rust]\nversion = "1.90.0 (abcd 2026-08-01)"\n[pkg.cargo]\nversion = "8.0.0"'],
    ['registry.npmjs.org', { 'dist-tags': { latest: '20.0.0-beta' }, versions: { '20.0.0-beta': {}, '19.3.2': {} } }],
    ['repo.packagist.org', { packages: { 'laravel/framework': [{ version: 'v14.0.0-RC1' }, { version: 'v13.12.0' }] } }],
    ['pypi.org', { releases: { '3.0.0': [{ yanked: true }], '2.99.0rc1': [{ yanked: false }], '2.45.0': [{ yanked: false }] } }],
  ]);
  let nodeCalls = 0;
  const mockFetch = async (value) => {
    const url = new URL(value);
    if (url.hostname === 'nodejs.org') nodeCalls++;
    const data = endpoints.get(url.hostname + url.pathname) ?? endpoints.get(url.hostname);
    return typeof data === 'string' ? new Response(data) : Response.json(data);
  };
  const expected = {
    php: '8.5.2', node: '26.2.0', 'node-lts': '24.11.0', ubuntu: '26.10', 'ubuntu-lts': '26.04.1',
    go: '1.28.2', rust: '1.90.0', react: '19.3.2', laravel: '13.12.0', requests: '2.45.0',
  };
  const results = await collectReleases(mockFetch, releases.filter(({ id }) => Object.hasOwn(expected, id)));
  assert.deepEqual(Object.fromEntries(results.map(({ id, release }) => [id, release?.version])), expected);
  assert.equal(nodeCalls, 1);
  assert.deepEqual(await collectReleases(async () => new Response(null, { status: 503 }), [
    { id: 'php', source: 'php' },
  ]), [{ id: 'php', release: null }]);
});

test('tracks eight database channels and selects published stable and LTS versions', async () => {
  const catalog = releases.filter(({ category }) => category === 'Database');
  const mysqlRepository = 'repo.mysql.com/apt/ubuntu/dists/noble/';
  const fixtures = new Map([
    ['dev.mysql.com/downloads/mysql/', `<h1>MySQL Community Server 26.10.0.1</h1>
      <ul><li>Documentation for the MySQL 26.10 Innovation Generally Available (GA) Release</li>
      <li>Documentation for the MySQL 9.7 LTS Generally Available (GA) Release</li>
      <li>Documentation for the MySQL 8.4 LTS Generally Available (GA) Release</li></ul>`],
    [mysqlRepository, '<a href="mysql-8.4-lts/">8.4</a><a href="mysql-9.7-lts/">9.7</a><a href="mysql-cluster-26.10-lts/">Cluster</a>'],
    [`${mysqlRepository}mysql-9.7-lts/binary-amd64/Packages`, [
      'Package: mysql-community-server\nSource: mysql-community\nVersion: 9.7.2-1ubuntu24.04',
      'Package: mysql-community-server\nVersion: 9.7.4-1ubuntu24.04',
      'Package: mysql-community-server\nVersion: 9.7.4.1-1ubuntu24.04',
      'Package: mysql-community-server\nVersion: 9.7.11~rc1-1ubuntu24.04',
      'Package: mysql-community-client\nVersion: 9.7.12-1ubuntu24.04',
    ].join('\n\n')],
    ['www.postgresql.org/versions.json', [
      { major: '19', latestMinor: '1', relDate: '2026-11-19', current: true, supported: true },
      { major: '18', latestMinor: '7', current: false, supported: true },
    ]],
    ['downloads.mariadb.org/rest-api/mariadb/', { major_releases: [
      { release_id: '13.2', release_status: 'RC', release_support_type: 'Rolling' },
      { release_id: '13.1', release_status: 'Stable', release_support_type: 'Rolling' },
      { release_id: '12.3', release_status: 'Stable', release_support_type: 'Long Term Support' },
      { release_id: '11.8', release_status: 'Stable', release_support_type: 'Long Term Support' },
    ] }],
    ['downloads.mariadb.org/rest-api/mariadb/13.1/', { releases: {
      '13.1.2': { release_id: '13.1.2', date_of_release: '2026-11-22' },
      '13.1.1': { release_id: '13.1.1' },
    } }],
    ['downloads.mariadb.org/rest-api/mariadb/12.3/', { releases: {
      '12.3.3': { release_id: '12.3.3' }, '12.3.4': { release_id: '12.3.4' },
    } }],
    ['www.sqlite.org/chronology.html', `<table><tr><th>Date</th><th>Version</th></tr>
      <tr><td>pending</td><td>3.56.0</td></tr><tr><td>2026-12-08</td><td>3.53.8</td></tr>
      <tr><td>2026-12-07</td><td>3.55.0</td></tr></table>`],
    ['downloads.mongodb.org/current.json', { versions: [
      { version: '9.5.0', development_release: true, downloads: [{ edition: 'base' }] },
      { version: '9.2.1', development_release: false, downloads: [{ edition: 'enterprise' }] },
      { version: '9.0.9', date: '11/24/2026', development_release: false, downloads: [{ edition: 'base' }] },
    ] }],
    ['api.github.com/repos/redis/redis/releases', [
      { tag_name: '8.8.9', published_at: '2026-12-09T07:00:00Z' },
      { tag_name: '8.14.0', prerelease: true, published_at: '2026-12-08T07:00:00Z' },
      { tag_name: '8.12.2', published_at: '2026-12-08T07:00:00Z' },
    ]],
  ]);
  const calls = [];
  const mockFetch = async (value) => {
    const { hostname, pathname } = new URL(value);
    const key = hostname + pathname;
    calls.push(key);
    const data = fixtures.get(key);
    if (data === undefined) return new Response(null, { status: 404 });
    return typeof data === 'string' ? new Response(data) : Response.json(data);
  };

  const results = await collectReleases(mockFetch, catalog);
  assert.equal(catalog.length, 8);
  assert.deepEqual(Object.fromEntries(results.map(({ id, release }) => [id, release?.version])), {
    mysql: '26.10.0.1', 'mysql-lts': '9.7.4.1', postgresql: '19.1',
    mariadb: '13.1.2', 'mariadb-lts': '12.3.4', sqlite: '3.55.0', mongodb: '9.0.9', redis: '8.12.2',
  });
  assert.equal(results.find(({ id }) => id === 'sqlite').release.releasedAt, '2026-12-07T00:00:00.000Z');
  assert.equal(results.find(({ id }) => id === 'mongodb').release.releasedAt, '2026-11-24T00:00:00.000Z');
  assert.equal(calls.filter((key) => key === 'dev.mysql.com/downloads/mysql/').length, 1);
  assert.equal(calls.filter((key) => key === 'downloads.mariadb.org/rest-api/mariadb/').length, 1);

  const baseline = updateReleases(emptyReleases, results, catalog, '2026-12-11T00:00:00Z');
  assert.equal(baseline.pending.length, 0);
  const mysql = results.find(({ id }) => id === 'mysql');
  const updated = updateReleases(baseline, [
    { ...mysql, release: { ...mysql.release, version: '26.10.0.2' } },
    { id: 'sqlite', release: null },
  ], catalog, '2026-12-11T01:00:00Z');
  assert.equal(updated.entries.sqlite.delayed, true);
  assert.equal(updated.entries.sqlite.release.version, '3.55.0');
  assert.equal(updated.pending.length, 1);
  assert.match(telegramMessages(updated.pending)[0].text, /MySQL Community Server \(Stable\) 26\.10\.0\.1 → 26\.10\.0\.2/);

  fixtures.delete('downloads.mariadb.org/rest-api/mariadb/12.3/');
  const partial = await collectReleases(mockFetch, catalog.filter(({ source }) => source === 'mariadb'));
  assert.equal(partial[0].release.version, '13.1.2');
  assert.deepEqual(partial[1], { id: 'mariadb-lts', release: null });

  const mysqlCatalog = catalog.filter(({ source }) => source === 'mysql');
  fixtures.delete('dev.mysql.com/downloads/mysql/');
  fixtures.set(`${mysqlRepository}mysql-innovation/binary-amd64/Packages`,
    'Package: mysql-community-server\r\nVersion: 26.10.0.1-1ubuntu24.04\r\n');
  const fallback = await collectReleases(mockFetch, mysqlCatalog);
  assert.deepEqual(fallback.map(({ release }) => release.version), ['26.10.0.1', '9.7.4.1']);
  assert.equal(new URL(fallback[0].release.url).hostname, 'repo.mysql.com');

  fixtures.set('dev.mysql.com/downloads/mysql/', '<h1>Access Denied</h1>');
  const blocked = await collectReleases(mockFetch, mysqlCatalog);
  assert.deepEqual(blocked, fallback);

  fixtures.set('dev.mysql.com/downloads/mysql/', '<h1>MySQL Community Server 26.10.1.0</h1>MySQL 26.10 LTS Generally Available');
  fixtures.delete(mysqlRepository);
  fixtures.set('dev.mysql.com/downloads/mysql/26.10.html', '<h1>MySQL Community Server 26.10.1.0 LTS</h1>');
  const mysqlChannels = await collectReleases(mockFetch, mysqlCatalog);
  assert.deepEqual(mysqlChannels.map(({ release }) => release.version), ['26.10.1.0', '26.10.1.0']);
  const overlap = updateReleases(baseline, mysqlChannels, catalog, '2026-12-11T02:00:00Z');
  assert.equal(overlap.pending.length, 2);
  assert.equal(telegramMessages(overlap.pending)[0].text.match(/MySQL Community Server/g).length, 1);
});
