import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectReleases, compareVersions, ubuntuRelease } from '../lib/releases.js';

test('compares version numbers, point releases, and stable Python post releases', () => {
  assert.equal(compareVersions('v2.10.0', '2.9.9'), 1);
  assert.equal(compareVersions('26.04.1', '26.04'), 1);
  assert.equal(compareVersions('26.04.0', '26.04'), 0);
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
  const results = await collectReleases(mockFetch);
  assert.deepEqual(Object.fromEntries(results.map(({ id, release }) => [id, release?.version])), {
    php: '8.5.2', node: '26.2.0', 'node-lts': '24.11.0', ubuntu: '26.10', 'ubuntu-lts': '26.04.1',
    go: '1.28.2', rust: '1.90.0', react: '19.3.2', laravel: '13.12.0', requests: '2.45.0',
  });
  assert.equal(nodeCalls, 1);
  assert.deepEqual(await collectReleases(async () => new Response(null, { status: 503 }), [
    { id: 'php', source: 'php' },
  ]), [{ id: 'php', release: null }]);
});
