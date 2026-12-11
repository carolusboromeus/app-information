import assert from 'node:assert/strict';
import { test } from 'node:test';
import { releases } from '../lib/catalog.js';
import { collectReleases } from '../lib/releases.js';
import { emptyReleases, telegramMessages, updateReleases } from '../lib/sync.js';

const categories = ['Package manager', 'Web server', 'Process manager', 'Container tool'];
const catalog = releases.filter(({ category }) => categories.includes(category));

function npmRelease(version) {
  return { 'dist-tags': { latest: version, next: '90.0.0' }, versions: { [version]: {}, '90.0.0': {} } };
}

function pythonRelease(version) {
  return { releases: { [version]: [{ yanked: false }], '90.0.0rc1': [{ yanked: false }], '89.0.0': [{ yanked: true }] } };
}

function githubRelease(tag_name, extra = {}) {
  return { tag_name, published_at: '2026-12-09T00:00:00Z', ...extra };
}

test('tracks the 18 new stable channels with their official version sources', async () => {
  const fixtures = new Map([
    ['registry.npmjs.org/npm', npmRelease('11.19.0')],
    ['registry.npmjs.org/pnpm', npmRelease('11.2.1')],
    ['getcomposer.org/versions', { stable: [{ version: '2.11.4' }], preview: [{ version: '2.12.0-RC1' }] }],
    ['repo.yarnpkg.com/tags', { latest: { stable: '4.19.0', canary: '5.0.0-rc.1' }, tags: ['4.19.0', '5.0.0-rc.1'] }],
    ['api.github.com/repos/oven-sh/bun/releases/latest', githubRelease('bun-v1.4.5', {
      html_url: 'https://github.com/oven-sh/bun/releases/tag/bun-v1.4.5',
    })],
    ['pypi.org/pypi/pip/json', pythonRelease('26.3')],
    ['pypi.org/pypi/uv/json', pythonRelease('0.12.2')],
    ['pypi.org/pypi/poetry/json', pythonRelease('2.4.0')],
    ['rubygems.org/api/v1/versions/bundler.json', [
      { number: '5.0.0.beta1', prerelease: true },
      { number: '4.1.11', yanked: true },
      { number: '4.1.2' },
      { number: '4.1.10', created_at: '2026-12-09T21:13:43Z' },
    ]],
    ['rubygems.org/api/v1/versions/rubygems-update.json', [{ number: '4.1.2', prerelease: false }]],
    ['nginx.org/en/download.html', `<section><h4>Mainline version</h4>
      <table><tr><td><a href="/download/nginx-1.31.11.tar.gz">nginx-1.31.11</a></td></tr></table>
      <h4>Stable version</h4><table><tr><td><a href="/en/CHANGES-1.30">Changes</a>
      <a href="/download/nginx-1.30.9.tar.gz">nginx-1.30.9</a></td></tr></table>
      <h4>Legacy versions</h4><a href="/download/nginx-1.28.3.tar.gz">nginx-1.28.3</a></section>`],
    ['downloads.apache.org/httpd/', `<a href="httpd-3.0.0-alpha.tar.gz">alpha</a>
      <a href="httpd-2.4.71.tar.gz">2.4.71</a><a href="httpd-2.4.72.tar.bz2">2.4.72</a>
      <a href="httpd-2.4.73.tar.gz.sha256">checksum</a>`],
    ['api.github.com/repos/caddyserver/caddy/releases/latest', githubRelease('v2.11.3')],
    ['registry.npmjs.org/pm2', npmRelease('7.1.4')],
    ['pypi.org/pypi/supervisor/json', pythonRelease('4.3.0')],
    ['download.docker.com/linux/static/stable/x86_64/', `<a href="docker-29.9.3.tgz">29.9.3</a>
      <a href="docker-29.10.2.tgz">29.10.2</a><a href="docker-cli_30.0.0.tgz">CLI</a>
      <a href="docker-rootless-extras-30.0.0.tgz">rootless</a><a href="docker-30.0.0.tgz.sha256">checksum</a>`],
    ['api.github.com/repos/docker/compose/releases/latest', githubRelease('v5.2.1')],
    ['dl.k8s.io/release/stable.txt', 'v1.37.1\n'],
  ]);

  const mockFetch = async (input) => {
    const url = new URL(input);
    const fixture = fixtures.get(url.hostname + url.pathname);
    if (fixture === undefined) return new Response(null, { status: 503 });
    return typeof fixture === 'string' ? new Response(fixture) : Response.json(fixture);
  };

  assert.equal(releases.length, 51);
  assert.equal(new Set(releases.map(({ id }) => id)).size, releases.length);
  assert.deepEqual(categories.map((category) => catalog.filter((item) => item.category === category).length), [10, 3, 2, 3]);
  const results = await collectReleases(mockFetch, catalog);
  assert.deepEqual(Object.fromEntries(results.map(({ id, release }) => [id, release?.version])), {
    npm: '11.19.0', pnpm: '11.2.1', composer: '2.11.4', yarn: '4.19.0', bun: '1.4.5', pip: '26.3',
    uv: '0.12.2', poetry: '2.4.0', bundler: '4.1.10', rubygems: '4.1.2', nginx: '1.30.9',
    'apache-httpd': '2.4.72', caddy: '2.11.3', pm2: '7.1.4', supervisor: '4.3.0',
    'docker-engine': '29.10.2', 'docker-compose': '5.2.1', kubernetes: '1.37.1',
  });
  assert.equal(results.find(({ id }) => id === 'bundler').release.releasedAt, '2026-12-09T21:13:43.000Z');
  assert.equal(results.find(({ id }) => id === 'bun').release.url, 'https://github.com/oven-sh/bun/releases/tag/bun-v1.4.5');

  const baseline = updateReleases(emptyReleases, results, catalog, '2026-12-11T00:00:00Z');
  assert.equal(baseline.pending.length, 0);
  fixtures.set('registry.npmjs.org/pm2', npmRelease('7.1.5'));
  fixtures.set('api.github.com/repos/oven-sh/bun/releases/latest', githubRelease('bun-v1.5.0', { prerelease: true }));
  fixtures.set('nginx.org/en/download.html', `<h4>Stable version</h4><p>Temporarily unavailable</p>
    <h4>Legacy versions</h4><a href="/download/nginx-1.28.3.tar.gz">nginx-1.28.3</a>`);
  fixtures.delete('getcomposer.org/versions');

  const checks = await collectReleases(mockFetch, catalog.filter(({ id }) => ['pm2', 'bun', 'nginx', 'composer'].includes(id)));
  const updated = updateReleases(baseline, checks, catalog, '2026-12-11T01:00:00Z');
  for (const id of ['bun', 'nginx', 'composer']) {
    assert.equal(updated.entries[id].delayed, true);
    assert.equal(updated.entries[id].release.version, baseline.entries[id].release.version);
  }
  assert.equal(updated.pending.length, 1);
  assert.match(telegramMessages(updated.pending)[0].text, /PM2 \(Stable\) 7\.1\.4 → 7\.1\.5/);
  assert.equal(updateReleases(updated, checks, catalog, '2026-12-11T02:00:00Z').pending.length, 1);
});
