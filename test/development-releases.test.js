import assert from 'node:assert/strict';
import { test } from 'node:test';
import { releases } from '../lib/catalog.js';
import { collectReleases } from '../lib/releases.js';
import { emptyReleases, telegramMessages, updateReleases } from '../lib/sync.js';

const expected = {
  python: '3.15.3', java: '27.0.1+12', 'java-lts': '25.0.2+10', kotlin: '2.5.0',
  'dotnet-sdk': '11.0.101', 'dotnet-sdk-lts': '10.0.405', ruby: '4.0.10', swift: '6.4.3',
  dart: '3.14.3', typescript: '6.1.2', flutter: '3.50.3', gradle: '9.9.4',
  maven: '3.10.3', 'spring-boot': '4.2.0', django: '6.1.4',
};
const newCatalog = releases.filter(({ id }) => Object.hasOwn(expected, id));

function javaBuild(version) {
  return { version_data: { openjdk_version: version }, timestamp: '2026-12-08T10:00:00Z' };
}

test('reads the new development releases and validates Stable and LTS choices', async () => {
  const fixtures = new Map([
    ['www.python.org/downloads/', `<ol>
      <li><span class="release-number"><a href="/downloads/release/python-3160a1/">Python 3.16.0a1</a></span></li>
      <li><span class="release-number"><a href="/downloads/release/python-3153/">Python 3.15.3</a></span>
      <span class="release-date">Dec. 8, 2026</span></li>
      <li><span class="release-number"><a href="/downloads/release/python-31411/">Python 3.14.11</a></span></li>
    </ol>`],
    ['api.adoptium.net/v3/info/available_releases', {
      available_releases: [17, 21, 25, 27], most_recent_feature_release: 27, most_recent_lts: 25, tip_version: 28,
    }],
    ['api.adoptium.net/v3/assets/feature_releases/27/ga', [javaBuild('27.0.1+12'), javaBuild('27.0.1+9')]],
    ['api.adoptium.net/v3/assets/feature_releases/25/ga', [javaBuild('25.0.2+10-LTS')]],
    ['api.github.com/repos/JetBrains/kotlin/releases', [
      { tag_name: 'v2.6.0-Beta1', prerelease: true, published_at: '2026-12-08T01:00:00Z' },
      { tag_name: 'v2.4.91', published_at: '2026-12-08T01:00:00Z' },
      { tag_name: 'v2.5.0', published_at: '2026-12-02T01:00:00Z' },
    ]],
    ['raw.githubusercontent.com/dotnet/core/main/release-notes/releases-index.json', { 'releases-index': [
      { 'channel-version': '12.0', 'latest-sdk': '12.0.100-preview.1', 'support-phase': 'preview', 'release-type': 'lts' },
      { 'channel-version': '11.0', 'latest-release': '11.0.1', 'latest-sdk': '11.0.101', 'support-phase': 'active', 'release-type': 'sts' },
      { 'channel-version': '10.0', 'latest-sdk': '10.0.405', 'support-phase': 'maintenance', 'release-type': 'lts' },
      { 'channel-version': '8.0', 'latest-sdk': '8.0.428', 'support-phase': 'eol', 'release-type': 'lts' },
    ] }],
    ['www.ruby-lang.org/en/downloads/releases/', `<table>
      <tr><td>Ruby 4.1.0-preview2</td><td>2026-12-08</td></tr>
      <tr><td>Ruby 4.0.10</td><td>2026-11-18</td><td></td><td><a href="/en/news/ruby-4-0-10/">more</a></td></tr>
    </table>`],
    ['www.swift.org/api/v1/install/releases.json', [
      { tag: 'swift-6.5-DEVELOPMENT-SNAPSHOT-2026-12-01-a' },
      { tag: 'swift-6.4.3-RELEASE', date: '2026-11-20' },
      { tag: 'swift-6.3.9-RELEASE', date: '2026-12-04' },
    ]],
    ['storage.googleapis.com/dart-archive/channels/stable/release/latest/VERSION', { version: '3.14.3', date: '2026-12-10' }],
    ['registry.npmjs.org/typescript', { 'dist-tags': { latest: '6.1.2' }, versions: { '6.1.2': {}, '7.0.0-beta': {} } }],
    ['storage.googleapis.com/flutter_infra_release/releases/releases_linux.json', {
      current_release: { stable: 'current', beta: 'beta' }, releases: [
        { hash: 'beta', channel: 'beta', version: '3.51.0-0.3.pre' },
        { hash: 'previous', channel: 'stable', version: '3.50.2' },
        { hash: 'current', channel: 'stable', version: '3.50.3', release_date: '2026-12-10T23:52:27.277765Z' },
      ],
    }],
    ['services.gradle.org/versions/current', { version: '9.9.4', current: true, broken: false }],
    ['repo.maven.apache.org/maven2/org/apache/maven/apache-maven/maven-metadata.xml',
      '<metadata><versioning><release>4.0.0-rc-7</release><versions><version>3.10.3</version><version>3.9.16</version><version>4.0.0-rc-7</version></versions></versioning></metadata>'],
    ['repo.maven.apache.org/maven2/org/springframework/boot/spring-boot/maven-metadata.xml',
      '<metadata><versioning><versions><version>4.3.0-M1</version><version>4.2.0</version></versions></versioning></metadata>'],
    ['pypi.org/pypi/Django/json', { releases: { '6.2rc1': [{ yanked: false }], '6.1.4': [{ yanked: false }] } }],
  ]);
  const calls = [];
  const fetchFixture = async (input) => {
    const url = new URL(input);
    const key = url.hostname + url.pathname;
    calls.push(key);
    if (url.pathname.includes('/feature_releases/')) {
      assert.equal(url.searchParams.get('image_type'), 'jdk');
      assert.equal(url.searchParams.get('sort_order'), 'DESC');
    }
    const value = fixtures.get(key);
    if (!value) return new Response(null, { status: 503 });
    return typeof value === 'string' ? new Response(value) : Response.json(value);
  };

  const results = await collectReleases(fetchFixture, newCatalog);
  assert.deepEqual(Object.fromEntries(results.map(({ id, release }) => [id, release?.version])), expected);
  assert.equal(results.find(({ id }) => id === 'python').release.releasedAt, '2026-12-08T00:00:00.000Z');
  assert.equal(calls.filter((url) => url === 'api.adoptium.net/v3/info/available_releases').length, 1);
  assert.equal(calls.filter((url) => url.endsWith('/releases-index.json')).length, 1);

  const baseline = updateReleases(emptyReleases, results, newCatalog, '2026-12-11T00:00:00Z');
  assert.equal(baseline.pending.length, 0);
  const updated = updateReleases(baseline, [
    { id: 'java', release: { ...baseline.entries.java.release, version: '27.0.1+13' } },
    { id: 'flutter', release: null },
  ], newCatalog, '2026-12-11T01:00:00Z');
  assert.equal(updated.entries.flutter.release.version, '3.50.3');
  assert.equal(updated.entries.flutter.delayed, true);
  assert.equal(updated.pending.length, 1);
  assert.match(telegramMessages(updated.pending)[0].text, /27\.0\.1\+12 → 27\.0\.1\+13/);

  fixtures.set('api.adoptium.net/v3/info/available_releases', {
    available_releases: [25, 29], most_recent_feature_release: 29, most_recent_lts: 29,
  });
  fixtures.set('api.adoptium.net/v3/assets/feature_releases/29/ga', [javaBuild('29.0.0+31-LTS')]);
  const javaChannels = newCatalog.filter(({ source }) => source === 'temurin');
  const javaReleases = await collectReleases(fetchFixture, javaChannels);
  assert.equal(calls.filter((url) => url.endsWith('/feature_releases/29/ga')).length, 1);
  const overlap = updateReleases(baseline, javaReleases, javaChannels, '2026-12-11T02:00:00Z');
  assert.equal(overlap.pending.length, 2);
  const [summary] = telegramMessages(overlap.pending);
  assert.equal(summary.text.match(/Java \(Eclipse Temurin\)/g).length, 1);
  assert.deepEqual(summary.ids, ['java:29.0.0+31', 'java-lts:29.0.0+31']);
});

test('keeps at most eight requests in flight and replaces a completed slot before a slow source settles', { timeout: 2000 }, async () => {
  const catalog = Array.from({ length: 10 }, (_, i) => ({ id: `package-${i}`, source: 'npm', package: `package-${i}` }));
  const complete = new Map();
  let requestsInFlight = 0;
  let peak = 0;
  let signalNinth;
  const ninthStarted = new Promise((resolve) => { signalNinth = resolve; });

  const results = collectReleases((url) => {
    const name = new URL(url).pathname.slice(1);
    peak = Math.max(peak, ++requestsInFlight);
    const response = new Promise((resolve) => {
      complete.set(name, (value) => {
        requestsInFlight--;
        resolve(value);
      });
    });
    if (name === 'package-8') signalNinth();
    return response;
  }, catalog);

  assert.equal(complete.size, 8);
  const success = () => Response.json({ 'dist-tags': { latest: '1.1.0' }, versions: { '1.1.0': {} } });
  complete.get('package-1')(success());
  await ninthStarted;
  assert.equal(complete.size, 9);
  for (let i = 2; i < 9; i++) complete.get(`package-${i}`)(success());
  complete.get('package-0')(new Response(null, { status: 503 }));
  // The tenth request starts as the remaining completed slots are processed.
  await new Promise((resolve) => setImmediate(resolve));
  complete.get('package-9')(success());
  const finished = await results;
  assert.equal(peak, 8);
  assert.deepEqual(finished.map(({ id }) => id), catalog.map(({ id }) => id));
  assert.equal(finished[0].release, null);
  assert.equal(finished.filter(({ release }) => release?.version === '1.1.0').length, 9);
});
