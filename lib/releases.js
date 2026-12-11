import { releases } from './catalog.js';
import { fetchSource, publicUrl } from './http.js';

function versionParts(version, python) {
  if (typeof version !== 'string') return null;
  const match = python
    ? version.match(/^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:\.post(\d+))?$/i)
    : version.match(/^v?(\d+(?:\.\d+)*)(?:\+[\w.-]+)?$/i);
  if (!match) return null;
  return python
    ? { epoch: BigInt(match[1] ?? 0), release: match[2].split('.').map(BigInt), post: BigInt(match[3] ?? -1) }
    : { epoch: 0n, release: match[1].split('.').map(BigInt), post: -1n };
}

export function compareVersions(a, b, python = false) {
  const left = versionParts(a, python);
  const right = versionParts(b, python);
  if (!left || !right) throw new Error('Invalid stable release version');
  if (left.epoch !== right.epoch) return left.epoch > right.epoch ? 1 : -1;
  for (let i = 0; i < Math.max(left.release.length, right.release.length); i++) {
    const x = left.release[i] ?? 0n;
    const y = right.release[i] ?? 0n;
    if (x !== y) return x > y ? 1 : -1;
  }
  return Number(left.post > right.post) - Number(left.post < right.post);
}

function newest(candidates, python = false) {
  return candidates.filter(({ version }) => versionParts(version, python))
    .reduce((latest, item) => !latest || compareVersions(item.version, latest.version, python) > 0 ? item : latest, null);
}

function isoDate(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

export function ubuntuRelease(body) {
  const candidates = body.split(/\r?\n\s*\r?\n/).map((section) => {
    const fields = Object.fromEntries([...section.matchAll(/^([\w-]+):[ \t]*(.+)$/gm)].map(([, key, val]) => [key, val.trim()]));
    const match = fields.Version?.match(/^(\d{2}\.\d{2}(?:\.\d+)?)(?: LTS)?$/);
    if (fields.Supported !== '1' || !match) return null;
    return {
      version: match[1],
      // The feed date belongs to the original series, even after a point release.
      releasedAt: match[1].split('.').length === 2 ? isoDate(fields.Date) : null,
      url: 'https://ubuntu.com/download',
    };
  }).filter(Boolean);
  return newest(candidates);
}

export async function collectReleases(request = fetch, catalog = releases) {
  const responses = new Map();
  // Leave time for the scheduled function to save results and deliver alerts.
  const lookupDeadline = AbortSignal.timeout(24_000);
  function read(url, type = 'json', headers) {
    if (!responses.has(url)) {
      responses.set(url, fetchSource(url, (target, options) => request(target, {
        ...options,
        signal: AbortSignal.any([options.signal, lookupDeadline]),
        headers: { ...options.headers, ...headers },
      })).then(async (response) => {
        if (type !== 'html') return response[type]();
        const [{ JSDOM }, html] = await Promise.all([import('jsdom'), response.text()]);
        return JSDOM.fragment(html);
      }));
    }
    return responses.get(url);
  }

  async function lookup(item) {
    switch (item.source) {
      case 'php': {
        const data = await read('https://www.php.net/releases/index.php?json&max=1');
        return newest(Object.values(data).map((record) => ({
          version: record.version,
          releasedAt: isoDate(record.date),
          url: publicUrl(record.announcement?.English, 'https://www.php.net') ?? 'https://www.php.net/releases/',
        })));
      }
      case 'node': {
        const data = await read('https://nodejs.org/dist/index.json');
        return newest(data.filter((record) => item.channel !== 'LTS' || record.lts)
          .map((record) => ({
            version: record.version?.replace(/^v/, ''),
            releasedAt: isoDate(record.date),
            url: 'https://nodejs.org/en/download/releases',
          })));
      }
      case 'ubuntu':
        return ubuntuRelease(await read(
          `https://changelogs.ubuntu.com/meta-release${item.channel === 'LTS' ? '-lts' : ''}`, 'text'));
      case 'go': {
        const data = await read('https://go.dev/dl/?mode=json');
        return newest(data.filter((record) => record.stable).map((record) => ({
          version: record.version?.replace(/^go/, ''), releasedAt: null, url: 'https://go.dev/dl/',
        })));
      }
      case 'rust': {
        const manifest = await read('https://static.rust-lang.org/dist/channel-rust-stable.toml', 'text');
        const rust = manifest.split(/^\[pkg\.rust\][ \t]*\r?$/m)[1]?.split(/^\[/m)[0];
        const version = rust?.match(/^version\s*=\s*"(\d+\.\d+\.\d+)(?:\s[^"]*)?"/m)?.[1];
        return {
          version, releasedAt: isoDate(manifest.match(/^date\s*=\s*"([^"]+)"/m)?.[1]),
          url: 'https://doc.rust-lang.org/stable/releases.html',
        };
      }
      case 'npm': {
        const pkg = encodeURIComponent(item.package);
        const data = await read(`https://registry.npmjs.org/${pkg}`, 'json', { Accept: 'application/vnd.npm.install-v1+json' });
        const current = data['dist-tags']?.latest;
        const stable = data.versions?.[current] && versionParts(current, false)
          ? { version: current }
          : newest(Object.keys(data.versions ?? {}).map((version) => ({ version })));
        return stable && {
          ...stable, releasedAt: isoDate(data.time?.[stable.version]), url: `https://www.npmjs.com/package/${item.package}`,
        };
      }
      case 'packagist': {
        const pkg = item.package.split('/').map(encodeURIComponent).join('/');
        const data = await read(`https://repo.packagist.org/p2/${pkg}.json`);
        // Tagged versions carry their own version even in minified p2 metadata.
        return newest(data.packages[item.package].map((record) => ({
          version: record.version?.replace(/^v/i, ''), releasedAt: isoDate(record.time),
          url: `https://packagist.org/packages/${pkg}`,
        })));
      }
      case 'pypi': {
        const pkg = encodeURIComponent(item.package);
        const data = await read(`https://pypi.org/pypi/${pkg}/json`);
        return newest(Object.entries(data.releases ?? {}).flatMap(([version, files]) => {
          const published = files.filter((file) => !file.yanked).map((file) => isoDate(file.upload_time_iso_8601)).filter(Boolean).sort();
          return files.some((file) => !file.yanked)
            ? [{ version, releasedAt: published[0] ?? null, url: `https://pypi.org/project/${pkg}/${encodeURIComponent(version)}/` }]
            : [];
        }), true);
      }
      case 'mysql': {
        const url = 'https://dev.mysql.com/downloads/mysql/';
        const page = await read(url, 'html');
        const gaVersion = [...page.querySelectorAll('h1, h2')]
          .map((heading) => heading.textContent.trim().match(/^MySQL Community Server\s+(\d+\.\d+\.\d+(?:\.\d+)?)$/i)?.[1])
          .find(Boolean);
        if (item.channel !== 'LTS') {
          return { version: gaVersion, releasedAt: null, url };
        }
        const series = newest([...page.textContent.matchAll(/MySQL\s+(\d+\.\d+)\s+LTS\s+Generally Available\b/gi)]
          .map(([, version]) => ({ version })))?.version;
        if (!series) return null;
        const prefix = `mysql-${series}.`;
        const tags = await read(`https://api.github.com/repos/mysql/mysql-server/git/matching-refs/tags/${prefix}`);
        const lts = newest(tags.filter(({ ref }) => ref?.startsWith(`refs/tags/${prefix}`)).map(({ ref }) => ({
          version: ref.slice('refs/tags/mysql-'.length),
          releasedAt: null,
          url: `https://github.com/mysql/mysql-server/tree/${encodeURIComponent(ref.slice('refs/tags/'.length))}`,
        })));
        // The download page can include an explicit zero update number that the tag omits.
        return lts && gaVersion && compareVersions(gaVersion, lts.version) === 0 ? { ...lts, version: gaVersion } : lts;
      }
      case 'postgresql': {
        const data = await read('https://www.postgresql.org/versions.json');
        return newest(data.filter((record) => record.current && record.supported).map((record) => ({
          version: `${record.major}.${record.latestMinor}`,
          releasedAt: isoDate(record.relDate),
          url: 'https://www.postgresql.org/docs/release/',
        })));
      }
      case 'mariadb': {
        const url = 'https://downloads.mariadb.org/rest-api/mariadb/';
        const data = await read(url);
        const series = newest(data.major_releases.filter((record) => record.release_status === 'Stable'
          && (item.channel !== 'LTS' || record.release_support_type === 'Long Term Support'))
          .map((record) => ({ version: record.release_id })))?.version;
        if (!series) return null;
        const { releases: pointReleases } = await read(`${url}${encodeURIComponent(series)}/`);
        return newest(Object.values(pointReleases).map((record) => ({
          version: record.release_id,
          releasedAt: isoDate(record.date_of_release),
          url: publicUrl(record.release_notes_url, 'https://mariadb.org/') ?? 'https://mariadb.org/download/',
        })));
      }
      case 'sqlite': {
        const url = 'https://www.sqlite.org/chronology.html';
        const page = await read(url, 'html');
        return newest([...page.querySelectorAll('tr')].flatMap((row) => {
          const [date, version] = [...row.cells].map((cell) => cell.textContent.trim());
          const releasedAt = /^\d{4}-\d{2}-\d{2}$/.test(date) && isoDate(date);
          return releasedAt ? [{ version, releasedAt, url }] : [];
        }));
      }
      case 'mongodb': {
        const data = await read('https://downloads.mongodb.org/current.json');
        return newest(data.versions.filter((record) => record.development_release === false
          && record.downloads?.some(({ edition }) => edition === 'base')).map((record) => {
          const date = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/.exec(record.date ?? '');
          const publishedOn = date ? `${date[3]}-${date[1].padStart(2, '0')}-${date[2].padStart(2, '0')}` : record.date;
          return {
            version: record.version,
            releasedAt: isoDate(publishedOn),
            url: 'https://www.mongodb.com/try/download/community',
          };
        }));
      }
      case 'redis': {
        const data = await read('https://api.github.com/repos/redis/redis/releases?per_page=20');
        return newest(data.filter((record) => !record.draft && !record.prerelease && record.published_at).map((record) => ({
          version: record.tag_name?.replace(/^v/, ''),
          releasedAt: isoDate(record.published_at),
          url: publicUrl(record.html_url) ?? 'https://github.com/redis/redis/releases',
        })));
      }
      default:
        throw new Error('Unknown release source');
    }
  }

  const results = [];
  for (let index = 0; index < catalog.length; index += 8) {
    const batch = catalog.slice(index, index + 8);
    results.push(...await Promise.all(batch.map(async (item) => {
      try {
        const release = await lookup(item);
        if (!release || !versionParts(release.version, item.source === 'pypi')) throw new Error('No stable release');
        return { id: item.id, release };
      } catch {
        return { id: item.id, release: null };
      }
    })));
  }
  return results;
}
