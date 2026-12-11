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
  function read(url, type = 'json', headers) {
    if (!responses.has(url)) {
      responses.set(url, fetchSource(url, headers
        ? (target, options) => request(target, { ...options, headers: { ...options.headers, ...headers } })
        : request).then((response) => response[type]()));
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
