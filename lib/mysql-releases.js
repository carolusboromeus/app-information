import { newest } from './release-versions.js';

export const mysqlDownloadsUrl = 'https://dev.mysql.com/downloads/mysql/';
const repository = 'https://repo.mysql.com/apt/ubuntu/dists/noble/';

function downloadRelease(page, url) {
  if (!page) return null;
  const version = [...page.querySelectorAll('h1, h2')]
    .map((heading) => heading.textContent.trim().match(/^MySQL Community Server\s+(\d+\.\d+\.\d+(?:\.\d+)?)(?:\s+(?:LTS|Innovation))?$/i)?.[1])
    .find(Boolean);
  return version ? { version, releasedAt: null, url } : null;
}

async function packageRelease(read, component) {
  const url = `${repository}${component}/binary-amd64/Packages`;
  const index = await read(url, 'text');
  return newest(index.split(/\r?\n[ \t]*\r?\n/)
    .filter((record) => /^Package:[ \t]*mysql-community-server[ \t]*$/m.test(record))
    .map((record) => ({
      version: record.match(/^Version:[ \t]*(\d+\.\d+\.\d+(?:\.\d+)?)-\d\S*[ \t]*$/m)?.[1],
      releasedAt: null,
      url,
    })));
}

export async function readMySQLRelease(read, channel) {
  if (channel !== 'LTS') {
    const page = await read(mysqlDownloadsUrl, 'html').catch(() => null);
    return downloadRelease(page, mysqlDownloadsUrl) ?? packageRelease(read, 'mysql-innovation');
  }

  const directory = await read(repository, 'html').catch(() => null);
  const ltsSeries = newest(Array.from(directory?.querySelectorAll('a[href]') ?? [], (link) => ({
    version: link.getAttribute('href').match(/(?:^|\/)mysql-(\d+\.\d+)-lts\/$/)?.[1],
  })))?.version;
  if (ltsSeries) {
    const release = await packageRelease(read, `mysql-${ltsSeries}-lts`).catch(() => null);
    if (release?.version.startsWith(`${ltsSeries}.`)) return release;
  }

  const page = await read(mysqlDownloadsUrl, 'html');
  const series = newest([...page.textContent.matchAll(/MySQL\s+(\d+\.\d+)\s+LTS\s+Generally Available\b/gi)]
    .map(([, version]) => ({ version })))?.version;
  if (!series) return null;

  const url = `${mysqlDownloadsUrl}${series}.html`;
  const release = downloadRelease(await read(url, 'html'), url);
  return release?.version.startsWith(`${series}.`) ? release : null;
}
