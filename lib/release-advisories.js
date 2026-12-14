import { publicUrl } from './http.js';
import { compareReleaseVersions, versionParts } from './release-versions.js';

const osvEcosystems = { npm: 'npm', packagist: 'Packagist', pypi: 'PyPI', rubygems: 'RubyGems', 'maven-central': 'Maven' };
const cveId = /^CVE-\d{4}-\d{4,}$/;

export function cveIds(value = '') {
  return [...new Set(value.toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) ?? [])];
}

export function cveRecordUrl(id) {
  return `https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`;
}

export function advisory(id, url, { title, severity } = {}) {
  const level = typeof severity === 'string' ? severity.toLowerCase() : '';
  return {
    id,
    url: publicUrl(url) ?? cveRecordUrl(id),
    title: typeof title === 'string' ? title.replace(/\s+/g, ' ').trim().slice(0, 160) : '',
    severity: /^(low|moderate|medium|important|high|critical|[0-9](?:\.\d)?|10(?:\.0)?)$/.test(level) ? level : null,
  };
}

export function osvPackage(item) {
  const ecosystem = osvEcosystems[item.source];
  if (!ecosystem) return null;
  const name = item.source === 'maven-central'
    ? item.artifact.replace(/\/([^/]+)$/, ':$1').replaceAll('/', '.')
    : item.package;
  return { ecosystem, name };
}

function packageName(name, ecosystem) {
  return ecosystem === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name;
}

export async function readOsv(read, pkg, version, source, kind) {
  const query = { package: pkg, ...(kind === 'affected' ? { version } : {}) };
  const found = [];
  const pages = new Set();
  let pageToken;
  do {
    const data = await read('https://api.osv.dev/v1/query', 'json', {
      ...query, ...(pageToken ? { page_token: pageToken } : {}),
    });
    if (!data || typeof data !== 'object' || Array.isArray(data)
      || (data.vulns !== undefined && !Array.isArray(data.vulns))
      || (data.next_page_token !== undefined && typeof data.next_page_token !== 'string')
      || Object.keys(data).some((key) => !['vulns', 'next_page_token'].includes(key))) {
      throw new Error('Invalid OSV response');
    }
    for (const record of data.vulns ?? []) {
      if (record?.withdrawn) continue;
      if (!record || typeof record.id !== 'string' || !Array.isArray(record.affected)) throw new Error('Invalid OSV advisory');
      const packages = record.affected.filter(({ package: affected }) => affected?.ecosystem === pkg.ecosystem
        && typeof affected.name === 'string' && packageName(affected.name, pkg.ecosystem) === packageName(pkg.name, pkg.ecosystem));
      if (!packages.length) continue;
      if (kind === 'fixed' && !packages.some(({ ranges }) => (ranges ?? []).some(({ type, events }) => type !== 'GIT'
        && (events ?? []).some(({ fixed }) => versionParts(fixed, source === 'pypi')
          && compareReleaseVersions(version, fixed, source) === 0)))) continue;
      const ids = [...new Set([record.id, ...(record.aliases ?? [])].filter((id) => cveId.test(id)))];
      for (const id of ids.length ? ids : [record.id]) {
        found.push(advisory(id, `https://osv.dev/vulnerability/${encodeURIComponent(record.id)}`, {
          title: record.summary, severity: record.database_specific?.severity,
        }));
      }
    }
    pageToken = data.next_page_token;
    if (pageToken && pages.has(pageToken)) throw new Error('Repeated OSV page');
    pages.add(pageToken);
  } while (pageToken);
  return found;
}

export function uniqueAdvisories(advisories) {
  const unique = new Map();
  for (const entry of advisories) {
    const previous = unique.get(entry.id);
    unique.set(entry.id, previous ? {
      ...previous, title: previous.title || entry.title, severity: previous.severity ?? entry.severity,
    } : entry);
  }
  return [...unique.values()].sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));
}

export function isCve(id) {
  return cveId.test(id);
}
