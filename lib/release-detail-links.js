import { publicUrl } from './http.js';
import { cveIds } from './release-advisories.js';

const changelogs = {
  go: 'https://go.dev/doc/devel/release',
  rust: 'https://doc.rust-lang.org/stable/releases.html',
  mysql: 'https://dev.mysql.com/doc/',
  postgresql: 'https://www.postgresql.org/docs/release/',
  mariadb: 'https://mariadb.com/docs/release-notes/community-server',
  sqlite: 'https://www.sqlite.org/changes.html',
  mongodb: 'https://www.mongodb.com/docs/manual/release-notes/',
  ruby: 'https://www.ruby-lang.org/en/downloads/releases/',
  swift: 'https://www.swift.org/blog/',
  dart: 'https://github.com/dart-lang/sdk/blob/main/CHANGELOG.md',
  flutter: 'https://docs.flutter.dev/release/release-notes',
  gradle: 'https://gradle.org/releases/',
  maven: 'https://maven.apache.org/docs/history.html',
  'spring-boot': 'https://github.com/spring-projects/spring-boot/releases',
  composer: 'https://getcomposer.org/changelog/',
  yarn: 'https://github.com/yarnpkg/berry/releases',
  nginx: 'https://nginx.org/en/CHANGES',
  'apache-httpd': 'https://downloads.apache.org/httpd/CHANGES_2.4',
  'docker-engine': 'https://docs.docker.com/engine/release-notes/',
  kubernetes: 'https://kubernetes.io/releases/',
};

export const securityIndexes = {
  php: 'https://github.com/php/php-src/security/advisories',
  node: 'https://nodejs.org/en/security/',
  ubuntu: 'https://ubuntu.com/security/notices',
  mysql: 'https://dev.mysql.com/community/security/advisories/',
  postgresql: 'https://www.postgresql.org/support/security/',
  nginx: 'https://nginx.org/en/security_advisories.html',
  'apache-httpd': 'https://httpd.apache.org/security/vulnerabilities_24.html',
};

export function releaseDetailsPath(id, version) {
  const path = `/releases/${encodeURIComponent(id)}`;
  return version ? `${path}?version=${encodeURIComponent(version)}` : path;
}

export function releaseNotesLink(item, release) {
  const url = publicUrl(release?.url);
  if (!release?.version) return null;
  if (release.notes?.url) return release.notes;
  if (item.source === 'npm') {
    return { label: 'Version information', url: `https://www.npmjs.com/package/${item.package}/v/${encodeURIComponent(release.version)}` };
  }
  const path = url && new URL(url).pathname;
  if (path && (
    (item.source === 'python' && path.startsWith('/downloads/release/'))
    || (item.source === 'ruby' && path.startsWith('/en/news/'))
    || (item.source === 'temurin' && path.includes('/releases/tag/'))
    || (['github-latest', 'kotlin', 'redis'].includes(item.source) && path.includes('/releases/tag/'))
    || (item.source === 'php' && /^\/releases\/\d/.test(path))
    || (item.source === 'mariadb' && path.includes('/release-notes/') && path.includes(release.version.replaceAll('.', '-')))
  )) return { label: 'Release notes', url };
  const changelog = changelogs[item.id] ?? changelogs[item.source];
  if (changelog) return { label: 'Changelog', url: changelog };
  return url ? { label: 'Version information', url } : null;
}

export function githubReleaseNotes(record, repository) {
  const url = publicUrl(record.html_url);
  const prefix = `https://github.com/${repository}/releases/tag/`;
  if (!url?.toLowerCase().startsWith(prefix.toLowerCase())) return undefined;
  const body = typeof record.body === 'string' ? record.body.slice(0, 20_000) : '';
  const headings = [...body.matchAll(
    /^#{1,6}\s+(breaking changes|new features|features|bug fixes|fixes|deprecations|performance(?: improvements)?|security(?: fixes| updates)?)\s*#*$/gim,
  )].map(([, heading]) => heading.toLowerCase());
  const highlights = [...new Set(headings)].slice(0, 4).map((heading) => heading[0].toUpperCase() + heading.slice(1));
  const fixedCves = new Set();
  let fixes = false;
  for (const line of body.split(/\r?\n/)) {
    if (/^#{1,6}\s/.test(line)) fixes = /^#{1,6}\s+security fixes\s*#*$/i.test(line);
    const change = /^\s*[-*]\s+(.*)$/.exec(line)?.[1];
    if (!change || /\b(?:unfixed|not fixed|will be fixed)\b/i.test(change)) continue;
    const announced = /^(?:fixed|fixes|resolved|patched|addresses)\s+(?:\*\*)?(CVE-\d{4}-\d{4,})\b/i.exec(change)?.[1];
    const listed = fixes ? /^\[?\(?(CVE-\d{4}-\d{4,})\b/i.exec(change)?.[1] : null;
    for (const id of cveIds(announced ?? listed ?? '')) fixedCves.add(id);
  }
  return { label: 'Release notes', url, highlights, fixedCves: [...fixedCves] };
}
