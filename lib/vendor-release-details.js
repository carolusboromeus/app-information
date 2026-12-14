import { advisory, cveIds } from './release-advisories.js';
import { securityIndexes } from './release-detail-links.js';
import { compareVersions } from './release-versions.js';
import { publicUrl } from './http.js';

const dottedVersion = String.raw`\d+\.\d+\.\d+(?:\.\d+)?`;
const releaseList = 'https://www.postgresql.org/docs/release/';
const osRelease = 'https://changelogs.ubuntu.com/meta-release';

function versionRange(group, version) {
  const interval = new RegExp(`^(${dottedVersion})\\s*(?:[-–]|through|to)\\s*(${dottedVersion})$`, 'i');
  const upper = new RegExp(`^(?:through|<=)\\s*(${dottedVersion})$`, 'i');
  return group.split(/[,;]/).some((entry) => {
    const value = entry.trim();
    const range = interval.exec(value);
    if (range) return compareVersions(range[1], version) <= 0 && compareVersions(version, range[2]) <= 0;
    const limit = upper.exec(value)?.[1];
    if (limit) return branch(limit, 2) === branch(version, 2) && compareVersions(version, limit) <= 0;
    return value === version;
  });
}

function branch(version, fields = 1) {
  return version.split('.').slice(0, fields).join('.');
}

function notes(url, labels = []) {
  return { label: 'Release notes', url, highlights: [...new Set(labels)].slice(0, 4) };
}

function changeHeadings(elements) {
  return Array.from(elements, (node) => node.textContent.trim()).filter((value) =>
    /^(?:notable changes|security (?:notes|fixes|updates)|new features|features|changes|bug fixes|bugs fixed|breaking changes|deprecations?|upgrade notes|migration)$/i.test(value));
}

function exactHeading(document, pattern) {
  return [...document.querySelectorAll('h1,h2,h3,h4')].find((heading) => pattern.test(heading.textContent.trim()));
}

function declaredFixes(elements, url) {
  const fixes = [];
  for (const element of elements) {
    const text = element.textContent.trim();
    if (text.length > 700 || element.querySelector('li') || !/\b(?:fix(?:e[sd]|ing)?|address(?:e[sd]|ing)?|patch(?:e[sd]|ing)?|upgrad(?:e[sd]?|ing))\b|\bsecurity\s*:/i.test(text)
      || /\b(?:unfixed|not (?:affected|fixed|patched)|will be fixed)\b/i.test(text)) continue;
    const patchIds = /\(((?:CVE-\d{4}-\d{4,})(?:\s*,\s*CVE-\d{4}-\d{4,})*)\)\.?$/i.exec(text)?.[1];
    const ids = cveIds(patchIds ?? text);
    fixes.push(...ids.map((id) => advisory(id, url)));
  }
  return fixes;
}

function phpDetails(version, read) {
  const url = `https://www.php.net/ChangeLog-${branch(version)}.php`;
  const tag = `v${version}`;
  const section = read(url, 'html').then((document) => {
    const nodes = [...document.querySelectorAll('h3, li')];
    const start = nodes.findIndex((node) => node.tagName === 'H3'
      && (node.id === tag || node.querySelector('a')?.id === tag || node.textContent.trim() === `Version ${version}`));
    if (start < 0) throw new Error('PHP version missing from changelog');
    const end = nodes.findIndex((node, index) => index > start && node.tagName === 'H3');
    const id = nodes[start].id || nodes[start].querySelector('a[id]')?.id;
    return { url: id ? `${url}#${encodeURIComponent(id)}` : url, changes: nodes.slice(start + 1, end === -1 ? undefined : end) };
  });
  return {
    notes: section.then((release) => {
      const components = [...new Set(release.changes.flatMap((li) => {
        const name = li.firstChild?.textContent.trim();
        return name && /^[\w .-]{1,32}:$/.test(name) && li.querySelector('ul') ? [name.slice(0, -1)] : [];
      }))];
      return notes(release.url, components.length ? [`Updated components include ${components.slice(0, 6).join(', ')}`] : []);
    }),
    fixed: section.then((release) => declaredFixes(release.changes, url)),
  };
}

function nodeDetails(version, read) {
  const url = `https://nodejs.org/en/blog/release/v${encodeURIComponent(version)}`;
  const pattern = new RegExp(`^Node\\.js\\s+${version.replaceAll('.', '\\.')}($|\\s)`);
  const page = read(url, 'html').then((document) => {
    if (!exactHeading(document, pattern)) throw new Error('Node.js version missing from release notes');
    return document.querySelector('article') ?? document.querySelector('main') ?? document;
  });
  return {
    notes: page.then((document) => notes(url, [...document.querySelectorAll('li')].flatMap((li) => {
      const dependency = /^deps:\s+update\s+([\w.-]+)\s+to\s+([\w.-]+)/i.exec(li.textContent.trim());
      return dependency ? [`Updated ${dependency[1]} to ${dependency[2]}`] : [];
    }))),
    fixed: page.then((document) => {
      const list = [...document.querySelectorAll('li')];
      const declared = declaredFixes(document.querySelectorAll('p,li'), url);
      const isSecurityRelease = [...document.querySelectorAll('p')].some((p) => /\bthis is a security release\b/i.test(p.textContent));
      if (!isSecurityRelease) return declared;
      return [...declared, ...list.flatMap((li) => {
        const text = li.textContent.trim();
        const id = /^\((CVE-\d{4}-\d{4,})\)/i.exec(text)?.[1];
        const severity = /[–—-]\s*(low|medium|high|critical)$/i.exec(text)?.[1];
        return id ? [advisory(id.toUpperCase(), url, { severity })] : [];
      })];
    }),
  };
}

function postgresDetails(version, read) {
  const url = securityIndexes.postgresql;
  const security = read(url, 'html').then((document) => {
    const table = [...document.querySelectorAll('table')].find((table) => {
      const headings = [...table.querySelectorAll('th')].map((cell) => cell.textContent.trim());
      return headings.includes('Affected') && headings.includes('Fixed');
    });
    if (!table) throw new Error('PostgreSQL advisory table missing');
    const affected = [];
    const fixed = [];
    for (const row of table.querySelectorAll('tr')) {
      const [reference, affectedMajors, fixedVersions, component, description] = [...row.cells];
      if (!description) continue;
      const link = [...reference.querySelectorAll('a')].find((a) => cveIds(a.textContent).length);
      const id = link && cveIds(link.textContent)[0];
      const patched = fixedVersions.textContent.split(',').map((value) => value.trim()).find((value) =>
        /^\d+\.\d+$/.test(value) && branch(value) === branch(version));
      if (!id || !patched) continue;
      const score = [...component.querySelectorAll('a')].find((a) => /^\d+(?:\.\d)?$/.test(a.textContent.trim()));
      const entry = advisory(id, publicUrl(link.getAttribute('href'), url), {
        title: description.textContent.replace(/\s*more details\s*$/i, ''), severity: score?.textContent.trim(),
      });
      if (patched === version) fixed.push(entry);
      if (affectedMajors.textContent.split(',').some((value) => value.trim() === branch(version))
        && compareVersions(version, patched) < 0) affected.push(entry);
    }
    return { fixed, affected };
  });
  return {
    notes: read(releaseList, 'html').then((document) => {
      const link = [...document.querySelectorAll('a[href]')].find((a) => a.textContent.trim() === version
        && /^https:\/\/www\.postgresql\.org\/docs\//.test(publicUrl(a.getAttribute('href'), releaseList) ?? ''));
      if (!link) throw new Error('PostgreSQL release note not indexed');
      return notes(publicUrl(link.getAttribute('href'), releaseList));
    }),
    fixed: security.then((result) => result.fixed), affected: security.then((result) => result.affected),
  };
}

function dotnetDetails(version, read) {
  const url = `https://builds.dotnet.microsoft.com/dotnet/release-metadata/${branch(version, 2)}/releases.json`;
  const published = read(url, 'json').then((data) => {
    const entry = data.releases.find((entry) => entry.sdk?.version === version || entry.sdks?.some((sdk) => sdk.version === version));
    if (!entry || !Array.isArray(entry['cve-list']) && entry.security !== false) throw new Error('.NET SDK version or CVE metadata missing');
    return entry;
  });
  return {
    notes: published.then((entry) => {
      const link = publicUrl(entry['release-notes']);
      if (!link) throw new Error('.NET release notes missing');
      return notes(link, entry.security ? ['Security updates'] : []);
    }),
    fixed: published.then((entry) => (entry['cve-list'] ?? []).flatMap((record) =>
      cveIds(record['cve-id']).map((id) => advisory(id, record['cve-url'])))),
  };
}

function nginxDetails(version, read) {
  const url = securityIndexes.nginx;
  const security = read(url, 'html').then((document) => {
    const fixed = [];
    const affected = [];
    const advisories = [...document.querySelectorAll('li')].filter((item) => !item.querySelector('li')
      && /Vulnerable\s*:/i.test(item.textContent));
    if (!advisories.length) throw new Error('NGINX advisories missing');
    for (const item of advisories) {
      const value = item.textContent;
      const link = [...item.querySelectorAll('a')].find((a) => a.textContent.trim() === 'Advisory');
      const cves = cveIds([...item.querySelectorAll('a')].map((anchor) => anchor.textContent.trim()).join(' '));
      const ids = (cves.length ? cves : cveIds(value)).map((id) => advisory(id, publicUrl(link?.getAttribute('href'), url) ?? url));
      const fixedAt = /Not vulnerable:\s*([\d.,+\s]+)/i.exec(value)?.[1];
      const vulnerable = /(?<!Not )\bVulnerable:\s*([\d.,\s–-]+)/i.exec(value)?.[1];
      if (fixedAt?.split(',').some((value) => value.trim() === `${version}+`)) fixed.push(...ids);
      if (vulnerable && versionRange(vulnerable, version)) affected.push(...ids);
    }
    return { fixed, affected };
  });
  return { fixed: security.then((result) => result.fixed), affected: security.then((result) => result.affected) };
}

function apacheDetails(version, read) {
  const url = securityIndexes['apache-httpd'];
  const security = read(url, 'html').then((document) => {
    const structure = [...document.querySelectorAll('h1,h2,h3,h4,table')];
    if (!structure.some((node) => /Fixed in Apache HTTP Server/i.test(node.textContent))) throw new Error('Apache advisories missing');
    const fixed = [];
    const affected = [];
    let release;
    let entry;
    for (const node of structure) {
      if (node.tagName === 'TABLE') {
        if (!entry) continue;
        for (const row of node.querySelectorAll('tr')) {
          if (/^Affects$/i.test(row.cells[0]?.textContent.trim()) && versionRange(row.cells[1]?.textContent ?? '', version)) affected.push(entry);
        }
        continue;
      }
      const title = node.textContent.trim();
      const patched = /Fixed in Apache HTTP Server\s+(\S+)/i.exec(title)?.[1];
      if (patched) release = patched;
      const id = cveIds(title)[0];
      entry = id ? advisory(id, url, { severity: title.split(':')[0], title: title.replace(/^\w+:\s*/, '').replace(/\s*\(CVE-.*\)$/, '') }) : null;
      if (entry && release === version) fixed.push(entry);
    }
    return { fixed, affected };
  });
  return { fixed: security.then((result) => result.fixed), affected: security.then((result) => result.affected) };
}

function mysqlDetails(version, read) {
  const index = securityIndexes.mysql;
  const seriesUrl = `https://dev.mysql.com/doc/relnotes/mysql/${branch(version, 2)}/en/`;
  const exactUrl = `${seriesUrl}news-${version.replaceAll('.', '-')}.html`;
  async function parseNotes(url) {
    const document = await read(url, 'html');
    const pattern = new RegExp(`^Changes in MySQL ${version.replaceAll('.', '\\.')}($|\\s)`);
    if (!exactHeading(document, pattern)) throw new Error('MySQL release notes did not match version');
    return { url, document: document.querySelector('.section, main') ?? document };
  }
  const release = parseNotes(exactUrl).catch(async (error) => {
    if (!error.message.includes('404')) throw error;
    const docs = 'https://dev.mysql.com/doc/';
    const directory = await read(docs, 'html');
    const link = [...directory.querySelectorAll('a[href]')].flatMap((link) => {
      const url = publicUrl(link.getAttribute('href'), docs);
      return url?.startsWith(`${docs}relnotes/mysql/`) && url.endsWith(`/news-${version.replaceAll('.', '-')}.html`) ? [url] : [];
    }).find((url) => url !== exactUrl);
    if (!link) throw error;
    return parseNotes(link);
  });
  return {
    notes: release.then(({ url, document }) => notes(url, changeHeadings(document.querySelectorAll('h2,h3,h4')))),
    fixed: release.then(({ url, document }) => declaredFixes(document.querySelectorAll('li,p'), url)),
    affected: read(index, 'html').then(async (document) => {
      const links = [...new Set([...document.querySelectorAll('a[href]')].map((link) => publicUrl(link.getAttribute('href'), index))
        .filter((url) => /^https:\/\/dev\.mysql\.com\/community\/security\/advisories\/\d{4}-\d{2}-\d{2}\/$/.test(url ?? '')))].sort().reverse().slice(0, 4);
      if (!links.length) throw new Error('MySQL Community advisories missing');
      return (await Promise.all(links.map(async (url) => {
        const page = await read(url, 'html');
        const table = [...page.querySelectorAll('table')].find((table) => /Supported Versions Affected/i.test(table.textContent));
        if (!table) throw new Error('MySQL advisory table missing');
        return [...table.querySelectorAll('tr')].flatMap((row) => {
          const cells = [...row.cells].map((cell) => cell.textContent.trim());
          if (!/^MySQL (?:Community )?Server$/i.test(cells[1] ?? '') || !versionRange(cells.at(-1), version)) return [];
          return cveIds(cells[0]).map((id) => advisory(id, url, { title: cells[2], severity: cells[5] }));
        });
      }))).flat();
    }),
  };
}

function ubuntuDetails(item, version, read) {
  const channel = item.channel === 'LTS' ? '-lts' : '';
  return {
    notes: read(`${osRelease}${channel}`, 'text').then((data) => {
      const section = data.split(/\r?\n\s*\r?\n/).find((entry) =>
        /^Version:\s*(.+)$/m.exec(entry)?.[1].trim().replace(/ LTS$/i, '') === version);
      const url = publicUrl(/^ReleaseNotes:\s*(.+)$/m.exec(section ?? '')?.[1].trim());
      return url ? notes(url) : null;
    }),
  };
}

export function vendorReleaseDetails(item, version, read) {
  switch (item.source) {
    case 'php': return phpDetails(version, read);
    case 'node': return nodeDetails(version, read);
    case 'postgresql': return postgresDetails(version, read);
    case 'dotnet': return dotnetDetails(version, read);
    case 'nginx': return nginxDetails(version, read);
    case 'apache-httpd': return apacheDetails(version, read);
    case 'mysql': return mysqlDetails(version, read);
    case 'ubuntu': return ubuntuDetails(item, version, read);
    default: return {};
  }
}
