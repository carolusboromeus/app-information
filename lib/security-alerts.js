import { createHash } from 'node:crypto';
import { JSDOM } from 'jsdom';
import { cveIds } from './release-advisories.js';
import { publicUrl } from './http.js';
import { alertHistoryDays, securityCategories, securitySources } from './security-alert-sources.js';

const [upcoming, released, advisory] = securityCategories;
const day = 86_400_000;
const months = 'January February March April May June July August September October November December'.split(' ');
const monthPattern = months.map((month) => month.slice(0, 3) + '(?:' + month.slice(3) + ')?').join('|');
const datePattern = new RegExp('\\b(?:(' + monthPattern + ')\\s+(\\d{1,2}),?\\s+(\\d{4})|(\\d{1,2})\\s+(' + monthPattern + ')\\s+(\\d{4})|(\\d{4})[-/](\\d{2})[-/](\\d{2}))\\b', 'i');
const securityWords = /\b(?:securit(?:y|ies)|vulnerabilit(?:y|ies)|CVE-\d{4}-\d{4,})\b/i;

function clean(value = '') {
  return typeof value === 'string' ? value.replace(/\s+/g, ' ').trim() : '';
}

function plainParagraphs(value) {
  const text = typeof value === 'string' ? value.slice(0, 60_000)
    .replace(/(?:```|~~~)[\s\S]*?(?:```|~~~|$)/g, '')
    .replace(/(?:^|\n)\s*#*\s*(?:proof[- ]of[- ]concept|steps to reproduce|exploit steps)\b[\s\S]*/i, '') : '';
  const fragment = JSDOM.fragment(text);
  fragment.querySelectorAll('script, style, pre, code, iframe, blockquote, table').forEach((element) => element.remove());
  // Preserve paragraph boundaries so summaries do not include long technical change lists.
  fragment.querySelectorAll('p,br,li,h1,h2,h3,h4,div').forEach((element) => element.after('\n'));
  return fragment.textContent.split(/\r?\n/).map(clean).filter(Boolean);
}

function limitText(value, limit) {
  if (value.length <= limit) return value;
  const excerpt = value.slice(0, limit).trimEnd();
  return (excerpt.replace(/\s+\S*$/, '') || excerpt) + '…';
}

function normalizeDate(value) {
  if (!value) return null;
  const text = clean(value);
  if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    const time = Date.parse(text);
    return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === text ? text : null;
  }
  if (/\b(?:GMT|UTC)\b|[+-]\d{4}$|T\d{2}:\d{2}/.test(text)) {
    const time = Date.parse(text);
    if (Number.isFinite(time)) return new Date(time).toISOString();
  }
  const match = datePattern.exec(text);
  if (!match) return null;
  const year = match[3] ?? match[6] ?? match[7];
  const month = match[1] ?? match[5];
  const monthNumber = month ? months.findIndex((name) => name.slice(0, 3).toLowerCase() === month.slice(0, 3).toLowerCase()) + 1 : Number(match[8]);
  const date = [year, String(monthNumber).padStart(2, '0'), String(match[2] ?? match[4] ?? match[9]).padStart(2, '0')].join('-');
  return normalizeDate(date);
}

function scheduledDates(text, publishedAt) {
  const context = /\b(?:scheduled for|will be released|will release|plan to issue|on or shortly after|expected on)\b.{0,280}/i.exec(text)?.[0] ?? text;
  let date = normalizeDate(datePattern.exec(context)?.[0] ?? datePattern.exec(text)?.[0]);
  if (!date && publishedAt) {
    const monthDay = new RegExp('\\b(?:(' + monthPattern + ')\\s+(\\d{1,2})|(\\d{1,2})\\s+(' + monthPattern + '))\\b', 'i').exec(context);
    if (monthDay) {
      const dayNumber = monthDay[2] ?? monthDay[3];
      const month = monthDay[1] ?? monthDay[4];
      const year = Number(publishedAt.slice(0, 4));
      date = normalizeDate(dayNumber + ' ' + month + ' ' + year);
      if (date && Date.parse(date) < Date.parse(publishedAt) - 7 * day) {
        date = normalizeDate(dayNumber + ' ' + month + ' ' + (year + 1));
      }
    }
  }
  if (!date) return {};
  const hours = /(?:\b(?:between|at|around|approximately)\s+)?(\d{1,2}):(\d{2})(?:\s*(?:and|to|[–—-])\s*(\d{1,2}):(\d{2}))?\s*(?:UTC|GMT)\b/i.exec(context);
  if (!hours) return { scheduledAt: date };
  const timestamp = (hour, minute) => Number(hour) < 24 && Number(minute) < 60
    ? date + 'T' + hour.padStart(2, '0') + ':' + minute + ':00.000Z' : null;
  const scheduledAt = timestamp(hours[1], hours[2]);
  const scheduledEndAt = hours[3] && timestamp(hours[3], hours[4]);
  return { scheduledAt: scheduledAt ?? date, ...(scheduledEndAt && scheduledEndAt >= scheduledAt && { scheduledEndAt }) };
}

function alertUrl(value, base) {
  const url = publicUrl(value, base);
  if (!url) return null;
  const original = new URL(value, base);
  const normalized = new URL(url);
  // PHP uses dated anchors as individual article identities.
  if (['www.php.net', 'php.net'].includes(normalized.hostname) && /^#\d{4}-\d{2}-\d{2}-\d+$/.test(original.hash)) {
    return 'https://www.php.net/archive/' + original.hash.slice(1, 5) + '.php' + original.hash;
  }
  if (original.hostname === 'www.sqlite.org' && /^#version_[\d_]+$/.test(original.hash)) normalized.hash = original.hash;
  if (original.hostname === 'nginx.org' && /^#[\w.-]+$/.test(original.hash)) normalized.hash = original.hash;
  if (original.hostname === 'httpd.apache.org' && /^#[\w.-]+$/.test(original.hash)) normalized.hash = original.hash;
  if (original.hostname === 'go.dev' && /^#go[\d.]+$/.test(original.hash)) normalized.hash = original.hash;
  if (original.hostname === 'groups.google.com') normalized.pathname = normalized.pathname.replace(/\/m\/[^/]+\/?$/, '');
  for (const key of [...normalized.searchParams.keys()]) {
    if (key.startsWith('utm_')) normalized.searchParams.delete(key);
  }
  return normalized.href;
}

function classify(title, text, source) {
  const combined = title + ' ' + text;
  if (source.advisory) return advisory;
  if (!securityWords.test(combined)) return null;
  if (/\b(?:conference|workshop|webinar|training|call for papers|job opening)\b/i.test(title)) return null;
  if (/\b(?:security releases? (?:are now )?available|updates? are now available|security releases? (?:have been )?issued|immediate availability)\b/i.test(text)
    && /\b(?:security releases?|security updates?|security fixes?|CVE-\d{4}-\d{4,})\b/i.test(combined)) return released;
  if (/\b(?:upcoming|pre[- ]?announc(?:ement|e|ing)|advance notice|pre[- ]release announcement)\b/i.test(combined)
    && /\b(?:security|vulnerabilit(?:y|ies))\b/i.test(combined)
    || /\b(?:will (?:be )?releas(?:e|ed)|plan to (?:issue|release)|scheduled for)\b/i.test(combined)
      && /\b(?:security (?:releases?|fixes?|updates?)|vulnerabilit(?:y|ies))\b/i.test(combined)) return upcoming;
  if (/\b(?:security (?:releases?|patch(?:es)?|updates?|fix(?:es)?|bulletins?)|critical (?:security )?patch updates?|fix(?:es|ed)? (?:a |the )?(?:critical |high[- ]severity )?vulnerabilit(?:y|ies))\b/i.test(combined)
    || /\breleas(?:e|ed|es)\b/i.test(title) && /\b(?:security vulnerabilities|security issues|vulnerability fixes)\b/i.test(combined)
    || /\b(?:fix(?:ed|es)?|address(?:es|ed)?|patch(?:es|ed)?)\b/i.test(combined) && cveIds(combined).length) return released;
  if (/\b(?:security (?:advisory|advisories|alert|alerts|notice|notices)|vulnerability disclosure|vulnerabilit(?:y|ies))\b/i.test(title) || cveIds(title).length) return advisory;
  return null;
}

function severityOf(value, text) {
  const explicit = clean(value).toLowerCase();
  if (['critical', 'high', 'moderate', 'medium', 'low', 'important'].includes(explicit)) return explicit;
  const match = /\b(?:highest severity(?: is|:)?|rated|severity[: ]+)\s*(critical|high|moderate|medium|low|important)\b/i.exec(text)
    ?? /\b(critical|high|moderate|medium|low|important)[- ]+(?:severity |security )?vulnerabilit(?:y|ies)\b/i.exec(text)
    ?? /\b(critical)\s+(?:[\w.]+\s+){0,2}security release/i.exec(text);
  return match?.[1].toLowerCase() ?? null;
}

function makeAlert(source, raw, now) {
  const title = limitText(clean(raw.title), 240);
  const url = alertUrl(raw.url, source.url);
  if (!title || !url || url.length > 1500) return null;
  if (source.include && !source.include.test(title + ' ' + (raw.body ?? ''))) return null;
  const publishedAt = normalizeDate(raw.publishedAt);
  const publishedTime = publishedAt && Date.parse(publishedAt);
  if (publishedTime && publishedTime < now.getTime() - alertHistoryDays * day) return null;
  if (!raw.category && !source.advisory && !securityWords.test(title + ' ' + (raw.body ?? ''))) return null;
  const paragraphs = plainParagraphs(raw.body);
  const overview = paragraphs.slice(0, 6).join(' ');
  const classificationText = source.releaseFeed ? paragraphs.join(' ') : overview;
  const category = raw.category ?? classify(title, classificationText, source);
  if (!category || source.releaseFeed && category === upcoming && !/upcoming|pre[- ]announcement|advance notice/i.test(title)) return null;
  // Some publishers date an advance announcement with its planned release date.
  const published = publishedTime && publishedTime <= now.getTime() + (publishedAt.length === 10 ? day : 0) ? publishedAt : null;
  if (!published && publishedTime && category !== upcoming) return null;
  const relevant = paragraphs.find((paragraph) => securityWords.test(paragraph)) ?? paragraphs[0] ?? '';
  const summary = relevant === title ? '' : limitText(relevant, 360);
  const explicitCves = cveIds(raw.cve ?? '');
  const cves = (category === advisory && explicitCves.length ? explicitCves : cveIds([title, raw.cve ?? '', overview].join(' '))).slice(0, 12);
  const programs = raw.programs ?? source.programs;
  if (!programs.length) return null;
  const goVersions = programs.length === 1 && programs[0] === 'go' && category === released
    ? [...new Set(title.match(/\b\d+\.\d+\.\d+\b/g) ?? [])].sort() : [];
  const key = goVersions.length ? 'security-release:' + goVersions.join(',')
    : category === advisory && cves.length === 1 ? cves[0] : raw.key ?? url;
  const id = createHash('sha256').update([...programs].sort().join(',') + '|' + key).digest('hex').slice(0, 24);
  return {
    id, programs, title, url, category, source: raw.source ?? source.name, publishedAt: published, summary,
    severity: severityOf(raw.severity, title + ' ' + overview), cves,
    ...(category === upcoming && scheduledDates(title + ' ' + overview, published)),
  };
}

function xmlField(item, ...names) {
  for (const name of names) {
    const content = [...item.children].find((child) => child.localName === name)?.textContent;
    if (content) return content;
  }
  return '';
}

function feedEntries(body) {
  const document = new JSDOM(body, { contentType: 'text/xml' }).window.document;
  const root = document.documentElement;
  if (!['rss', 'feed', 'RDF'].includes(root.localName)) throw new Error('Invalid announcement feed');
  const entries = [...root.getElementsByTagNameNS('*', root.localName === 'feed' ? 'entry' : 'item')];
  return entries.map((entry) => ({
    title: xmlField(entry, 'title'),
    url: [...entry.children].find((element) => element.localName === 'link' && element.getAttribute('href')
      && (!element.hasAttribute('rel') || element.getAttribute('rel') === 'alternate'))?.getAttribute('href') ?? xmlField(entry, 'link'),
    publishedAt: xmlField(entry, 'published', 'pubDate', 'date') || xmlField(entry, 'updated'),
    body: xmlField(entry, 'encoded', 'content') || xmlField(entry, 'summary', 'description'),
  }));
}

function phpArchiveEntries(body, url) {
  const document = JSDOM.fragment(body);
  const entries = [];
  for (const heading of document.querySelectorAll('h2, h3')) {
    const anchor = heading.querySelector('a[href]');
    const link = alertUrl(anchor?.getAttribute('href'), url);
    if (!link) continue;
    const hash = new URL(link).hash;
    if (!/^#\d{4}-\d{2}-\d{2}-\d+$/.test(hash)) continue;
    const block = heading.closest('article') ?? heading.parentElement;
    const paragraphs = [];
    for (let node = heading.nextElementSibling; node && !node.matches('h2,h3,article'); node = node.nextElementSibling) paragraphs.push(node.outerHTML);
    entries.push({ title: clean(anchor.textContent), url: link, publishedAt: hash.slice(1, 11), body: paragraphs.join('\n') || block?.innerHTML || '' });
  }
  if (!entries.length) throw new Error('PHP news archive entries unavailable');
  return entries;
}

function dateIn(node) {
  if (!node) return null;
  for (const field of node.querySelectorAll('time, [datetime], [data-tooltip], [title]')) {
    const date = normalizeDate(field.getAttribute('datetime') ?? field.getAttribute('data-tooltip') ?? field.getAttribute('title') ?? field.textContent);
    if (date) return date;
  }
  const copy = node.cloneNode(true);
  copy.querySelectorAll('h1,h2,h3,h4, [role="heading"], a, script, style').forEach((element) => element.remove());
  return normalizeDate(copy.textContent.slice(0, 1400));
}

function datedLinks(body, source, accepts, { allowUndated = false } = {}) {
  const fragment = JSDOM.fragment(body);
  const main = fragment.querySelector('main, [role="main"]') ?? fragment;
  const links = new Map();
  const base = source.type === 'group' ? source.url + '/' : source.url;
  for (const link of main.querySelectorAll('a[href]')) {
    const url = alertUrl(link.getAttribute('href'), base);
    if (!url || !accepts(new URL(url)) || link.closest('nav,footer,aside')) continue;
    let card = link;
    let date = null;
    for (let hop = 0; hop < 6 && card && card !== main; hop++, card = card.parentElement) {
      const distinct = [...card.querySelectorAll('a[href]')].some((anchor) => {
        const other = alertUrl(anchor.getAttribute('href'), base);
        return other && other !== url && accepts(new URL(other));
      });
      if (distinct) break;
      const heading = card.querySelector('h1,h2,h3,h4,[role="heading"]');
      const title = clean(heading?.textContent ?? link.textContent);
      date = dateIn(card);
      if (title && !/^(?:read more|continue reading|learn more|read more\.\.\.)$/i.test(title) && (date || allowUndated)) {
        const previous = links.get(url);
        if (!previous || date && !previous.publishedAt || heading && title !== previous.title) {
          links.set(url, { url, title: limitText(title, 240), publishedAt: date, body: card.innerHTML });
        }
      }
      if (date && heading) break;
    }
  }
  if (!links.size) throw new Error('Announcement list unavailable');
  return [...links.values()];
}

function articleFields(body, initial) {
  const fragment = JSDOM.fragment(body);
  const root = fragment.querySelector('article,main,[role="main"]') ?? fragment;
  const heading = root.querySelector('h1') ?? root.querySelector('[role="heading"]');
  const publication = root.querySelector('time[datetime], [itemprop="datePublished"]');
  const date = normalizeDate(publication?.getAttribute('datetime') ?? publication?.getAttribute('content') ?? publication?.textContent);
  const content = [...root.querySelectorAll('h2,h3,p')].filter((element) => !element.closest('nav,aside,footer')).slice(0, 24);
  const title = clean(heading?.textContent);
  return { ...initial, title: title && (securityWords.test(title) || !securityWords.test(initial.title)) ? title : initial.title,
    publishedAt: date ?? initial.publishedAt, body: content.length ? content.map((element) => element.outerHTML).join('\n') : root.textContent };
}

async function readArticles(entries, read, limit = 5) {
  const items = [];
  let partial = false;
  for (const entry of entries.slice(0, limit)) {
    try {
      items.push(articleFields(await read(entry.url), entry));
    } catch {
      partial = true;
    }
  }
  if (partial && !items.length) throw new Error('Announcement articles unavailable');
  return { items, partial };
}

function githubAdvisories(data, source) {
  if (!Array.isArray(data)) throw new Error('Invalid GitHub advisories response');
  if (data.some((item) => typeof item?.state !== 'string' || typeof item?.html_url !== 'string')) throw new Error('Invalid GitHub advisory');
  return data.filter((item) => item.state === 'published' && item.published_at && !item.withdrawn_at).flatMap((item) => {
    const url = alertUrl(item.html_url, source.url);
    if (!url || new URL(url).hostname !== 'github.com' || !new URL(url).pathname.toLowerCase().startsWith('/' + source.repository.toLowerCase() + '/security/advisories/')) return [];
    const described = (item.vulnerabilities ?? []).map((vulnerability) => vulnerability.package?.name?.toLowerCase());
    const programs = source.programs.length > 1 && described.some((name) => source.programs.includes(name))
      ? source.programs.filter((program) => described.includes(program)) : source.programs;
    return [{ url, title: item.summary, body: item.description || item.summary, publishedAt: item.published_at, severity: item.severity,
      cve: item.cve_id, category: advisory, programs }];
  });
}

function githubReleaseEntries(body, source) {
  return feedEntries(body).filter((item) => {
    const url = alertUrl(item.url, source.url);
    return url && new URL(url).hostname === 'github.com' && new URL(url).pathname.toLowerCase().startsWith('/' + source.repository.toLowerCase() + '/releases/tag/');
  });
}

function sectionAfter(heading, next, root) {
  const range = root.ownerDocument.createRange();
  range.setStartAfter(heading);
  if (next) range.setEndBefore(next);
  else range.setEnd(root, root.childNodes.length);
  return range.cloneContents();
}

function postgresqlEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const main = fragment.querySelector('main, [role="main"]') ?? fragment;
  const headings = [...main.querySelectorAll('h2,h3')].filter((node) => {
    const url = alertUrl(node.querySelector('a[href]')?.getAttribute('href'), source.url);
    return url && /^https:\/\/www\.postgresql\.org\/about\/news\/[^/]+\/?$/.test(url);
  });
  if (!headings.length) throw new Error('PostgreSQL security news unavailable');
  return headings.slice(0, 30).map((heading, index) => {
    const section = sectionAfter(heading, headings[index + 1], main);
    const text = clean(section.textContent);
    const title = clean(heading.textContent);
    const publishedAt = normalizeDate(/\bPosted on\s+(\d{4}-\d{2}-\d{2})/i.exec(text)?.[1]) ?? dateIn(section);
    const overview = [...section.querySelectorAll('p')].map((node) => node.outerHTML).join('\n') || text;
    return { title, url: heading.querySelector('a[href]').getAttribute('href'), publishedAt, body: overview,
      category: classify(title, text, source) ?? (/\breleased\b/i.test(title) ? released : advisory) };
  });
}

function sqliteEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const headings = [...fragment.querySelectorAll('h3,h2')].filter((heading) => /^\d{4}-\d{2}-\d{2}\s+\(/.test(clean(heading.textContent)));
  if (!headings.length) throw new Error('SQLite changes unavailable');
  return headings.slice(0, 16).map((heading) => {
    const title = clean(heading.textContent);
    const paragraphs = [];
    for (let node = heading.nextElementSibling; node && !headings.includes(node); node = node.nextElementSibling) paragraphs.push(node.outerHTML);
    const version = /\(([\d.]+)\)/.exec(title)?.[1];
    const anchor = heading.id || heading.previousElementSibling?.getAttribute('name');
    return { url: anchor ? source.url + '#' + anchor : source.url, key: title,
      title: 'SQLite ' + (version ?? title), publishedAt: title.slice(0, 10), body: paragraphs.join('\n') };
  });
}

function nginxEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const dates = [...fragment.querySelectorAll('tr > td:first-child, tr > th:first-child, dt')].filter((node) => /^\d{4}-\d{2}-\d{2}$/.test(clean(node.textContent)));
  if (!dates.length) throw new Error('NGINX news unavailable');
  return dates.slice(0, 30).flatMap((date) => {
    const text = date.nextElementSibling;
    if (!text) return [];
    const publishedAt = normalizeDate(date.textContent);
    const content = clean(text.textContent);
    const versions = [...new Set(content.match(/\bnginx-\d+\.\d+\.\d+\b/g) ?? [])];
    if (!versions.length || !securityWords.test(content)) return [];
    const title = versions.join(', ') + ' security release';
    return [{ title, body: text.innerHTML, publishedAt, category: released,
      key: publishedAt + '|' + versions.join(','), url: date.id ? source.url + '#' + date.id : source.url }];
  });
}

function apacheEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const headings = [...fragment.querySelectorAll('h1,h2')].filter((node) => /Fixed in Apache HTTP Server/i.test(node.textContent));
  if (!headings.length) throw new Error('Apache security release list unavailable');
  return headings.slice(0, 8).flatMap((heading, index) => {
    const match = /Fixed in Apache HTTP Server\s+(\d+\.\d+\.\d+)(-dev)?\b/i.exec(heading.textContent);
    if (!match) return [];
    const [, version, development] = match;
    const section = sectionAfter(heading, headings[index + 1], fragment);
    const releaseText = /\bReleased\s+\d{4}-\d{2}-\d{2}[^\n]{0,120}/i.exec(clean(section.textContent))?.[0];
    const cves = cveIds([...section.querySelectorAll('h3,h4')].map((node) => node.textContent).join(' '));
    if (development && cves.length) return [{
      title: 'Apache HTTP Server ' + version + ' upcoming security release', body: cves.length + ' CVEs are listed for this development release.',
      cve: cves.join(' '), category: upcoming, key: version, url: heading.id ? source.url + '#' + heading.id : source.url,
    }];
    if (!releaseText) return [];
    const severity = ['critical', 'high', 'important', 'moderate', 'medium', 'low']
      .find((level) => new RegExp('\\b[1-9]\\d* ' + level + '\\b', 'i').test(releaseText));
    return [{ title: 'Apache HTTP Server ' + version + ' security release', body: releaseText, cve: cves.join(' '),
      publishedAt: normalizeDate(releaseText), category: released, key: version, severity,
      url: heading.id ? source.url + '#' + heading.id : source.url }];
  });
}

function goEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const main = fragment.querySelector('main, article') ?? fragment;
  const paragraphs = [...main.querySelectorAll('p,li')].filter((node) => /^go\d+\.\d+\.\d+\s+\(released \d{4}-\d{2}-\d{2}\)/.test(clean(node.textContent)));
  if (!paragraphs.length) throw new Error('Go release history unavailable');
  const byDate = new Map();
  for (const node of paragraphs) {
    const text = clean(node.textContent);
    if (!/\bsecurity fixes?\b/i.test(text)) continue;
    const [version, date] = /^go(\d+\.\d+\.\d+)\s+\(released (\d{4}-\d{2}-\d{2})\)/.exec(text).slice(1);
    const versions = byDate.get(date) ?? [];
    versions.push({ version, text, url: node.id ? source.url + '#' + node.id : source.url });
    byDate.set(date, versions);
  }
  return [...byDate].map(([date, versions]) => ({
    title: 'Go ' + versions.map(({ version }) => version).join(' and ') + ' security release',
    body: versions.map(({ text }) => text).join('\n'), publishedAt: date,
    category: released, url: versions[0].url,
  }));
}

async function mysqlEntries(source, read) {
  const fragment = JSDOM.fragment(await read(source.url));
  const urls = [...new Set([...fragment.querySelectorAll('a[href]')].map((link) => alertUrl(link.getAttribute('href'), source.url))
    .filter((url) => /^https:\/\/dev\.mysql\.com\/community\/security\/advisories\/\d{4}-\d{2}-\d{2}\/$/.test(url ?? '')))].sort().reverse().slice(0, 4);
  if (!urls.length) throw new Error('MySQL security advisory list unavailable');
  const items = [];
  let partial = false;
  for (const url of urls) {
    try {
      const page = JSDOM.fragment(await read(url));
      const table = [...page.querySelectorAll('table')].find((node) => /Supported Versions Affected/i.test(node.textContent));
      if (!table) throw new Error('MySQL security advisory table unavailable');
      const rows = [...table.querySelectorAll('tr')].filter((row) => /^MySQL (?:Community )?Server$/i.test(clean(row.cells[1]?.textContent)));
      const cves = cveIds(rows.map((row) => row.cells[0].textContent).join(' '));
      if (cves.length) items.push({ title: 'MySQL Server security advisory – ' + cves.length + ' CVEs',
        body: 'Published security advisory for MySQL Server.', cve: cves.join(' '),
        url, publishedAt: /\d{4}-\d{2}-\d{2}/.exec(url)[0], category: advisory });
    } catch {
      partial = true;
    }
  }
  if (partial && !items.length) throw new Error('MySQL security advisories unavailable');
  return { items, partial };
}

async function oracleEntries(source, read) {
  const fragment = JSDOM.fragment(await read(source.url));
  const candidates = [...fragment.querySelectorAll('a[href]')].flatMap((link) => {
    const title = clean(link.textContent);
    const url = alertUrl(link.getAttribute('href'), source.url);
    if (!url || new URL(url).hostname !== 'www.oracle.com' || !new URL(url).pathname.startsWith('/security-alerts/')
      || !/\b(?:critical (?:security )?patch update|pre[- ]release announcement|alert for CVE-)\b/i.test(title)) return [];
    return [{ title, url, publishedAt: dateIn(link.closest('tr')) }];
  });
  if (!candidates.length) throw new Error('Oracle security alert list unavailable');
  const selected = [...new Map(candidates.map((item) => [item.url, item])).values()]
    .sort((a, b) => Number(/pre[- ]release/i.test(b.title)) - Number(/pre[- ]release/i.test(a.title))
      || (b.publishedAt ?? '').localeCompare(a.publishedAt ?? '')).slice(0, 6);
  const items = [];
  let partial = false;
  for (const candidate of selected) {
    try {
      const page = JSDOM.fragment(await read(candidate.url));
      const headings = [...page.querySelectorAll('h2,h3,h4,th,td,li')].filter((node) => /^\s*(?:Oracle )?MySQL(?:\s+(?:Server|Database|Products|Risk Matrix))?\s*$/i.test(node.textContent));
      if (!headings.length && !/\bMySQL\b/i.test(candidate.title)) continue;
      const first = page.querySelector('main h1, h1');
      const title = (clean(first?.textContent) || candidate.title) + ' – MySQL';
      const isUpcoming = /pre[- ]release|advance notice/i.test(title);
      const overview = [...page.querySelectorAll('main p, article p, p')].map((node) => clean(node.textContent))
        .filter((text) => /\b(?:MySQL|will be released|scheduled for)\b/i.test(text)).slice(0, 4).join(' ');
      items.push({ ...candidate, title, body: overview, category: isUpcoming ? upcoming : advisory });
    } catch {
      partial = true;
    }
  }
  if (partial && !items.length) throw new Error('Oracle advisories unavailable');
  return { items, partial };
}

async function readSource(source, read, now) {
  switch (source.type) {
    case 'php': {
      const archive = 'https://www.php.net/archive/' + now.getUTCFullYear() + '.php';
      try {
        return { items: phpArchiveEntries(await read(archive), archive) };
      } catch {
        return { items: feedEntries(await read(source.url)) };
      }
    }
    case 'node': {
      const entries = datedLinks(await read(source.url), source, (url) => url.hostname === 'nodejs.org' && /^\/en\/blog\/vulnerability\/[^/]+\/?$/.test(url.pathname), { allowUndated: true });
      return readArticles(entries, read);
    }
    case 'group': {
      try {
        const items = feedEntries(await read(source.url + '/feed/rss_v2_0_msgs.xml'));
        if (items.length) return { items };
      } catch {
        // The public announcement archive also works when the feed is unavailable.
      }
      const entries = datedLinks(await read(source.url), source, (url) => url.origin === 'https://groups.google.com'
        && url.pathname.startsWith(new URL(source.url).pathname + '/c/'), { allowUndated: true });
      return readArticles(entries.filter(({ title, body }) => securityWords.test(title + ' ' + clean(body))), read);
    }
    case 'postgresql':
      return { items: postgresqlEntries(await read(source.url), source) };
    case 'python':
      return { items: datedLinks(await read(source.url), source, (url) => url.hostname === 'blog.python.org' && /^\/20\d{2}\/\d{2}\/[^/]+\/?$/.test(url.pathname), { allowUndated: true }) };
    case 'adoptium':
      return { items: datedLinks(await read(source.url), source, (url) => url.hostname === 'adoptium.net' && /^\/news\/[^/]+(?:\/[^/]+)*\/?$/.test(url.pathname)) };
    case 'oracle':
      return oracleEntries(source, read);
    case 'mysql':
      return mysqlEntries(source, read);
    case 'sqlite':
      return { items: sqliteEntries(await read(source.url), source) };
    case 'nginx':
      return { items: nginxEntries(await read(source.url), source) };
    case 'apache':
      return { items: apacheEntries(await read(source.url), source) };
    case 'go':
      return { items: goEntries(await read(source.url), source) };
    case 'github-advisories':
      return { items: githubAdvisories(JSON.parse(await read(source.url)), source) };
    case 'feed': {
      const body = await read(source.url);
      return { items: source.releaseFeed ? githubReleaseEntries(body, source) : feedEntries(body) };
    }
    default:
      throw new Error('Unknown security source');
  }
}

export async function collectSecurityAlerts({ previous = {}, now = new Date(), signal, request = fetch, sources = securitySources }) {
  const attempted = (source) => Date.parse(previous[source.id]?.attemptedAt ?? '') || 0;
  // Keep advance-announcement sources on every run, and rotate the public API requests.
  const ordered = [...sources].sort((a, b) => Number(Boolean(b.priority)) - Number(Boolean(a.priority)) || attempted(a) - attempted(b));
  let githubRequests = 0;
  const queue = ordered.filter((source) => source.type !== 'github-advisories' || githubRequests++ < 24);
  const result = {};
  let githubBlocked = false;
  const read = async (url) => {
    signal.throwIfAborted();
    const githubApi = new URL(url).hostname === 'api.github.com';
    const response = await request(url, {
      cache: 'no-store', headers: { 'User-Agent': 'Technology Release Watch/1.0',
        Accept: githubApi ? 'application/vnd.github+json' : '*/*' },
      signal: AbortSignal.any([signal, AbortSignal.timeout(4_000)]),
    });
    if (githubApi && (response.status === 429 || response.headers.get('x-ratelimit-remaining') === '0'
      || response.status === 403 && response.headers.has('retry-after'))) githubBlocked = true;
    if (!response.ok) throw new Error('Security source returned HTTP ' + response.status);
    return response.text();
  };
  async function runQueue(entries, concurrency) {
    let next = 0;
    async function worker() {
      while (!signal.aborted && next < entries.length) {
        const source = entries[next++];
        if (githubBlocked && source.type === 'github-advisories') continue;
        try {
          const { items, partial } = await readSource(source, read, now);
          const alerts = items.map((item) => makeAlert(source, item, now)).filter(Boolean);
          result[source.id] = { name: source.name, programs: source.programs,
            items: [...new Map(alerts.map((item) => [item.id, item])).values()].slice(0, 60), partial: Boolean(partial) };
        } catch {
          result[source.id] = { name: source.name, programs: source.programs, items: null };
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(concurrency, entries.length) }, worker));
  }
  const priority = queue.filter((source) => source.priority);
  const regular = queue.filter((source) => !source.priority);
  const priorityWorkers = Math.min(priority.length, regular.length ? 4 : 8);
  await Promise.all([runQueue(priority, priorityWorkers), runQueue(regular, 8 - priorityWorkers)]);
  return result;
}
