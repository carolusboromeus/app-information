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
  if (original.hostname === 'nodejs.org' && /^\/blog\/vulnerability\//.test(normalized.pathname)) normalized.pathname = '/en' + normalized.pathname;
  for (const key of [...normalized.searchParams.keys()]) {
    if (key.startsWith('utm_')) normalized.searchParams.delete(key);
  }
  return normalized.href;
}

function classify(title, text, source) {
  const combined = title + ' ' + text;
  if (source.advisory) return advisory;
  if (/^\[security\] Go .*\bare released\b/i.test(title)) return released;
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

function datedLinks(body, source, accepts, { allowUndated = false, now } = {}) {
  const fragment = JSDOM.fragment(body);
  const main = fragment.querySelector('main, [role="main"]') ?? fragment;
  const links = new Map();
  const base = source.type === 'group' ? source.url + '/' : source.url;
  function linkUrl(link) {
    const href = link.getAttribute('href');
    // Groups renders document-relative links against a site-wide <base href="/">.
    return alertUrl(href, source.type === 'group' && /^(?:\.\/)?g\//.test(href) ? 'https://groups.google.com/' : base);
  }
  for (const link of main.querySelectorAll('a[href]')) {
    const url = linkUrl(link);
    if (!url || !accepts(new URL(url)) || link.closest('nav,footer,aside')) continue;
    let card = link;
    let date = null;
    for (let hop = 0; hop < 6 && card && card !== main; hop++, card = card.parentElement) {
      const distinct = [...card.querySelectorAll('a[href]')].some((anchor) => {
        const other = linkUrl(anchor);
        return other && other !== url && accepts(new URL(other));
      });
      if (distinct) break;
      const heading = card.querySelector('h1,h2,h3,h4,[role="heading"]');
      const groupSubject = source.type === 'group' ? link.querySelector('span')?.textContent : '';
      const title = clean(heading?.textContent ?? (securityWords.test(groupSubject) ? groupSubject : link.textContent));
      date = dateIn(card);
      if (!date && now && source.type === 'group') {
        const shortDate = [...card.querySelectorAll('[data-tooltip], time, [title], span, div')]
          .map((field) => field.getAttribute('data-tooltip') ?? field.getAttribute('title') ?? field.textContent)
          .map((value) => clean(value)).find((value) => /^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2}$/i.test(value));
        if (shortDate) {
          date = normalizeDate(shortDate + ', ' + now.getUTCFullYear());
          if (date && Date.parse(date) > now.getTime() + day) date = normalizeDate(shortDate + ', ' + (now.getUTCFullYear() - 1));
        }
      }
      if (title && !/^(?:read more|continue reading|learn more|read more\.\.\.)$/i.test(title) && (date || allowUndated)) {
        const previous = links.get(url);
        const betterGroupTitle = source.type === 'group' && securityWords.test(title)
          && (!securityWords.test(previous?.title ?? '') || title.length > previous.title.length);
        if (!previous || betterGroupTitle || date && !previous.publishedAt || heading && title !== previous.title) {
          let body = card.innerHTML;
          if (source.type === 'group') {
            const preview = card.cloneNode(true);
            preview.querySelectorAll('time, [data-tooltip], [title], span, div').forEach((node) => {
              if (/^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2}$/i.test(clean(node.textContent))) node.remove();
            });
            body = preview.innerHTML;
          }
          links.set(url, { url, title: limitText(title, 240), publishedAt: date, body });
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
  const message = root.querySelector('.msgBody, #msgbody, .message-body, [role="article"]');
  const content = [...root.querySelectorAll('h2,h3,p')].filter((element) => !element.closest('nav,aside,footer')).slice(0, 24);
  const title = clean(heading?.textContent);
  return { ...initial, title: title && (securityWords.test(title) || !securityWords.test(initial.title)) ? title : initial.title,
    publishedAt: date ?? initial.publishedAt ?? dateIn(root),
    body: message?.textContent || (content.length ? content.map((element) => element.outerHTML).join('\n') : root.textContent) };
}

function recentEntries(entries, now) {
  const cutoff = now.getTime() - alertHistoryDays * day;
  return entries.filter((entry) => {
    const date = normalizeDate(entry.publishedAt);
    return !date || Date.parse(date) >= cutoff;
  });
}

async function readArticles(entries, read, now, { limit = 5, article = articleFields, acceptSummary = false } = {}) {
  const items = [];
  let partial = false;
  for (const entry of recentEntries(entries, now).slice(0, limit)) {
    const overview = plainParagraphs(entry.body).join(' ');
    const category = classify(entry.title, overview, {});
    const completeListing = acceptSummary && entry.publishedAt && category
      && (category === released || overview.length > entry.title.length + 20)
      && (category !== upcoming || scheduledDates(entry.title + ' ' + overview, entry.publishedAt).scheduledAt);
    if (completeListing) {
      items.push(entry);
      continue;
    }
    try {
      const fields = article(await read(entry.url), entry);
      if (!securityWords.test(fields.body) && !(/\b(?:will (?:be )?releas(?:e|ed)|scheduled for|pre[- ]announcement|around [\d:]+)\b/i.test(fields.body) && securityWords.test(entry.title))) {
        throw new Error('Announcement article content unavailable');
      }
      items.push(fields);
    } catch (error) {
      if (acceptSummary && entry.publishedAt && category && overview.length > 30) {
        items.push(entry);
        if (category !== upcoming) continue;
      }
      partial = true;
    }
  }
  if (partial && !items.length) throw new Error('Announcement articles unavailable');
  return { items, partial };
}

async function firstAvailable(readers) {
  let failure;
  let incomplete;
  for (const read of readers) {
    try {
      const result = await read();
      if (!result.partial) return incomplete ? { ...result, items: [...incomplete.items, ...result.items] } : result;
      incomplete = incomplete ? { ...incomplete, items: [...incomplete.items, ...result.items] } : result;
    } catch (error) {
      if (!failure || !error.deferred) failure = error;
    }
  }
  if (incomplete) return incomplete;
  throw failure ?? new Error('Announcement source unavailable');
}

function nodeEntries(entries, source) {
  return entries.flatMap((entry) => {
    const url = alertUrl(entry.url, source.url);
    if (!url || new URL(url).hostname !== 'nodejs.org' || !/^\/en\/blog\/vulnerability\/[^/]+\/?$/.test(new URL(url).pathname)) return [];
    return [{ ...entry, url }];
  });
}

async function nodeArticle(entry, read) {
  try {
    const fields = articleFields(await read(entry.url), entry);
    if (!securityWords.test(fields.body) && !/\b(?:will release|will be released|scheduled for|on or shortly after)\b/i.test(fields.body)) {
      throw new Error('Node.js security article content unavailable');
    }
    return fields;
  } catch {
    const slug = new URL(entry.url).pathname.split('/').filter(Boolean).at(-1);
    const body = await read('https://raw.githubusercontent.com/nodejs/nodejs.org/main/apps/site/pages/en/blog/vulnerability/' + slug + '.md');
    const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---\s*/.exec(body);
    if (!frontmatter) throw new Error('Node.js security article unavailable');
    const title = /^\s*title:\s*(.+)$/m.exec(frontmatter[1])?.[1].replace(/^['"]|['"]$/g, '');
    const date = /^\s*date:\s*(.+)$/m.exec(frontmatter[1])?.[1].slice(0, 10);
    return { ...entry, title: title || entry.title, publishedAt: normalizeDate(date) ?? entry.publishedAt, body: body.slice(frontmatter[0].length) };
  }
}

async function readNode(source, read, now) {
  return firstAvailable([
    async () => {
      const entries = nodeEntries(feedEntries(await read('https://nodejs.org/en/feed/vulnerability.xml')), source);
      if (!entries.length) throw new Error('Node.js security feed entries unavailable');
      const items = recentEntries(entries, now);
      let partial = false;
      // Refresh the newest notices even when the RSS article URL is unchanged.
      for (let index = 0; index < Math.min(items.length, 2); index++) {
        const overview = plainParagraphs(items[index].body).join(' ');
        const category = classify(items[index].title, overview, source);
        if (category === released && securityWords.test(overview) && overview.length > 50) continue;
        try {
          items[index] = await nodeArticle(items[index], read);
        } catch {
          const body = plainParagraphs(items[index].body).join(' ');
          if (!securityWords.test(body) || !classify(items[index].title, body, source)) partial = true;
        }
      }
      return { items, partial };
    },
    async () => {
      const entries = datedLinks(await read(source.url), source, (url) => url.hostname === 'nodejs.org'
        && /^\/en\/blog\/vulnerability\/[^/]+\/?$/.test(url.pathname), { allowUndated: true, now });
      const items = [];
      let partial = false;
      for (const entry of recentEntries(entries, now).slice(0, 5)) {
        try {
          items.push(await nodeArticle(entry, read));
        } catch {
          const summary = plainParagraphs(entry.body).join(' ');
          if (summary.length > 30 && classify(entry.title, summary, source)) items.push(entry);
          else partial = true;
        }
      }
      if (partial && !items.length) throw new Error('Node.js security articles unavailable');
      return { items, partial };
    },
  ]);
}

function mailingListEntries(entries, source) {
  return entries.filter(({ title, body }) => !/^(?:\[[^\]]+\]\s*)?Re:/i.test(title)
    && securityWords.test(title + ' ' + clean(body))).map((entry) => ({
      ...entry, title: entry.title.replace(/^\[django-announce\]\s*/i, ''),
      source: source.name,
    }));
}

function mirrorArticle(body, initial) {
  const fragment = JSDOM.fragment(body);
  const message = fragment.querySelector('.msgBody, #msgbody, .message-body, .msg-body, pre');
  const date = fragment.querySelector('.date, .msgDate, time, [itemprop="datePublished"]');
  const fields = articleFields(body, initial);
  if (!message && !securityWords.test(fields.body)) throw new Error('Mailing archive article unavailable');
  return {
    ...fields, title: fields.title.replace(/^\[django-announce\]\s*/i, ''),
    body: message?.textContent || fields.body,
    publishedAt: normalizeDate(date?.getAttribute('datetime') ?? date?.textContent) ?? fields.publishedAt,
    source: 'django-announce (public archive)',
  };
}

async function readGroup(source, read, now) {
  const readers = [];
  if (source.id === 'django-announce') {
    readers.push(async () => {
      const entries = await read(source.url + '/feed/rss_v2_0_msgs.xml', (html) => {
        const messages = feedEntries(html);
        if (!messages.length) throw new Error('Mailing list feed empty');
        return messages;
      });
      return { items: mailingListEntries(entries, source) };
    });
  }
  readers.push(async () => {
    const entries = await read(source.url, (html) => datedLinks(html, source, (url) => url.origin === 'https://groups.google.com'
      && url.pathname.startsWith(new URL(source.url).pathname + '/c/'), { allowUndated: true, now }));
    return readArticles(mailingListEntries(entries, source), read, now, { acceptSummary: true });
  });
  if (source.id === 'django-announce') {
    readers.push(async () => {
      const url = 'https://www.mail-archive.com/django-announce@googlegroups.com/';
      const mirror = { ...source, url, type: 'archive' };
      const listing = (html) => datedLinks(html, mirror, (link) => link.hostname === 'www.mail-archive.com'
        && /\/django-announce(?:@|%40)googlegroups\.com\/msg\d+\.html$/i.test(link.pathname), { allowUndated: true });
      let entries;
      try {
        entries = await read(url + 'maillist.html', listing);
      } catch {
        entries = await read(url, listing);
      }
      const messages = mailingListEntries(entries, source).map((entry) => ({
        // The date index contains only the subject and posting metadata, never the release schedule.
        ...entry, body: '', source: 'django-announce (public archive)',
      }));
      return readArticles(messages, read, now, { article: mirrorArticle, acceptSummary: true });
    });
  } else if (source.id === 'go-announce') {
    readers.push(async () => {
      const url = 'https://go.dev/doc/devel/release';
      const items = goEntries(await read(url), { ...source, url }).map((item) => ({ ...item, source: 'Go Release History' }));
      return { items, partial: true, reason: 'Advance announcement archive unavailable; published releases retrieved from Go Release History' };
    });
  }
  return firstAvailable(readers);
}

function nonemptyFeed(body) {
  const items = feedEntries(body);
  if (!items.length) throw new Error('Announcement feed has no entries');
  return items;
}

async function readUbuntu(source, read) {
  return firstAvailable([
    async () => ({ items: nonemptyFeed(await read(source.url)) }),
    async () => ({ items: nonemptyFeed(await read('https://ubuntu.com/security/notices/rss.xml')) }),
    async () => {
      const url = 'https://ubuntu.com/security/notices';
      return { items: datedLinks(await read(url), { ...source, url }, (link) => link.hostname === 'ubuntu.com'
        && /^\/security\/notices\/USN-\d+-\d+\/?$/.test(link.pathname)) };
    },
  ]);
}

async function readMariaDb(source, read) {
  return firstAvailable([
    async () => ({ items: nonemptyFeed(await read('https://mariadb.org/category/security/feed/')) }),
    async () => {
      const url = 'https://mariadb.org/category/security/';
      return { items: datedLinks(await read(url), { ...source, url }, (link) => link.hostname === 'mariadb.org'
        && /^\/[^/]+\/?$/.test(link.pathname)
        && !/^\/(?:blog|feed|about|download|documentation|community|events|security-policy|contact)\/?$/i.test(link.pathname)) };
    },
    async () => ({ items: nonemptyFeed(await read(source.url)) }),
  ]);
}

async function readAdoptium(source, read, now) {
  const accepts = (url) => url.hostname === 'adoptium.net' && /^\/news\/\d{4}\/\d{2}\/[^/]+\/?$/.test(url.pathname);
  const entries = await firstAvailable([
    async () => ({ items: datedLinks(await read('https://adoptium.net/news?tag=temurin'), source, accepts, { allowUndated: true }) }),
    async () => ({ items: datedLinks(await read(source.url), source, accepts, { allowUndated: true }) }),
  ]);
  const relevant = recentEntries(entries.items, now).filter((entry) => securityWords.test(entry.title + ' ' + clean(entry.body)));
  return readArticles(relevant, read, now, { limit: 4, acceptSummary: true });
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

function githubAdvisoryPage(body, source) {
  const fragment = JSDOM.fragment(body);
  const main = fragment.querySelector('main, [role="main"]') ?? fragment;
  main.querySelectorAll('script, style, template').forEach((node) => node.remove());
  const base = 'https://github.com/' + source.repository + '/security/advisories';
  const items = new Map();
  for (const link of main.querySelectorAll('a[href]')) {
    const url = alertUrl(link.getAttribute('href'), base);
    if (!url?.startsWith(base + '/') || !/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(url.slice(base.length + 1))) continue;
    const row = link.closest('li, .Box-row, [role="listitem"]') ?? link.parentElement;
    const text = clean(row.textContent);
    const date = row.querySelector('relative-time[datetime], time[datetime]');
    const publishedAt = normalizeDate(date?.getAttribute('datetime') ?? text.match(/\bpublished\s+(\w+ \d{1,2}, \d{4})/i)?.[1]);
    const title = clean(link.textContent);
    if (!publishedAt || !title) throw new Error('Invalid GitHub advisory row');
    const severity = text.match(/\b(critical|high|moderate|low)\s*$/i)?.[1];
    items.set(url, { url, title, publishedAt, category: advisory, severity });
  }
  if (!items.size) {
    const text = clean(main.textContent);
    const repository = clean(main.querySelector('h1')?.textContent ?? text).replace(/\s*\/\s*/g, '/');
    if (!repository.toLowerCase().includes(source.repository.toLowerCase())
      || !/There (?:aren['’]t|are no) (?:any )?published security advisories/i.test(text)) {
      throw new Error('GitHub advisory listing unavailable');
    }
  }
  return [...items.values()];
}

async function readGithubAdvisories(source, read) {
  try {
    return { items: await read(source.url, (json) => githubAdvisories(JSON.parse(json), source)) };
  } catch (error) {
    if (error.deferred || error.status === 403 || !['php/php-src', 'golang/go'].includes(source.repository)) throw error;
    const url = 'https://github.com/' + source.repository + '/security/advisories';
    return { items: await read(url, (html) => githubAdvisoryPage(html, source)) };
  }
}

function githubReleaseEntries(body, source) {
  return feedEntries(body).filter((item) => {
    const url = alertUrl(item.url, source.url);
    return url && new URL(url).hostname === 'github.com' && new URL(url).pathname.toLowerCase().startsWith('/' + source.repository.toLowerCase() + '/releases/tag/');
  });
}

function githubReleaseJson(data, source) {
  if (!Array.isArray(data) || data.some((entry) => typeof entry?.html_url !== 'string')) throw new Error('Invalid GitHub releases response');
  return data.filter((entry) => !entry.draft && !entry.prerelease && entry.published_at).flatMap((entry) => {
    const url = alertUrl(entry.html_url, source.url);
    if (!url || new URL(url).hostname !== 'github.com'
      || !new URL(url).pathname.toLowerCase().startsWith('/' + source.repository.toLowerCase() + '/releases/tag/')) return [];
    return [{ title: entry.name || entry.tag_name, url, publishedAt: entry.published_at, body: entry.body || '' }];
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

function nginxAlert(source, date, content, body, anchor) {
  const publishedAt = normalizeDate(date);
  const versions = [...new Set(clean(content).match(/\bnginx-\d+\.\d+\.\d+\b/g) ?? [])];
  if (!publishedAt || !versions.length || !securityWords.test(content)) return [];
  return [{ title: versions.join(', ') + ' security release', body, publishedAt, category: released,
    key: publishedAt + '|' + versions.join(','), url: anchor ? source.url + '#' + anchor : source.url }];
}

function nginxEntries(body, source) {
  const fragment = JSDOM.fragment(body);
  const dates = [...fragment.querySelectorAll('tr > td:first-child, tr > th:first-child, dt')].filter((node) => /^\d{4}-\d{2}-\d{2}$/.test(clean(node.textContent)));
  if (!dates.length) throw new Error('NGINX news unavailable');
  return dates.slice(0, 30).flatMap((date) => {
    const text = date.nextElementSibling;
    return text ? nginxAlert(source, date.textContent, text.textContent, text.innerHTML, date.id) : [];
  });
}

function nginxXmlEntries(body, source) {
  // The publisher's XML has an external DTD. Parse the news elements without
  // requiring DTD-defined entities or fetching that resource.
  const root = JSDOM.fragment(body).querySelector('news');
  if (!root) throw new Error('Invalid NGINX news archive');
  const events = [...root.querySelectorAll('event[date]')];
  if (!events.length) throw new Error('NGINX news entries unavailable');
  return events.slice(0, 40).flatMap((event) => nginxAlert(source, event.getAttribute('date'), event.textContent, event.textContent));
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

async function mysqlEntries(source, read, now) {
  const fragment = JSDOM.fragment(await read(source.url));
  const urls = [...new Set([...fragment.querySelectorAll('a[href]')].map((link) => alertUrl(link.getAttribute('href'), source.url))
    .filter((url) => /^https:\/\/dev\.mysql\.com\/community\/security\/advisories\/\d{4}-\d{2}-\d{2}\/?$/.test(url ?? '')))].sort().reverse();
  const recent = urls.filter((url) => Date.parse(/\d{4}-\d{2}-\d{2}/.exec(url)[0]) >= now.getTime() - alertHistoryDays * day).slice(0, 4);
  if (!urls.length) throw new Error('MySQL security advisory list unavailable');
  const items = [];
  let partial = false;
  for (const url of recent) {
    try {
      const page = JSDOM.fragment(await read(url));
      const table = [...page.querySelectorAll('table')].find((node) => /Supported Versions Affected/i.test(node.textContent));
      if (!table) throw new Error('MySQL security advisory table unavailable');
      const headers = [...table.querySelectorAll('tr')].find((row) => [...row.cells].some((cell) => /^Product$/i.test(clean(cell.textContent))));
      const productColumn = headers ? [...headers.cells].findIndex((cell) => /^Product$/i.test(clean(cell.textContent))) : 1;
      const rows = [...table.querySelectorAll('tr')].filter((row) => clean(row.cells[productColumn]?.textContent)
        .split(/[,;]+/).some((product) => /^MySQL (?:Community )?Server$/i.test(product.trim())));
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

function oracleProductScope(body, cve) {
  const { document, vulnerabilities, product_tree: tree } = JSON.parse(body);
  if (document?.publisher?.name !== 'Oracle' || !vulnerabilities?.some((entry) => entry.cve === cve)) {
    throw new Error('Invalid Oracle advisory');
  }
  const products = [];
  function visit(branches) {
    for (const branch of branches ?? []) {
      if (branch.category === 'product_name' && clean(branch.name)) products.push(branch.name);
      if (branch.product?.name) products.push(branch.product.name);
      visit(branch.branches);
    }
  }
  visit(tree?.branches);
  for (const product of tree?.full_product_names ?? []) {
    if (clean(product.name)) products.push(product.name);
  }
  if (!products.length) throw new Error('Oracle product list unavailable');
  return products.some((name) => /\bMySQL\b/i.test(name));
}

async function oracleEntries(source, read, now) {
  const fragment = JSDOM.fragment(await read(source.url));
  const candidates = [...fragment.querySelectorAll('a[href]')].flatMap((link) => {
    const title = clean(link.textContent);
    const url = alertUrl(link.getAttribute('href'), source.url);
    if (!url || new URL(url).hostname !== 'www.oracle.com' || !new URL(url).pathname.startsWith('/security-alerts/')
      || !/\b(?:critical (?:security )?patch update|pre[- ]release announcement|alert for CVE-)\b/i.test(title)) return [];
    return [{ title, url, publishedAt: dateIn(link.closest('tr')) }];
  });
  if (!candidates.length) throw new Error('Oracle security alert list unavailable');
  const selected = [...new Map(recentEntries(candidates, now).map((item) => [item.url, item])).values()]
    .sort((a, b) => Number(/pre[- ]release/i.test(b.title)) - Number(/pre[- ]release/i.test(a.title))
      || (b.publishedAt ?? '').localeCompare(a.publishedAt ?? '')).slice(0, 6);
  const items = [];
  let partial = false;
  for (const candidate of selected) {
    try {
      const cve = /\balert for (CVE-\d{4}-\d{4,})\b/i.exec(candidate.title)?.[1].toUpperCase();
      if (cve) {
        const csaf = 'https://www.oracle.com/a/tech/docs/security-alerts/' + cve.toLowerCase() + 'csaf.json';
        try {
          const affectsMySQL = await read(csaf, (body) => oracleProductScope(body, cve));
          if (!affectsMySQL) continue;
          items.push({ ...candidate, title: candidate.title + ' – MySQL', cve, category: advisory });
          continue;
        } catch (error) {
          if (error.deferred) throw error;
          // Older or incomplete CSAF records still need the HTML product table.
        }
      }
      const body = await read(candidate.url);
      // Large CPU documents repeat the product table in thousands of risk-matrix rows.
      const matrix = body.search(/<h[2-4]\b[^>]*>\s*Risk Matrix Content\s*<\/h[2-4]>/i);
      const page = JSDOM.fragment(matrix > 0 && /\bMySQL\b/i.test(body.slice(0, matrix)) ? body.slice(0, matrix) : body);
      const hasMySQL = [...page.querySelectorAll('h2,h3,h4,th,td,li')].some((node) =>
        /^(?:Oracle )?MySQL(?:\s+(?:Server|Database|Products|Risk Matrix))?(?:, versions?\b|$)/i.test(clean(node.textContent)));
      if (!hasMySQL && !/\bMySQL\b/i.test(candidate.title)) continue;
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

async function readSource(source, read, now, readOracle) {
  switch (source.type) {
    case 'php': {
      const archive = 'https://www.php.net/archive/' + now.getUTCFullYear() + '.php';
      try {
        return { items: phpArchiveEntries(await read(archive), archive) };
      } catch {
        return { items: feedEntries(await read(source.url)) };
      }
    }
    case 'node':
      return readNode(source, read, now);
    case 'group':
      return readGroup(source, read, now);
    case 'ubuntu':
      return readUbuntu(source, read);
    case 'mariadb':
      return readMariaDb(source, read);
    case 'postgresql':
      return { items: postgresqlEntries(await read(source.url), source) };
    case 'python':
      return { items: datedLinks(await read(source.url), source, (url) => url.hostname === 'blog.python.org' && /^\/20\d{2}\/\d{2}\/[^/]+\/?$/.test(url.pathname), { allowUndated: true }) };
    case 'adoptium':
      return readAdoptium(source, read, now);
    case 'oracle':
      return readOracle();
    case 'mysql':
      return firstAvailable([
        () => mysqlEntries(source, read, now),
        async () => {
          const oracle = securitySources.find((item) => item.id === 'mysql-alerts');
          const result = await readOracle();
          return { ...result, items: result.items.filter((item) => item.category === advisory).map((item) => ({ ...item, source: oracle.name })) };
        },
      ]);
    case 'sqlite':
      return { items: sqliteEntries(await read(source.url), source) };
    case 'nginx':
      return firstAvailable([
        async () => ({ items: nginxXmlEntries(await read('https://raw.githubusercontent.com/nginx/nginx.org/master/xml/index.xml'), source) }),
        async () => ({ items: nginxEntries(await read(source.url), source) }),
      ]);
    case 'apache':
      return { items: apacheEntries(await read(source.url), source) };
    case 'go':
      return { items: goEntries(await read(source.url), source) };
    case 'github-advisories':
      return readGithubAdvisories(source, read);
    case 'feed':
      if (source.releaseFeed) return firstAvailable([
        async () => ({ items: githubReleaseEntries(await read(source.url), source) }),
        async () => ({ items: githubReleaseJson(JSON.parse(await read('https://api.github.com/repos/' + source.repository + '/releases?per_page=20')), source) }),
      ]);
      return { items: feedEntries(await read(source.url)) };
    default:
      throw new Error('Unknown security source');
  }
}

class SourceRequestError extends Error {
  constructor(reason, url, { status, deferCause } = {}) {
    super(reason);
    this.endpoint = url ? new URL(url).origin + new URL(url).pathname : null;
    this.status = status;
    this.deferred = Boolean(deferCause);
    this.deferCause = deferCause;
  }
}

function sourceDiagnostic(error, endpoint) {
  if (error instanceof SourceRequestError) {
    return { reason: error.message, endpoint: error.endpoint ?? endpoint, ...(error.status && { httpStatus: error.status }),
      ...(error.durationMs !== undefined && { durationMs: error.durationMs }), deferred: error.deferred, ...(error.deferred && { deferCause: error.deferCause }) };
  }
  return {
    reason: error instanceof SyntaxError ? 'Invalid XML or JSON response'
      : typeof error?.message === 'string' && /^(?:Invalid [\w .-]+|[\w .-]+ unavailable|[\w .-]+ empty|[\w .-]+ missing)$/.test(error.message)
        ? error.message.slice(0, 140) : 'Source parser could not read the announcement data',
    endpoint, deferred: false,
  };
}

export async function collectSecurityAlerts({ previous = {}, now = new Date(), signal, request = fetch, sources = securitySources }) {
  const attempted = (source) => Date.parse(previous[source.id]?.attemptedAt ?? '') || 0;
  const ordered = [...sources].sort((a, b) =>
    Number(Boolean(previous[b.id]?.deferred)) - Number(Boolean(previous[a.id]?.deferred))
    || attempted(a) - attempted(b) || Number(Boolean(b.priority)) - Number(Boolean(a.priority)));

  // Only active requests occupy a slot. Start both queues before admitting detail requests or retries.
  const github = [];
  const vendors = [];
  const followUps = [];
  let active = 0;
  let githubTurn = true;
  function dispatch() {
    while (active < 10) {
      const next = (githubTurn ? github.shift() ?? vendors.shift() : vendors.shift() ?? github.shift()) ?? followUps.shift();
      if (!next) break;
      githubTurn = !githubTurn;
      active++;
      next();
    }
  }
  function acquire(queue) {
    return new Promise((resolve) => {
      queue.push(resolve);
      queueMicrotask(dispatch);
    });
  }
  const result = {};
  // 41 repository advisory checks fit in this budget. Reserve capacity for
  // the separate hourly release check and respect the upstream rate headers.
  let githubRemaining = 45;
  const uncheckedAdvisories = new Set(sources.filter((source) => source.type === 'github-advisories').map((source) => source.url));
  const responses = new Map();
  async function fetchText(url) {
    if (signal.aborted) throw new SourceRequestError('Scheduled collection time budget reached', url, { deferCause: 'timeBudget' });
    const host = new URL(url).hostname;
    const githubApi = host === 'api.github.com';
    if (githubApi) {
      const reserved = uncheckedAdvisories.delete(url) ? 0 : uncheckedAdvisories.size;
      if (githubRemaining <= reserved) throw new SourceRequestError('GitHub API rate budget reached', url, { deferCause: 'githubRateLimit' });
      githubRemaining--;
    }
    const timeout = AbortSignal.timeout(githubApi || host === 'groups.google.com' ? 10_000 : 7_000);
    try {
      const response = await request(url, {
        cache: 'no-store', headers: { 'User-Agent': 'Technology Release Watch/1.0',
          Accept: githubApi ? 'application/vnd.github+json' : '*/*' },
        signal: AbortSignal.any([signal, timeout]),
      });
      const remaining = response.headers.get('x-ratelimit-remaining');
      if (githubApi && remaining !== null && Number.isFinite(Number(remaining))) {
        githubRemaining = Math.min(githubRemaining, Math.max(0, Number(remaining) - 8));
      }
      if (githubApi && (response.status === 429 || response.status === 403 && (remaining === '0' || response.headers.has('retry-after')))) {
        githubRemaining = 0;
        throw new SourceRequestError('GitHub rate limit reached (HTTP ' + response.status + ')', url, { status: response.status, deferCause: 'githubRateLimit' });
      }
      if (!response.ok) throw new SourceRequestError('HTTP ' + response.status, url, { status: response.status });
      return await response.text();
    } catch (error) {
      if (error instanceof SourceRequestError) throw error;
      if (signal.aborted) throw new SourceRequestError('Scheduled collection time budget reached', url, { deferCause: 'timeBudget' });
      if (timeout.aborted || error?.name === 'TimeoutError') throw new SourceRequestError('Request timed out', url);
      throw new SourceRequestError('Network request failed', url);
    }
  }

  async function load(url, errors, queue) {
    const host = new URL(url).hostname;
    const retryableHost = ['api.github.com', 'groups.google.com', 'www.mail-archive.com'].includes(host);
    for (let attempt = 0; ; attempt++) {
      await acquire(attempt ? followUps : queue);
      const started = performance.now();
      try {
        return await fetchText(url);
      } catch (error) {
        error.durationMs = Math.round(performance.now() - started);
        errors.push(error);
        const transient = !error.status || error.status >= 500;
        if (attempt || !retryableHost || !transient || error.deferred || signal.aborted
          || host === 'api.github.com' && githubRemaining <= uncheckedAdvisories.size) throw error;
      } finally {
        active--;
        dispatch();
      }
    }
  }

  function createReader(source, errors) {
    const firstQueue = source.repository ? github : vendors;
    async function read(url, parse) {
      const queue = read.endpoint ? followUps : firstQueue;
      read.endpoint = new URL(url).origin + new URL(url).pathname;
      if (!responses.has(url)) {
        responses.set(url, load(url, errors, queue).catch((error) => {
          responses.delete(url);
          throw error;
        }));
      }
      const started = performance.now();
      try {
        const body = await responses.get(url);
        return parse ? parse(body) : body;
      } catch (error) {
        const failure = error instanceof SourceRequestError ? error
          : new SourceRequestError(sourceDiagnostic(error, read.endpoint).reason, url, { status: 200 });
        failure.durationMs ??= Math.round(performance.now() - started);
        if (!errors.includes(failure)) errors.push(failure);
        throw failure;
      }
    }
    return read;
  }

  // Share both parsing and diagnostics without attributing a MySQL Community 403 to Oracle.
  let oracleResult;
  const oracleErrors = [];
  async function readOracle(errors) {
    const oracle = securitySources.find((source) => source.id === 'mysql-alerts');
    oracleResult ??= oracleEntries(oracle, createReader(oracle, oracleErrors), now);
    try {
      return await oracleResult;
    } finally {
      errors.push(...oracleErrors);
    }
  }

  await Promise.all(ordered.map(async (source) => {
    const base = { name: source.name, programs: source.programs };
    if (signal.aborted) {
      result[source.id] = { ...base, items: null, deferred: true, deferCause: 'timeBudget', reason: 'Scheduled collection time budget reached' };
      return;
    }
    const errors = [];
    const read = createReader(source, errors);
    try {
      const { items, partial, reason } = await readSource(source, read, now, () => readOracle(errors));
      const alerts = new Map();
      for (const raw of items) {
        const item = makeAlert(source, raw, now);
        if (!item || alerts.get(item.id)?.category === released && item.category === upcoming) continue;
        alerts.set(item.id, item);
      }
      const actualError = [...errors].reverse().find((error) => !error.deferred);
      const diagnostic = sourceDiagnostic(actualError ?? errors.at(-1), read.endpoint);
      result[source.id] = { ...base, items: [...alerts.values()].slice(0, 60),
        ...(partial ? { partial: true, ...diagnostic, reason: reason ?? diagnostic.reason,
            ...(errors.length && { attempts: errors.map((failure) => sourceDiagnostic(failure, read.endpoint)).slice(-12) }) } : { partial: false }) };
      if (reason) result[source.id].deferred = false;
    } catch (error) {
      // A genuine upstream error remains visible even when later attempts run out of time.
      const actualError = [...errors].reverse().find((entry) => !entry.deferred);
      const final = sourceDiagnostic(error, read.endpoint);
      const diagnostic = final.deferred && actualError ? sourceDiagnostic(actualError, read.endpoint) : final;
      result[source.id] = { ...base, items: null, ...diagnostic,
        ...(errors.length && { attempts: errors.map((failure) => sourceDiagnostic(failure, read.endpoint)).slice(-12) }) };
    }
  }));
  return result;
}
