import { JSDOM } from 'jsdom';
import { fetchSource, publicUrl } from './http.js';
import { today } from './content-items.js';

const monthNames = 'January February March April May June July August September October November December'.split(' ');
const indonesianMonths = 'Jan Feb Mar Apr Mei Jun Jul Agt Sep Okt Nov Des'.split(' ');
function dateOnly(year, month, day) {
  const value = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value ? value : null;
}

export function parseIndonesianDate(text) {
  const match = text.match(/\b(\d{1,2})\s+([A-Za-z]{3,9})\s+(\d{4})\b/);
  if (!match) return null;
  const month = match[2].slice(0, 3).toLowerCase();
  const index = indonesianMonths.findIndex((name) => name.toLowerCase() === month);
  const alternative = ['ags', 'agu', 'aug'].includes(month) ? 8 : month === 'dec' ? 12 : 0;
  return dateOnly(match[3], index >= 0 ? index + 1 : alternative, match[1].padStart(2, '0'));
}

export function parseFirstDates(text) {
  const months = monthNames.join('|');
  const pattern = new RegExp(`\\b(${months}) (\\d{1,2})(?:\\s*[–—-]\\s*(?:(${months}) )?(\\d{1,2}))?,? (\\d{4})\\b`, 'i');
  const match = text.match(pattern);
  if (!match) return null;
  const month = (value) => monthNames.findIndex((name) => name.toLowerCase() === value.toLowerCase()) + 1;
  const startDate = dateOnly(match[5], month(match[1]), match[2]);
  const endDate = match[4] ? dateOnly(match[5], month(match[3] ?? match[1]), match[4]) : startDate;
  return startDate && endDate && startDate <= endDate ? { startDate, endDate } : null;
}

function findParent(node, limit, matches) {
  let parent = node.parentElement;
  for (let hop = 0; hop < limit && parent; hop++, parent = parent.parentElement) {
    if (matches(parent)) return parent;
  }
  return null;
}

function readableText(node) {
  const walker = node.ownerDocument.createTreeWalker(node, 4);
  const parts = [];
  for (let text = walker.nextNode(); text; text = walker.nextNode()) parts.push(text.textContent);
  return clean(parts.join(' '));
}

function clean(text) {
  return text.replace(/\s+/g, ' ').trim();
}

const jdihInventory = 'https://jdih.komdigi.go.id/produk_hukum/inventarisasi/';

function uniqueItems(items) {
  return [...new Map(items.map((item) => [item.url, item])).values()];
}

function numericIndonesianDate(text) {
  const match = text.match(/\b(\d{1,2})[-/](\d{1,2})[-/](\d{4})\b/);
  return match ? dateOnly(match[3], match[2], match[1]) : null;
}

function jdihInventoryItems(body, pageUrl, date) {
  const document = JSDOM.fragment(body);
  const table = [...document.querySelectorAll('table')].find((candidate) => {
    const headers = [...candidate.querySelectorAll('th, thead td')]
      .map((cell) => clean(cell.textContent).toLowerCase());
    return ['tentang', 'ditetapkan', 'diundangkan'].every((header) => headers.includes(header));
  });
  if (!table) throw new Error('Regulation list unavailable');

  const records = [...table.rows].filter((row) => row.cells.length >= 6 && row.cells[0].tagName === 'TD');
  if (!records.length) {
    const empty = /\b(?:(?:tidak|belum) ada (?:data|produk hukum)|no data available)\b/i.test(readableText(table));
    if (empty) return [];
    throw new Error('Regulation rows unavailable');
  }
  const documents = records.flatMap((row) => {
    const { cells } = row;
    const detail = row.querySelector('a[href*="/produk_hukum/view/id/"]');
    const url = publicUrl(detail?.getAttribute('href'), pageUrl);
    if (!url) return [];
    const { origin, pathname } = new URL(url);
    if (origin !== new URL(pageUrl).origin || !/^\/produk_hukum\/view\/id\/\d+(?:\/|$)/.test(pathname)) return [];

    const titleCell = cells[5].cloneNode(true);
    titleCell.querySelectorAll('button, .modal, iframe, script, style').forEach((element) => element.remove());
    for (const link of titleCell.querySelectorAll('a')) {
      if (/^(?:detail(?: produk)?|dokumen|lainnya|abstrak|unduh(?: dokumen)?)$/i.test(readableText(link))) link.remove();
    }
    const title = readableText(titleCell);
    const publishedOn = numericIndonesianDate(cells[4].textContent) ?? numericIndonesianDate(cells[3].textContent);
    return title ? [{ title, publishedOn, url, category: 'Policy', region: 'Indonesia' }] : [];
  });
  if (records.length && !documents.length) throw new Error('Regulation links unavailable');
  return documents.filter(({ title, publishedOn }) => publishedOn && publishedOn <= date
    && !/^(?:organisasi dan tata kerja|kamus kompetensi|pengangkatan|pemberhentian)\b/i.test(title)
    && /\b(?:keamanan siber|keamanan informasi|keamanan digital|pelindungan data|perlindungan data|sistem elektronik|infrastruktur informasi vital|layanan digital|platform digital|layanan jejaring|media sosial|ruang digital|telekomunikasi|spektrum frekuensi|sistem pemerintahan berbasis elektronik)\b/i.test(title));
}

async function readJdih(request, date) {
  const year = Number(date.slice(0, 4));
  const pages = await Promise.allSettled([year, year - 1].map(async (value) => {
    const url = `${jdihInventory}${value}`;
    return jdihInventoryItems(await (await fetchSource(url, request)).text(), url, date);
  }));
  const available = pages.filter((page) => page.status === 'fulfilled');
  if (!available.length) throw new Error('Regulation lists unavailable');
  return {
    items: uniqueItems(available.reverse().flatMap(({ value }) => value)),
    ...(available.length < pages.length && { partial: true }),
  };
}

const cisaOrigin = 'https://www.cisa.gov';
const cisaNews = `${cisaOrigin}/news-events/news`;
const cisaRss = `${cisaOrigin}/news.xml`;

function cisaArticleUrl(href, base) {
  const url = publicUrl(href, base);
  if (!url) return null;
  const { origin, pathname } = new URL(url);
  if (origin !== cisaOrigin && origin !== 'https://cisa.gov') return null;
  if (!/^\/news-events\/news\/[a-z0-9-]+\/?$/.test(pathname)) return null;
  return `${cisaOrigin}${pathname.replace(/\/$/, '')}`;
}

function cisaDate(value = '') {
  const text = clean(value);
  const iso = /^(\d{4})-(\d{2})-(\d{2})(?:$|[T\s])/.exec(text);
  if (iso) return dateOnly(iso[1], iso[2], iso[3]);
  const numeric = /^(\d{1,2})\/(\d{1,2})\/(\d{4})\b/.exec(text);
  if (numeric) return dateOnly(numeric[3], numeric[1], numeric[2]);

  const named = /^(?:[A-Za-z]+,\s*)?(?:(\d{1,2})\s+([A-Za-z]+)\s+|([A-Za-z]+)\s+(\d{1,2}),?\s+)(\d{4})\b/.exec(text);
  if (!named) return null;
  const month = (named[2] ?? named[3]).toLowerCase();
  const index = monthNames.findIndex((name) => name.toLowerCase() === month || name.slice(0, 3).toLowerCase() === month);
  return index < 0 ? null : dateOnly(named[5], index + 1, named[1] ?? named[4]);
}

function cisaItem(title, url, publishedOn, date) {
  if (!title || !url || !publishedOn || publishedOn > date) return [];
  return [{ title, url, publishedOn, category: 'News', region: 'International' }];
}

function cisaFeedItems(body, date) {
  const document = new JSDOM(body, { contentType: 'text/xml' }).window.document;
  return [...document.querySelectorAll('rss > channel > item')].flatMap((item) => cisaItem(
    clean(item.querySelector('title')?.textContent ?? ''),
    cisaArticleUrl(item.querySelector('link')?.textContent, cisaRss),
    cisaDate(item.querySelector('pubDate')?.textContent ?? item.getElementsByTagName('dc:date')[0]?.textContent),
    date,
  ));
}

function cisaCardDate(card) {
  const fields = card.querySelectorAll('time, .views-field-field-release-date, [class*="release-date"], [class$="__date"]');
  for (const field of fields) {
    const published = cisaDate(field.getAttribute('datetime') ?? field.textContent);
    if (published) return published;
  }
  const published = /\b(?:release date|publication date|published(?: on)?)\s*:?\s*(.+)/i.exec(readableText(card));
  return cisaDate(published?.[1]);
}

function cisaPageItems(body, date) {
  const document = JSDOM.fragment(body);
  const main = document.querySelector('main, [role="main"]') ?? document;
  return [...main.querySelectorAll('a[href*="/news-events/news/"]')].flatMap((link) => {
    const url = cisaArticleUrl(link.getAttribute('href'), cisaNews);
    if (!url || link.closest('nav, aside, footer')) return [];
    const title = readableText(link.querySelector('h2,h3,h4') ?? link);
    if (/^(?:read more|learn more)(?:\s*[→»])?$/i.test(title)) return [];

    const card = findParent(link, 6, (parent) => {
      if (parent === main || parent.matches('main, nav, footer, aside, body')) return false;
      const otherArticle = [...parent.querySelectorAll('a[href*="/news-events/news/"]')].some((anchor) => {
        const otherUrl = cisaArticleUrl(anchor.getAttribute('href'), cisaNews);
        return otherUrl && otherUrl !== url;
      });
      return !otherArticle && cisaCardDate(parent);
    });
    return cisaItem(title, url, card && cisaCardDate(card), date);
  });
}

async function readCisa(request, date) {
  try {
    const items = cisaFeedItems(await (await fetchSource(cisaRss, request)).text(), date);
    if (items.length) return { items: uniqueItems(items) };
  } catch {
    // If the feed is unavailable, try the public news listing.
  }
  const items = cisaPageItems(await (await fetchSource(cisaNews, request)).text(), date);
  if (!items.length) throw new Error('CISA news unavailable');
  return { items: uniqueItems(items) };
}

const sources = {
  jdih: { name: 'JDIH Komdigi', type: 'news', read: readJdih },
  cisa: { name: 'CISA', type: 'news', read: readCisa },
  nist: {
    name: 'NIST', type: 'news', url: 'https://csrc.nist.gov/CSRC/media/feeds/pubs/drafts-open-for-comment.json',
    parse(body) {
      const { entries } = JSON.parse(body);
      if (!Array.isArray(entries)) throw new Error('Invalid publication feed');
      return entries.flatMap((item) => {
        const url = publicUrl(item.link, this.url);
        const publishedOn = /^\d{4}-\d{2}-\d{2}/.exec(item.published ?? '')?.[0] ?? null;
        return url && typeof item.title === 'string' && item.title.trim()
          ? [{ title: clean(item.title), url, publishedOn, category: 'Standard', region: 'International', draft: true }]
          : [];
      });
    },
  },
  ciso: {
    name: 'CISO Indonesia', type: 'events', url: 'https://ciso.or.id/',
    parse(body) {
      const document = JSDOM.fragment(body);
      if (![...document.querySelectorAll('h1,h2,h3')].some((heading) => /our events/i.test(heading.textContent))) {
        throw new Error('Local event list unavailable');
      }
      return [...document.querySelectorAll('a[href*="/e/"]')].flatMap((link) => {
        const title = clean(link.textContent);
        const url = publicUrl(link.getAttribute('href'), this.url);
        const card = findParent(link, 6, (parent) =>
          [...parent.querySelectorAll('a[href*="/e/"]')].every((anchor) => anchor.getAttribute('href') === link.getAttribute('href'))
          && parseIndonesianDate(readableText(parent)));
        if (!url || new URL(url).origin !== new URL(this.url).origin || !title || !card) return [];
        const text = readableText(card);
        const startDate = parseIndonesianDate(text);
        const online = /\b(online|daring)\b/i.test(text);
        const location = online ? 'Online'
          : clean(card.querySelector('a[href*="location"], a[href*="province"]')?.textContent ?? '') || 'Indonesia';
        return [{ title, url, startDate, endDate: startDate, online, location, region: 'Indonesia' }];
      });
    },
  },
  first: {
    name: 'FIRST', type: 'events', url: 'https://www.first.org/events/',
    parse(body) {
      const document = JSDOM.fragment(body);
      const items = [...document.querySelectorAll('h3')].flatMap((heading) => {
        const card = heading.closest('li');
        if (!card || card.querySelectorAll('h3').length !== 1) return [];
        const title = clean(heading.textContent);
        const lines = card.cloneNode(true);
        lines.querySelectorAll('h3, a, script, style').forEach((element) => element.remove());
        lines.querySelectorAll('p, div, time, br').forEach((element) => element.after('\n'));
        const content = lines.textContent.split('\n').map(clean).filter(Boolean);
        const dateLine = content.find((line) => parseFirstDates(line));
        const dates = dateLine && parseFirstDates(dateLine);
        if (!title || !dates) return [];
        const online = content.some((line) => /\b(virtual|online)(?: event)?\b/i.test(line));
        const location = online ? 'Online'
          : content.find((line) => !parseFirstDates(line) && /,\s*[A-Z]{2}$/.test(line)) ?? null;
        const link = [...card.querySelectorAll('a[href]')].find((anchor) => clean(anchor.textContent) &&
          !/^(program|publications|registration|materials|sponsors|photos)$/i.test(clean(anchor.textContent)));
        const url = publicUrl(link?.getAttribute('href'), this.url) ?? this.url;
        return [{ title, url, ...dates, online, location,
          region: location && /,\s*ID$/.test(location) ? 'Indonesia' : 'International' }];
      });
      if (!items.length) throw new Error('International event list unavailable');
      return items;
    },
  },
};

export async function collectContent(request = fetch, now = new Date()) {
  const date = today(now);
  return Object.fromEntries(await Promise.all(Object.entries(sources).map(async ([id, source]) => {
    const { name, type } = source;
    try {
      const update = source.read
        ? await source.read(request, date)
        : { items: source.parse(await (await fetchSource(source.url, request)).text()) };
      if (type === 'events') update.items = update.items.filter((item) => item.endDate >= date);
      return [id, { name, type, ...update }];
    } catch {
      return [id, { name, type, items: null }];
    }
  })));
}

