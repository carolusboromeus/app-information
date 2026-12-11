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

const sources = {
  komdigi: {
    name: 'CSIRT Komdigi', type: 'news', url: 'https://csirt.komdigi.go.id/content/peringatan-ancaman',
    parse(body) {
      const document = JSDOM.fragment(body);
      const items = [...document.querySelectorAll('a[href*="/detail"]')].flatMap((link) => {
        const title = clean(link.textContent);
        const url = publicUrl(link.getAttribute('href'), this.url);
        if (!title || /^(selengkapnya|baca selengkapnya)$/i.test(title) || !url || new URL(url).origin !== new URL(this.url).origin) return [];
        // The nearest surrounding card contains the publication date.
        const container = findParent(link, 5, (parent) =>
          parseIndonesianDate(readableText(parent)) && parent.querySelectorAll('a[href*="/detail"]').length <= 4);
        const publishedOn = container ? parseIndonesianDate(readableText(container)) : null;
        return [{ title, publishedOn, url, category: 'Advisory', region: 'Indonesia' }];
      });
      if (!items.length) throw new Error('Advisory list unavailable');
      return items;
    },
  },
  jdih: {
    name: 'JDIH Komdigi', type: 'news',
    async read(request, date) {
      const year = Number(date.slice(0, 4));
      const pages = await Promise.all([year, year - 1].map(async (value) => {
        const url = `https://jdih.komdigi.go.id/produk_hukum/inventarisasi/${value}`;
        return { url, body: await (await fetchSource(url, request)).text() };
      }));
      return pages.flatMap(({ url, body }) => this.parse(body, url, date));
    },
    parse(body, pageUrl, date) {
      const document = JSDOM.fragment(body);
      const rows = [...document.querySelectorAll('tr')].filter((row) => row.cells.length >= 7 && row.cells[0].tagName === 'TD');
      if (!rows.length) throw new Error('Regulation list unavailable');
      return rows.flatMap((row) => {
        const cells = row.cells;
        const detail = row.querySelector('a[href*="/produk_hukum/view/"]');
        const titleCell = cells[5].cloneNode(true);
        titleCell.querySelectorAll('a, button, .modal').forEach((element) => element.remove());
        const title = clean(titleCell.textContent);
        if (!/(?:keamanan siber|keamanan informasi|pelindungan data|perlindungan data|keamanan sistem elektronik|keamanan digital|infrastruktur informasi vital)/i.test(title)) return [];
        const rawDate = clean(cells[4].textContent) || clean(cells[3].textContent);
        const match = rawDate.match(/\b(\d{2})-(\d{2})-(\d{4})\b/);
        const publishedOn = match && dateOnly(match[3], match[2], match[1]);
        const url = publicUrl(detail?.getAttribute('href'), pageUrl);
        return publishedOn && publishedOn <= date && url
          ? [{ title, publishedOn, url, category: 'Policy', region: 'Indonesia' }] : [];
      });
    },
  },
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
      const items = source.read
        ? await source.read(request, date)
        : source.parse(await (await fetchSource(source.url, request)).text());
      return [id, { name, type, items: type === 'events' ? items.filter((item) => item.endDate >= date) : items }];
    } catch {
      return [id, { name, type, items: null }];
    }
  })));
}

