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

const csirtHome = 'https://csirt.komdigi.go.id/';
const csirtListing = `${csirtHome}content/peringatan-ancaman`;
const jdihInventory = 'https://jdih.komdigi.go.id/produk_hukum/inventarisasi/';

function uniqueItems(items) {
  return [...new Map(items.map((item) => [item.url, item])).values()];
}

function csirtArticleUrl(link, base) {
  const href = publicUrl(link.getAttribute('href'), base);
  if (!href) return null;
  const { origin, pathname } = new URL(href);
  return origin === new URL(csirtHome).origin && /^\/content\/[^/]+\/detail\/?$/.test(pathname)
    ? origin + pathname.replace(/\/$/, '') : null;
}

function csirtItem(title, publishedOn, url, date) {
  return title && (!publishedOn || publishedOn <= date)
    ? { title, publishedOn, url, category: 'Advisory', region: 'Indonesia' } : null;
}

function csirtMachineDate(scope) {
  for (const element of scope.querySelectorAll('time[datetime], meta[property="article:published_time"][content]')) {
    const value = element.getAttribute('datetime') ?? element.getAttribute('content');
    const match = value.trim().match(/^(\d{4})-(\d{2})-(\d{2})(?:$|T|\s)/);
    const date = match && dateOnly(match[1], match[2], match[3]);
    if (date) return date;
  }
  return null;
}

function csirtTextDate(text) {
  return parseIndonesianDate(text) ?? numericIndonesianDate(text);
}

function csirtTitle(node) {
  if (!node) return '';
  const text = readableText(node);
  return /^(?:(?:baca\s+)?selengkapnya\b.*|peringatan ancaman|access denied|forbidden|loading\.*)$/i.test(text) ? '' : text;
}

function csirtListingCandidates(body) {
  const document = JSDOM.fragment(body);
  const headings = 'h1, h2, h3, h4, h5, h6';
  const candidates = new Map();
  for (const link of document.querySelectorAll('a[href*="/detail"]')) {
    const url = csirtArticleUrl(link, csirtListing);
    if (!url) continue;
    const previous = candidates.get(url);
    let title = csirtTitle(link.querySelector(headings) ?? link) || previous?.title || '';
    let publishedOn = previous?.publishedOn ?? null;
    let card = link.parentElement;
    for (let hop = 0; hop < 6 && card && !(title && publishedOn); hop++, card = card.parentElement) {
      const hasOtherArticle = [...card.querySelectorAll('a[href*="/detail"]')].some((anchor) => {
        const candidate = csirtArticleUrl(anchor, csirtListing);
        return candidate && candidate !== url;
      });
      if (hasOtherArticle) break;
      title ||= csirtTitle(card.querySelector(headings));
      publishedOn ??= csirtMachineDate(card) ?? csirtTextDate(readableText(card));
    }
    candidates.set(url, { title, publishedOn, url });
  }
  return [...candidates.values()];
}

async function fetchCsirtPage(url, request) {
  let status = null;
  try {
    const response = await fetchSource(url, async (target, options) => {
      const received = await request(target, options);
      status = received.status;
      return received;
    });
    return { status, body: await response.text() };
  } catch {
    return { status, body: '' };
  }
}

function csirtDetailItem(body, candidate, fromHome, date) {
  const document = JSDOM.fragment(body);
  const heading = document.querySelector('h1') ?? document.querySelector('h2');
  const title = csirtTitle(heading);
  if (!title) return null;
  const metadata = [...document.querySelectorAll('p, div, span, small, time')]
    .filter((element) => element.textContent.length <= 240 && !element.closest('nav, footer, aside'))
    .map(readableText)
    .filter((text) => /^Peringatan Ancaman(?:\s*[•·|]|\s+Pengarang\b)/i.test(text));
  const section = document.querySelector('meta[property="article:section"]')?.content;
  if (fromHome && !metadata.length && section?.trim().toLowerCase() !== 'peringatan ancaman') return null;
  const publishedOn = csirtMachineDate(document) ?? metadata.map(csirtTextDate).find(Boolean) ?? candidate.publishedOn;
  return csirtItem(title, publishedOn, candidate.url, date);
}

async function readCsirt(request, date) {
  const listing = await fetchCsirtPage(csirtListing, request);
  const candidates = csirtListingCandidates(listing.body);
  const items = candidates.map(({ title, publishedOn, url }) => csirtItem(title, publishedOn, url, date)).filter(Boolean);
  const stages = { listing: { status: listing.status, links: candidates.length, accepted: items.length } };
  const fromHome = candidates.length === 0;
  let pending = candidates.filter(({ title, publishedOn }) => !title && (!publishedOn || publishedOn <= date));
  if (fromHome) {
    const home = await fetchCsirtPage(csirtHome, request);
    const document = JSDOM.fragment(home.body);
    const links = [...new Set([...document.querySelectorAll('a[href*="/detail"]')]
      .map((link) => csirtArticleUrl(link, csirtHome)).filter(Boolean))];
    pending = links.map((url) => ({ url, publishedOn: null }));
    stages.home = { status: home.status, links: links.length, accepted: 0 };
  }

  if (pending.length) {
    const articles = await Promise.all(pending.slice(0, 8).map(async (candidate) => {
      const { status, body } = await fetchCsirtPage(candidate.url, request);
      return { status, item: csirtDetailItem(body, candidate, fromHome, date) };
    }));
    const accepted = articles.map(({ item }) => item).filter(Boolean);
    items.push(...accepted);
    stages.details = { statuses: articles.map(({ status }) => status), links: articles.length, accepted: accepted.length };
  }
  console.info('CSIRT Komdigi sync', { ...stages, accepted: items.length });
  if (!items.length) throw new Error('Advisory list unavailable');
  return { items };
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

const sources = {
  komdigi: { name: 'CSIRT Komdigi', type: 'news', read: readCsirt },
  jdih: { name: 'JDIH Komdigi', type: 'news', read: readJdih },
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

