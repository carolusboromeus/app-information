import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectContent, parseFirstDates, parseIndonesianDate } from '../lib/content.js';
import { contentItems, contentSources, today } from '../lib/content-items.js';

const now = new Date('2026-12-11T00:00:00Z');
const cisaRss = 'https://www.cisa.gov/news.xml';
const cisaNews = 'https://www.cisa.gov/news-events/news';

function cisaFeed(entries = '') {
  return `<rss version="2.0"><channel><title>CISA News</title>${entries}</channel></rss>`;
}

function cisaStory(title, link, date) {
  return `<item><title>${title}</title><link>${link}</link><pubDate>${date}</pubDate></item>`;
}

function inventory(rows) {
  return `<table><thead>
    <tr><th rowspan="2">No</th><th rowspan="2">Jenis Peraturan</th><th rowspan="2">No Peraturan</th>
      <th colspan="2">Tanggal</th><th rowspan="2">Tentang</th><th rowspan="2">Sumber</th></tr>
    <tr><th>Ditetapkan</th><th>Diundangkan</th></tr>
    </thead><tbody>${rows}</tbody></table>`;
}

function regulation(id, title, enacted, published) {
  return `<tr><td>1</td><td>Peraturan Menteri</td><td>2026</td><td>${enacted}</td><td>${published}</td>
    <td>${title}<a href="/produk_hukum/view/id/${id}">Detail Produk</a><button>Abstrak</button></td><td></td></tr>`;
}

test('reads cross-month event ranges and keeps date-only values in Jakarta', () => {
  assert.deepEqual(parseFirstDates('March 30–April 2, 2027'), {
    startDate: '2027-03-30', endDate: '2027-04-02',
  });
  assert.deepEqual(parseFirstDates('June 13–18, 2027'), {
    startDate: '2027-06-13', endDate: '2027-06-18',
  });
  assert.equal(parseFirstDates('February 31, 2027'), null);
  assert.equal(parseIndonesianDate('Selasa, 24 Nov 2026, 09:00 WIB'), '2026-11-24');
  assert.equal(today(new Date('2026-12-10T18:00:00Z')), '2026-12-11');
});

test('parses source metadata, drops old events, and distinguishes drafts from policy', async () => {
  const requestedHosts = new Set();
  const mockFetch = async (value) => {
    const url = new URL(value);
    requestedHosts.add(url.hostname);
    if (url.hostname === 'jdih.komdigi.go.id') return new Response(inventory(
      regulation(123, 'Pelindungan Data Pribadi', '20-10-2026', '21-10-2026'),
    ));
    if (url.hostname === 'csrc.nist.gov') return new Response('\ufeff' + JSON.stringify({
      entries: [{ title: 'New security standard', link: 'https://csrc.nist.gov/pubs/example', published: '2026-12-01T00:00:00' }],
    }));
    if (url.hostname === 'www.cisa.gov') {
      assert.equal(value, cisaRss);
      return new Response(cisaFeed([
        cisaStory('Security guidance &amp; resources', 'news-events/news/guidance', 'Wed, 09 Dec 2026 22:00:00 GMT'),
        cisaStory('Security guidance &amp; resources', 'https://cisa.gov/news-events/news/guidance/?utm_source=rss#top', 'Wed, 09 Dec 2026 22:00:00 GMT'),
        cisaStory('Unrelated domain', 'https://example.test/news-events/news/unrelated', 'Wed, 09 Dec 2026 22:00:00 GMT'),
        cisaStory('Technical advisory', 'https://www.cisa.gov/news-events/cybersecurity-advisories/example', 'Wed, 09 Dec 2026 22:00:00 GMT'),
        cisaStory('Invalid date', '/news-events/news/invalid-date', 'Tue, 31 Nov 2026 22:00:00 GMT'),
      ].join('')));
    }
    if (url.hostname === 'ciso.or.id') return new Response(
      '<section><h2>Our Events</h2><article><time>24 Jan 2027</time><p>Online</p><a href="/e/conference"><img></a><a href="/e/conference">Digital Security Forum</a></article></section>',
    );
    if (url.hostname === 'www.first.org') return new Response(
      '<ul><li><h3>Future Conference</h3><a href="/conference/2027/">www.first.org/conference/2027</a><p>Bangkok, TH</p><p>June 13–18, 2027</p></li><li><h3>Past Conference</h3><p>June 13, 2026</p></li></ul>',
    );
    return new Response(null, { status: 404 });
  };
  const updates = await collectContent(mockFetch, now);
  assert.deepEqual(requestedHosts, new Set(['jdih.komdigi.go.id', 'www.cisa.gov', 'csrc.nist.gov', 'ciso.or.id', 'www.first.org']));
  assert.ok(Object.values(updates).every((source) => source.items !== null));
  const news = contentItems({ sources: updates }, 'news', now);
  assert.deepEqual(news.map(({ category }) => category), ['News', 'Standard', 'Policy']);
  assert.deepEqual(news[0], { title: 'Security guidance & resources', source: 'CISA',
    publishedOn: '2026-12-09', url: `${cisaNews}/guidance`, category: 'News', region: 'International' });
  assert.equal(news[1].draft, true);
  assert.equal(news[2].publishedOn, '2026-10-21');
  assert.equal(news[2].title, 'Pelindungan Data Pribadi');
  const events = contentItems({ sources: updates }, 'events', now);
  assert.deepEqual(events.map(({ title }) => title), ['Digital Security Forum', 'Future Conference']);
  assert.equal(events[0].online, true);
  assert.equal(events[1].location, 'Bangkok, TH');
});

test('uses the CISA listing when its RSS is empty, blocked, or malformed', async () => {
  const listing = `<main>
    <article><h3><a href="/news-events/news/item-one">Agency <span>update</span></a></h3>
      <time datetime="2026-12-10T12:00:00Z">December 10, 2026</time>
      <a href="/news-events/news/item-one">Read more</a></article>
    <div class="views-row"><h3><a href="${cisaNews}/item-two/?page=1">New guidance</a></h3>
      <div>Release Date: December 8, 2026</div></div>
    <article><h3><a href="${cisaNews}/undated">Undated entry</a></h3></article>
    <aside><a href="${cisaNews}/sidebar-link">Sidebar</a><time datetime="2026-12-10">Dec 10</time></aside>
  </main>`;
  for (const response of [new Response(cisaFeed()), new Response(null, { status: 403 }), new Response('<html>Blocked</html')]) {
    const requests = [];
    const { cisa } = await collectContent(async (url) => {
      if (url === cisaRss || url === cisaNews) requests.push(url);
      if (url === cisaRss) return response;
      if (url === cisaNews) return new Response(listing);
      return new Response(null, { status: 404 });
    }, now);
    assert.deepEqual(requests, [cisaRss, cisaNews]);
    assert.deepEqual(cisa.items.map(({ title, url, publishedOn }) => ({ title, url, publishedOn })), [
      { title: 'Agency update', url: `${cisaNews}/item-one`, publishedOn: '2026-12-10' },
      { title: 'New guidance', url: `${cisaNews}/item-two`, publishedOn: '2026-12-08' },
    ]);
  }
});

test('excludes retired CSIRT news and its delay from existing snapshots', () => {
  const snapshot = { sources: {
    komdigi: { name: 'CSIRT Komdigi', type: 'news', delayed: true, items: [
      { title: 'Stored CSIRT advisory', url: 'https://csirt.komdigi.go.id/content/example/detail' },
    ] },
    jdih: { name: 'JDIH Komdigi', type: 'news', delayed: false, items: [
      { title: 'Stored policy', url: 'https://jdih.komdigi.go.id/produk_hukum/view/id/1' },
    ] },
  } };
  assert.deepEqual(contentItems(snapshot, 'news', now).map(({ title }) => title), ['Stored policy']);
  assert.equal(contentSources(snapshot, 'news').some(({ delayed }) => delayed), false);
});

test('collects relevant JDIH policy even when the preceding inventory year fails', async () => {
  const pages = new Map([
    ['/produk_hukum/inventarisasi/2026', inventory([
      regulation(1007, 'Tata Kelola Penyelenggaraan Sistem Elektronik dalam Pelindungan Anak', '06-03-2026', '06-03-2026'),
      regulation(1010, 'Layanan Jejaring dan Media Sosial', '17-03-2026', '-'),
      regulation(1011, 'Organisasi dan Tata Kerja Unit Telekomunikasi', '15-10-2026', '20-10-2026'),
      regulation(1012, 'Kebijakan Keamanan Siber', '01-12-2026', '19-12-2026'),
      regulation(1013, 'Tata Kerja Museum Penerangan', '12-01-2026', '19-01-2026'),
    ].join(''))],
  ]);
  const mockFetch = async (value) => {
    const { hostname, pathname } = new URL(value);
    const body = hostname === 'jdih.komdigi.go.id' && pages.get(pathname);
    return body ? new Response(body) : new Response(null, { status: 503 });
  };

  const { jdih } = await collectContent(mockFetch, now);
  assert.equal(jdih.partial, true);
  assert.deepEqual(jdih.items.map(({ url, publishedOn }) => [url, publishedOn]), [
    ['https://jdih.komdigi.go.id/produk_hukum/view/id/1007', '2026-03-06'],
    ['https://jdih.komdigi.go.id/produk_hukum/view/id/1010', '2026-03-17'],
  ]);
  assert.equal(jdih.items[1].title, 'Layanan Jejaring dan Media Sosial');

  pages.set('/produk_hukum/inventarisasi/2026', inventory(
    regulation(1013, 'Tata Kerja Museum Penerangan', '12-01-2026', '19-01-2026'),
  ));
  pages.set('/produk_hukum/inventarisasi/2025', inventory('<tr><td colspan="7">Tidak ada data</td></tr>'));
  const empty = (await collectContent(mockFetch, now)).jdih;
  assert.deepEqual(empty.items, []);
  assert.equal(empty.partial, undefined);

  pages.set('/produk_hukum/inventarisasi/2026', '<main>Loading...</main>');
  pages.set('/produk_hukum/inventarisasi/2025', inventory(''));
  assert.equal((await collectContent(mockFetch, now)).jdih.items, null);
});
