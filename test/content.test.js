import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectContent, parseFirstDates, parseIndonesianDate } from '../lib/content.js';
import { contentItems, today } from '../lib/content-items.js';

const now = new Date('2026-12-11T00:00:00Z');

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
  const mockFetch = async (value) => {
    const url = new URL(value);
    if (url.hostname === 'csirt.komdigi.go.id') return new Response(
      `<article><h3>Security advisory</h3>
        <div><p>RTW • 20 Nov 2026 14:18</p><a href="/content/advisory/detail">Selengkapnya</a></div>
        <a href="/content/advisory/detail?ref=list">Baca Selengkapnya</a>
      </article>`,
    );
    if (url.hostname === 'jdih.komdigi.go.id') return new Response(inventory(
      regulation(123, 'Pelindungan Data Pribadi', '20-10-2026', '21-10-2026'),
    ));
    if (url.hostname === 'csrc.nist.gov') return new Response('\ufeff' + JSON.stringify({
      entries: [{ title: 'New security standard', link: 'https://csrc.nist.gov/pubs/example', published: '2026-12-01T00:00:00' }],
    }));
    if (url.hostname === 'ciso.or.id') return new Response(
      '<section><h2>Our Events</h2><article><time>24 Jan 2027</time><p>Online</p><a href="/e/conference"><img></a><a href="/e/conference">Digital Security Forum</a></article></section>',
    );
    if (url.hostname === 'www.first.org') return new Response(
      '<ul><li><h3>Future Conference</h3><a href="/conference/2027/">www.first.org/conference/2027</a><p>Bangkok, TH</p><p>June 13–18, 2027</p></li><li><h3>Past Conference</h3><p>June 13, 2026</p></li></ul>',
    );
    return new Response(null, { status: 404 });
  };
  const updates = await collectContent(mockFetch, now);
  assert.ok(Object.values(updates).every((source) => source.items !== null));
  assert.equal(updates.komdigi.items.length, 1);
  assert.equal(updates.komdigi.items[0].title, 'Security advisory');
  const news = contentItems({ sources: updates }, 'news', now);
  assert.deepEqual(news.map(({ category }) => category), ['Standard', 'Advisory', 'Policy']);
  assert.equal(news[0].draft, true);
  assert.equal(news[1].publishedOn, '2026-11-20');
  assert.equal(news[2].title, 'Pelindungan Data Pribadi');
  const events = contentItems({ sources: updates }, 'events', now);
  assert.deepEqual(events.map(({ title }) => title), ['Digital Security Forum', 'Future Conference']);
  assert.equal(events[0].online, true);
  assert.equal(events[1].location, 'Bangkok, TH');
});

test('uses CSIRT listing titles with machine-readable, numeric, or missing dates', async () => {
  const visited = [];
  const mockFetch = async (value) => {
    const url = new URL(value);
    if (url.hostname !== 'csirt.komdigi.go.id') return new Response(null, { status: 404 });
    visited.push(url.pathname);
    return new Response(`<section>
      <article><a href="/content/dated/detail">Dated advisory</a><time datetime="2026-11-20">Friday</time></article>
      <article><a href="/content/numeric/detail">Numeric advisory</a><p>Diunggah 22/11/2026</p></article>
      <article><a href="/content/undated/detail">Undated advisory</a></article>
      <article><a href="/content/future/detail">Future advisory</a><time datetime="2026-12-20">Soon</time></article>
    </section>`);
  };
  const { komdigi } = await collectContent(mockFetch, now);
  assert.deepEqual(visited, ['/content/peringatan-ancaman']);
  assert.deepEqual(komdigi.items.map(({ title, publishedOn }) => [title, publishedOn]), [
    ['Dated advisory', '2026-11-20'],
    ['Numeric advisory', '2026-11-22'],
    ['Undated advisory', null],
  ]);
});

test('completes missing CSIRT titles with listing detail links and reports stage totals', async (t) => {
  const log = t.mock.method(console, 'info', () => {});
  const visited = [];
  const mockFetch = async (value) => {
    const { hostname, pathname } = new URL(value);
    if (hostname !== 'csirt.komdigi.go.id') return new Response(null, { status: 404 });
    visited.push(pathname);
    if (pathname === '/content/peringatan-ancaman') return new Response(`<main><h1>Peringatan Ancaman</h1>
      <div><a href="/content/recovered/detail">Baca Selengkapnya</a></div>
      <div><a href="/content/blocked/detail">Selengkapnya</a></div>
    </main>`);
    if (pathname === '/content/recovered/detail') return new Response(
      '<meta property="article:published_time" content="2026-11-24T14:18:00+07:00"><h1>Recovered advisory</h1>',
    );
    return new Response('<h1>Access Denied</h1>');
  };

  const { komdigi } = await collectContent(mockFetch, now);
  assert.deepEqual(visited, ['/content/peringatan-ancaman', '/content/recovered/detail', '/content/blocked/detail']);
  assert.deepEqual(komdigi.items.map(({ title, publishedOn }) => [title, publishedOn]), [
    ['Recovered advisory', '2026-11-24'],
  ]);
  assert.deepEqual(log.mock.calls[0].arguments, ['CSIRT Komdigi sync', {
    listing: { status: 200, links: 2, accepted: 0 },
    details: { statuses: [200, 200], links: 2, accepted: 1 },
    accepted: 1,
  }]);
});

test('recovers CSIRT advisories from official article details when the listing has no articles', async (t) => {
  const log = t.mock.method(console, 'info', () => {});
  const details = Array.from({ length: 9 }, (_, index) => `/content/item-${index}/detail`);
  const visited = [];
  const mockFetch = async (value) => {
    const { hostname, pathname } = new URL(value);
    if (hostname !== 'csirt.komdigi.go.id') return new Response(null, { status: 404 });
    if (pathname === '/content/peringatan-ancaman') return new Response('<main>Loading...</main>');
    if (pathname === '/') return new Response(
      `<a href="https://example.org/content/outside/detail">External</a>
       <a href="${details[0]}/?ref=duplicate">Image</a>
       ${details.map((path) => `<a href="${path}">Baca Selengkapnya</a>`).join('')}`,
    );
    visited.push(pathname);
    if (pathname === details[0]) return new Response(
      '<h1>Confirmed advisory</h1><div><span>Peringatan Ancaman</span> • <span>Pengarang: RTW</span> • <time>20 Nov 2026 14:18</time></div>',
    );
    if (pathname === details[1]) return new Response(
      '<h1>Unrelated article</h1><p>Berita • Pengarang: RTW • 20 Nov 2026 14:18</p>',
    );
    return new Response(null, { status: 503 });
  };

  const { komdigi } = await collectContent(mockFetch, now);
  assert.deepEqual(visited, details.slice(0, 8));
  assert.deepEqual(komdigi.items, [{
    title: 'Confirmed advisory', publishedOn: '2026-11-20',
    url: `https://csirt.komdigi.go.id${details[0]}`, category: 'Advisory', region: 'Indonesia',
  }]);
  assert.deepEqual(log.mock.calls[0].arguments, ['CSIRT Komdigi sync', {
    listing: { status: 200, links: 0, accepted: 0 },
    home: { status: 200, links: 9, accepted: 0 },
    details: { statuses: [200, 200, 503, 503, 503, 503, 503, 503], links: 8, accepted: 1 },
    accepted: 1,
  }]);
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
