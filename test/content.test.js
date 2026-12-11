import assert from 'node:assert/strict';
import { test } from 'node:test';
import { collectContent, parseFirstDates, parseIndonesianDate } from '../lib/content.js';
import { contentItems, today } from '../lib/content-items.js';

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
      '<article><p>RTW • 20 Nov 2026 14:18</p><a href="/content/advisory/detail">Security advisory</a><a href="/content/advisory/detail">Selengkapnya</a></article>',
    );
    if (url.hostname === 'jdih.komdigi.go.id') return new Response(
      '<table><tr><td>1</td><td>Regulation</td><td>14/2026</td><td>20-10-2026</td><td>21-10-2026</td><td>Pelindungan Data Pribadi<a href="/produk_hukum/view/id/123">Detail Produk</a></td><td></td></tr></table>',
    );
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
  const now = new Date('2026-12-11T00:00:00Z');
  const updates = await collectContent(mockFetch, now);
  assert.ok(Object.values(updates).every((source) => source.items !== null));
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
