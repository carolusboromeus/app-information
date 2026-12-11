const localDate = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Jakarta', year: 'numeric', month: '2-digit', day: '2-digit',
});

export function today(now = new Date()) {
  return localDate.format(now);
}

export function contentSources(state, type) {
  // Snapshots written before CSIRT Komdigi was retired can still contain its entries.
  return Object.entries(state.sources)
    .filter(([id, source]) => id !== 'komdigi' && source.type === type)
    .map(([, source]) => source);
}

export function contentItems(state, type, now = new Date()) {
  const date = today(now);
  const seen = new Set();
  const items = contentSources(state, type)
    .flatMap((source) => source.items.map((item) => ({ ...item, source: source.name })))
    .filter((item) => {
      // FIRST links back to its calendar when an announced event has no own page.
      const key = item.url === 'https://www.first.org/events/' ? `${item.url}|${item.title}|${item.startDate}` : item.url;
      if (seen.has(key) || (type === 'events' && item.endDate < date)) return false;
      seen.add(key);
      return true;
    });
  return items.sort(type === 'events'
    ? (a, b) => a.startDate.localeCompare(b.startDate) || a.title.localeCompare(b.title)
    : (a, b) => (b.publishedOn ?? '').localeCompare(a.publishedOn ?? '') || a.title.localeCompare(b.title));
}
