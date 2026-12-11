const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

function releaseTime({ releasedAt }) {
  const time = Date.parse(releasedAt);
  return Number.isFinite(time) ? time : null;
}

function sourceDomain({ url }) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

export const releaseColumns = [
  { key: 'name', label: 'Technology', value: ({ name }) => name },
  { key: 'channel', label: 'Channel', value: ({ channel }) => channel },
  { key: 'version', label: 'Latest version', value: ({ version }) => version },
  { key: 'releasedAt', label: 'Released', value: releaseTime },
  { key: 'status', label: 'Status', value: ({ status }) => status },
  { key: 'url', label: 'Source', value: sourceDomain },
];

export function sortReleases(items, { column, direction }) {
  const getValue = releaseColumns.find(({ key }) => key === column)?.value;
  if (!getValue) return items;

  const factor = direction === 'descending' ? -1 : 1;
  return items.map((item) => ({ item, value: getValue(item) }))
    .sort(({ value: left }, { value: right }) => {
      const leftMissing = left == null || left === '';
      const rightMissing = right == null || right === '';
      if (leftMissing || rightMissing) return Number(leftMissing) - Number(rightMissing);

      const order = typeof left === 'number' ? left - right : collator.compare(left, right);
      return order * factor;
    })
    .map(({ item }) => item);
}
