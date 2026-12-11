import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sortReleases } from '../components/release-sort.js';

const releases = [
  { id: 'b', name: 'Beta', channel: 'Stable', version: '3.10', releasedAt: '2026-12-07T00:00:00Z', status: 'Update delayed', url: 'https://alpha.example/z' },
  { id: 'a', name: 'alpha', channel: 'LTS', version: '3.9', releasedAt: '2026-12-07T01:00:00+02:00', status: 'Current', url: 'https://beta.example/a' },
  { id: 'm', name: 'Missing', channel: 'Stable', status: 'Awaiting check', releasedAt: null },
  { id: 'c', name: 'Gamma', channel: 'Stable', version: '3.10', releasedAt: '2026-12-08T00:00:00Z', status: 'Current', url: 'https://alpha.example/a' },
];

test('sorts all release columns in both directions and preserves catalog order for ties', () => {
  const expected = {
    name: ['abcm', 'mcba'],
    channel: ['abmc', 'bmca'],
    version: ['abcm', 'bcam'],
    releasedAt: ['abcm', 'cbam'],
    status: ['macb', 'bacm'],
    url: ['bcam', 'abcm'],
  };

  for (const [column, [ascending, descending]] of Object.entries(expected)) {
    for (const [direction, order] of Object.entries({ ascending, descending })) {
      assert.equal(sortReleases(releases, { column, direction }).map(({ id }) => id).join(''), order,
        `${column} ${direction}`);
    }
  }

  assert.deepEqual(sortReleases(releases, { column: '', direction: 'ascending' }), releases);
  assert.equal(releases.map(({ id }) => id).join(''), 'bamc');
});
