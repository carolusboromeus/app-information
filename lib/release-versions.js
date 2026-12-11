export function versionParts(version, python) {
  if (typeof version !== 'string') return null;
  const match = python
    ? version.match(/^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:\.post(\d+))?$/i)
    : version.match(/^v?(\d+(?:\.\d+)*)(?:\+[\w.-]+)?$/i);
  if (!match) return null;
  return python
    ? { epoch: BigInt(match[1] ?? 0), release: match[2].split('.').map(BigInt), post: BigInt(match[3] ?? -1) }
    : { epoch: 0n, release: match[1].split('.').map(BigInt), post: -1n };
}

export function compareVersions(a, b, python = false) {
  const left = versionParts(a, python);
  const right = versionParts(b, python);
  if (!left || !right) throw new Error('Invalid stable release version');
  if (left.epoch !== right.epoch) return left.epoch > right.epoch ? 1 : -1;
  for (let i = 0; i < Math.max(left.release.length, right.release.length); i++) {
    const x = left.release[i] ?? 0n;
    const y = right.release[i] ?? 0n;
    if (x !== y) return x > y ? 1 : -1;
  }
  return Number(left.post > right.post) - Number(left.post < right.post);
}

export function compareReleaseVersions(a, b, source) {
  const order = compareVersions(a, b, source === 'pypi');
  if (order !== 0 || source !== 'temurin') return order;
  const buildNumber = (version) => BigInt(/\+(\d+)$/.exec(version)?.[1] ?? 0);
  const left = buildNumber(a);
  const right = buildNumber(b);
  return Number(left > right) - Number(left < right);
}

export function newest(candidates, source) {
  return candidates.filter(({ version }) => versionParts(version, source === 'pypi'))
    .reduce((latest, item) => !latest || compareReleaseVersions(item.version, latest.version, source) > 0 ? item : latest, null);
}

export function isoDate(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}
