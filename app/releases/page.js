import Collection from '../../components/collection.js';
import { DashboardHeader, Metrics } from '../../components/dashboard.js';
import { releases } from '../../lib/catalog.js';
import { mysqlDownloadsUrl } from '../../lib/mysql-releases.js';
import { releaseDetailsPath } from '../../lib/release-detail-links.js';
import { releaseFile, viewSnapshot } from '../../lib/storage.js';
import { emptyReleases } from '../../lib/sync.js';

export const metadata = { title: 'Releases' };
export const dynamic = 'force-dynamic';

export default async function ReleasesPage() {
  const { value, unavailable } = await viewSnapshot(releaseFile, emptyReleases);
  const items = releases.map(({ id, name, category, source, officialUrl, channel = 'Stable' }) => {
    const { release, delayed } = value.entries[id] ?? {};
    const { version, releasedAt, url } = release ?? {};
    const sourceUrl = source === 'mysql' && url ? mysqlDownloadsUrl : url;
    return {
      id, name, category, channel, version, releasedAt, officialUrl, detailsHref: releaseDetailsPath(id),
      url: URL.canParse(sourceUrl) ? new URL(sourceUrl).href : undefined,
      status: unavailable || delayed ? 'Update delayed' : release ? 'Current' : 'Awaiting check',
    };
  });
  const delayed = items.filter((item) => item.status === 'Update delayed').length;
  return (
    <>
      <DashboardHeader title="Software releases" description="Latest stable and long-term support versions from official sources."
        checkedAt={value.checkedAt} unavailable={unavailable} delayed={delayed > 0} />
      <Metrics items={[
        { label: 'Tracked channels', value: items.length, detail: 'Across runtimes, platforms, and packages' },
        { label: 'Versions confirmed', value: items.filter((item) => item.version).length, detail: 'From successful source checks' },
        { label: 'Delayed updates', value: delayed, detail: 'Sources awaiting a successful check' },
      ]} />
      <Collection title="Tracked releases" type="releases" items={items} filterLabel="Category"
        filters={[...new Set(items.map((item) => item.category))].sort()} emptyMessage="No releases are configured." />
    </>
  );
}
