import Collection from '../../components/collection.js';
import { DashboardHeader } from '../../components/dashboard.js';
import { dashboardList } from '../../lib/dashboard-data.js';
import { securityPrograms, securitySources } from '../../lib/security-alert-sources.js';

export const metadata = { title: 'Security Alerts' };
export const dynamic = 'force-dynamic';

export default async function SecurityAlertsPage({ searchParams }) {
  const { checkedAt, sources, unavailable, filters, items, ...pagination } = await dashboardList('security-alerts', await searchParams);
  const delayed = securitySources.filter(({ id }) => sources[id]?.delayed);
  const awaiting = securitySources.filter(({ id }) => !sources[id]?.delayed
    && (!sources[id]?.successfulAt || sources[id]?.deferred));
  return (
    <>
      <DashboardHeader title="Security Alerts" description="Security release announcements and published advisories from the software projects you track."
        checkedAt={checkedAt} unavailable={unavailable} delayed={delayed.length > 0} />
      {delayed.length > 0 && (
        <details className="inline-status">
          <summary className="cursor-pointer font-medium">{delayed.length} sources delayed</summary>
          <p className="mt-2 text-sm">Last available announcements are retained.</p>
          <ul className="mt-2 space-y-1 break-words text-sm">
            {delayed.map(({ id, name }) => (
              <li key={id}><strong>{name}</strong>{' — '}{sources[id]?.reason ?? 'Awaiting a fresh check'}</li>
            ))}
          </ul>
        </details>
      )}
      {checkedAt && awaiting.length > 0 && (
        <details className="mt-3 rounded-lg border border-[var(--line)] bg-white px-4 py-3 text-sm text-[var(--muted)]">
          <summary className="cursor-pointer font-medium">{awaiting.length} sources queued for a check</summary>
          <ul className="mt-2 space-y-1 break-words">
            {awaiting.map(({ id, name }) => (
              <li key={id}>{name}{sources[id]?.deferredReason && <> — {sources[id].deferredReason}</>}</li>
            ))}
          </ul>
        </details>
      )}
      <Collection title="Security announcements" type="security-alerts" items={items}
        filterLabel="Category" filters={filters} pagination={pagination} programs={securityPrograms}
        emptyMessage={unavailable ? 'Security alerts are temporarily unavailable.' : !checkedAt
          ? 'Security alerts will appear after the first scheduled check.' : 'No matching security announcements are available.'} />
    </>
  );
}
