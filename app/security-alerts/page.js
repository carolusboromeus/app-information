import Collection from '../../components/collection.js';
import { DashboardHeader } from '../../components/dashboard.js';
import { today } from '../../lib/content-items.js';
import { alertHistoryDays, securityPrograms, securityCategories, securitySources } from '../../lib/security-alert-sources.js';
import { emptySecurityAlerts } from '../../lib/security-alert-sync.js';
import { securityAlertFile, viewSnapshot } from '../../lib/storage.js';

export const metadata = { title: 'Security Alerts' };
export const dynamic = 'force-dynamic';

export default async function SecurityAlertsPage() {
  const { value, unavailable } = await viewSnapshot(securityAlertFile, emptySecurityAlerts);
  const names = new Map(securityPrograms.map(({ id, name }) => [id, name]));
  const delayed = securitySources.filter(({ id }) => value.sources[id]?.delayed);
  const awaiting = securitySources.filter(({ id }) => !value.sources[id]?.delayed
    && (!value.sources[id]?.successfulAt || value.sources[id]?.deferred));
  const time = new Date();
  const now = time.toISOString();
  const localDate = today(time);
  const cutoff = Date.parse(now) - alertHistoryDays * 86_400_000;
  const active = (item) => item.category === securityCategories[0] && item.scheduledAt
    && (item.scheduledEndAt ?? item.scheduledAt) >= (item.scheduledAt.length === 10 ? localDate : now);
  const items = Object.values(value.entries)
    .filter((item) => active(item) || Date.parse(item.publishedAt ?? item.firstSeenAt) >= cutoff)
    .map((item) => ({ ...item, programNames: item.programs.map((id) => names.get(id) ?? id).join(', ') }))
    .sort((a, b) => Number(Boolean(active(b))) - Number(Boolean(active(a)))
      || (b.publishedAt ?? b.firstSeenAt).localeCompare(a.publishedAt ?? a.firstSeenAt)
      || a.title.localeCompare(b.title));

  return (
    <>
      <DashboardHeader title="Security Alerts" description="Security release announcements and published advisories from the software projects you track."
        checkedAt={value.checkedAt} unavailable={unavailable} delayed={delayed.length > 0} />
      {delayed.length > 0 && (
        <details className="inline-status">
          <summary className="cursor-pointer font-medium">{delayed.length} sources delayed</summary>
          <p className="mt-2 text-sm">Last available announcements are retained.</p>
          <ul className="mt-2 space-y-1 break-words text-sm">
            {delayed.map(({ id, name }) => (
              <li key={id}><strong>{name}</strong>{' — '}{value.sources[id]?.reason ?? 'Awaiting a fresh check'}</li>
            ))}
          </ul>
        </details>
      )}
      {value.checkedAt && awaiting.length > 0 && (
        <details className="mt-3 rounded-lg border border-[var(--line)] bg-white px-4 py-3 text-sm text-[var(--muted)]">
          <summary className="cursor-pointer font-medium">{awaiting.length} sources queued for a check</summary>
          <ul className="mt-2 space-y-1 break-words">
            {awaiting.map(({ id, name }) => (
              <li key={id}>{name}{value.sources[id]?.deferredReason && <> — {value.sources[id].deferredReason}</>}</li>
            ))}
          </ul>
        </details>
      )}
      <Collection title="Security announcements" type="security-alerts" items={items}
        filterLabel="Category" filters={securityCategories} programs={securityPrograms}
        emptyMessage={unavailable ? 'Security alerts are temporarily unavailable.' : !value.checkedAt
          ? 'Security alerts will appear after the first scheduled check.' : 'No matching security announcements are available.'} />
    </>
  );
}
