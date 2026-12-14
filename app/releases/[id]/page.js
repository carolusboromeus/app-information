import { notFound } from 'next/navigation';
import { DashboardHeader, formatDate } from '../../../components/dashboard.js';
import { releases } from '../../../lib/catalog.js';
import { mysqlDownloadsUrl } from '../../../lib/mysql-releases.js';
import { cveRecordUrl, isCve } from '../../../lib/release-advisories.js';
import { releaseDetailsPath, releaseNotesLink, securityIndexes } from '../../../lib/release-detail-links.js';
import { releaseFile, viewSnapshot } from '../../../lib/storage.js';
import { emptyReleases } from '../../../lib/sync.js';

export const dynamic = 'force-dynamic';

export async function generateMetadata({ params }) {
  const { id } = await params;
  const item = releases.find((item) => item.id === id);
  return { title: item ? `${item.name} ${item.channel ?? 'Stable'} release` : 'Release details' };
}

function CveDetails({ id, url, title, record }) {
  const recordUrl = cveRecordUrl(id);
  const recordLink = <a className="source-link" href={recordUrl}>View CVE record</a>;
  const published = record?.status === 'published';
  const summary = published ? record.summary || record.title || title : title;

  return (
    <>
      <p className="mt-1 break-words text-sm leading-relaxed text-[var(--muted)]">
        {record?.status === 'rejected' ? 'CVE record rejected.' : summary || 'Summary unavailable.'}
      </p>
      {published ? (
        <details className="mt-2 text-sm">
          <summary className="source-link w-fit cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#386b32]"
            aria-label={`View CVE details for ${id}`}>View CVE details</summary>
          <div className="mt-2 space-y-2 break-words rounded-lg bg-[var(--canvas)] p-3">
            {record.title && record.title !== summary && <p className="font-semibold">{record.title}</p>}
            {record.description && record.description !== summary && <p className="leading-relaxed">{record.description}</p>}
            <dl className="flex flex-wrap gap-x-5 gap-y-2">
              {record.cvss && <div><dt className="text-[var(--muted)]">CVSS {record.cvss.version}</dt><dd>{record.cvss.score.toFixed(1)} / 10</dd></div>}
              {record.weaknesses?.length > 0 && <div><dt className="text-[var(--muted)]">Weakness (CWE)</dt><dd>{record.weaknesses.join(', ')}</dd></div>}
              {record.publishedAt && <div><dt className="text-[var(--muted)]">Published</dt><dd><time dateTime={record.publishedAt}>{formatDate(record.publishedAt)}</time></dd></div>}
              {record.updatedAt && <div><dt className="text-[var(--muted)]">Updated</dt><dd><time dateTime={record.updatedAt}>{formatDate(record.updatedAt)}</time></dd></div>}
            </dl>
            {recordLink}
          </div>
        </details>
      ) : url !== recordUrl && <p className="mt-2">{recordLink}</p>}
    </>
  );
}

function AdvisoryList({ id, title, group, cveRecords }) {
  const advisories = group?.advisories ?? [];
  const status = group?.status;
  return (
    <section className="min-w-0 rounded-xl border border-[var(--line)] bg-white p-5 sm:p-6" aria-labelledby={id}>
      <h2 id={id} className="text-lg font-bold">{title}</h2>
      {status === 'unavailable' && (
        <p className="mt-2 text-sm text-[var(--muted)]">
          {group.checkedAt ? 'Advisory source temporarily unavailable. Showing the last check.' : 'Advisory source temporarily unavailable.'}
        </p>
      )}
      {status === 'unsupported' && <p className="mt-2 text-sm text-[var(--muted)]">Version-specific advisory coverage is unavailable.</p>}
      {!status && <p className="mt-2 text-sm text-[var(--muted)]">Awaiting security check.</p>}
      {status === 'checked' && !advisories.length && <p className="mt-2 text-sm text-[var(--muted)]">No matching advisories in the checked source.</p>}
      {advisories.length > 0 && (
        <ul className="mt-3 divide-y divide-[var(--line)]">
          {advisories.map(({ id, url, title, severity }) => (
            <li key={id} className="py-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <a className="source-link break-all" href={url}>{id}</a>
                {severity && <span className="pill capitalize">{/^\d/.test(severity) ? `CVSS ${severity}` : severity}</span>}
              </div>
              {isCve(id)
                ? <CveDetails id={id} url={url} title={title} record={cveRecords?.[id]?.record} />
                : title && <p className="mt-1 text-sm text-[var(--muted)]">{title}</p>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export default async function ReleaseDetailsPage({ params, searchParams }) {
  const [{ id }, query] = await Promise.all([params, searchParams]);
  const item = releases.find((item) => item.id === id);
  if (!item) notFound();
  const { value, unavailable } = await viewSnapshot(releaseFile, emptyReleases);
  const entry = value.entries[id];
  const release = entry?.release;
  const channel = item.channel ?? 'Stable';
  const superseded = typeof query?.version === 'string' && release && query.version !== release.version;
  const detail = release && entry.details?.version === release.version ? entry.details : null;
  const notes = detail?.notes ?? releaseNotesLink(item, release);
  const source = item.source === 'mysql' && release?.url ? mysqlDownloadsUrl : release?.url;
  const securityIndex = securityIndexes[item.source];

  return (
    <>
      <p className="mb-3"><a href="/releases" className="source-link">Back to releases</a></p>
      <DashboardHeader title={item.name} description={`${channel} · ${item.category}`}
        checkedAt={entry?.successfulAt} delayed={entry?.delayed} unavailable={unavailable} />
      {superseded ? (
        <div className="inline-status">
          The linked version is no longer tracked.{' '}
          <a className="source-link" href={releaseDetailsPath(id)}>View the latest {channel} release ({release.version})</a>.
        </div>
      ) : (
        <>
          <section className="mt-4 rounded-xl border border-[var(--line)] bg-white p-5 sm:p-6" aria-labelledby="release-information">
            <h2 id="release-information" className="text-lg font-bold">Release information</h2>
            {entry?.delayed && <p className="mt-2 text-sm text-[var(--muted)]">The release source is delayed.</p>}
            {release ? (
              <>
                <dl className="release-card-details flex flex-wrap gap-5 my-3">
                  <div><dt className="text-sm text-[var(--muted)]">Version</dt><dd className="version">{release.version}</dd></div>
                  <div><dt className="text-sm text-[var(--muted)]">Released</dt><dd>{release.releasedAt
                    ? <time dateTime={release.releasedAt}>{formatDate(release.releasedAt)}</time> : 'Date unavailable'}</dd></div>
                </dl>
                {!!notes?.highlights?.length && <ul className="my-3 list-disc space-y-1 pl-5 text-sm">{notes.highlights.map((highlight) => <li key={highlight}>{highlight}</li>)}</ul>}
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {notes?.url && <a className="source-link" href={notes.url}>{notes.label}</a>}
                  {source && notes?.url !== source && <a className="source-link" href={source}>Source</a>}
                  {securityIndex && <a className="source-link" href={securityIndex}>{item.source === 'ubuntu' ? 'Ubuntu Security Notices' : 'Security advisories'}</a>}
                </div>
              </>
            ) : <p className="mt-2 text-sm text-[var(--muted)]">{unavailable ? 'Release data is temporarily unavailable.' : 'Awaiting a confirmed release.'}</p>}
          </section>
          {release && (
            <>
              {item.source === 'ubuntu' && <p className="mt-4 text-sm text-[var(--muted)]">Ubuntu publishes security updates for individual packages. Check the notices for the packages and versions installed.</p>}
              {detail?.attemptedAt && <p className="mt-4 text-sm text-[var(--muted)]">Security check attempted <time dateTime={detail.attemptedAt}>{formatDate(detail.attemptedAt)}</time>.</p>}
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <AdvisoryList id="fixed" title="Fixed in this release" group={detail?.fixed} cveRecords={value.cveRecords} />
                <AdvisoryList id="affected" title="Affects this version" group={detail?.affected} cveRecords={value.cveRecords} />
              </div>
            </>
          )}
        </>
      )}
    </>
  );
}
