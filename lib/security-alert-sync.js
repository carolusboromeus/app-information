import { randomUUID } from 'node:crypto';
import { securityAlertJob, SnapshotConflict } from './storage.js';
import { alertHistoryDays, securityPrograms } from './security-alert-sources.js';

export const emptySecurityAlerts = { checkedAt: null, startedAt: null, sources: {}, entries: {}, pending: [], lock: null };

const day = 86_400_000;
const programNames = new Map(securityPrograms.map(({ id, name }) => [id, name]));
const labels = {
  'Upcoming Security Release': 'Rilis keamanan mendatang',
  'Security Release': 'Rilis keamanan',
  'Security Advisory': 'Pengumuman keamanan',
};
const jakarta = new Intl.DateTimeFormat('id-ID', {
  timeZone: 'Asia/Jakarta', dateStyle: 'medium', timeStyle: 'short',
});
const dateOnly = new Intl.DateTimeFormat('id-ID', { timeZone: 'UTC', dateStyle: 'medium' });

function notificationTime(value) {
  if (!value) return '';
  return value.length === 10 ? dateOnly.format(new Date(value)) : jakarta.format(new Date(value)) + ' WIB';
}

export function updateSecurityAlerts(snapshot, updates, checkedAt) {
  const startedAt = snapshot.startedAt ?? (Object.values(updates).some((update) => update.items !== null) ? checkedAt : null);
  const cutoff = Date.parse(checkedAt) - alertHistoryDays * day;
  const entries = Object.fromEntries(Object.entries(snapshot.entries).filter(([, item]) =>
    Date.parse(item.publishedAt ?? item.lastSeenAt ?? item.firstSeenAt) >= cutoff));
  const sources = { ...snapshot.sources };
  const pending = [...snapshot.pending];
  const githubByUrl = new Map(Object.values(entries)
    .filter((entry) => entry.url?.startsWith('https://github.com/')).map((entry) => [entry.url, entry]));

  for (const [sourceId, update] of Object.entries(updates)) {
    const previousSource = sources[sourceId];
    const deferred = Boolean(update.deferred);
    const delayed = deferred ? Boolean(previousSource?.delayed) : update.items === null || update.partial === true;
    const baselineAt = previousSource?.baselineAt ?? previousSource?.successfulAt ?? null;
    sources[sourceId] = {
      baselineAt: baselineAt ?? (deferred || delayed ? null : checkedAt),
      name: update.name, programs: update.programs, attemptedAt: deferred ? previousSource?.attemptedAt ?? null : checkedAt,
      successfulAt: deferred || delayed ? previousSource?.successfulAt ?? null : checkedAt, delayed, deferred,
      ...(delayed && {
        reason: deferred ? previousSource?.reason ?? null : update.reason ?? 'Source response incomplete',
        endpoint: deferred ? previousSource?.endpoint ?? null : update.endpoint ?? null,
        httpStatus: deferred ? previousSource?.httpStatus ?? null : update.httpStatus ?? null,
      }),
      ...(deferred && { deferredReason: update.reason }),
    };
    for (const item of update.items ?? []) {
      // The HTML list has a GHSA URL, while the API can additionally supply a CVE-based ID.
      const githubMatch = sourceId.endsWith('-github-advisories') ? githubByUrl.get(item.url) : null;
      const matching = !entries[item.id] && sourceId === 'django-announce' && item.publishedAt
        ? Object.values(entries).find((entry) => entry.source?.startsWith('django-announce')
          && entry.publishedAt?.slice(0, 10) === item.publishedAt.slice(0, 10)
          && entry.title.replace(/^\[django-announce\]\s*/i, '').toLowerCase() === item.title.replace(/^\[django-announce\]\s*/i, '').toLowerCase())
        : null;
      const previous = entries[item.id] ?? matching ?? githubMatch;
      const id = previous?.id ?? item.id;
      if (item.publishedAt && Date.parse(item.publishedAt) < cutoff) continue;
      if (previous?.category === 'Security Release' && item.category === 'Upcoming Security Release') continue;
      const schedule = item.category === 'Upcoming Security Release' && !item.scheduledAt
        ? { scheduledAt: previous?.scheduledAt, scheduledEndAt: previous?.scheduledEndAt }
        : { scheduledAt: item.scheduledAt, scheduledEndAt: item.scheduledEndAt };
      const event = JSON.stringify([item.category, schedule.scheduledAt ?? null, schedule.scheduledEndAt ?? null]);
      const events = previous?.events ?? [];
      // Each source seeds silently, even if its first successful check was deferred.
      const publishedAfterStart = baselineAt && item.publishedAt && (item.publishedAt.length === 10
        ? item.publishedAt > baselineAt.slice(0, 10) : Date.parse(item.publishedAt) > Date.parse(baselineAt));
      const newlyObserved = previousSource?.successfulAt && (!item.publishedAt
        || item.publishedAt.length === 10 && item.publishedAt === baselineAt?.slice(0, 10));
      const eligible = Boolean(previous || publishedAfterStart || newlyObserved);
      const isFirstRun = !snapshot.startedAt || !baselineAt;
      const newEvent = !events.includes(event);
      const current = {
        ...item,
        id,
        ...schedule,
        publishedAt: item.publishedAt ?? previous?.publishedAt ?? null,
        summary: item.summary || previous?.summary || '',
        severity: item.severity ?? previous?.severity ?? null,
        ...(githubMatch && !item.cves?.length && { cves: githubMatch.cves }),
        firstSeenAt: previous?.firstSeenAt ?? checkedAt,
        lastSeenAt: checkedAt,
        events: newEvent ? [...events, event] : events,
      };

      entries[id] = current;
      if (!isFirstRun && eligible && newEvent) {
        pending.push({ ...current, id: id + ':' + randomUUID() });
      }
    }
  }

  return { ...snapshot, checkedAt, startedAt, entries, sources, pending };
}

export function securityAlertMessages(pending, origin, limit = 4096) {
  const heading = 'Pemberitahuan keamanan perangkat lunak';
  const footer = origin ? '\n\n' + origin + '/security-alerts' : '';
  const messages = [];
  let text = heading;
  let ids = [];
  for (const item of pending) {
    const program = item.programs.map((id) => programNames.get(id) ?? id).join(', ');
    const schedule = item.scheduledAt ? '\nJadwal rilis ' + notificationTime(item.scheduledAt)
      + (item.scheduledEndAt ? ' – ' + notificationTime(item.scheduledEndAt) : '') : '';
    const severity = item.severity ? '\nSeverity ' + item.severity.toUpperCase() : '';
    const identities = item.cves?.length ? '\n' + item.cves.slice(0, 3).join(', ') : '';
    const summary = item.summary ? '\n' + item.summary : '';
    const line = '\n\n' + program + ' · ' + labels[item.category] + '\n' + item.title + severity + schedule + identities + summary + '\n' + item.url;
    if (text.length + line.length + footer.length > limit && ids.length) {
      messages.push({ text: text + footer, ids });
      text = heading;
      ids = [];
    }
    if (text.length + line.length + footer.length > limit) throw new Error('Security alert exceeds Telegram message limit');
    text += line;
    ids.push(item.id);
  }
  if (ids.length) messages.push({ text: text + footer, ids });
  return messages;
}

export async function runSecurityAlertSync({ store, collect, send, origin, now = () => new Date() }) {
  const start = now();
  const { value, revision: initialRevision } = await store.read(securityAlertJob, emptySecurityAlerts);
  if (value.lock?.expiresAt > start.getTime()) return { busy: true };
  let snapshot = { ...value, lock: { id: randomUUID(), expiresAt: start.getTime() + 180_000 } };
  let revision;
  try {
    revision = await store.write(securityAlertJob, snapshot, initialRevision, 'lease');
  } catch (error) {
    if (error instanceof SnapshotConflict) return { busy: true };
    throw error;
  }

  let sent = 0;
  let deliveryFailed = false;
  let updates = {};
  try {
    // Leave eight seconds to persist the outbox before the last safe send time.
    const budget = Math.min(snapshot.pending.length ? 35_000 : 55_000, 56_000 - (now().getTime() - start.getTime()));
    updates = await collect({ previous: snapshot.sources, now: now(),
      signal: budget > 0 ? AbortSignal.timeout(budget) : AbortSignal.abort() });
    if (Object.keys(updates).length) {
      const next = updateSecurityAlerts(snapshot, updates, now().toISOString());
      // Persist both the alert history and queued messages before sending.
      revision = await store.write(securityAlertJob, next, revision);
      snapshot = next;
    }
    for (const message of securityAlertMessages(snapshot.pending, origin)) {
      // A send, its acknowledgement write and the lease release can each take eight seconds.
      if (now().getTime() - start.getTime() >= 64_000) break;
      try {
        await send(message.text);
      } catch {
        deliveryFailed = true;
        break;
      }
      const delivered = new Set(message.ids);
      const remaining = { ...snapshot, pending: snapshot.pending.filter((item) => !delivered.has(item.id)) };
      revision = await store.write(securityAlertJob, remaining, revision, 'ack');
      snapshot = remaining;
      sent++;
    }
  } finally {
    try {
      await store.write(securityAlertJob, { ...snapshot, lock: null }, revision, 'lease');
    } catch (error) {
      if (!(error instanceof SnapshotConflict)) throw error;
    }
  }
  const all = Object.entries(updates);
  const deferred = all.filter(([, update]) => update.deferred);
  const failures = all.filter(([, update]) => !update.deferred && (update.items === null || update.partial))
    .map(([id, update]) => ({ source: id, reason: update.reason, endpoint: update.endpoint, httpStatus: update.httpStatus, attempts: update.attempts }));
  const deferredByReason = { timeBudget: 0, githubRateLimit: 0 };
  for (const [, update] of deferred) deferredByReason[update.deferCause ?? 'timeBudget']++;
  return {
    checked: all.length - deferred.length, failed: failures.length, deferred: deferred.length, deferredByReason,
    durationMs: now().getTime() - start.getTime(), failures, sent, pending: snapshot.pending.length, deliveryFailed,
  };
}
