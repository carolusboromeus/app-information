import { createHash } from 'node:crypto';
import { releases } from './catalog.js';
import { contentItems } from './content-items.js';
import { initializeDatabase, transaction } from './database.js';
import { isCve } from './release-advisories.js';
import { alertHistoryDays, securityCategories, securityPrograms } from './security-alert-sources.js';

export const releaseJob = 'releases';
export const contentJob = 'content';
export const securityAlertJob = 'security-alerts';
export class SnapshotConflict extends Error {}

const names = new Map(securityPrograms.map(({ id, name }) => [id, name]));
const json = JSON.stringify;

function releaseChanges(value) {
  const catalog = releases.map(({ id, name, channel = 'Stable', category }) => ({ id, name, channel, category }));
  const rows = [];
  const records = new Map();
  const links = [];
  for (const { id } of catalog) {
    const entry = value.entries[id];
    if (!entry) continue;
    const { release, baseline, details } = entry;
    const version = release?.version;
    rows.push({ id, version, payload: { release, baseline, details } });
    if (!version || details?.version !== version) continue;
    for (const relation of ['fixed', 'affected']) {
      for (const item of details[relation]?.advisories ?? []) {
        if (!isCve(item.id)) continue;
        const cached = value.cveRecords?.[item.id];
        records.set(item.id, { id: item.id, attempted: cached?.attemptedAt, checked: cached?.checkedAt, record: cached?.record });
        links.push({ id, version, relation, cve: item.id });
      }
    }
  }
  const current = json(rows);
  const relations = json(links);
  return [
    [`INSERT INTO bulletin.programs AS p (id,name,channel,category)
      SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(id text,name text,channel text,category text)
      ON CONFLICT (id) DO UPDATE SET name=excluded.name, channel=excluded.channel, category=excluded.category
      WHERE (p.name,p.channel,p.category) IS DISTINCT FROM (excluded.name,excluded.channel,excluded.category)`, [json(catalog)]],
    [`INSERT INTO bulletin.releases AS r (program_id,version,payload)
      SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(id text,version text,payload jsonb)
      ON CONFLICT (program_id) DO UPDATE SET version=excluded.version,payload=excluded.payload
      WHERE r.payload IS DISTINCT FROM excluded.payload`, [current]],
    [`INSERT INTO bulletin.release_history (program_id,version,observed_at,release_data)
      SELECT id,version,$2::timestamptz,payload->'release'
      FROM jsonb_to_recordset($1::jsonb) AS x(id text,version text,payload jsonb)
      WHERE version IS NOT NULL ON CONFLICT DO NOTHING`, [current, value.checkedAt]],
    [`INSERT INTO bulletin.cve_records AS c (id,attempted_at,checked_at,record)
      SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(id text,attempted text,checked text,record jsonb)
      ON CONFLICT (id) DO UPDATE SET attempted_at=excluded.attempted_at,checked_at=excluded.checked_at,
        record=coalesce(excluded.record,c.record)
      WHERE excluded.attempted_at IS NOT NULL AND (c.attempted_at,c.checked_at) IS DISTINCT FROM
        (excluded.attempted_at,excluded.checked_at)`, [json([...records.values()])]],
    // Replace obsolete links on the current versions only. Historical associations remain intact.
    [`DELETE FROM bulletin.release_cves l USING bulletin.releases r
      WHERE (r.program_id,r.version)=(l.program_id,l.version)
      AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset($1::jsonb) AS x(id text,version text,relation text,cve text)
        WHERE (x.id,x.version,x.relation,x.cve)=(l.program_id,l.version,l.relation,l.cve_id))`, [relations]],
    [`INSERT INTO bulletin.release_cves(program_id,version,relation,cve_id)
      SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(id text,version text,relation text,cve text)
      ON CONFLICT DO NOTHING`, [relations]],
  ];
}

function searchText(item) {
  return [item.title, item.source, item.category, item.region, item.location, item.summary,
    item.programNames, item.cves?.join(' ')].filter(Boolean).join('\n');
}

function alertChanges(value) {
  const rows = Object.values(value.entries).map((entry) => {
    const end = entry.category === securityCategories[0] && (entry.scheduledEndAt ?? entry.scheduledAt);
    const active = !end ? null : end.length === 10 ? end + 'T23:59:59.999+07:00' : end;
    const programNames = entry.programs.map((id) => names.get(id) ?? id).join(', ');
    const payload = { ...entry, programNames };
    // A dated announcement expires by publication, so a repeated poll alone should not rewrite it.
    if (entry.publishedAt) delete payload.lastSeenAt;
    const expires = Date.parse(entry.publishedAt ?? entry.lastSeenAt ?? entry.firstSeenAt) + alertHistoryDays * 86_400_000;
    return { id: entry.id, payload, search: searchText(payload), active,
      published: entry.publishedAt ?? entry.firstSeenAt, expires: new Date(expires).toISOString() };
  });
  return [
    [`INSERT INTO bulletin.security_alerts AS a(id,payload,search_text,published_at,active_until,expires_at)
      SELECT * FROM jsonb_to_recordset($1::jsonb)
        AS x(id text,payload jsonb,search text,published timestamptz,active timestamptz,expires timestamptz)
      ON CONFLICT (id) DO UPDATE SET payload=excluded.payload, search_text=excluded.search_text,
        published_at=excluded.published_at, active_until=excluded.active_until, expires_at=excluded.expires_at
      WHERE a.payload IS DISTINCT FROM excluded.payload`, [json(rows)]],
    [`DELETE FROM bulletin.security_alerts WHERE expires_at < $1::timestamptz
      AND (active_until IS NULL OR active_until < $1::timestamptz)`, [value.checkedAt]],
  ];
}

function contentChanges(value) {
  const changes = [];
  for (const type of ['news', 'events']) {
    const sources = Object.fromEntries(Object.entries(value.sources).map(([id, source]) =>
      [id, { ...source, items: source.items.map((item) => ({ ...item, sourceId: id })) }]));
    const rows = contentItems({ sources }, type, new Date(value.checkedAt)).map(({ sourceId, ...item }) => {
      const key = item.url === 'https://www.first.org/events/' ? [item.url, item.title, item.startDate] : [item.url];
      return { id: createHash('sha256').update(json(key)).digest('hex'), source_id: sourceId, payload: item,
        search_text: searchText(item), published_on: item.publishedOn, start_date: item.startDate, end_date: item.endDate };
    });
    const dates = type === 'news' ? 'published_on' : 'start_date,end_date';
    const updateDates = type === 'news' ? 'published_on=excluded.published_on'
      : 'start_date=excluded.start_date,end_date=excluded.end_date';
    changes.push(
      [`INSERT INTO bulletin.${type} AS c(id,source_id,payload,search_text,${dates})
        SELECT id,source_id,payload,search_text,${dates} FROM jsonb_to_recordset($1::jsonb)
          AS x(id text,source_id text,payload jsonb,search_text text,published_on date,start_date date,end_date date)
        ON CONFLICT (id) DO UPDATE SET payload=excluded.payload,source_id=excluded.source_id,
          search_text=excluded.search_text,${updateDates}
        WHERE (c.payload,c.source_id) IS DISTINCT FROM (excluded.payload,excluded.source_id)`, [json(rows)]],
      [`DELETE FROM bulletin.${type} WHERE id NOT IN (SELECT jsonb_array_elements_text($1::jsonb))`,
        [json(rows.map(({ id }) => id))]],
    );
  }
  return changes;
}

function dataChanges(job, value) {
  let sources = value.sources;
  let changes;
  if (job === releaseJob) {
    sources = Object.fromEntries(Object.entries(value.entries).map(([id, { sampledAt, successfulAt, delayed }]) =>
      [id, { sampledAt, successfulAt, delayed }]));
    changes = releaseChanges(value);
  } else if (job === securityAlertJob) {
    changes = alertChanges(value);
  } else {
    sources = Object.fromEntries(Object.entries(value.sources).map(([id, { items, ...status }]) => [id, status]));
    changes = contentChanges(value);
  }
  return [
    [`UPDATE bulletin.sync_status SET checked_at=$2,started_at=$3,sources=$4::jsonb WHERE job=$1`,
      [job, value.checkedAt, value.startedAt ?? null, json(sources)]],
    ...changes,
  ];
}

function outboxChanges(job, pending) {
  return [
    [`INSERT INTO bulletin.telegram_outbox AS o(job,id,payload)
      SELECT $1,item->>'id',item FROM jsonb_array_elements($2::jsonb) AS items(item)
      ON CONFLICT (job,id) DO UPDATE SET payload=excluded.payload WHERE o.payload IS DISTINCT FROM excluded.payload`,
      [job, json(pending)]],
    [`DELETE FROM bulletin.telegram_outbox WHERE job=$1 AND id NOT IN (SELECT jsonb_array_elements_text($2::jsonb))`,
      [job, json(pending.map(({ id }) => id))]],
  ];
}

const jobQueries = {
  [releaseJob]: [
    ['SELECT program_id AS id,payload FROM bulletin.releases'],
    [`SELECT DISTINCT c.id,c.attempted_at,c.checked_at,c.record IS NOT NULL AS cached
      FROM bulletin.cve_records c JOIN bulletin.release_cves l ON c.id=l.cve_id
      JOIN bulletin.releases r USING(program_id,version)`],
  ],
  [securityAlertJob]: [['SELECT id,payload FROM bulletin.security_alerts']],
  [contentJob]: [[`SELECT source_id,payload FROM bulletin.news UNION ALL SELECT source_id,payload FROM bulletin.events`]],
};

export function createStore(run = transaction) {
  return {
    async read(job, initial) {
      const queries = [
        ['SELECT revision,lease,checked_at,started_at,sources FROM bulletin.sync_status WHERE job=$1', [job]],
        ['SELECT payload FROM bulletin.telegram_outbox WHERE job=$1 ORDER BY queued_at,id', [job]],
        ...jobQueries[job],
      ];
      let result;
      try {
        result = await run(queries, { readOnly: true });
      } catch (error) {
        if (!['42P01', '3F000'].includes(error.code)) throw error;
        await initializeDatabase(run);
        result = await run(queries, { readOnly: true });
      }
      const [[status], messages, rows, records] = result;
      if (!status) throw new Error('Missing sync state');
      const value = { ...initial, checkedAt: status.checked_at };
      if (job === contentJob) {
        value.sources = status.sources;
        for (const source of Object.values(value.sources)) source.items = [];
        for (const { source_id, payload } of rows) value.sources[source_id]?.items.push(payload);
      } else {
        value.pending = messages.map(({ payload }) => payload);
        value.lock = status.lease;
        value.entries = Object.fromEntries(rows.map(({ id, payload }) =>
          [id, job === releaseJob ? { ...payload, ...status.sources[id] } : payload]));
        if (job === securityAlertJob) {
          value.startedAt = status.started_at;
          value.sources = status.sources;
        } else {
          value.cveRecords = Object.fromEntries(records.map((row) => [row.id, {
            attemptedAt: row.attempted_at, checkedAt: row.checked_at, hasRecord: row.cached,
          }]));
        }
      }
      return { value, revision: status.revision };
    },

    async write(job, value, revision, operation = 'data') {
      const queries = [
        ['SELECT bulletin.advance($1,$2,$3::jsonb) AS revision', [job, revision, value.lock ? json(value.lock) : null]],
      ];
      if (operation === 'data') queries.push(...dataChanges(job, value));
      if (operation !== 'lease' && value.pending) queries.push(...outboxChanges(job, value.pending));
      try {
        const [[saved]] = await run(queries);
        return saved.revision;
      } catch (error) {
        if (error.code === 'P4010') throw new SnapshotConflict('Sync revision changed');
        throw error;
      }
    },
  };
}

export const databaseStore = createStore();
