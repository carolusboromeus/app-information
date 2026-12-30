import { transaction } from './database.js';
import { today } from './content-items.js';
import { securityCategories, securityPrograms } from './security-alert-sources.js';

const pageSize = 20;
const lists = {
  news: { table: 'news', filters: ['News', 'Policy', 'Standard'], order: "published_on DESC NULLS LAST, payload->>'title', id" },
  events: { table: 'events', filters: ['Indonesia', 'International', 'Online'], order: "start_date, payload->>'title', id" },
  'security-alerts': { table: 'security_alerts', filters: securityCategories,
    order: "coalesce(active_until >= now(),false) DESC, published_at DESC, payload->>'title', id" },
};

async function load(queries, run) {
  if (run === transaction && !process.env.DATABASE_URL) return { rows: [], unavailable: true };
  try {
    return { rows: await run(queries, { readOnly: true }), unavailable: false };
  } catch (error) {
    // Empty projects have no schema until the first authorized sync.
    const initializing = ['42P01', '3F000'].includes(error.code);
    if (!initializing) console.error('Dashboard database read failed', { code: error.code });
    return { rows: [], unavailable: !initializing };
  }
}

export async function releaseOverview(run = transaction) {
  const { rows: [rows = []], unavailable } = await load([[
    `SELECT s.checked_at, r.program_id, r.version, r.payload->'release'->>'url' AS url,
      r.payload->'release'->>'releasedAt' AS released_at, (s.sources->r.program_id->>'delayed')::boolean AS delayed
      FROM bulletin.sync_status s LEFT JOIN bulletin.releases r ON true WHERE s.job='releases'`,
  ]], run);
  return {
    unavailable, checkedAt: rows[0]?.checked_at,
    entries: Object.fromEntries(rows.filter((row) => row.program_id).map((row) => [row.program_id, {
      delayed: row.delayed, version: row.version, releasedAt: row.released_at, url: row.url,
    }])),
  };
}

export async function releaseDetail(id, run = transaction) {
  const { rows: [releases = [], records = []], unavailable } = await load([
    [`SELECT r.payload, s.sources->r.program_id AS status FROM bulletin.releases r
      JOIN bulletin.sync_status s ON s.job='releases' WHERE r.program_id=$1`, [id]],
    [`SELECT c.id,c.record FROM bulletin.releases r JOIN bulletin.release_cves l USING(program_id,version)
      JOIN bulletin.cve_records c ON c.id=l.cve_id WHERE r.program_id=$1 AND c.record IS NOT NULL`, [id]],
  ], run);
  return {
    unavailable, entry: { ...releases[0]?.payload, ...releases[0]?.status },
    cveRecords: Object.fromEntries(records.map(({ id, record }) => [id, { record }])),
  };
}

export function listOptions(type, params = {}) {
  const { filters } = lists[type];
  const page = Number(params.page);
  const requested = Array.isArray(params.program) ? params.program : [params.program];
  return {
    page: Number.isSafeInteger(page) && page > 0 ? Math.min(page, 1_000_000) : 1,
    query: typeof params.q === 'string' ? params.q.slice(0, 200) : '',
    filter: filters.includes(params.filter) ? params.filter : '',
    selectedPrograms: type === 'security-alerts' ? securityPrograms.filter(({ id }) => requested.includes(id)).map(({ id }) => id) : [],
  };
}

export async function dashboardList(type, params, run = transaction) {
  const { table, order, filters } = lists[type];
  const options = listOptions(type, params);
  const { query, filter, selectedPrograms, page } = options;
  const values = [query.trim(), filter];
  const conditions = ['strpos(lower(search_text), lower($1::text)) > 0'];
  if (type === 'events') {
    values.push(today());
    conditions.push('end_date >= $3::date',
      `($2='' OR CASE WHEN $2='Online' THEN (payload->>'online')::boolean ELSE payload->>'region'=$2 END)`);
  } else {
    conditions.push("($2='' OR payload->>'category'=$2)");
  }
  if (type === 'security-alerts') {
    conditions.push('(expires_at >= now() OR active_until >= now())');
    if (selectedPrograms.length) {
      values.push(JSON.stringify(selectedPrograms));
      conditions.push("(payload->'programs') ?| ARRAY(SELECT jsonb_array_elements_text($3::jsonb))");
    }
  }
  // Table and sort expressions come only from the fixed list definitions above.
  const requestedPage = '$' + (values.length + 1);
  const { rows: [status = [], results = []], unavailable } = await load([
    ['SELECT checked_at,sources FROM bulletin.sync_status WHERE job=$1', [type === 'security-alerts' ? type : 'content']],
    [`WITH filtered AS (SELECT * FROM bulletin.${table} WHERE ${conditions.join(' AND ')}),
      totals AS (SELECT count(*)::int AS total FROM filtered),
      pages AS (SELECT total, least(${requestedPage}::int, greatest(1,(total+${pageSize - 1})/${pageSize})) AS page FROM totals)
      SELECT total,page,to_jsonb(ARRAY(SELECT payload FROM filtered ORDER BY ${order}
        LIMIT ${pageSize} OFFSET (SELECT (page-1)*${pageSize} FROM pages))) AS items FROM pages`, [...values, page]],
  ], run);
  const { total: count = 0, page: current = 1, items = [] } = results[0] ?? {};
  return {
    checkedAt: status[0]?.checked_at ?? null, sources: status[0]?.sources ?? {}, unavailable,
    filters, items, count, pageSize, available: Boolean(status[0]?.checked_at), options: { ...options, page: current },
  };
}
