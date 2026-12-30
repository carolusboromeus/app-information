// Server-only. One HTTP request per transaction, with no connection held during collection.
export async function transaction(statements, { readOnly = false, databaseUrl = process.env.DATABASE_URL } = {}) {
  if (!databaseUrl) throw new Error('DATABASE_URL is missing');
  const { neon } = await import('@neondatabase/serverless');
  const sql = neon(databaseUrl);
  return sql.transaction(statements.map(([text, params = []]) => sql.query(text, params)), {
    readOnly, isolationLevel: readOnly ? 'RepeatableRead' : 'ReadCommitted',
    fetchOptions: { cache: 'no-store', signal: AbortSignal.timeout(8_000) },
  });
}

// First scheduled check installs the schema. Serialize concurrent cold starts across functions.
const schema = [
  'SELECT pg_advisory_xact_lock(728430942)',
  'CREATE SCHEMA IF NOT EXISTS bulletin',
  `CREATE TABLE IF NOT EXISTS bulletin.sync_status (
    job text PRIMARY KEY, revision integer NOT NULL DEFAULT 0,
    lease jsonb, checked_at text, started_at text, sources jsonb NOT NULL DEFAULT '{}'
  )`,
  `INSERT INTO bulletin.sync_status(job) VALUES ('releases'), ('security-alerts'), ('content')
    ON CONFLICT DO NOTHING`,
  `CREATE TABLE IF NOT EXISTS bulletin.programs (
    id text PRIMARY KEY, name text NOT NULL, channel text NOT NULL, category text NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS bulletin.releases (
    program_id text PRIMARY KEY REFERENCES bulletin.programs, version text, payload jsonb NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS bulletin.release_history (
    program_id text REFERENCES bulletin.programs, version text, observed_at timestamptz NOT NULL,
    release_data jsonb NOT NULL, PRIMARY KEY(program_id,version)
  )`,
  `CREATE TABLE IF NOT EXISTS bulletin.cve_records (
    id text PRIMARY KEY, attempted_at text, checked_at text, record jsonb
  )`,
  `CREATE TABLE IF NOT EXISTS bulletin.release_cves (
    program_id text, version text, relation text CHECK (relation IN ('fixed','affected')),
    cve_id text REFERENCES bulletin.cve_records,
    PRIMARY KEY(program_id,version,relation,cve_id),
    FOREIGN KEY(program_id,version) REFERENCES bulletin.release_history
  )`,
  `CREATE TABLE IF NOT EXISTS bulletin.security_alerts (
    id text PRIMARY KEY, payload jsonb NOT NULL, search_text text NOT NULL,
    published_at timestamptz NOT NULL, active_until timestamptz, expires_at timestamptz NOT NULL
  )`,
  'CREATE INDEX IF NOT EXISTS alerts_date_idx ON bulletin.security_alerts(published_at DESC, id)',
  "CREATE INDEX IF NOT EXISTS alerts_program_idx ON bulletin.security_alerts USING gin ((payload->'programs'))",
  `CREATE TABLE IF NOT EXISTS bulletin.news (
    id text PRIMARY KEY, source_id text NOT NULL, payload jsonb NOT NULL,
    search_text text NOT NULL, published_on date
  )`,
  'CREATE INDEX IF NOT EXISTS news_date_idx ON bulletin.news(published_on DESC NULLS LAST, id)',
  `CREATE TABLE IF NOT EXISTS bulletin.events (
    id text PRIMARY KEY, source_id text NOT NULL, payload jsonb NOT NULL,
    search_text text NOT NULL, start_date date NOT NULL, end_date date NOT NULL
  )`,
  'CREATE INDEX IF NOT EXISTS events_date_idx ON bulletin.events(start_date, id)',
  `CREATE TABLE IF NOT EXISTS bulletin.telegram_outbox (
    job text REFERENCES bulletin.sync_status, id text, payload jsonb NOT NULL,
    queued_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(job,id)
  )`,
  // The HTTP driver batches queries. Reject a stale writer *inside* the transaction
  // so none of the subsequent data or outbox changes can commit.
  `CREATE OR REPLACE FUNCTION bulletin.advance(p_job text, expected integer, new_lease jsonb)
    RETURNS integer LANGUAGE plpgsql AS $$
    DECLARE updated integer;
    BEGIN
      UPDATE bulletin.sync_status SET revision = revision + 1, lease = new_lease
        WHERE job = p_job AND revision = expected RETURNING revision INTO updated;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Stale sync revision' USING ERRCODE = 'P4010';
      END IF;
      RETURN updated;
    END;
    $$`,
];

export async function initializeDatabase(run = transaction) {
  await run(schema.map((statement) => [statement]));
}
