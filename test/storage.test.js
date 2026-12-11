import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { blobStore, releaseFile, SnapshotConflict } from '../lib/storage.js';
import { runReleaseSync } from '../lib/sync.js';

const require = createRequire(import.meta.url);
// Mock the transport used by the installed Blob SDK.
const sdkRequire = createRequire(require.resolve('@vercel/blob'));
const { MockAgent, getGlobalDispatcher, setGlobalDispatcher } = sdkRequire('undici');

test('updates the same release blob after reading a weak ETag and rejects an outdated ETag', async (t) => {
  const mock = new MockAgent();
  mock.disableNetConnect();
  const originalDispatcher = getGlobalDispatcher();
  setGlobalDispatcher(mock);
  t.after(async () => {
    setGlobalDispatcher(originalDispatcher);
    await mock.close();
  });

  const apiOrigin = 'https://blob-api.example.test';
  const environment = {
    BLOB_READ_WRITE_TOKEN: 'vercel_blob_rw_fixture_test',
    VERCEL_BLOB_API_URL: apiOrigin,
    VERCEL_BLOB_RETRIES: '0',
  };
  for (const [key, value] of Object.entries(environment)) {
    const previous = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }

  let snapshot = null;
  let revision = 0;
  const currentEtag = () => `"${revision}"`;

  mock.get('https://fixture.private.blob.vercel-storage.com')
    .intercept({ path: `/${releaseFile}?cache=0` })
    .reply(() => snapshot ? {
      statusCode: 200,
      data: snapshot,
      responseOptions: { headers: { etag: `W/${currentEtag()}` } },
    } : { statusCode: 404 }).persist();

  const api = mock.get(apiOrigin);
  const upload = { path: '/', query: { pathname: releaseFile }, method: 'PUT' };
  function save({ body }) {
    snapshot = JSON.parse(body);
    revision++;
    return { statusCode: 200, data: { etag: currentEtag() } };
  }
  api.intercept({ ...upload, headers: { 'x-allow-overwrite': '0' } }).reply(save);
  api.intercept({ ...upload, headers: { 'x-if-match': (value) => value === currentEtag() } }).reply(save).persist();
  api.intercept(upload).reply(412, { error: { code: 'precondition_failed' } });

  const run = (checkedAt) => runReleaseSync({
    store: blobStore,
    catalog: [{ id: 'php', name: 'PHP', source: 'php' }],
    collect: async () => [{ id: 'php', release: { version: '8.5.1', url: 'https://www.php.net/releases/' } }],
    send: async () => assert.fail('The version did not advance'),
    now: () => new Date(checkedAt),
  });

  const firstCheck = '2026-12-11T00:00:00.000Z';
  assert.equal((await run(firstCheck)).checked, 1);
  const previous = await blobStore.read(releaseFile);
  assert.equal(previous.value.checkedAt, firstCheck);
  assert.match(previous.etag, /^W\//);

  const secondCheck = '2026-12-11T01:00:00.000Z';
  assert.equal((await run(secondCheck)).checked, 1);
  await assert.rejects(blobStore.write(releaseFile, previous.value, previous.etag), SnapshotConflict);
  assert.equal((await blobStore.read(releaseFile)).value.checkedAt, secondCheck);
});
