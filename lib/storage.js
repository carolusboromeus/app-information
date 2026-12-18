export const releaseFile = 'technology-watch/releases.json';
export const contentFile = 'technology-watch/content.json';
export const securityAlertFile = 'technology-watch/security-alerts.json';

export class SnapshotConflict extends Error {}

function credentials() {
  const token = process.env.BLOB_READ_WRITE_TOKEN;
  if (token) return { token };
  if (process.env.BLOB_STORE_ID && process.env.VERCEL_OIDC_TOKEN) return { storeId: process.env.BLOB_STORE_ID };
  return null;
}

export const blobStore = {
  async read(path, initial) {
    const options = credentials();
    if (!options) throw new Error('Snapshot store is not configured');
    const { get } = await import('@vercel/blob');
    const result = await get(path, {
      ...options,
      access: 'private',
      useCache: false,
      abortSignal: AbortSignal.timeout(8000),
    });
    if (!result) return { value: initial, etag: null };
    if (!result.stream || !result.blob.etag) throw new Error('Unable to read snapshot');
    return { value: await new Response(result.stream).json(), etag: result.blob.etag };
  },

  async write(path, value, etag) {
    const options = credentials();
    if (!options) throw new Error('Snapshot store is not configured');
    const { put, BlobPreconditionFailedError } = await import('@vercel/blob');
    try {
      const result = await put(path, JSON.stringify(value), {
        ...options,
        access: 'private',
        contentType: 'application/json',
        cacheControlMaxAge: 60,
        addRandomSuffix: false,
        allowOverwrite: Boolean(etag),
        // Blob reads can return a weak ETag, but conditional writes require the strong form.
        ...(etag ? { ifMatch: etag.replace(/^W\//, '') } : {}),
        abortSignal: AbortSignal.timeout(8000),
      });
      return result.etag;
    } catch (error) {
      if (error instanceof BlobPreconditionFailedError || (!etag && /already exists/i.test(error.message))) {
        throw new SnapshotConflict('Snapshot changed while processing');
      }
      throw error;
    }
  },
};

export async function viewSnapshot(path, initial) {
  if (!credentials()) return { value: initial, unavailable: false };
  try {
    return { value: (await blobStore.read(path, initial)).value, unavailable: false };
  } catch {
    return { value: initial, unavailable: true };
  }
}
