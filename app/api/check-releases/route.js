import { collectReleases } from '../../../lib/releases.js';
import { runScheduled } from '../../../lib/schedule.js';
import { blobStore } from '../../../lib/storage.js';
import { runReleaseSync, sendTelegram } from '../../../lib/sync.js';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(request) {
  return runScheduled(request, () => runReleaseSync({ store: blobStore, collect: collectReleases, send: sendTelegram }));
}
