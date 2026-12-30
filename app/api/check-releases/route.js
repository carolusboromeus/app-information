import { refreshCveRecords } from '../../../lib/cve-records.js';
import { collectReleases } from '../../../lib/releases.js';
import { refreshReleaseDetails } from '../../../lib/release-details.js';
import { runScheduled } from '../../../lib/schedule.js';
import { databaseStore } from '../../../lib/storage.js';
import { runReleaseSync, sendTelegram } from '../../../lib/sync.js';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(request) {
  const hostname = process.env.VERCEL_PROJECT_PRODUCTION_URL || 'app-information.vercel.app';
  return runScheduled(request, () => runReleaseSync({
    store: databaseStore, collect: collectReleases, enrich: refreshReleaseDetails, enrichCves: refreshCveRecords,
    send: sendTelegram, origin: `https://${hostname}`,
  }));
}
