import { collectContent } from '../../../lib/content.js';
import { runScheduled } from '../../../lib/schedule.js';
import { databaseStore } from '../../../lib/storage.js';
import { runContentSync } from '../../../lib/sync.js';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(request) {
  return runScheduled(request, () => runContentSync({ store: databaseStore, collect: collectContent }));
}
