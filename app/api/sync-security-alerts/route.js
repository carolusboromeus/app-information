import { collectSecurityAlerts } from '../../../lib/security-alerts.js';
import { runSecurityAlertSync } from '../../../lib/security-alert-sync.js';
import { runScheduled } from '../../../lib/schedule.js';
import { databaseStore } from '../../../lib/storage.js';
import { sendTelegram } from '../../../lib/sync.js';

export const runtime = 'nodejs';
export const maxDuration = 90;

export async function POST(request) {
  const hostname = process.env.VERCEL_PROJECT_PRODUCTION_URL || 'app-information.vercel.app';
  return runScheduled(request, () => runSecurityAlertSync({
    store: databaseStore, collect: collectSecurityAlerts, send: sendTelegram, origin: 'https://' + hostname,
  }));
}
