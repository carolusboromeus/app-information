import { timingSafeEqual } from 'node:crypto';

export async function runScheduled(request, job) {
  const secret = process.env.CRON_SECRET;
  const expected = Buffer.from(`Bearer ${secret ?? ''}`);
  const presented = Buffer.from(request.headers.get('authorization') ?? '');
  if (!secret || expected.length !== presented.length || !timingSafeEqual(expected, presented)) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (process.env.VERCEL_ENV !== 'production') {
    return Response.json({ skipped: true });
  }
  try {
    const report = await job();
    const failed = report.deliveryFailed || (report.checked > 0 && report.failed === report.checked);
    if (report.failed || report.deliveryFailed) console.warn('Scheduled update incomplete', report.failures ? JSON.stringify(report) : report);
    else if (report.deferredByReason) console.info('Security alert sync', JSON.stringify(report));
    if (report.detailsFailed) console.warn('Some release details could not be refreshed', {
      checked: report.detailsChecked, failed: report.detailsFailed,
    });
    return Response.json(report, { status: failed ? 502 : 200 });
  } catch {
    console.error('Scheduled update could not save its result');
    return Response.json({ error: 'Scheduled update failed' }, { status: 503 });
  }
}
