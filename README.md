# Stack Bulletin

Stack Bulletin tracks stable software releases, cybersecurity advisories and policy, and upcoming events. The website is in English. Telegram sends release notices in Indonesian.

## Run locally

Use Node.js 24.

```sh
npm install
npm test
npm run dev
```

Open `http://localhost:3000`. The release catalog is available immediately, and the other data appears after a sync. To inspect stored results locally, use the pooled Neon connection string of a separate development branch as `DATABASE_URL` in `.env.local`. The scheduled endpoints write only when `VERCEL_ENV` is `production`.

The local test suite uses fixtures. For the PostgreSQL integration test, set `TEST_DATABASE_URL` in your shell to a dedicated Neon test branch and run `npm test`. It creates a randomly named schema, runs the jobs against fixtures, checks the dashboard and removes that schema. Telegram delivery is simulated.

## Deploy on Vercel

1. Import or deploy this directory as a Next.js project using Node.js 24.
2. Create a **Neon Postgres Free** database using the [Vercel integration](https://neon.com/docs/guides/vercel-managed-integration). Connect it to this project and verify that Production has a password-based pooled `DATABASE_URL`. You can also copy the pooled connection string from Neon into that server-only variable. Use a separate branch for development and previews.
3. Create a Telegram bot with [BotFather](https://core.telegram.org/bots/features#botfather). Start its private chat, or add it to the target group or channel and give it permission to post. Obtain the numeric chat ID from the bot's [getUpdates](https://core.telegram.org/bots/api#getupdates) response after sending a message. For a public channel, its `@channelusername` can serve as the chat ID.
4. Set the Production variables in [.env.example](.env.example). Generate a random value for `CRON_SECRET`, for example with `openssl rand -hex 32`. Keep the secret and bot token on the server. Redeploy after setting them.
5. Under **Schedules** in Vercel, run `check-releases`, `sync-content`, and `sync-security-alerts` once. The first release run records baseline versions. Check the run history and verify **Releases**, **Security Alerts**, **News**, and **Events**. Check the response body for `failed`, `deferred`, `sent` and `pending` where applicable. A partial sync can return HTTP 200.

Release and security announcement checks are hourly. Security alerts run at minute 30, subject to the scheduling window. News and events sync daily at 07.00 Asia/Jakarta time. Vercel Schedules is in beta and the Hobby plan uses a 15-minute scheduling window. [Vercel Schedules](https://vercel.com/docs/schedules/limits)

## Switching from Blob

Keep the old Blob store as an archive. This deployment never reads, writes or deletes Blob objects. It needs no Blob token. No old history or pending deliveries are imported. Keep the existing schedule names, cron secret and Telegram settings.

The first authorized production sync creates the `bulletin` schema, tables, indexes and revision function in one transaction. Use a database owner with permission to create these objects. The dashboard only reads data. Each channel and security source establishes its own baseline from upstream, including sources that fail or are deferred on the first run. The initial import is silent. Only subsequent changes are queued for Telegram.

Check the following in the Neon SQL Editor after the three schedules run. Each job should have a non-null `checked_at`. Check the dashboard for individual source failures.

```sql
SELECT job, checked_at, revision FROM bulletin.sync_status ORDER BY job;
SELECT job, count(*) AS pending FROM bulletin.telegram_outbox GROUP BY job;
```

Release history starts with the first observed version of each channel. Security Alerts, News and Events load 20 results per page. Search and filters are stored in the URL. Release sorting stays local and CVE records load when a release is opened. Monitor storage, data transfer and compute usage in Neon, especially if dashboard traffic increases.

## Sources and delivery

Edit [lib/catalog.js](lib/catalog.js) to add an npm, Packagist, or PyPI package. Use a unique stable `id` and the package's registry name. Register the project publisher or official repository in [lib/security-alert-sources.js](lib/security-alert-sources.js) when adding a program to Security Alerts. Deploy the change to pick up the new baseline on the next check. The tracker reports the newest stable version observed on each configured channel. Several releases published between checks can therefore appear as one version change.

Open **Details** on a release to see its publisher notes and security advisories tied to that version. The hourly release check also refreshes these details using [OSV](https://osv.dev/) and supported vendor sources. It prioritizes new releases and retries unavailable sources. The first check after deployment fills in details without sending an alert for an existing baseline. Each CVE shows a summary and expandable details as available from the [official CVE List](https://github.com/CVEProject/cvelistV5). The hourly check fills in missing CVE records gradually and stores them in PostgreSQL. Telegram links to the release details and includes confirmed CVE counts when available.

News and events pull public metadata from [JDIH Komdigi](https://jdih.komdigi.go.id/), [CISA News](https://www.cisa.gov/news-events/news), [NIST](https://csrc.nist.gov/publications), [CISO Indonesia](https://ciso.or.id/), and [FIRST](https://www.first.org/events/). Entries link back to their publishers. When a source errors, the dashboard retains the last successful result and reports the delay.

The Security Alerts page shows public announcements from project and vendor sources, including advance security release notices and published advisories. The security sync uses a 90-second Vercel function. Enable Fluid Compute for this duration on Hobby. Collection runs for up to 55 seconds, or 35 seconds when Telegram messages are pending. GitHub and vendor requests share ten slots. Deferred sources have priority on the next run. Logs include durationMs, failure diagnostics, and separate deferredByReason counts for timeBudget and githubRateLimit. The first successful check establishes the announcement history, and later announcements or confirmed schedule changes are queued for Telegram. Alerts use the existing bot and a separate outbox in PostgreSQL. Recent announcements are kept for 90 days.

The release and security alert outboxes are saved before the bot sends. A failed delivery is retried on the next run. If Telegram accepts a message but its acknowledgement or the database update fails, the same message can be delivered again.
