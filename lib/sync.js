import { randomUUID } from 'node:crypto';
import { releases } from './catalog.js';
import { compareReleaseVersions } from './release-versions.js';
import { releaseFile, contentFile, SnapshotConflict } from './storage.js';

export const emptyReleases = { checkedAt: null, entries: {}, pending: [], lock: null };
export const emptyContent = { checkedAt: null, sources: {} };

export function updateReleases(snapshot, observations, catalog, checkedAt) {
  const entries = { ...snapshot.entries };
  const pending = [...snapshot.pending];
  for (const { id, release } of observations) {
    const previous = entries[id];
    if (!release) {
      entries[id] = { ...previous, sampledAt: checkedAt, delayed: true };
      continue;
    }
    const item = catalog.find((entry) => entry.id === id);
    const baseline = previous?.baseline ?? release.version;
    const advanced = compareReleaseVersions(release.version, baseline, item.source) > 0;
    if (advanced) {
      pending.push({
        id: `${id}:${release.version}`, name: item.name, channel: item.channel ?? 'Stable',
        previousVersion: baseline, version: release.version, url: release.url,
      });
    }
    entries[id] = {
      release, sampledAt: checkedAt, successfulAt: checkedAt, delayed: false,
      baseline: advanced ? release.version : baseline,
    };
  }
  return { ...snapshot, checkedAt, entries, pending };
}

export function telegramMessages(pending, limit = 4096) {
  const groups = new Map();
  for (const item of pending) {
    const key = JSON.stringify([item.name, item.version]);
    const group = groups.get(key) ?? [];
    group.push(item);
    groups.set(key, group);
  }
  const title = 'Pembaruan versi perangkat lunak';
  const messages = [];
  let current = { text: title, ids: [] };

  for (const group of groups.values()) {
    const { name, version, url } = group[0];
    const previous = new Set(group.map((item) => item.previousVersion));
    const channels = group.map((item) => previous.size === 1 ? item.channel : `${item.channel} dari ${item.previousVersion}`).join(', ');
    const change = previous.size === 1 ? `${group[0].previousVersion} → ${version}` : version;
    const line = `\n\n${name} (${channels}) ${change}\n${url}`;
    if (current.text.length + line.length > limit && current.ids.length) {
      messages.push(current);
      current = { text: title, ids: [] };
    }
    if (current.text.length + line.length > limit) throw new Error('Release entry exceeds Telegram message limit');
    current.text += line;
    current.ids.push(...group.map((item) => item.id));
  }
  if (current.ids.length) messages.push(current);
  return messages;
}

export async function sendTelegram(text, request = fetch) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatId = process.env.TELEGRAM_CHAT_ID;
  if (!token || !chatId) throw new Error('Telegram credentials are missing');
  const response = await request(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text, link_preview_options: { is_disabled: true } }),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok || !(await response.json()).ok) throw new Error('Telegram did not confirm delivery');
}

export async function runReleaseSync({ store, collect, send, catalog = releases, now = () => new Date() }) {
  const { value, etag: previousEtag } = await store.read(releaseFile, emptyReleases);
  const start = now();
  // Longer than the route's maximum duration, so an expired owner cannot still send.
  if (value.lock && value.lock.expiresAt > start.getTime()) return { busy: true };
  let snapshot = { ...value, lock: { id: randomUUID(), expiresAt: start.getTime() + 180_000 } };
  let etag;
  try {
    etag = await store.write(releaseFile, snapshot, previousEtag);
  } catch (error) {
    if (error instanceof SnapshotConflict) return { busy: true };
    throw error;
  }

  let sent = 0;
  let deliveryFailed = false;
  try {
    const observations = await collect();
    const next = updateReleases(snapshot, observations, catalog, now().toISOString());
    // Store the outbox before any call to Telegram.
    etag = await store.write(releaseFile, next, etag);
    snapshot = next;
    for (const message of telegramMessages(snapshot.pending)) {
      if (now().getTime() - start.getTime() >= 40_000) break;
      try {
        await send(message.text);
      } catch {
        deliveryFailed = true;
        break;
      }
      const delivered = new Set(message.ids);
      const next = { ...snapshot, pending: snapshot.pending.filter((item) => !delivered.has(item.id)) };
      etag = await store.write(releaseFile, next, etag);
      snapshot = next;
      sent++;
    }
    return {
      checked: observations.length, failed: observations.filter((item) => !item.release).length,
      sent, pending: snapshot.pending.length, deliveryFailed,
    };
  } finally {
    // Only release a lease we still own. After an ambiguous write, the lease expires.
    try {
      await store.write(releaseFile, { ...snapshot, lock: null }, etag);
    } catch (error) {
      if (!(error instanceof SnapshotConflict)) throw error;
    }
  }
}

export async function runContentSync({ store, collect, now = () => new Date() }) {
  const { value, etag } = await store.read(contentFile, emptyContent);
  const updates = await collect();
  const checkedAt = now().toISOString();
  const sources = Object.fromEntries(Object.entries(updates).map(([id, { items, partial, ...source }]) => {
    const previous = value.sources[id];
    const delayed = items === null || partial === true;
    let saved = items ?? previous?.items ?? [];
    if (partial) {
      saved = [...new Map([...(previous?.items ?? []), ...saved].map((item) => [item.url, item])).values()];
    }
    return [id, {
      ...source, items: saved, delayed, successfulAt: delayed ? previous?.successfulAt ?? null : checkedAt,
    }];
  }));
  try {
    await store.write(contentFile, { checkedAt, sources }, etag);
  } catch (error) {
    if (error instanceof SnapshotConflict) return { busy: true };
    throw error;
  }
  return { checked: Object.keys(updates).length, failed: Object.values(sources).filter((source) => source.delayed).length };
}
