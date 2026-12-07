import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventStore } from '../src/store.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const PRUNE_NOW = Date.now();

function withStore(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-'));
  let store = null;
  try {
    store = new EventStore(join(dir, 'events.sqlite'));
    return fn(store);
  } finally {
    try {
      store?.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

function at(offsetMs) {
  return new Date(PRUNE_NOW + offsetMs).toISOString();
}

function toCountMap(value) {
  if (value instanceof Map) {
    return Object.fromEntries([...value.entries()].map(([key, count]) => [String(key), Number(count)]));
  }
  if (Array.isArray(value)) {
    return Object.fromEntries(value.map((row) => [
      String(row.event_type ?? row.type ?? row.name ?? ''),
      Number(row.count ?? row.n ?? row.value ?? 0)
    ]));
  }
  const entries = value && typeof value === 'object' ? Object.entries(value) : [];
  return Object.fromEntries(entries.map(([key, count]) => [String(key), Number(count)]));
}

describe('store diet helpers', () => {
  test('eventsByTypes returns requested types in sequence order and honors since and limit', () => {
    withStore((store) => {
      const ban1Timestamp = '2026-01-10T00:00:00.000Z';
      const normal1Timestamp = '2026-01-11T00:00:00.000Z';
      const ban2Timestamp = '2026-01-03T00:00:00.000Z';
      const cutoff = new Date(Date.parse(ban2Timestamp) + 1).toISOString();
      const seeded = [
        { id: 'risk-old', event_type: 'risk_check', timestamp: '2026-01-05T00:00:00.000Z', payload: { confidence: 0 } },
        // ban-1 is written before ban-2, but its timestamp is after the cutoff
        // so the since filter is the only reason ban-2 can be excluded.
        { id: 'ban-1', event_type: 'ban_executed', timestamp: ban1Timestamp, payload: {} },
        { id: 'normal-1', event_type: 'scam_detection', timestamp: normal1Timestamp, payload: {} },
        { id: 'artifact', event_type: 'conversation_artifact', timestamp: '2026-01-02T00:00:00.000Z', payload: {} },
        { id: 'ban-2', event_type: 'ban_executed', timestamp: ban2Timestamp, payload: {} },
        { id: 'risk-new', event_type: 'risk_check', timestamp: '2026-01-04T00:00:00.000Z', payload: { confidence: 0 } }
      ];
      for (const event of seeded) store.append(event);

      assert.deepEqual(
        store.eventsByTypes(['risk_check', 'ban_executed']).map((event) => event.id),
        ['risk-old', 'ban-1', 'ban-2', 'risk-new']
      );

      assert.deepEqual(
        store.eventsByTypes(['risk_check', 'ban_executed'], { since: ban2Timestamp }).map((event) => event.id),
        ['risk-old', 'ban-1', 'ban-2', 'risk-new']
      );

      const sinceIds = store.eventsByTypes(['ban_executed', 'scam_detection'], { since: cutoff }).map((event) => event.id);
      assert.deepEqual(sinceIds, ['ban-1', 'normal-1']);
      assert.ok(!sinceIds.includes('ban-2'));
      assert.ok(!sinceIds.includes('risk-old'));
      assert.ok(!sinceIds.includes('risk-new'));
      assert.ok(!sinceIds.includes('artifact'));

      assert.deepEqual(
        store.eventsByTypes(['risk_check', 'ban_executed'], { limit: 2 }).map((event) => event.id),
        ['risk-old', 'ban-1']
      );

      assert.deepEqual(
        store.eventsByTypes(['conversation_artifact']).map((event) => event.id),
        ['artifact']
      );
    });
  });

  test('pruneRiskChecks removes only stale low-confidence risk checks and preserves other event types', () => {
    withStore((store) => {
      const seeded = [
        { id: 'fresh-zero', event_type: 'risk_check', timestamp: at(-1 * HOUR_MS), payload: { confidence: 0 } },
        { id: 'stale-zero', event_type: 'risk_check', timestamp: at(-25 * HOUR_MS), payload: { confidence: 0 } },
        { id: 'stale-mid', event_type: 'risk_check', timestamp: at(-8 * DAY_MS), payload: { confidence: 45 } },
        { id: 'ban-keep', event_type: 'ban_executed', timestamp: at(-30 * DAY_MS), payload: {} },
        { id: 'review-keep', event_type: 'review_upheld', timestamp: at(-30 * DAY_MS), payload: {} },
        { id: 'risk-review-keep', event_type: 'risk_review_needed', timestamp: at(-30 * DAY_MS), payload: {} }
      ];
      for (const event of seeded) store.append(event);

      assert.equal(store.all().length, seeded.length);
      const removed = store.pruneRiskChecks({ now: PRUNE_NOW });

      const remainingIds = store.all().map((event) => event.id);
      assert.ok(remainingIds.includes('fresh-zero'));
      assert.ok(!remainingIds.includes('stale-zero'));
      assert.ok(!remainingIds.includes('stale-mid'));
      assert.ok(remainingIds.includes('ban-keep'));
      assert.ok(remainingIds.includes('review-keep'));
      assert.ok(remainingIds.includes('risk-review-keep'));
      assert.equal(remainingIds.length, 4);

      assert.equal(Number(store.metrics().risk_checks_pruned), 2);
      if (typeof removed === 'number') assert.equal(removed, 2);
    });
  });

  test('pruneRiskChecks enforces maxKeep on the oldest risk checks and invalidates the all() cache', () => {
    withStore((store) => {
      for (let index = 0; index < 6; index += 1) {
        store.append({
          id: `fresh-${index}`,
          event_type: 'risk_check',
          timestamp: at(-(index + 1) * 60 * 1000),
          payload: { confidence: 50 }
        });
      }

      assert.equal(store.all().length, 6);
      store.pruneRiskChecks({ now: PRUNE_NOW, maxKeep: 2 });

      const remaining = store.all()
        .filter((event) => event.event_type === 'risk_check')
        .map((event) => event.id);
      assert.deepEqual(remaining, ['fresh-4', 'fresh-5']);
      assert.equal(Number(store.metrics().risk_checks_pruned), 4);
    });
  });

  test('countByType and storageStats agree on event, observed message, and outbox counts', () => {
    withStore((store) => {
      const timestamp = '2026-01-15T00:00:00.000Z';
      const seeded = [
        ['risk-1', 'risk_check'],
        ['risk-2', 'risk_check'],
        ['ban-1', 'ban_executed'],
        ['ban-2', 'ban_executed'],
        ['ban-3', 'ban_executed'],
        ['artifact-1', 'conversation_artifact'],
        ['detect-1', 'scam_detection']
      ];
      for (const [id, event_type] of seeded) store.append({ id, event_type, timestamp, payload: {} });

      store.rememberMessage('-100', '77', 1, { text: 'first', date: 1000 });
      store.rememberMessage('-100', '77', 2, { text: 'second', date: 1001 });
      store.enqueueCommunityEvidence({
        outboxId: 'outbox-1',
        record: { claim_id: 'claim-1', revision: 1, state: 'active' }
      });

      const counts = toCountMap(store.countByType());
      assert.equal(counts.risk_check, 2);
      assert.equal(counts.ban_executed, 3);
      assert.equal(counts.conversation_artifact, 1);
      assert.equal(counts.scam_detection, 1);

      const stats = store.storageStats();
      const summed = Object.values(counts).reduce((total, count) => total + count, 0);
      assert.equal(Number(stats.totalEvents), summed);
      assert.equal(Number(stats.totalEvents), seeded.length);
      assert.ok(Number(stats.dbBytes) > 0);
      assert.deepEqual(toCountMap(stats.countsByType), counts);
      assert.equal(Number(stats.observedMessages), 2);
      assert.equal(typeof stats.outboxByStatus, 'object');
      assert.ok(stats.outboxByStatus !== null && !Array.isArray(stats.outboxByStatus));
      assert.equal(Number(stats.outboxByStatus.pending), 1);
    });
  });
});
