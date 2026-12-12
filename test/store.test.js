import test from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { EventStore } from '../src/store.js';

test('persists events and returns seven-day stats', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-'));
  const store = new EventStore(join(dir, 'events.jsonl'));
  store.append({ timestamp: new Date().toISOString(), event_type: 'scam_detection', payload: { scam_type: 'giveaway' } });
  store.append({ timestamp: new Date().toISOString(), event_type: 'ban_executed', payload: { scam_type: 'impersonation' } });
  const stats = store.stats();
  assert.equal(stats.total, 2);
  assert.equal(stats.byType.giveaway, 1);
  assert.equal(stats.byType.impersonation, 1);
});

test('ignores malformed jsonl lines', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-'));
  const legacyPath = join(dir, 'events.jsonl');
  appendFileSync(legacyPath, `${JSON.stringify({ id: 'ok', timestamp: new Date().toISOString(), payload: {} })}\nnot-json\n`);
  assert.deepEqual(new EventStore(join(dir, 'events.sqlite'), { legacyPath }).all().map((event) => event.id), ['ok']);
});

test('requires event store path to be a file path', () => {
  assert.throws(() => new EventStore('.'), /file path/);
});

test('shares committed events between SQLite connections', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-'));
  const path = join(dir, 'events.sqlite');
  const first = new EventStore(path);
  const second = new EventStore(path);
  first.append({ id: 'first', timestamp: new Date().toISOString(), payload: {} });
  second.append({ id: 'external', timestamp: new Date().toISOString(), payload: {} });
  assert.deepEqual(first.all().map((event) => event.id), ['first', 'external']);
});

test('imports legacy JSONL exactly once and deduplicates events', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-'));
  const legacyPath = join(dir, 'events.jsonl');
  const path = join(dir, 'events.sqlite');
  appendFileSync(legacyPath, `${JSON.stringify({ id: 'legacy', timestamp: new Date().toISOString(), payload: {} })}\n`);
  const first = new EventStore(path, { legacyPath });
  const second = new EventStore(path, { legacyPath });
  first.append({ id: 'legacy', timestamp: new Date().toISOString(), payload: {} });
  assert.deepEqual(second.all().map((event) => event.id), ['legacy']);
});

test('persists polling offsets and completed update claims', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  const update = { update_id: 10, message: { text: '/start' } };
  assert.equal(store.pollingOffset('bot'), null);
  assert.equal(store.claimUpdate('bot', update), 'claimed');
  store.completeUpdate('bot', 10, 11);
  assert.equal(store.pollingOffset('bot'), 11);
  assert.equal(store.claimUpdate('bot', update), 'completed');
});

test('does not persist raw Telegram update bodies, redacts old rows, and prunes stale update state', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const store = new EventStore(path);
  const update = {
    update_id: 11,
    message: { chat: { id: 9001, type: 'private' }, from: { id: 5001 }, text: 'PRIVATE_UPDATE_MARKER' }
  };
  assert.equal(store.claimUpdate('bot', update), 'claimed');
  const row = store.db.prepare('SELECT body FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get('bot', 11);
  assert.equal(row.body, '{}');
  assert.equal(JSON.stringify(store.db.prepare('SELECT * FROM telegram_updates').all()).includes('PRIVATE_UPDATE_MARKER'), false);

  store.completeUpdate('bot', 11, 12);
  assert.equal(store.pruneTelegramUpdates({ now: Date.now() + 8 * 24 * 60 * 60 * 1000 }), 1);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM telegram_updates').get().n, 0);

  store.db.prepare("INSERT INTO telegram_updates (bot_key, update_id, status, attempts, body, updated_at) VALUES ('bot', 12, 'completed', 1, ?, ?)")
    .run(JSON.stringify(update), new Date().toISOString());
  store.db.exec('PRAGMA user_version = 2');
  store.db.close();
  const reopened = new EventStore(path);
  const redacted = reopened.db.prepare('SELECT body FROM telegram_updates WHERE bot_key = ? AND update_id = 12').get('bot');
  assert.equal(redacted.body, '{}');
  assert.equal(reopened.db.prepare('PRAGMA user_version').get().user_version, 3);
});

test('deduplicates completed operational effects', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  assert.deepEqual(store.beginEffect('ban:1', 'ban', { userId: 1 }), { completed: false, inProgress: false });
  store.completeEffect('ban:1', { ok: true });
  assert.deepEqual(store.beginEffect('ban:1', 'ban', { userId: 1 }), { completed: true, response: { ok: true } });
});

test('rejects effect key reuse with a different kind or request', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  store.beginEffect('stable-key', 'sendMessage', { chat_id: 1, text: 'first' });
  assert.throws(() => store.beginEffect('stable-key', 'deleteMessage', { chat_id: 1, text: 'first' }), /different request/);
  assert.throws(() => store.beginEffect('stable-key', 'sendMessage', { chat_id: 1, text: 'second' }), /different request/);
});

test('persists uncertain effects and refuses automatic reclaim', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const first = new EventStore(path);
  first.beginEffect('send:unknown', 'sendMessage', { text: 'maybe sent' });
  first.markEffectUncertain('send:unknown', 'response lost');
  const second = new EventStore(path);
  assert.deepEqual(second.beginEffect('send:unknown', 'sendMessage', { text: 'maybe sent' }), { completed: false, inProgress: false, uncertain: true });
});

test('turns abandoned non-replayable effects into explicit uncertainty', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  store.beginEffect('send:abandoned', 'sendMessage', { text: 'maybe sent' });
  store.db.prepare('UPDATE effects SET updated_at = ? WHERE effect_key = ?')
    .run(new Date(Date.now() - 6 * 60 * 1000).toISOString(), 'send:abandoned');
  assert.deepEqual(
    store.beginEffect('send:abandoned', 'sendMessage', { text: 'maybe sent' }, { staleAction: 'uncertain' }),
    { completed: false, inProgress: false, uncertain: true }
  );
  assert.equal(store.db.prepare('SELECT status FROM effects WHERE effect_key = ?').get('send:abandoned').status, 'uncertain');
});

test('rejects unknown stale effect actions', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  assert.throws(() => store.beginEffect('bad', 'sendMessage', {}, { staleAction: 'replay-maybe' }), /Invalid stale effect action/);
});

test('persists cooldown completion and releases definitive failures', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const first = new EventStore(path);
  assert.equal(first.claimCooldown('notice:-100', 3600000), true);
  first.completeCooldown('notice:-100');
  const second = new EventStore(path);
  assert.equal(second.claimCooldown('notice:-100', 3600000), false);
  assert.equal(second.claimCooldown('notice:-200', 3600000), true);
  second.releaseCooldown('notice:-200');
  assert.equal(first.claimCooldown('notice:-200', 3600000), true);
});

test('migrates pre-dedupe SQLite event schema', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const legacy = new DatabaseSync(path);
  legacy.exec(`CREATE TABLE events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, event_type TEXT, timestamp TEXT, body TEXT NOT NULL);`);
  legacy.close();
  const store = new EventStore(path);
  assert.equal(store.db.prepare('PRAGMA user_version').get().user_version, 3);
  assert.ok(store.db.prepare('PRAGMA table_info(events)').all().some((column) => column.name === 'dedupe_key'));
  assert.equal(store.append({ id: 'migrated', timestamp: new Date().toISOString() }, { dedupeKey: 'once' }).inserted, true);
});

test('fresh update and effect claims are exclusive across connections', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const first = new EventStore(path);
  const second = new EventStore(path);
  const update = { update_id: 12, message: { text: '/start' } };
  assert.equal(first.claimUpdate('bot', update), 'claimed');
  assert.equal(second.claimUpdate('bot', update), 'processing');
  assert.deepEqual(first.beginEffect('delete:1', 'delete', { messageId: 1 }), { completed: false, inProgress: false });
  assert.deepEqual(second.beginEffect('delete:1', 'delete', { messageId: 1 }), { completed: false, inProgress: true });
});

test('rejects invalid update transitions and preserves completed effects', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  assert.throws(() => store.completeUpdate('bot', 99, 100), /not processing/);
  const update = { update_id: 13, message: { text: '/start' } };
  store.claimUpdate('bot', update);
  store.completeUpdate('bot', 13, 14);
  store.failUpdate('bot', 13, 'late failure');
  assert.equal(store.claimUpdate('bot', update), 'completed');
  store.beginEffect('send:1', 'sendMessage', { text: 'ok' });
  store.completeEffect('send:1', { ok: true });
  store.failEffect('send:1', 'late failure');
  assert.deepEqual(store.beginEffect('send:1', 'sendMessage', { text: 'ok' }), { completed: true, response: { ok: true } });
});

test('persists known user message IDs for later moderation cleanup', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const first = new EventStore(path);
  first.rememberMessage('-100', '77', 41);
  const second = new EventStore(path);
  assert.deepEqual(second.knownMessageIds('-100', '77'), [41]);
  second.forgetMessage('-100', '77', 41);
  assert.deepEqual(first.knownMessageIds('-100', '77'), []);
});

test('bounds persisted observed messages by age and per-user count', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  store.db.prepare('INSERT INTO observed_messages (chat_id, user_id, message_id, observed_at) VALUES (?, ?, ?, ?)')
    .run('-old', '1', 1, new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString());
  for (let messageId = 1; messageId <= 101; messageId += 1) store.rememberMessage('-100', '77', messageId);
  assert.equal(store.knownMessageIds('-old', '1').length, 0);
  assert.deepEqual(store.knownMessageIds('-100', '77'), Array.from({ length: 100 }, (_, index) => index + 2));
});

test('stores bounded message text for same-user pre-ban context across chats', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const store = new EventStore(path);
  store.rememberMessage('-100', '77', 11, { text: 'first', caption: '', hasMedia: false, date: 1000 });
  store.rememberMessage('-100', '77', 12, { text: '', caption: 'photo caption', hasMedia: true, date: 1001 });
  store.rememberMessage('-100', '78', 13, { text: 'other user', date: 1001 });
  store.rememberMessage('-200', '77', 14, { text: 'other chat', date: 1001 });

  const rows = store.recentMessages('-100', '77', { before: 1001, since: 900, limit: 8 });
  assert.deepEqual(rows.map((row) => row.message_id), [12, 11]);
  assert.equal(rows[0].chat_id, '-100');
  assert.equal(rows[0].caption, 'photo caption');
  assert.equal(rows[0].has_media, true);
  assert.deepEqual(store.recentMessages('-100', '77', { before: 1000, since: 900, limit: 8 }).map((row) => row.message_id), [11]);
  assert.deepEqual(store.recentMessages('-100', '77', { before: 1001, since: 1001, limit: 8 }).map((row) => row.message_id), [12]);

  const crossChat = store.recentMessagesAcrossChats('77', { before: 1001, since: 900, limit: 8 });
  assert.deepEqual(crossChat.map((row) => row.message_id), [14, 12, 11]);
  assert.deepEqual(crossChat.map((row) => row.chat_id), ['-200', '-100', '-100']);
  assert.deepEqual(store.recentMessagesAcrossChats('77', { before: 1001, since: 900, limit: 8, excludeChatIds: ['-200'] }).map((row) => row.message_id), [12, 11]);

  const reopened = new EventStore(path);
  assert.equal(reopened.recentMessages('-100', '77', { before: 1001, since: 900, limit: 8 })[0].caption, 'photo caption');
});

test('observed-message context excludes expired rows before pruning runs', () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite'));
  store.rememberMessage('-100', '77', 21, { text: 'expired text', date: 1000 });
  store.rememberMessage('-100', '77', 22, { text: 'retained text', date: 1001 });
  store.db.prepare('UPDATE observed_messages SET observed_at = ? WHERE message_id = ?')
    .run(new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(), 21);
  assert.deepEqual(store.recentMessages('-100', '77', { before: 1002, since: 900, limit: 8 }).map((row) => row.message_id), [22]);
  assert.deepEqual(store.recentMessagesAcrossChats('77', { before: 1002, since: 900, limit: 8 }).map((row) => row.message_id), [22]);
});

test('activity cleanup expires cached text and old raw ban-context text without restart', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-')), 'events.sqlite');
  const store = new EventStore(path);
  store.append({
    id: 'old-native-ban',
    event_type: 'ban_executed',
    timestamp: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(),
    chat: { id: '-100' },
    user: { id: '77' },
    payload: {
      ban_context: {
        category: 'spam',
        confirmed_scam: false,
        messages: [{ message_id: 1, text: 'private text', caption: 'private caption' }]
      }
    }
  });
  store.db.prepare('INSERT INTO observed_messages (chat_id, user_id, message_id, observed_at, text, caption, message_date) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run('-100', '77', 2, new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(), 'expired text', 'expired caption', 100);

  store.lastContextPruneAt = 0;
  store.append({ id: 'ordinary-activity', event_type: 'risk_query', timestamp: new Date().toISOString(), chat: { id: '-100' } });

  const event = store.all().find((item) => item.id === 'old-native-ban');
  assert.equal(event.payload.ban_context.messages[0].text, '');
  assert.equal(event.payload.ban_context.messages[0].caption, '');
  assert.equal(event.payload.ban_context.messages[0].text_redacted, true);
  assert.equal(event.payload.ban_context.category, 'spam');
  assert.equal(store.db.prepare('SELECT text, caption FROM observed_messages WHERE message_id = 2').get(), undefined);
  assert.equal(store.pruneBanContextText(), 0);
});

test('deadLetterUpdate marks poison-pill update dead_letter, advances offset, and prevents replay', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-dead-letter-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const update = { update_id: 94452290, message: { text: '/ban@tracethembot' } };
    assert.equal(store.claimUpdate('bot', update), 'claimed');
    assert.equal(store.updateAttempts('bot', 94452290), 1);
    store.failUpdate('bot', 94452290, 'temporary error');
    assert.equal(store.claimUpdate('bot', update), 'claimed');
    assert.equal(store.updateAttempts('bot', 94452290), 2);
    store.deadLetterUpdate('bot', 94452290, 94452291, 'Telegram banChatMember failed: Bad Request: user is an administrator of the chat');
    assert.equal(store.pollingOffset('bot'), 94452291);
    const row = store.db.prepare('SELECT status, attempts, error FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get('bot', 94452290);
    assert.equal(row.status, 'dead_letter');
    assert.equal(row.attempts, 2);
    assert.match(row.error, /Bad Request/);
    assert.equal(store.claimUpdate('bot', update), 'completed');
  } finally {
    store.close();
  }
});

test('stats(days) excludes events older than the cutoff from every count', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-stats-cutoff-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const days = 7;
    const dayMs = 24 * 60 * 60 * 1000;
    const now = Date.now();
    const inside = (offsetDays) => new Date(now - offsetDays * dayMs).toISOString();
    const outside = (offsetDays) => new Date(now - offsetDays * dayMs).toISOString();

    const seeded = [
      // In-window: giveaway x2 (one high confidence), impersonation x1 (high confidence),
      // ban_executed/impersonation (high confidence), and a high-confidence risk_check with no scam_type.
      { id: 'in-1', event_type: 'scam_detection', timestamp: inside(1), payload: { scam_type: 'giveaway', confidence: 95 } },
      { id: 'in-2', event_type: 'scam_detection', timestamp: inside(2), payload: { scam_type: 'giveaway', confidence: 84 } },
      { id: 'in-3', event_type: 'scam_detection', timestamp: inside(3), payload: { scam_type: 'impersonation', confidence: 90 } },
      { id: 'in-4', event_type: 'ban_executed', timestamp: inside(4), payload: { scam_type: 'impersonation', confidence: 99 } },
      { id: 'in-5', event_type: 'risk_check', timestamp: inside(5), payload: { confidence: 100 } },
      // Older than the cutoff: must not contribute to any count.
      { id: 'out-1', event_type: 'scam_detection', timestamp: outside(days + 2), payload: { scam_type: 'giveaway', confidence: 100 } },
      { id: 'out-2', event_type: 'ban_executed', timestamp: outside(days + 3), payload: { scam_type: 'impersonation', confidence: 100 } },
      { id: 'out-3', event_type: 'risk_check', timestamp: outside(days + 5), payload: { confidence: 100 } }
    ];
    for (const event of seeded) store.append(event);

    const stats = store.stats(days);
    assert.equal(stats.total, 5);
    // byType falls back to event_type when payload.scam_type is absent, so the
    // in-window risk_check event counts as risk_check, not unknown.
    assert.deepEqual(stats.byType, { giveaway: 2, impersonation: 2, risk_check: 1 });
    assert.deepEqual(stats.byEventType, { scam_detection: 3, ban_executed: 1, risk_check: 1 });
    // High confidence requires payload.confidence >= 85 (store.stats predicate).
    assert.equal(stats.highConfidence, 4);

    // A wider window admits the older events, proving the exclusions above are cutoff-bounded.
    const wider = store.stats(days + 7);
    assert.equal(wider.total, 8);
    assert.deepEqual(wider.byType, { giveaway: 3, impersonation: 3, risk_check: 2 });
    assert.deepEqual(wider.byEventType, { scam_detection: 4, ban_executed: 2, risk_check: 2 });
    assert.equal(wider.highConfidence, 7);
  } finally {
    store.close();
  }
});

test('eventsByTypes matches byTypes with order asc, filters since/limit, and dedupes repeated type names', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-events-by-types-'));
  const store = new EventStore(join(dir, 'events.sqlite'));
  try {
    const seeded = [
      { id: 'a-1', event_type: 'a', timestamp: '2026-02-01T00:00:00.000Z', payload: {} },
      { id: 'b-1', event_type: 'b', timestamp: '2026-02-02T00:00:00.000Z', payload: {} },
      { id: 'c-1', event_type: 'c', timestamp: '2026-02-03T00:00:00.000Z', payload: {} },
      { id: 'a-2', event_type: 'a', timestamp: '2026-02-04T00:00:00.000Z', payload: {} },
      { id: 'b-2', event_type: 'b', timestamp: '2026-02-05T00:00:00.000Z', payload: {} }
    ];
    for (const event of seeded) store.append(event);

    const expectAsc = (...ids) => ids.map((id) => seeded.find((event) => event.id === id));

    // Parity with byTypes without options.
    assert.deepEqual(store.eventsByTypes(['a', 'b']), store.byTypes(['a', 'b'], { order: 'asc' }));
    assert.deepEqual(store.eventsByTypes(['a', 'b']).map((event) => event.id), ['a-1', 'b-1', 'a-2', 'b-2']);
    assert.deepEqual(store.eventsByTypes(['a', 'b']), expectAsc('a-1', 'b-1', 'a-2', 'b-2'));

    // Parity with options: since filter.
    const since = '2026-02-02T00:00:00.000Z';
    assert.deepEqual(
      store.eventsByTypes(['a', 'b', 'c'], { since }),
      store.byTypes(['a', 'b', 'c'], { since, order: 'asc' })
    );
    assert.deepEqual(store.eventsByTypes(['a', 'b', 'c'], { since }).map((event) => event.id), ['b-1', 'c-1', 'a-2', 'b-2']);

    // Parity with options: limit.
    assert.deepEqual(
      store.eventsByTypes(['a', 'b'], { limit: 2 }),
      store.byTypes(['a', 'b'], { limit: 2, order: 'asc' })
    );
    assert.deepEqual(store.eventsByTypes(['a', 'b'], { limit: 2 }).map((event) => event.id), ['a-1', 'b-1']);

    // Repeated type names dedupe to a single IN-clause entry; identical to the deduped call
    // and free of duplicated events.
    const repeated = store.eventsByTypes(['a', 'a', 'b']);
    const deduped = store.eventsByTypes(['a', 'b']);
    assert.deepEqual(repeated, deduped);
    assert.deepEqual(repeated.map((event) => event.id), ['a-1', 'b-1', 'a-2', 'b-2']);
    assert.equal(new Set(repeated.map((event) => event.id)).size, repeated.length);
    assert.deepEqual(
      store.eventsByTypes(['a', 'a', 'b'], { since, limit: 3 }),
      store.eventsByTypes(['a', 'b'], { since, limit: 3 })
    );
    assert.deepEqual(
      store.eventsByTypes(['a', 'a', 'b'], { since, limit: 3 }),
      store.byTypes(['a', 'b'], { since, limit: 3, order: 'asc' })
    );
  } finally {
    store.close();
  }
});
