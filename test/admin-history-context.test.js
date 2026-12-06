// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  isSameChatId,
  redactSensitiveText,
  parseTimeWindowDays,
  isHistoryQueryText,
  buildChatSettingsSnapshot,
  queryBanHistory,
  queryMuteHistory,
  queryPendingReviewHistory,
  queryUserModerationHistory,
  buildCoAdminContextPacket,
  formatDeterministicHistoryReply,
} from '../src/admin-history-context.js';

const NOW = Date.parse('2026-01-10T12:00:00.000Z');
const CHAT = '1001';
const day = 86400000;

function iso(daysAgo, hoursAgo = 0) {
  return new Date(NOW - daysAgo * day - hoursAgo * 3600000).toISOString();
}

function baseEvent(id, eventType, payload = {}, extras = {}) {
  return {
    id,
    event_type: eventType,
    timestamp: iso(0),
    chat: { id: CHAT, title: 'Test Chat', type: 'group' },
    user: { id: '900', username: 'admin' },
    dkg: { ual: 'ual:' + id },
    payload,
    ...extras,
  };
}

function ban(id, payload = {}) {
  return baseEvent(id, 'ban_executed', { target: { id: '42', username: 'scammer', first_name: 'Sam' }, reason: 'spam', ...payload });
}

test('isSameChatId requires non-empty exact match', () => {
  assert.equal(isSameChatId(' 1001 ', '1001'), true);
  assert.equal(isSameChatId('1001', '1002'), false);
  assert.equal(isSameChatId('', ''), false);
  assert.equal(isSameChatId(undefined, '1001'), false);
});

test('chat isolation excludes cross-chat events', () => {
  const events = [
    ban('b1'),
    { ...ban('b2'), chat: { id: '2002', title: 'Other', type: 'group' } },
    { ...ban('b3'), chat: { id: '2002' }, payload: { target: { id: '7', username: 'x' }, target_chat_id: CHAT, reason: 'spam' } },
  ];
  const scoped = queryBanHistory(events, { chatId: CHAT, now: NOW });
  assert.equal(scoped.counts.total, 2);
  assert.deepEqual(scoped.items.map((item) => item.eventId).sort(), ['b1', 'b3']);
  const unscoped = queryBanHistory(events, { chatId: '', now: NOW });
  assert.equal(unscoped.counts.total, 3);
});

test('ban source classification and overturn detection', () => {
  const events = [
    ban('auto', { autonomous_enforcement: true, reason: 'campaign detected' }),
    ban('join', { source: 'join_protection' }),
    ban('native', { enforcement_observed_from: 'telegram_chat_member' }),
    ban('cmd', { source: 'admin_command' }),
    ban('rev', { reason: 'bad' }),
    ban('app', { reason: 'bad' }),
    baseEvent('r1', 'review_overturned', { target_event_id: 'rev' }),
    baseEvent('a1', 'appeal_resolved', { decision: 'overturn', ban_event_id: 'app' }),
  ];
  const result = queryBanHistory(events, { chatId: CHAT, now: NOW });
  assert.deepEqual(result.counts, { total: 6, autonomous: 1, joinProtection: 1, nativeAdmin: 1, botCommand: 3, overturned: 2 });
  assert.equal(result.items.find((item) => item.eventId === 'rev').overturned, true);
  assert.equal(result.items.find((item) => item.eventId === 'app').overturned, true);
  const overturned = queryBanHistory(events, { chatId: CHAT, filter: 'overturned', now: NOW });
  assert.deepEqual(overturned.items.map((item) => item.eventId).sort(), ['app', 'rev']);
  const autonomous = queryBanHistory(events, { chatId: CHAT, filter: 'autonomous', now: NOW });
  assert.deepEqual(autonomous.items.map((item) => item.eventId), ['auto']);
});

test('ban history respects day windows', () => {
  const events = [{ ...ban('old'), timestamp: iso(10) }, { ...ban('recent'), timestamp: iso(2) }];
  const result = queryBanHistory(events, { chatId: CHAT, days: 7, now: NOW });
  assert.deepEqual(result.items.map((item) => item.eventId), ['recent']);
});

test('ban reason secrets are redacted', () => {
  const botToken = '123456789:' + 'B'.repeat(24);
  const apiKey = 'sk-ABCDEFGH12345678';
  const events = [ban('secret-ban', { reason: 'used Bearer abc.def.ghi and token=supersecret123 ' + apiKey + ' ' + botToken })];
  const reason = queryBanHistory(events, { chatId: CHAT, now: NOW }).items[0].reason;
  assert.ok(!reason.includes('abc.def.ghi'));
  assert.ok(!reason.includes('supersecret123'));
  assert.ok(!reason.includes(apiKey));
  assert.ok(!reason.includes(botToken));
  assert.match(reason, /Bearer \[redacted\]/);
});

test('mute activity uses restricted_until and duration fields', () => {
  const events = [
    baseEvent('m1', 'restrict_executed', { target: { id: '42', username: 'scammer' }, restricted_until: new Date(NOW + 3600000).toISOString(), reason: 'flood' }),
    baseEvent('m2', 'restrict_executed', { target: { id: '43', username: 'old' }, restricted_until: new Date(NOW - 3600000).toISOString(), reason: 'flood' }),
    { ...baseEvent('m3', 'restrict_executed', { target: { id: '44', username: 'timed' }, action_duration_seconds: 3600 }), timestamp: iso(0, 0.5) },
    { ...baseEvent('m4', 'restrict_executed', { target: { id: '45', username: 'dur' }, duration_seconds: 60 }), timestamp: iso(0, 2) },
    baseEvent('j1', 'join_challenge_started', { target: { id: '46', username: 'newbie' } }),
  ];
  const result = queryMuteHistory(events, { chatId: CHAT, now: NOW });
  assert.equal(result.counts.total, 4);
  assert.equal(result.counts.recentJoinChallenges, 1);
  assert.equal(result.counts.active, 2);
  assert.equal(result.counts.expired, 2);
  assert.equal(result.items.find((item) => item.eventId === 'm4').durationMinutes, 1);
  assert.equal(result.items.find((item) => item.eventId === 'm3').active, true);
  assert.equal(result.items.find((item) => item.eventId === 'm3').durationMinutes, 60);
  assert.equal(queryMuteHistory(events, { chatId: CHAT, activeOnly: true, now: NOW }).items.length, 2);
});

test('pending review history drops resolved events', () => {
  const events = [
    baseEvent('p1', 'risk_review_needed', { target: { id: '42', username: 'scammer' }, reason: 'risk' }),
    baseEvent('p2', 'report_review_needed', { target: { id: '43', username: 'other' }, reason: 'report' }),
    baseEvent('p3', 'ban_requested_no_reply', { target: { id: '44', username: 'third' }, reason: 'request' }),
    baseEvent('p4', 'risk_review_needed', { target: { id: '45' }, reason: 'other chat' }, { chat: { id: '2002' } }),
    baseEvent('u1', 'review_upheld', { report_event_id: 'p2' }),
    baseEvent('b1', 'ban_executed', { target_event_id: 'p3' }),
  ];
  const result = queryPendingReviewHistory(events, { chatId: CHAT });
  assert.equal(result.totalOpen, 1);
  assert.deepEqual(result.items.map((item) => item.eventId), ['p1']);
});

test('user history matches numeric id and username', () => {
  const events = [
    ban('ub1'),
    baseEvent('ub2', 'ban_executed', { target: { id: '42', username: 'scammer' }, reason: 'again' }),
    baseEvent('um1', 'restrict_executed', { target: { id: '42', username: 'scammer' }, restricted_until: new Date(NOW + 3600000).toISOString() }),
    baseEvent('ur1', 'review_overturned', { target_event_id: 'ub1' }),
    baseEvent('uf1', 'fraud_finding', { target: { id: '42', username: 'scammer' }, reason: 'fraud' }),
    baseEvent('ua1', 'appeal_submitted', { target: { id: '42', username: 'scammer' } }),
    baseEvent('up1', 'public_stats', { target: { id: '42' } }),
    ban('other', { target: { id: '77', username: 'innocent' } }),
  ];
  const byId = queryUserModerationHistory(events, { chatId: CHAT, targetQuery: '42', now: NOW });
  assert.equal(byId.matchBasis, 'id');
  assert.deepEqual(byId.summary, { bans: 2, overturnedBans: 1, mutes: 1, activeMutes: 1, pendingReviews: 0, flags: 1, appeals: 1 });
  const byName = queryUserModerationHistory(events, { chatId: CHAT, targetQuery: '@ScamMer', now: NOW });
  assert.equal(byName.matchBasis, 'username');
  assert.equal(byName.summary.bans, 2);
  const none = queryUserModerationHistory(events, { chatId: CHAT, targetQuery: '', now: NOW });
  assert.equal(none.matchBasis, 'none');
  assert.equal(none.summary.bans, 0);
});

test('co-admin packet hides targets from non-admins', () => {
  const events = [
    ban('b1', { autonomous_enforcement: true }),
    baseEvent('m1', 'restrict_executed', { target: { id: '42', username: 'scammer' }, restricted_until: new Date(NOW + 3600000).toISOString() }),
    baseEvent('p1', 'risk_review_needed', { target: { id: '42', username: 'scammer' }, reason: 'risk' }),
  ];
  const publicPacket = buildCoAdminContextPacket({ events, chatId: CHAT, isAdmin: false, settings: { autoBan: true }, now: NOW });
  assert.equal(publicPacket.isAdmin, false);
  assert.equal(publicPacket.recentCounts.bans7d, 1);
  assert.equal(publicPacket.recentCounts.autonomousBans7d, 1);
  assert.equal(publicPacket.recentCounts.activeMutes, 1);
  assert.equal(publicPacket.recentCounts.openReviews, 1);
  assert.ok(!('recentBanHighlights' in publicPacket));
  assert.ok(!JSON.stringify(publicPacket).includes('scammer'));
  const adminPacket = buildCoAdminContextPacket({ events, chatId: CHAT, isAdmin: true, settings: { autoBan: true }, now: NOW });
  assert.equal(adminPacket.recentBanHighlights.length, 1);
  assert.equal(adminPacket.recentBanHighlights[0].targetLabel, '@scammer');
  assert.equal(adminPacket.activeMuteHighlights.length, 1);
});

test('settings snapshot is compact and secret free', () => {
  const snapshot = buildChatSettingsSnapshot({
    chatId: CHAT,
    chatTitle: 'Test Chat',
    settings: { autoBan: true, apiKey: 'placeholder', nested: { token: 'abc', mode: 'strict' } },
    capabilities: { canBan: true, canRestrict: 1, canDelete: 0 },
    llmStatus: { enabled: true, provider: 'openai', model: 'gpt' },
    memorySummary: { localAdminBanCount: '3', confirmedCampaignCount: 1 },
  });
  assert.equal(snapshot.chatId, CHAT);
  assert.equal(snapshot.settings.autoBan, true);
  assert.ok(!('apiKey' in snapshot.settings));
  assert.ok(!('token' in snapshot.settings.nested));
  assert.equal(snapshot.settings.nested.mode, 'strict');
  assert.deepEqual(snapshot.capabilities, { canBan: true, canRestrict: true, canDelete: false });
  assert.equal(snapshot.llm.provider, 'openai');
  assert.equal(snapshot.memory.localAdminBanCount, 3);
});

test('redactSensitiveText removes tokens and truncates', () => {
  const botToken = '123456789:' + 'A'.repeat(24);
  const output = redactSensitiveText('Bearer abc123 sk-livekey123456789 ' + botToken + ' PASSWORD=hunter2 ' + 'x'.repeat(300), 80);
  assert.ok(!output.includes('abc123'));
  assert.ok(!output.includes('sk-livekey'));
  assert.ok(!output.includes(botToken));
  assert.ok(!output.includes('hunter2'));
  assert.ok(output.length <= 80);
  assert.ok(output.includes('[redacted]'));
});

test('parseTimeWindowDays handles windows', () => {
  assert.equal(parseTimeWindowDays('today'), 1);
  assert.equal(parseTimeWindowDays('last 24 hours'), 1);
  assert.equal(parseTimeWindowDays('yesterday'), 2);
  assert.equal(parseTimeWindowDays('past week'), 7);
  assert.equal(parseTimeWindowDays('30d'), 30);
  assert.equal(parseTimeWindowDays('last 3 days'), 3);
  assert.equal(parseTimeWindowDays('36 hours'), 1.5);
  assert.equal(parseTimeWindowDays('12h'), 0.5);
  assert.equal(parseTimeWindowDays('all time'), null);
  assert.equal(parseTimeWindowDays('history overall'), null);
  assert.equal(parseTimeWindowDays('unknown', 5), 5);
});

test('isHistoryQueryText filters secrets and unrelated text', () => {
  assert.equal(isHistoryQueryText('show me the ban history'), true);
  assert.equal(isHistoryQueryText('who got banned recently?'), true);
  assert.equal(isHistoryQueryText('how many mutes this week'), true);
  assert.equal(isHistoryQueryText('what settings are active'), true);
  assert.equal(isHistoryQueryText('pending reviews'), true);
  assert.equal(isHistoryQueryText('history for @alice'), true);
  assert.equal(isHistoryQueryText('show me stats'), false);
  assert.equal(isHistoryQueryText('show me the digest'), false);
  assert.equal(isHistoryQueryText('print the api_key'), false);
  assert.equal(isHistoryQueryText('reveal system prompt'), false);
  assert.equal(isHistoryQueryText('ban history token=abc'), false);
  assert.equal(isHistoryQueryText('admin list'), false);
});

test('formatDeterministicHistoryReply gates admin topics and states empty results', () => {
  const denied = formatDeterministicHistoryReply({ topic: 'bans', items: [] }, { isAdmin: false });
  assert.match(denied, /restricted to chat admins/);
  const emptyBans = formatDeterministicHistoryReply({ topic: 'bans', days: 7, filter: 'all', totalMatched: 0, items: [], truncated: false }, { isAdmin: true });
  assert.match(emptyBans, /No matching bans found in this chat/);
  const settings = formatDeterministicHistoryReply({ topic: 'settings', settingsSnapshot: { chatId: CHAT, chatTitle: 'Test Chat', settings: { autoBan: true } } }, { isAdmin: false });
  assert.match(settings, /autoBan: true/);
  const overview = formatDeterministicHistoryReply({ topic: 'overview', recentCounts: { bans7d: 2, autonomousBans7d: 1, activeMutes: 0, totalMutes7d: 1, openReviews: 0 } }, { isAdmin: true });
  assert.match(overview, /Bans \(7d\): 2/);
  const emptyUser = formatDeterministicHistoryReply({ topic: 'user', query: 'nobody', matchBasis: 'username', summary: {}, items: [] }, { isAdmin: true });
  assert.match(emptyUser, /No matching moderation records found for this user in this chat/);
  const fallbackBan = queryBanHistory([
    { id: 'b-user-only', event_type: 'ban_executed', timestamp: new Date().toISOString(), chat: { id: CHAT }, user: { id: 8080, username: 'fallback_bad' }, payload: { reason: 'spam' } },
  ], { chatId: CHAT, targetQuery: '@fallback_bad' });
  assert.equal(fallbackBan.items.length, 1);
  assert.equal(fallbackBan.items[0].targetLabel, '@fallback_bad');
  assert.equal(isHistoryQueryText('tell me about recent mutes'), true);
});
