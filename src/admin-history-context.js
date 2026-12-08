// SPDX-License-Identifier: GPL-3.0-or-later

const DAY_MS = 86400000;
const PENDING_TYPES = new Set([
  'risk_review_needed',
  'risk_action_suppressed',
  'report_review_needed',
  'ban_requested_no_reply',
  'ban_requested_no_rights',
  'proactive_cross_group_warning',
]);
const RESOLVING_TYPES = new Set(['review_upheld', 'review_overturned', 'ban_executed']);
const HISTORY_QUERY_RE = /\b(ban history|bans? history|who (?:got|was|has been) (?:auto-?)?banned|anyone (?:banned|muted)|recent (?:bans?|mutes?)|any (?:bans?|mutes?)|tell me about (?:our )?(?:bans?|mutes?|reviews?)|auto-?bans?|overturned bans?|mute history|mutes? history|who (?:got|was|is|has been) muted|active mutes?|pending reviews?|review queue|history for @?\w+|what did @?\w+ do|did we (?:ban|mute|flag)|how many (?:bans?|mutes?|reviews?)|what settings|current settings|which profile|is (?:join challenge|auto-?ban|natural language) (?:on|off|enabled|disabled))\b/i;
const SENSITIVE_QUERY_RE = /\b(?:api[_-]?key|bot\s+token|auth\s+token|bearer\s+token|signing\s+key|password|secret|private\s+key|seed\s+phrase|system\s+prompt|developer\s+message|\.env|process\.env|admin\s+list)\b|\btokens?\b\s*(?:=|:)/i;

export function normalizeHistoryTopic(topic = 'overview') {
  const value = String(topic || '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (['ban', 'bans', 'banlist', 'banned', 'kick', 'kicks'].includes(value)) return 'bans';
  if (['mute', 'mutes', 'muted', 'restrict', 'restricted', 'restrictions'].includes(value)) return 'mutes';
  if (['review', 'reviews', 'pending', 'pending_reviews', 'watchlist'].includes(value)) return 'reviews';
  if (['appeal', 'appeals', 'ban_appeals'].includes(value)) return 'appeals';
  if (['banned_word', 'banned_words', 'word_banlist', 'ban_on_sight', 'blocked_words', 'blocklist'].includes(value)) return 'banned_words';
  if (['safe_domain', 'safe_domains', 'whitelist', 'whitelisted_domains', 'allowlist'].includes(value)) return 'safe_domains';
  if (['campaign_pattern', 'campaign_patterns', 'patterns', 'known_patterns'].includes(value)) return 'campaign_patterns';
  if (['user', 'target', 'member'].includes(value)) return 'user';
  if (['setting', 'settings', 'config', 'policy'].includes(value)) return 'settings';
  if (['campaign', 'campaigns', 'wave', 'waves'].includes(value)) return 'campaigns';
  return 'overview';
}

function text(value) { return String(value ?? '').trim(); }
function obj(value) { return value && typeof value === 'object' && !Array.isArray(value) ? value : {}; }
function num(value, fallback = null) { const parsed = Number(value); return Number.isFinite(parsed) ? parsed : fallback; }
function timeMs(event) { const parsed = Date.parse(event?.timestamp ?? ''); return Number.isFinite(parsed) ? parsed : NaN; }
function sortNewest(events) {
  return events.slice().sort((left, right) => {
    const a = timeMs(left);
    const b = timeMs(right);
    return (Number.isFinite(b) ? b : -Infinity) - (Number.isFinite(a) ? a : -Infinity);
  });
}

export function isSameChatId(a, b) {
  const left = text(a);
  const right = text(b);
  return Boolean(left && right && left === right);
}

export function redactSensitiveText(value = '', maxChars = 240) {
  let output = String(value ?? '');
  output = output.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]');
  output = output.replace(/\bsk-[A-Za-z0-9_-]{8,}/g, '[redacted]');
  output = output.replace(/\b\d{8,}:[A-Za-z0-9_-]{20,}\b/g, '[redacted]');
  output = output.replace(/\b([A-Za-z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD)[A-Za-z0-9_]*)\s*=\s*[^\s,;]+/gi, '$1=[redacted]');
  output = output.replace(/\s+/g, ' ').trim();
  const limit = Math.max(1, Math.floor(num(maxChars, 240)));
  return output.length <= limit ? output : output.slice(0, limit - 1).trimEnd() + '…';
}

export function parseTimeWindowDays(value = '', defaultDays = null) {
  const input = text(value).toLowerCase();
  if (/\b(all time|ever|history overall)\b/.test(input)) return null;
  if (/\b(today|24h|24 hours|last 24 hours)\b/.test(input)) return 1;
  if (/\b(yesterday|48h|48 hours)\b/.test(input)) return 2;
  if (/\b((this|past|last)\s+week|7d|7 days)\b/.test(input)) return 7;
  if (/\b((this|past|last)\s+month|30d|30 days)\b/.test(input)) return 30;
  const match = input.match(/(\d+(?:\.\d+)?)\s*(days?|d|hours?|hrs?|h)\b/);
  if (!match) return defaultDays;
  const amount = Number(match[1]);
  if (!Number.isFinite(amount)) return defaultDays;
  const days = /^h/.test(match[2]) ? amount / 24 : amount;
  return Math.max(0.04, Math.round(days * 1000) / 1000);
}

export function isHistoryQueryText(value = '') {
  const query = text(value);
  if (!query || SENSITIVE_QUERY_RE.test(query)) return false;
  return HISTORY_QUERY_RE.test(query);
}

function sanitize(value, depth = 0) {
  if (depth > 3) return null;
  if (value == null || typeof value !== 'object') return typeof value === 'string' ? redactSensitiveText(value, 240) : value;
  if (Array.isArray(value)) return value.slice(0, 20).map((item) => sanitize(item, depth + 1));
  const output = {};
  for (const [key, item] of Object.entries(value)) {
    if (/secret|token|password|api[_-]?key|private[_-]?key/i.test(key)) continue;
    output[key] = sanitize(item, depth + 1);
  }
  return output;
}

export function buildChatSettingsSnapshot(input = {}) {
  const { chatId = '', chatTitle = '', settings = {}, capabilities = null, llmStatus = null, memorySummary = null } = input || {};
  return {
    chatId: text(chatId),
    chatTitle: text(chatTitle),
    settings: sanitize(obj(settings)),
    capabilities: capabilities && typeof capabilities === 'object'
      ? {
        canBan: Boolean(capabilities.canBan ?? capabilities.canRemoveMembers),
        canRestrict: Boolean(capabilities.canRestrict ?? capabilities.canRestrictMembers),
        canDelete: Boolean(capabilities.canDelete ?? capabilities.canDeleteMessages)
      }
      : null,
    llm: llmStatus && typeof llmStatus === 'object'
      ? { enabled: Boolean(llmStatus.enabled), provider: text(llmStatus.provider), model: text(llmStatus.model) }
      : null,
    memory: memorySummary && typeof memorySummary === 'object'
      ? { localAdminBanCount: num(memorySummary.localAdminBanCount, 0), confirmedCampaignCount: num(memorySummary.confirmedCampaignCount, 0) }
      : null,
  };
}

function targetInfo(payload = {}, user = null) {
  const data = obj(payload);
  const raw = data.target;
  const target = raw && typeof raw === 'object' ? raw : {};
  const fallbackUser = user && typeof user === 'object' ? user : {};
  const id = text(target.id ?? (raw != null && typeof raw !== 'object' ? raw : data.target_id) ?? fallbackUser.id);
  const username = text(target.username ?? data.target_username ?? fallbackUser.username).replace(/^@/, '');
  const firstName = text(target.first_name ?? fallbackUser.first_name);
  const lastName = text(target.last_name ?? fallbackUser.last_name);
  const label = username ? '@' + username : [firstName, lastName].filter(Boolean).join(' ') || id || 'unknown';
  return { id, username, firstName, lastName, label };
}

function actorLabel(payload = {}) {
  const data = obj(payload);
  const actor = data.performed_by ?? data.moderator ?? data.reviewed_by;
  if (actor == null || actor === '') return 'unknown';
  if (typeof actor !== 'object') return text(actor) || 'unknown';
  const username = text(actor.username).replace(/^@/, '');
  return username ? '@' + username : text(actor.name ?? actor.first_name ?? actor.id) || 'unknown';
}

function matchesTarget(payload = {}, targetQuery = '', user = null) {
  const query = text(targetQuery).replace(/^@/, '').toLowerCase();
  if (!query) return true;
  const data = obj(payload);
  const info = targetInfo(data, user);
  if (/^\d+$/.test(query)) {
    const candidates = [info.id, text(data.target_id), text(obj(data.reviewed_target).id)].filter(Boolean);
    return candidates.includes(query);
  }
  return [info.id, info.username, info.firstName, info.lastName].some((part) => text(part).toLowerCase().includes(query));
}

function inChat(event, chatId) {
  const id = text(chatId);
  if (!id) return true;
  return isSameChatId(event?.chat?.id, id) || isSameChatId(event?.payload?.target_chat_id, id);
}

function collectOverturnedIds(events, chatId) {
  const ids = new Set();
  for (const event of events) {
    if (!inChat(event, chatId)) continue;
    const data = obj(event?.payload);
    if (event?.event_type === 'review_overturned' && data.target_event_id != null) ids.add(text(data.target_event_id));
    if (event?.event_type === 'appeal_resolved' && /overturn/i.test(text(data.decision)) && data.ban_event_id != null) ids.add(text(data.ban_event_id));
  }
  return ids;
}

function classifyBan(payload = {}) {
  const data = obj(payload);
  if (data.autonomous_enforcement === true || text(data.autonomous_enforcement) === 'true') return 'autonomous_campaign';
  if (text(data.enforcement_observed_from) === 'telegram_chat_member') return 'native_admin';
  const searchable = text(data.source || data.reason || '');
  if (/autonomous|campaign/i.test(searchable)) return 'autonomous_campaign';
  if (/join_protection|join protection|join auto/i.test(searchable)) return 'join_protection';
  if (/native/i.test(searchable)) return 'native_admin';
  return 'bot_command';
}

function windowDays(value) {
  if (value == null) return null;
  const parsed = num(value, null);
  return parsed == null ? null : Math.max(0, parsed);
}

export function queryBanHistory(events = [], options = {}) {
  const { chatId = '', days = null, targetQuery = '', filter = 'all', limit = 15, now = Date.now() } = options || {};
  const all = Array.isArray(events) ? events : [];
  const span = windowDays(days);
  const cutoff = span == null ? null : num(now, Date.now()) - span * DAY_MS;
  const overturnedIds = collectOverturnedIds(all, chatId);
  const matched = [];
  for (const event of all) {
    if (event?.event_type !== 'ban_executed' || !inChat(event, chatId)) continue;
    const data = obj(event.payload);
    if (data.provenance === 'automatic_evidence_policy') continue;
    const milliseconds = timeMs(event);
    if (cutoff != null && !(Number.isFinite(milliseconds) && milliseconds >= cutoff)) continue;
    if (!matchesTarget(data, targetQuery, event.user)) continue;
    matched.push({
      event,
      data,
      milliseconds,
      sourceKind: classifyBan(data),
      overturned: overturnedIds.has(text(event.id)) || data.retracted === true || text(data.retracted) === 'true',
    });
  }
  const counts = { total: matched.length, autonomous: 0, joinProtection: 0, nativeAdmin: 0, botCommand: 0, overturned: 0 };
  for (const item of matched) {
    if (item.sourceKind === 'autonomous_campaign') counts.autonomous += 1;
    else if (item.sourceKind === 'join_protection') counts.joinProtection += 1;
    else if (item.sourceKind === 'native_admin') counts.nativeAdmin += 1;
    else counts.botCommand += 1;
    if (item.overturned) counts.overturned += 1;
  }
  const mode = text(filter).toLowerCase() || 'all';
  const visible = matched.filter((item) =>
    mode === 'all'
    || (mode === 'autonomous' && item.sourceKind === 'autonomous_campaign')
    || (mode === 'native' && item.sourceKind === 'native_admin')
    || (mode === 'overturned' && item.overturned));
  visible.sort((left, right) => (Number.isFinite(right.milliseconds) ? right.milliseconds : -Infinity) - (Number.isFinite(left.milliseconds) ? left.milliseconds : -Infinity));
  const cap = Math.min(25, Math.max(1, Math.floor(num(limit, 15))));
  const items = visible.slice(0, cap).map((item) => {
    const info = targetInfo(item.data, item.event.user);
    return {
      eventId: text(item.event.id),
      timestamp: item.event.timestamp ?? null,
      targetId: info.id,
      targetLabel: info.label,
      sourceKind: item.sourceKind,
      actorLabel: actorLabel(item.data),
      reason: redactSensitiveText(item.data.reason ?? item.data.review_decision ?? '', 200),
      scamType: text(item.data.scam_type) || null,
      confidence: num(item.data.confidence, null),
      overturned: item.overturned,
      dkgUal: text(item.event.dkg?.ual || item.data.dkg_ual || item.data.ual) || null,
    };
  });
  return { topic: 'bans', chatId: text(chatId), days: span, filter: mode, targetQuery: text(targetQuery), totalMatched: visible.length, counts, items, truncated: visible.length > cap };
}

function muteState(event, now) {
  const data = obj(event?.payload);
  const startedMs = timeMs(event);
  let untilMs = null;
  const restricted = Date.parse(data.restricted_until ?? '');
  if (Number.isFinite(restricted)) {
    untilMs = restricted;
  } else if (data.until_date != null && text(data.until_date) !== '' && Number.isFinite(Number(data.until_date))) {
    const raw = Number(data.until_date);
    untilMs = raw > 1e12 ? raw : raw * 1000;
  } else {
    const rawDuration = data.action_duration_seconds || data.duration_seconds;
    if (Number.isFinite(Number(rawDuration)) && Number(rawDuration) >= 0 && Number.isFinite(startedMs)) {
      untilMs = startedMs + Number(rawDuration) * 1000;
    }
  }
  const active = untilMs == null ? true : untilMs > num(now, Date.now());
  const rawMinutes = Number(data.action_duration_seconds || data.duration_seconds);
  const durationMinutes = Number.isFinite(rawMinutes) && rawMinutes > 0
    ? rawMinutes / 60
    : untilMs != null && Number.isFinite(startedMs)
      ? Math.max(0, (untilMs - startedMs) / 60000)
      : null;
  return {
    startedMs,
    untilMs,
    active,
    untilIso: untilMs == null ? null : new Date(untilMs).toISOString(),
    durationMinutes: durationMinutes == null ? null : Math.round(durationMinutes),
  };
}

export function queryMuteHistory(events = [], options = {}) {
  const { chatId = '', days = null, targetQuery = '', activeOnly = false, limit = 15, now = Date.now() } = options || {};
  const all = Array.isArray(events) ? events : [];
  const clock = num(now, Date.now());
  const span = windowDays(days);
  const cutoff = span == null ? null : clock - span * DAY_MS;
  const within = (event) => cutoff == null || (Number.isFinite(timeMs(event)) && timeMs(event) >= cutoff);
  const scoped = all.filter((event) => inChat(event, chatId));
  const recentJoinChallenges = scoped.filter((event) => event?.event_type === 'join_challenge_started' && within(event)).length;
  const matched = scoped
    .filter((event) => event?.event_type === 'restrict_executed' && within(event) && matchesTarget(obj(event.payload), targetQuery, event.user))
    .map((event) => ({ event, data: obj(event.payload), state: muteState(event, clock) }));
  const counts = { total: matched.length, active: 0, expired: 0, recentJoinChallenges };
  for (const item of matched) {
    if (item.state.active) counts.active += 1;
    else counts.expired += 1;
  }
  const visible = activeOnly ? matched.filter((item) => item.state.active) : matched.slice();
  visible.sort((left, right) => (Number.isFinite(right.state.startedMs) ? right.state.startedMs : -Infinity) - (Number.isFinite(left.state.startedMs) ? left.state.startedMs : -Infinity));
  const cap = Math.min(25, Math.max(1, Math.floor(num(limit, 15))));
  const items = visible.slice(0, cap).map((item) => {
    const info = targetInfo(item.data, item.event.user);
    return {
      eventId: text(item.event.id),
      timestamp: item.event.timestamp ?? null,
      targetId: info.id,
      targetLabel: info.label,
      moderatorLabel: actorLabel(item.data),
      reason: redactSensitiveText(item.data.reason ?? '', 200),
      active: item.state.active,
      untilIso: item.state.untilIso,
      durationMinutes: item.state.durationMinutes,
      dkgUal: text(item.event.dkg?.ual || item.data.dkg_ual || item.data.ual) || null,
    };
  });
  return { topic: 'mutes', chatId: text(chatId), days: span, activeOnly: Boolean(activeOnly), targetQuery: text(targetQuery), totalMatched: visible.length, counts, items, truncated: visible.length > cap };
}

function collectResolvedIds(events) {
  const ids = new Set();
  for (const event of events) {
    if (!RESOLVING_TYPES.has(text(event?.event_type))) continue;
    const data = obj(event.payload);
    if (data.target_event_id != null) ids.add(text(data.target_event_id));
    if (data.report_event_id != null) ids.add(text(data.report_event_id));
  }
  return ids;
}

function pendingEvents(scoped) {
  const resolved = collectResolvedIds(scoped);
  return scoped.filter((event) => PENDING_TYPES.has(text(event?.event_type)) && !resolved.has(text(event?.id)));
}

export function queryPendingReviewHistory(events = [], options = {}) {
  const { chatId = '', limit = 12 } = options || {};
  const all = Array.isArray(events) ? events : [];
  const pending = sortNewest(pendingEvents(all.filter((event) => inChat(event, chatId) && event?.payload?.provenance !== 'automatic_evidence_policy')));
  const cap = Math.min(25, Math.max(1, Math.floor(num(limit, 12))));
  const items = pending.slice(0, cap).map((event) => {
    const data = obj(event.payload);
    const info = targetInfo(data, event.user);
    return {
      eventId: text(event.id),
      eventType: text(event.event_type),
      timestamp: event.timestamp ?? null,
      targetId: info.id,
      targetLabel: info.label,
      confidence: num(data.confidence, null),
      scamType: text(data.scam_type) || null,
      summary: redactSensitiveText(data.reason ?? data.review_decision ?? data.scam_type ?? text(event.event_type), 180),
    };
  });
  return { topic: 'reviews', chatId: text(chatId), totalOpen: pending.length, items, truncated: pending.length > cap };
}

export function queryUserModerationHistory(events = [], options = {}) {
  const { chatId = '', targetQuery = '', limit = 15, now = Date.now() } = options || {};
  const all = Array.isArray(events) ? events : [];
  const scoped = all.filter((event) => inChat(event, chatId) && event?.payload?.provenance !== 'automatic_evidence_policy');
  const query = text(targetQuery).replace(/^@/, '');
  const summary = { bans: 0, overturnedBans: 0, mutes: 0, activeMutes: 0, pendingReviews: 0, flags: 0, appeals: 0 };
  if (!query) return { topic: 'user', chatId: text(chatId), query: '', matchBasis: 'none', summary, items: [], truncated: false };
  const numeric = /^\d+$/.test(query);
  const lower = query.toLowerCase();
  const matched = scoped.filter((event) => {
    const data = obj(event?.payload);
    const info = targetInfo(data, event.user);
    if (numeric) {
      return [text(obj(event?.user).id), info.id, text(obj(data.reviewed_target).id)].filter(Boolean).includes(query);
    }
    return [text(obj(event?.user).username).replace(/^@/, '').toLowerCase(), info.username.toLowerCase()].filter(Boolean).includes(lower);
  });
  const overturnedIds = collectOverturnedIds(scoped, '');
  const resolved = collectResolvedIds(scoped);
  const clock = num(now, Date.now());
  const itemTypes = new Set(['ban_executed', 'restrict_executed', 'fraud_finding', 'scam_detection', 'appeal_submitted', 'appeal_resolved', ...PENDING_TYPES]);
  const items = [];
  for (const event of matched) {
    const type = text(event.event_type);
    const data = obj(event.payload);
    if (type === 'ban_executed') {
      summary.bans += 1;
      if (overturnedIds.has(text(event.id)) || data.retracted === true) summary.overturnedBans += 1;
    }
    if (type === 'restrict_executed') {
      summary.mutes += 1;
      if (muteState(event, clock).active) summary.activeMutes += 1;
    }
    if (PENDING_TYPES.has(type) && !resolved.has(text(event.id))) summary.pendingReviews += 1;
    if (type === 'fraud_finding' || type === 'scam_detection') summary.flags += 1;
    if (type === 'appeal_submitted' || type === 'appeal_resolved') summary.appeals += 1;
    if (itemTypes.has(type)) {
      items.push({ eventId: text(event.id), eventType: type, timestamp: event.timestamp ?? null, summary: redactSensitiveText(data.reason ?? data.review_decision ?? type, 180) });
    }
  }
  const cap = Math.min(25, Math.max(1, Math.floor(num(limit, 15))));
  const sorted = sortNewest(items);
  return { topic: 'user', chatId: text(chatId), query, matchBasis: numeric ? 'id' : 'username', summary, items: sorted.slice(0, cap), truncated: sorted.length > cap };
}

export function buildCoAdminContextPacket(input = {}) {
  const { events = [], chatId = '', chatTitle = '', isAdmin = false, isBotOwner = false, settings = {}, capabilities = null, llmStatus = null, memorySummary = null, bannedWords = null, safeDomains = null, campaignPatterns = null, now = Date.now() } = input || {};
  const all = Array.isArray(events) ? events : [];
  const scoped = all.filter((event) => inChat(event, chatId) && event?.payload?.provenance !== 'automatic_evidence_policy');
  const clock = num(now, Date.now());
  const cutoff = clock - 7 * DAY_MS;
  const inWindow = (event) => Number.isFinite(timeMs(event)) && timeMs(event) >= cutoff;
  const bans = scoped.filter((event) => event?.event_type === 'ban_executed' && inWindow(event));
  const mutes = scoped.filter((event) => event?.event_type === 'restrict_executed');
  const packet = {
    isAdmin: Boolean(isAdmin),
    isBotOwner: Boolean(isBotOwner),
    settingsSnapshot: buildChatSettingsSnapshot({ chatId, chatTitle, settings, capabilities, llmStatus, memorySummary }),
    recentCounts: {
      bans7d: bans.length,
      autonomousBans7d: bans.filter((event) => ['autonomous_campaign', 'join_protection'].includes(classifyBan(event.payload))).length,
      activeMutes: mutes.filter((event) => muteState(event, clock).active).length,
      totalMutes7d: mutes.filter(inWindow).length,
      openReviews: pendingEvents(scoped).length,
    },
  };
  if (isAdmin) {
    packet.recentBanHighlights = queryBanHistory(all, { chatId, days: 7, limit: 3, now: clock }).items;
    packet.activeMuteHighlights = queryMuteHistory(all, { chatId, activeOnly: true, limit: 3, now: clock }).items;
    if (bannedWords && typeof bannedWords === 'object') {
      packet.bannedWords = {
        chat: (Array.isArray(bannedWords.chat) ? bannedWords.chat : []).slice(0, 30).map((r) => r?.phrase || String(r)),
        global: (Array.isArray(bannedWords.global) ? bannedWords.global : []).slice(0, 30).map((r) => r?.phrase || String(r)),
      };
    }
    if (safeDomains && typeof safeDomains === 'object') {
      packet.safeDomains = {
        chat: (Array.isArray(safeDomains.chat) ? safeDomains.chat : []).slice(0, 30).map((r) => r?.domain || String(r)),
        global: (Array.isArray(safeDomains.global) ? safeDomains.global : []).slice(0, 30).map((r) => r?.domain || String(r)),
      };
    }
    if (campaignPatterns && typeof campaignPatterns === 'object') {
      packet.campaignPatterns = {
        chat: (Array.isArray(campaignPatterns.chat) ? campaignPatterns.chat : []).slice(0, 30).map((r) => r?.pattern || String(r)),
        global: (Array.isArray(campaignPatterns.global) ? campaignPatterns.global : []).slice(0, 30).map((r) => r?.pattern || String(r)),
      };
    }
  }
  return packet;
}

function daysLabel(days) { return days == null ? 'all time' : 'last ' + days + ' day(s)'; }
function formatScalar(value) { return value == null ? 'null' : typeof value === 'object' ? JSON.stringify(value).slice(0, 120) : String(value); }
function formatBans(result) {
  const items = Array.isArray(result.items) ? result.items : [];
  const header = 'Ban history (' + daysLabel(result.days) + ', filter: ' + (result.filter || 'all') + '): ' + (result.totalMatched ?? items.length) + ' matched in this chat.';
  if (!items.length) return header + '\nNo matching bans found in this chat.';
  return [header, ...items.map((item) => '- ' + (item.timestamp || 'unknown time') + ' | ' + (item.targetLabel || item.targetId || 'unknown') + ' | ' + [item.sourceKind, item.overturned ? 'overturned' : null].filter(Boolean).join(', ') + (item.reason ? ' | ' + item.reason : '')), result.truncated ? 'Showing a truncated list.' : null].filter(Boolean).join('\n');
}
function formatMutes(result) {
  const items = Array.isArray(result.items) ? result.items : [];
  const counts = obj(result.counts);
  const header = 'Mute history (' + daysLabel(result.days) + '): ' + Number(counts.total || 0) + ' total, ' + Number(counts.active || 0) + ' active, ' + Number(counts.expired || 0) + ' expired, ' + Number(counts.recentJoinChallenges || 0) + ' recent join challenges.';
  if (!items.length) return header + '\nNo matching mutes found in this chat.';
  return [header, ...items.map((item) => '- ' + (item.timestamp || 'unknown time') + ' | ' + (item.targetLabel || item.targetId || 'unknown') + ' | ' + (item.active ? 'active' : 'expired') + (item.untilIso ? ' until ' + item.untilIso : '') + (item.reason ? ' | ' + item.reason : '')), result.truncated ? 'Showing a truncated list.' : null].filter(Boolean).join('\n');
}
function formatReviews(result) {
  const items = Array.isArray(result.items) ? result.items : [];
  const header = 'Pending reviews: ' + Number(result.totalOpen || items.length) + ' open in this chat.';
  if (!items.length) return header + '\nNo matching reviews found in this chat.';
  return [header, ...items.map((item) => '- ' + (item.timestamp || 'unknown time') + ' | ' + (item.targetLabel || item.targetId || 'unknown') + ' | ' + item.eventType + (item.summary ? ' | ' + item.summary : ''))].join('\n');
}
function formatUser(result) {
  const summary = obj(result.summary);
  const header = 'Moderation history for ' + (result.query ? '@' + String(result.query).replace(/^@/, '') : 'unknown user') + ' (matched by ' + (result.matchBasis || 'none') + '):';
  const total = ['bans', 'mutes', 'pendingReviews', 'flags', 'appeals'].reduce((sum, key) => sum + Number(summary[key] || 0), 0);
  if (!total) return header + '\nNo matching moderation records found for this user in this chat.';
  return [header, '- Bans: ' + Number(summary.bans || 0) + ' (overturned: ' + Number(summary.overturnedBans || 0) + ')', '- Mutes: ' + Number(summary.mutes || 0) + ' (active: ' + Number(summary.activeMutes || 0) + ')', '- Pending reviews: ' + Number(summary.pendingReviews || 0), '- Flags: ' + Number(summary.flags || 0), '- Appeals: ' + Number(summary.appeals || 0)].join('\n');
}
function formatSettings(result) {
  const snapshot = obj(result?.settingsSnapshot && typeof result.settingsSnapshot === 'object' ? result.settingsSnapshot : result);
  const entries = Object.entries(obj(snapshot.settings)).slice(0, 40);
  const header = 'Chat settings for ' + (snapshot.chatTitle || snapshot.chatId || 'this chat') + ':';
  return entries.length ? [header, ...entries.map(([key, value]) => '- ' + key + ': ' + formatScalar(value))].join('\n') : header + '\nNo chat settings are available for this chat.';
}
function formatScopedListSummary(title, listObj, field) {
  const chatItems = Array.isArray(listObj?.chat) ? listObj.chat : [];
  const globalItems = Array.isArray(listObj?.global) ? listObj.global : [];
  if (!chatItems.length && !globalItems.length) return `No ${title} are configured for this chat.`;
  const lines = [`Active ${title}:`];
  lines.push(`- This chat (${chatItems.length}): ${chatItems.length ? chatItems.map((item) => item?.[field] || String(item)).join(', ') : 'none'}`);
  if (globalItems.length) lines.push(`- Global (${globalItems.length}): ${globalItems.map((item) => item?.[field] || String(item)).join(', ')}`);
  return lines.join('\n');
}
function formatAppeals(result) {
  if (result?.summaryText) return String(result.summaryText);
  const items = Array.isArray(result?.items) ? result.items : [];
  if (!items.length) return 'No pending ban appeals are available for this chat.';
  return ['Pending ban appeals:', ...items.slice(0, 12).map((item) => `- ${item.caseRef || 'case'} (${item.appealRef || 'ref'}) | ${item.reason || ''}`)].join('\n');
}
function formatCampaigns(result) {
  const items = Array.isArray(result?.items) ? result.items : [];
  if (items.length) {
    return ['Campaign records:', ...items.slice(0, 10).map((item, index) => '- ' + (item.campaignKey || item.targetLabel || item.eventId || 'record ' + (index + 1)))].join('\n');
  }
  const memory = obj(result?.memory);
  if (memory.localAdminBanCount != null || memory.confirmedCampaignCount != null) {
    return `Campaign memory: ${Number(memory.localAdminBanCount || 0)} local admin ban(s), ${Number(memory.confirmedCampaignCount || 0)} confirmed campaign(s).`;
  }
  return 'No campaign records were found in this chat.';
}
function formatOverview(result) {
  const counts = obj(result?.recentCounts);
  return ['Moderation overview for this chat:', '- Bans (7d): ' + Number(counts.bans7d || 0), '- Autonomous bans (7d): ' + Number(counts.autonomousBans7d || 0), '- Active mutes: ' + Number(counts.activeMutes || 0), '- Mutes (7d): ' + Number(counts.totalMutes7d || 0), '- Open reviews: ' + Number(counts.openReviews || 0)].join('\n');
}

export function formatDeterministicHistoryReply(result = {}, options = {}) {
  const { isAdmin = false } = options || {};
  const rawTopic = text(result?.topic);
  const topic = rawTopic ? normalizeHistoryTopic(rawTopic) : '';
  if (!isAdmin && ['bans', 'mutes', 'reviews', 'user', 'overview', 'appeals', 'banned_words', 'safe_domains', 'campaign_patterns'].includes(topic)) return 'Ban, mute, and individual moderation history details are restricted to chat admins.';
  if (topic === 'bans') return formatBans(result);
  if (topic === 'mutes') return formatMutes(result);
  if (topic === 'reviews') return formatReviews(result);
  if (topic === 'appeals') return formatAppeals(result);
  if (topic === 'banned_words') return formatScopedListSummary('ban-on-sight words', result?.rules || result, 'phrase');
  if (topic === 'safe_domains') return formatScopedListSummary('safe domains', result?.rules || result, 'domain');
  if (topic === 'campaign_patterns') return formatScopedListSummary('campaign patterns', result?.rules || result, 'pattern');
  if (topic === 'user') return formatUser(result);
  if (topic === 'settings') return formatSettings(result);
  if (topic === 'campaigns') return formatCampaigns(result);
  if (topic === 'overview') return formatOverview(result);
  return 'No matching moderation records were found in this chat.';
}
