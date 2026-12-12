import { createHash } from 'node:crypto';
import { extractDomains, extractPatterns, extractWallets } from './dkg-client.js';

export const FORWARDED_REPORT_LIMITS = Object.freeze({
  burstWindowMs: 10 * 60 * 1000,
  burstMax: 3,
  submitterDailyMax: 10,
  targetDailyMax: 5,
  globalDailyMax: 100,
  pendingMax: 200,
  maxContentChars: 4096,
  maxCaptionChars: 1024,
  rawContentTtlMs: 30 * 24 * 60 * 60 * 1000,
  metadataTtlMs: 180 * 24 * 60 * 60 * 1000,
  noticeWindowMs: 10 * 60 * 1000,
  priorEvidenceMaxAgeMs: 365 * 24 * 60 * 60 * 1000
});

const POSITIVE_USER_ID_RE = /^[1-9]\d{0,19}$/;
const WARNING_CONTEXT_RE = /\b(?:do not|don't|never)\s+(?:click|trust|send|share|pay|invest|connect|approve)|\b(?:warning|beware|heads?\s*up|scam alert|scammers?\s+(?:are|is|will|may|have)|report(?:ed)?\s+(?:this|these)|example of|forwarded\s+(?:this|from))\b/i;
const QUOTED_CONTEXT_RE = /(^|\n)\s*(?:>|["'“‘])|```|\b(?:they|he|she|it|scammers?)\s+(?:said|wrote|sent|asked)\b/i;
// shortcut: lexical trading-offer heuristic, not intent detection; revisit if
// ordinary broker discussion is mislabelled.
const TRADING_CONTEXT_RE = /\b(?:forex|fx|expert advisor|automated trading|trading bot|trade copier|trading signals?)\b|\bEA\b(?=[^.!?\n]{0,48}\b(?:trad(?:e|ing|er)|forex|account|broker|investor|robot|expert|seller)\b)/i;
const TRADING_OFFER_RE = /\b(?:just\s+)?reply\s+(?:with\s+)?["“']?yes\b|\bsee for yourself\b|\b(?:send|share|give|provide)\s+(?:me\s+)?your\s+(?:investor\s+)?password\b|\b(?:i|we)(?:['’](?:m|re|ll|d)| am| are| will| can| could| would)?\b[^.!?\n]{0,32}\b(?:offer|share|send|show|provide|give|try)\b[^.!?\n]{0,48}\b(?:investor password|account (?:history|statement)|performance|results?|details?|trial|demo|access|signals?|trades?|(?:my|our)\s+(?:EA|expert advisor|trading bot|system|strategy))\b/i;
const ADDRESSED_RE = /\b(?:i|me|my|we|our|you|your)\b/i;
const PASSWORD_REQUEST_RE = /\b(?:send|share|give|provide|enter)\s+(?:me\s+)?your\s+(?:investor\s+)?password\b/i;

function sha256(value = '') {
  return createHash('sha256').update(String(value)).digest('hex');
}

function hashRef(prefix = '', value = '') {
  return `${prefix}_${sha256(value).slice(0, 24)}`;
}

function boundedString(value = '', max = 500) {
  return String(value ?? '').slice(0, max);
}

function normalizedContent(value = '') {
  return String(value || '')
    .normalize('NFKC')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function entityUrls(message = {}) {
  return [...(message.entities || []), ...(message.caption_entities || [])]
    .map((entity) => entity?.url)
    .filter(Boolean);
}

export function forwardedContent(message = {}) {
  const text = [message.text, String(message.caption || '').slice(0, FORWARDED_REPORT_LIMITS.maxCaptionChars), ...entityUrls(message)].filter(Boolean).join('\n');
  const normalized = normalizedContent(text);
  const truncated = normalized.length > FORWARDED_REPORT_LIMITS.maxContentChars
    || String(message.caption || '').length > FORWARDED_REPORT_LIMITS.maxCaptionChars;
  return {
    text: normalized.slice(0, FORWARDED_REPORT_LIMITS.maxContentChars),
    truncated,
    mediaOnly: !normalized && Boolean(message.photo || message.document || message.video || message.animation || message.audio || message.voice || message.video_note || message.sticker || message.contact || message.location || message.poll)
  };
}

function numericId(value = '') {
  const normalized = String(value ?? '').trim();
  return POSITIVE_USER_ID_RE.test(normalized) ? normalized : '';
}

function numericOriginDate(value) {
  const parsed = Number(value || 0);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : 0;
}

function legacyOrigin(message = {}) {
  const userId = numericId(message.forward_from?.id);
  const chatId = message.forward_from_chat?.id !== undefined ? String(message.forward_from_chat.id) : '';
  const senderName = String(message.forward_sender_name || '');
  if (!userId && !chatId && !senderName) return null;
  return {
    type: userId ? 'user' : chatId ? 'chat' : 'hidden_user',
    userId,
    chatId,
    senderName,
    isBot: userId ? message.forward_from?.is_bot === true : false,
    date: numericOriginDate(message.forward_date)
  };
}

function conflictWithLegacy(origin = {}, legacy = null) {
  if (!legacy) return false;
  if (origin.type === 'user') {
    const originId = numericId(origin.sender_user?.id);
    return Boolean(legacy.isBot) || Boolean(legacy.userId && originId && legacy.userId !== originId) || Boolean(legacy.chatId) || Boolean(legacy.senderName && !legacy.userId);
  }
  const originChatId = String(origin.chat?.id !== undefined ? origin.chat.id : origin.sender_chat?.id !== undefined ? origin.sender_chat.id : '');
  if (legacy.userId) return true;
  return Boolean(legacy.chatId && originChatId && legacy.chatId !== originChatId);
}

export function parseForwardedOrigin(message = {}, submitterId = '') {
  const origin = message.forward_origin && typeof message.forward_origin === 'object' ? message.forward_origin : null;
  const legacy = legacyOrigin(message);
  const base = {
    attributable: false,
    target: null,
    originType: 'missing',
    originRef: '',
    originDate: 0,
    conflict: false,
    selfForward: false,
    botOrigin: false,
    limitation: 'No Telegram-verifiable original sender metadata was present.'
  };
  if (!origin) {
    if (!legacy) return base;
    if (legacy.type === 'user') {
      if (legacy.isBot) {
        return {
          ...base,
          originType: 'bot',
          originRef: `user:${legacy.userId}`,
          originDate: legacy.date,
          botOrigin: true,
          limitation: 'The legacy forward origin is a bot account and cannot be added as a user-ID report.'
        };
      }
      const target = { id: legacy.userId, kind: 'user' };
      return {
        ...base,
        attributable: true,
        target,
        originType: 'legacy',
        originRef: `user:${legacy.userId}`,
        originDate: legacy.date,
        selfForward: Boolean(submitterId && legacy.userId === String(submitterId)),
        limitation: 'Legacy forward metadata was used because current forward origin fields were absent.'
      };
    }
    return {
      ...base,
      originType: legacy.type,
      originRef: legacy.chatId ? hashRef('chat', legacy.chatId) : `hidden:${sha256(legacy.senderName).slice(0, 12)}`,
      originDate: legacy.date,
      limitation: 'Legacy forward metadata did not identify a Telegram user ID.'
    };
  }

  if (conflictWithLegacy(origin, legacy)) {
    return {
      ...base,
      originType: 'conflict',
      originDate: numericOriginDate(origin.date),
      conflict: true,
      limitation: 'Current and legacy forward metadata conflict; no original user identity was claimed.'
    };
  }

  const date = numericOriginDate(origin.date);
  if (origin.type === 'user') {
    const id = numericId(origin.sender_user?.id);
    if (!id) {
      return {
        ...base,
        originType: 'user',
        originDate: date,
        limitation: 'The forward named a user origin without a stable numeric user ID.'
      };
    }
    if (origin.sender_user?.is_bot === true) {
      return {
        ...base,
        originType: 'bot',
        originRef: `user:${id}`,
        originDate: date,
        botOrigin: true,
        limitation: 'The original forward origin is a bot account and cannot be added as a user-ID report.'
      };
    }
    return {
      ...base,
      attributable: true,
      target: { id, username: boundedString(origin.sender_user?.username || '', 32), kind: 'user' },
      originType: 'user',
      originRef: `user:${id}`,
      originDate: date,
      selfForward: Boolean(submitterId && id === String(submitterId)),
      limitation: 'Telegram attributed the forward to this user ID; intent and recipient relationship are not proven.'
    };
  }

  if (origin.type === 'hidden_user') {
    return {
      ...base,
      originType: 'hidden_user',
      originRef: 'hidden',
      originDate: date,
      limitation: 'The original sender hid their account; Telegram supplied only a display name, which is not identity.'
    };
  }

  if (origin.type === 'chat') {
    const chatId = origin.sender_chat?.id !== undefined ? String(origin.sender_chat.id) : '';
    return {
      ...base,
      originType: 'chat',
      originRef: chatId ? hashRef('chat', chatId) : '',
      originDate: date,
      limitation: 'The forward came from a chat/group identity, not a verifiable individual user ID.'
    };
  }

  if (origin.type === 'channel') {
    const chatId = origin.chat?.id !== undefined ? String(origin.chat.id) : '';
    const messageId = origin.message_id !== undefined ? String(origin.message_id) : '';
    return {
      ...base,
      originType: 'channel',
      originRef: chatId ? hashRef('channel', `${chatId}:${messageId}`) : '',
      originDate: date,
      limitation: 'The forward came from a channel post, not a verifiable individual user ID.'
    };
  }

  return {
    ...base,
    originType: 'unknown',
    originDate: date,
    limitation: 'The forward origin type is unsupported, so no user identity was claimed.'
  };
}

function groupMessageRef(message = {}) {
  const chatId = message.chat?.id !== undefined ? String(message.chat.id) : '';
  const messageId = message.message_id !== undefined ? String(message.message_id) : '';
  if (!chatId || !messageId) return '';
  return hashRef('msg', `${chatId}:${messageId}`);
}

/**
 * Build the report origin for a group reply. A replied forward keeps its
 * Telegram-attributed origin; a plain reply is attributed only to the platform
 * user who sent that message. Anonymous admins, channels, bots and the bot
 * itself never become a user target.
 */
export function reportOriginFromReply(message = {}, { submitterId = '', botId = 0 } = {}) {
  const reply = message.reply_to_message;
  if (!reply) return null;
  if (reply.forward_origin || reply.forward_from || reply.forward_from_chat || reply.forward_sender_name) {
    const origin = parseForwardedOrigin(reply, submitterId);
    return {
      ...origin,
      originType: origin.originType === 'missing' ? 'group_reply' : origin.originType,
      originRef: origin.originRef || groupMessageRef(reply),
      limitation: origin.attributable
        ? origin.limitation
        : 'The replied forward has no Telegram-verifiable individual user sender; this is a message report only.'
    };
  }
  const from = reply.from || {};
  const ownBot = Boolean(botId && String(from.id || '') === String(botId));
  const anonymous = Boolean(reply.sender_chat) || from.is_bot === true || ownBot;
  const targetId = !anonymous ? numericId(from.id) : '';
  return {
    attributable: Boolean(targetId),
    target: targetId ? { id: targetId, username: boundedString(from.username || '', 32), kind: 'user' } : null,
    originType: targetId ? 'group_reply_user' : anonymous ? 'group_reply_anonymous' : 'group_reply',
    originRef: groupMessageRef(reply) || (targetId ? `user:${targetId}` : ''),
    originDate: numericOriginDate(reply.date),
    conflict: false,
    selfForward: Boolean(submitterId && targetId === String(submitterId)),
    botOrigin: from.is_bot === true || ownBot,
    limitation: targetId
      ? 'Telegram attributed the replied message to this user ID; intent and the full conversation are not proven.'
      : 'The replied message has no Telegram-verifiable individual user sender; this is a message report only.'
  };
}

export function forwardedFingerprint({ origin = {}, content = '', submitterId = '' } = {}) {
  const contentDigest = sha256(normalizedContent(content).toLowerCase());
  const originPart = origin.originRef || `submitter:${submitterId}`;
  const fingerprint = sha256([
    origin.originType || 'missing',
    originPart,
    origin.originDate || 0,
    origin.attributable && origin.target?.id ? `user:${origin.target.id}` : '',
    contentDigest
  ].join('|'));
  return {
    fingerprint,
    contentFingerprint: contentDigest,
    reportId: `fwd_${fingerprint.slice(0, 16)}`
  };
}

function indicatorCodes(analysis = {}) {
  const evidence = (analysis.evidence || []).join('\n');
  const codes = [];
  if (/Urgency language/i.test(evidence)) codes.push('urgency');
  if (/Crypto lure terms/i.test(evidence)) codes.push('crypto-lure');
  if (/wallet verification|wallet-drain|seed phrase|private key/i.test(evidence)) codes.push('wallet-request');
  if (/Impersonation indicators|Identity impersonation/i.test(evidence)) codes.push('impersonation');
  if (/Suspicious link/i.test(evidence)) codes.push('link');
  if (/Investment-profit testimonial/i.test(evidence)) codes.push('investment-testimonial');
  if (/partnership outreach/i.test(evidence)) codes.push('partnership-lure');
  if (/gambling bonus/i.test(evidence)) codes.push('gambling-promotion');
  if (/move help\/support into DMs/i.test(evidence)) codes.push('dm-move-request');
  if (/resembles configured admin|changed identity after joining/i.test(evidence)) codes.push('admin-lookalike');
  return [...new Set(codes)];
}

function benignContext(content = '') {
  const warning = WARNING_CONTEXT_RE.test(content);
  const quoted = QUOTED_CONTEXT_RE.test(content);
  return { warning, quoted, active: warning || quoted };
}

function tradingSolicitation(content = '', benign = {}) {
  if (benign.active) return { matched: false, credentialDirection: '' };
  const matched = TRADING_CONTEXT_RE.test(content) && TRADING_OFFER_RE.test(content) && ADDRESSED_RE.test(content);
  if (!matched) return { matched: false, credentialDirection: '' };
  const credentialDirection = PASSWORD_REQUEST_RE.test(content)
    ? 'requested'
    : /\binvestor\s+password\b/i.test(content) && /\b(?:share|send|give|provide|offer)\b/i.test(content)
      ? 'offered'
      : /\binvestor\s+password\b/i.test(content) ? 'mentioned' : '';
  return { matched: true, credentialDirection };
}

function contentAssessment({ content = '', analysis = {} } = {}) {
  const codes = indicatorCodes(analysis);
  const benign = benignContext(content);
  const trading = tradingSolicitation(content, benign);
  if (trading.matched) codes.push('trading-solicitation');
  if (trading.credentialDirection === 'offered') codes.push('investor-password-offer');
  let score = Math.max(0, Math.min(100, Number(analysis.confidence || 0)));
  if (trading.matched) score = Math.max(score, 40);
  if (benign.active) score = Math.min(score, 35);
  const reasons = [];
  if (codes.length) reasons.push(`content indicators: ${[...new Set(codes)].slice(0, 4).join(', ')}`);
  else reasons.push('no deterministic scam indicator was strong in the supplied content');
  if (trading.matched) reasons.push('trading solicitation language present; this is not proof of fraud');
  if (trading.credentialDirection === 'offered') reasons.push('an investor (read-only) password was offered for checking; no recipient credentials were requested');
  if (trading.credentialDirection === 'requested') reasons.push('the message asked for a password; that is not proof of credential theft');
  if (benign.active) reasons.push('warning or quotation language present; content was not treated as a solicitation');
  return {
    score,
    severity: score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low',
    indicators: [...new Set(codes)].slice(0, 8),
    benignContext: benign,
    tradingSolicitation: trading,
    scamType: boundedString(analysis.scam_type || 'unknown', 40),
    reasons
  };
}

export function summarizePriorEvidence(evidence = [], { now = Date.now() } = {}) {
  const overturned = new Set();
  for (const item of evidence || []) {
    if (item?.eventType !== 'review_overturned') continue;
    for (const id of [item.eventId, item.targetEventId, item.sourceEventId, ...(item.evidenceRootIds || [])]) {
      if (id) overturned.add(String(id));
    }
  }
  const seen = new Set();
  const effective = [];
  let stale = 0;
  for (const item of evidence || []) {
    if (!item || !['review_upheld', 'fraud_finding'].includes(item.eventType)) continue;
    if (item.exactActorMatch === false) continue;
    if (item.adminVerified !== true && item.claimLevel !== 'confirmed_scam') continue;
    if (overturned.has(String(item.eventId || '')) || overturned.has(String(item.targetEventId || ''))) continue;
    const reference = String(item.evidenceFingerprint || item.eventId || '');
    if (!reference || seen.has(reference)) continue;
    const created = Date.parse(item.created || '');
    if (Number.isFinite(created) && now - created > FORWARDED_REPORT_LIMITS.priorEvidenceMaxAgeMs) {
      stale += 1;
      continue;
    }
    seen.add(reference);
    effective.push(item);
  }
  const capped = effective.slice(0, 3);
  return {
    count: capped.length,
    stale,
    error: '',
    bonus: capped.length ? Math.min(20, capped.length * 10) : 0,
    reasons: capped.length
      ? [`${capped.length} previously reviewed exact-identity signal(s); review status remains separate`]
      : []
  };
}

export function reliabilityFromOutcomes({ substantiated = 0, unsubstantiated = 0, falseReports = 0 } = {}) {
  const substantiatedCount = Math.max(0, Number(substantiated) || 0);
  const unsubstantiatedCount = Math.max(0, Number(unsubstantiated) || 0);
  const falseCount = Math.max(0, Number(falseReports) || 0);
  let weight = 0;
  let bucket = 'new';
  if (falseCount >= 2) {
    weight = -5;
    bucket = 'repeated_false_reports';
  } else if (falseCount >= 1) {
    weight = -2;
    bucket = 'false_report_history';
  } else if (substantiatedCount >= 2) {
    weight = 4;
    bucket = 'limited_positive_history';
  } else if (substantiatedCount >= 1) {
    weight = 2;
    bucket = 'some_positive_history';
  }
  return {
    weight,
    bucket,
    substantiated: substantiatedCount,
    unsubstantiated: unsubstantiatedCount,
    falseReports: falseCount,
    totalFinalOutcomes: substantiatedCount + unsubstantiatedCount + falseCount,
    label: bucket === 'new'
      ? 'new reporter (neutral)'
      : bucket === 'limited_positive_history'
        ? `${substantiatedCount} prior substantiated report(s), no false-report finding`
        : bucket === 'some_positive_history'
          ? `${substantiatedCount} prior substantiated report(s), no false-report finding`
          : bucket === 'false_report_history'
            ? `${falseCount} prior false-report finding(s)`
            : `${falseCount} prior false-report findings`
  };
}

export function assessForwardedReport({
  origin = {},
  content = '',
  analysis = {},
  priorEvidence = [],
  priorEvidenceLookup = 'not_checked',
  corroboration = 0,
  reliability = {}
} = {}) {
  const contentResult = contentAssessment({ content, analysis });
  const prior = origin.attributable
    ? summarizePriorEvidence(priorEvidence)
    : { count: 0, stale: 0, bonus: 0, reasons: [], error: '' };
  const corroborationCount = Math.max(0, Math.min(2, Number(corroboration) || 0));
  const corroborationBonus = corroborationCount * 5;
  const reliabilityWeight = Math.max(-5, Math.min(5, Number(reliability.weight) || 0));
  const score = Math.max(0, Math.min(100, contentResult.score + prior.bonus + corroborationBonus + reliabilityWeight));
  let label = 'insufficient-evidence';
  if (score >= 70 && (contentResult.score >= 40 || prior.count > 0)) label = 'suspicious';
  else if (score >= 40 || prior.count > 0) label = 'needs-review';
  const reasons = [...contentResult.reasons, ...prior.reasons];
  if (priorEvidenceLookup === 'unavailable') reasons.push('prior-evidence lookup unavailable; absence of a match was not assumed');
  if (priorEvidenceLookup === 'partial') reasons.push('prior-evidence lookup returned a truncated result; no complete-history claim is made');
  if (prior.stale) reasons.push(`${prior.stale} stale reviewed signal(s) were ignored`);
  if (corroborationCount) reasons.push(`${corroborationCount} prior locally substantiated report(s); independence unverified`);
  reasons.push(`submitter history: ${reliability.label || 'new reporter (neutral)'} (bounded weight ${reliabilityWeight})`);
  if (!origin.attributable) reasons.push('no Telegram-verifiable original user ID; this is an informational content report only');
  if (corroborationBonus || reliabilityWeight || prior.bonus) {
    reasons.push(`bounded score adjustments: prior evidence +${prior.bonus}, corroboration +${corroborationBonus}, submitter ${reliabilityWeight >= 0 ? '+' : ''}${reliabilityWeight}`);
  }
  return {
    label,
    score,
    contentScore: contentResult.score,
    contentSeverity: contentResult.severity,
    contentContext: contentResult.benignContext,
    indicators: contentResult.indicators,
    scamType: contentResult.scamType,
    tradingSolicitation: contentResult.tradingSolicitation,
    attribution: {
      attributable: Boolean(origin.attributable),
      originType: origin.originType || 'missing',
      limitation: origin.limitation || ''
    },
    priorEvidence: {
      count: prior.count,
      stale: prior.stale,
      bonus: prior.bonus,
      lookup: priorEvidenceLookup
    },
    corroboration: {
      count: corroborationCount,
      bonus: corroborationBonus,
      independence: 'unverified'
    },
    reporter: {
      bucket: reliability.bucket || 'new',
      label: reliability.label || 'new reporter (neutral)',
      weight: reliabilityWeight,
      finalOutcomes: Number(reliability.totalFinalOutcomes || 0)
    },
    reasons,
    confirmed: false,
    sanction: false,
    publication: 'none',
    recommended_action: 'local_review'
  };
}

export function formatForwardedReceipt({
  reportId = '',
  duplicate = false,
  origin = {},
  mode = 'private'
} = {}) {
  if (mode === 'group') {
    return duplicate
      ? 'Thanks—this report is already saved for automated assessment and wasn’t counted again. Raw content stays private; only a sanitized finding may be shared if evidence is sufficient.'
      : 'Thanks for flagging this—report saved for automated assessment. Raw content stays private; only a sanitized finding may be shared if evidence is sufficient.';
  }
  const saved = duplicate
    ? `Thanks—this report is already saved as ${reportId}, so it wasn’t counted again.`
    : `Thanks for flagging this. Report saved as ${reportId}; this is a suspected report, not a confirmed scam.`;
  const identity = origin.attributable && origin.target?.id
    ? ''
    : origin.originType === 'hidden_user'
      ? 'Telegram hid the sender, so this is a message report—not an identified account.'
      : 'This has no Telegram-verifiable individual sender, so this is a message report—not an identified account.';
  return [saved, identity, 'Raw content and your identity stay private; I’ll assess it automatically and may share only a sanitized finding if evidence is sufficient.'].filter(Boolean).join(' ');
}

export function formatForwardedDenial(reason = '', retryAfterMs = 0) {
  const retryMinutes = Math.max(1, Math.ceil(Number(retryAfterMs || 0) / 60000));
  const reasons = {
    submitter_burst: `Too many forwards in a short period. Try again in about ${retryMinutes} minutes.`,
    submitter_daily: 'Daily accepted-forward limit reached for this account. Try again later.',
    target_daily: 'This original sender already has the daily maximum of provisional reports. No new entry was created.',
    global_daily: 'The bot reached its daily intake limit. No entry was created.',
    queue_full: 'The local report queue is full. No entry was created; try again later.',
    storage_error: 'The private store is temporarily unavailable, so this report was not queued. Local group moderation is unaffected.',
    unsupported: 'Send a report with text or a caption. Media-only reports cannot be assessed without downloading the file, which this bot does not do.',
    self_forward: 'You reported your own message. No user was added and no reporter credit was recorded.',
    bot_origin: 'The original sender is a bot account. It cannot be added as a user claim.',
    missing_origin: 'Telegram did not provide a verifiable original sender for this message. No user was invented.',
    conflict: 'Forward metadata conflicted, so no user identity was claimed. The content can be forwarded again as a fresh message if needed.'
  };
  return reasons[reason] || 'This forward was not accepted. No queue entry was created.';
}

export function formatForwardedReviewDetail(report = {}) {
  const assessment = report.assessment || {};
  const curation = report.curation || {};
  const target = report.target_user_id ? `user ID ${report.target_user_id}` : 'no verifiable user ID';
  const automated = curation.category
    ? `Automated: ${curation.category} (${curation.status || 'unknown'}, ruleset ${curation.ruleset_version || 'unknown'}, ${curation.assessed_at || 'not assessed'}). Human verified: no.`
    : 'Automated: not yet assessed. Human verified: no.';
  return [
    `Forwarded report ${report.report_id}`,
    `Status: ${report.status} · created ${report.created_at} · target ${target}`,
    `Origin: ${report.origin_type} · assessment ${assessment.label || 'unknown'} (${assessment.score ?? 0}/100)`,
    `Attribution: ${assessment.attribution?.limitation || 'not recorded'}`,
    automated,
    `Automated reasons: ${(curation.reasons || []).slice(0, 4).join('; ') || 'none recorded'}`,
    `Factors: ${(assessment.reasons || []).slice(0, 5).join('; ') || 'none recorded'}`,
    `Prior evidence: ${assessment.priorEvidence?.count || 0} (lookup ${assessment.priorEvidence?.lookup || 'unknown'}) · corroboration ${assessment.corroboration?.count || 0}`,
    `Reporter bucket: ${assessment.reporter?.bucket || 'new'}`,
    `Content excerpt: ${boundedString(String(report.content_text || '').replace(/\s+/g, ' '), 500) || '(expired or empty)'}`,
    '',
    'Optional local operator override from this private chat:',
    `/forwarded ${report.report_id} substantiated [reason]`,
    `/forwarded ${report.report_id} unsubstantiated [reason]`,
    `/forwarded ${report.report_id} false [reason]`,
    `/forwarded ${report.report_id} reverse [reason]`,
    'Automated assessment is local suspected data, not human verification. An operator decision never creates a global blacklist, sanction, federation, skill record, or notification to the accused. A substantiated decision can append only this report’s sanitized report-scoped revision; false/reverse can append a withdrawal when a sent revision exists.'
  ].join('\n');
}
