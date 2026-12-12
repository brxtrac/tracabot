import { createHash } from 'node:crypto';
import { normalizeExactHostname } from './campaign-detector.js';
import { extractDomains, extractPatterns, extractWallets } from './dkg-client.js';
import {
  PUBLIC_ALIAS_HASH_RE,
  normalizePublicDomain,
  normalizePublicWallet,
  publicTelegramAliasHash
} from './public-identifiers.js';

export const COMMUNITY_EVIDENCE_SCHEMA = 'tracabot-community-evidence-v2';
export const COMMUNITY_EVIDENCE_AUDIENCE = 'shared-working-memory';
export const REPORT_PUBLICATION_POLICY_VERSION = 'tracabot-report-publication-v1';
export const REPORT_PUBLICATION_CATEGORIES = Object.freeze(['possible_impersonation', 'possible_scam_attempt']);
export const COMMUNITY_EVIDENCE_LIMITS = Object.freeze({
  batch: 5,
  maxAttempts: 3,
  backoffMs: [5 * 60 * 1000, 30 * 60 * 1000, 2 * 60 * 60 * 1000],
  maxExcerptChars: 160,
  defaultTtlMs: 180 * 24 * 60 * 60 * 1000
});

const USER_ID_RE = /^[1-9]\d{0,19}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const WALLET_RE = /^(?:0x[a-fA-F0-9]{40}|(?:bc1|BC1)[ac-hj-np-zAC-HJ-NP-Z02-9]{25,62}|T[1-9A-HJ-NP-Za-km-z]{33}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|[1-9A-HJ-NP-Za-km-z]{32,44})$/;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const PHONE_RE = /(?<!\d)(?:\+?\d[\s().-]?){7,15}\d(?!\d)/g;
const URL_RE = /\b(?:https?:\/\/|www\.)\S+/gi;
const MENTION_RE = /(^|\s)@[A-Za-z0-9_]{3,32}\b/g;
const FORBIDDEN_KEYS = new Set([
  'content_text', 'raw_text', 'raw_content', 'message_text', 'caption',
  'reporter_id', 'submitter_id', 'reviewer_id', 'target_user_id', 'target_username',
  'telegram_user_id', 'telegram_chat_id', 'chat_id', 'chat_title', 'username',
  'first_name', 'last_name', 'source_message_id', 'message_id', 'entities',
  'screenshot', 'file_id', 'attachment', 'email', 'phone', 'token', 'api_key',
  'authorization', 'cookie'
]);
const ALLOWED_VERIFICATION = new Set([
  'automated_local',
  'telegram_message_origin',
  'group_reply_origin',
  'telegram_chat_member_actor',
  'local_human_review',
  'unknown'
]);
const ALLOWED_SOURCE_TYPES = new Set([
  'forwarded_private_report',
  'group_reply_report',
  'native_admin_ban',
  'native_admin_unban',
  'bot_moderation_action',
  'automated_assessment',
  'local_human_review'
]);
const ALLOWED_STATES = new Set(['active', 'withdrawn', 'corrected']);
const ALLOWED_AUTHORITY_CLASSES = new Set(['curator_promotion']);
const ALLOWED_CERTAINTY = new Set(['exact_stable_id', 'content_only']);
const ALLOWED_KEYS = new Set([
  'schema_version', 'claim_id', 'revision', 'state', 'origin', 'platform',
  'source_type', 'source_time', 'recorded_at', 'subject', 'type', 'exact',
  'attributable', 'identity_certainty', 'alias_hashes', 'evidence', 'classes',
  'reasons', 'indicators', 'domains', 'wallets', 'patterns', 'templates',
  'telegram_targets', 'content_digest', 'safe_excerpt', 'excerpt_permitted',
  'observed_action', 'inferred_finding', 'ban_context', 'category', 'severity',
  'score', 'observed_message_count', 'text_message_count', 'chats_observed',
  'prior_bans', 'behavior_flags', 'causal_link', 'provenance', 'root_ids',
  'authority', 'issuer', 'authority_class', 'instance_id', 'verification',
  'admin_verified', 'human_verified', 'scope', 'community_id', 'policy_id',
  'audience', 'consent', 'policy_version', 'confidence', 'content',
  'independence', 'authentication', 'source_authenticity', 'coverage',
  'partial', 'prior_evidence_lookup', 'limitations', 'freshness', 'observed_at',
  'expires_at', 'correction', 'corrects_claim_id', 'supersedes_revision', 'reason'
]);

function sha256(value = '') {
  return createHash('sha256').update(String(value)).digest('hex');
}

function bounded(value = '', max = 300) {
  return String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

function projectionIssuer(config = {}) {
  return bounded(config.graphProjectionIssuer || config.agentDid || 'did:dkg:agent:tracabot', 160);
}

function boundedList(values = [], limit = 8, max = 160) {
  return [...new Set((Array.isArray(values) ? values : [])
    .map((value) => bounded(value, max))
    .filter(Boolean))].slice(0, limit);
}

function numeric(value = '') {
  const text = String(value ?? '').trim();
  return USER_ID_RE.test(text) ? text : '';
}

function iso(value = '') {
  const parsed = Date.parse(String(value || ''));
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : '';
}

function clamp(value = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(0, Math.min(100, Math.round(number))) : 0;
}

export function evidenceClaimId(kind = '', value = '') {
  return `claim_${sha256(`${kind}:${value}`).slice(0, 24)}`;
}

export function normalizeEvidenceSubject(value = {}) {
  if (!value || typeof value !== 'object') return { type: 'none', exact: '', attributable: false };
  const type = String(value.type || '').toLowerCase();
  const exact = String(value.exact ?? value.id ?? '').trim();
  if (type === 'telegram_user') {
    const id = numeric(exact);
    return id ? { type: 'telegram_user', exact: id, attributable: true } : { type: 'none', exact: '', attributable: false };
  }
  if (type === 'domain') {
    const domain = exact.toLowerCase().replace(/\.$/, '');
    return DOMAIN_RE.test(domain) ? { type: 'domain', exact: domain, attributable: true } : { type: 'none', exact: '', attributable: false };
  }
  if (type === 'wallet') {
    return WALLET_RE.test(exact) ? { type: 'wallet', exact, attributable: true } : { type: 'none', exact: '', attributable: false };
  }
  if (type === 'content') {
    return exact ? { type: 'content', exact: `content:${sha256(exact).slice(0, 24)}`, attributable: false } : { type: 'none', exact: '', attributable: false };
  }
  return { type: 'none', exact: '', attributable: false };
}

/** Strip common personal identifiers from an optional graph excerpt. */
export function safeEvidenceExcerpt(value = '') {
  return bounded(String(value || '')
    .replace(URL_RE, '[link]')
    .replace(EMAIL_RE, '[email]')
    .replace(PHONE_RE, '[number]')
    .replace(MENTION_RE, ' [mention]')
    .replace(/\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40})\b/g, '[identifier]'), COMMUNITY_EVIDENCE_LIMITS.maxExcerptChars);
}

function sourceTypeForReport(report = {}) {
  const origin = String(report.origin_type || '');
  if (origin.startsWith('group_reply')) return 'group_reply_report';
  return 'forwarded_private_report';
}

function reportVerification(report = {}) {
  return ['substantiated'].includes(String(report.status || ''))
    ? 'local_human_review'
    : 'automated_local';
}

function reportState(report = {}) {
  return ['reversed', 'false_report'].includes(String(report.status || '')) ? 'withdrawn' : 'active';
}

function reportRevision(report = {}) {
  if (reportState(report) === 'withdrawn') return 3;
  return report.status === 'substantiated' ? 2 : 1;
}

function reportRecordCategory(record = {}) {
  return (record.evidence?.classes || []).find((item) => REPORT_PUBLICATION_CATEGORIES.includes(item)) || '';
}

function reportProjectionSignature(record = {}) {
  return [
    String(record.state || ''),
    String(record.authority?.verification || ''),
    record.authority?.human_verified === true ? 'human' : 'automated',
    reportRecordCategory(record)
  ].join('|');
}

function reportSubjectMatches(record = {}, report = {}) {
  const target = numeric(report.target_user_id);
  return target
    ? record.subject?.type === 'telegram_user' && record.subject?.exact === target
    : record.subject?.type === 'content'
      && record.subject?.exact === `content:${String(report.content_fingerprint || '').slice(0, 24)}`;
}

function contentIndicators(content = '') {
  const text = String(content || '').replace(EMAIL_RE, ' ').replace(MENTION_RE, ' ');
  return {
    domains: extractDomains(text).slice(0, 8),
    wallets: extractWallets(text).slice(0, 8),
    patterns: extractPatterns(text).slice(0, 8)
  };
}

function reportReasons(report = {}, assessment = {}, curation = {}) {
  const reasons = [];
  if (curation.reasons?.length) reasons.push(...curation.reasons);
  if (assessment.indicators?.length) reasons.push(`content indicators: ${assessment.indicators.slice(0, 6).join(', ')}`);
  if (assessment.attribution?.attributable === false) reasons.push('content-only report; no Telegram-verifiable individual user ID');
  if (curation.category) reasons.push(`automated category: ${curation.category}; not human verified`);
  if (report.status === 'substantiated') reasons.push('a local human review substantiated this provisional report; the claim remains scoped to this community');
  if (report.content_truncated) reasons.push('reported content was truncated at the intake bound');
  if (report.status === 'reversed' || report.status === 'false_report') reasons.push('a later local correction withdrew the provisional report');
  return boundedList(reasons, 8, 240);
}

/**
 * Build a local structured record for a provisional report. The record contains
 * no raw content unless an operator explicitly permits a sanitized excerpt.
 * Reports admitted under the report publication policy use an opaque
 * report-scoped audience instead of the source chat id or source consent.
 */
export function reportEvidenceRecord(report = {}, {
  config = {},
  now = Date.now(),
  excerptPermitted = false,
  revisionOverride = 0,
  revisionReason = ''
} = {}) {
  const assessment = report.assessment || {};
  const curation = report.curation || {};
  const target = numeric(report.target_user_id);
  const reportSpecific = report.publication_policy === REPORT_PUBLICATION_POLICY_VERSION;
  const recordedAt = iso(report.created_at) || new Date(now).toISOString();
  const sourceTime = Number(report.origin_date) > 0
    ? new Date(Number(report.origin_date) * 1000).toISOString()
    : recordedAt;
  const expiresAt = iso(report.metadata_expires_at)
    || new Date(Date.parse(recordedAt) + COMMUNITY_EVIDENCE_LIMITS.defaultTtlMs).toISOString();
  const verification = reportVerification(report);
  const state = reportState(report);
  const baseRevision = reportRevision(report);
  const revision = Number.isInteger(revisionOverride) && revisionOverride > 0
    ? Math.max(revisionOverride, baseRevision)
    : baseRevision;
  const claimId = evidenceClaimId('telegram_report', report.report_id || report.fingerprint || report.content_fingerprint || '');
  const communityRef = reportSpecific
    ? `report:${sha256(`report-scope:${report.report_id || report.content_fingerprint || claimId}`).slice(0, 24)}`
    : String(report.source_chat_id || '');
  const indicators = contentIndicators(report.content_text);
  return {
    schema_version: COMMUNITY_EVIDENCE_SCHEMA,
    claim_id: claimId,
    revision,
    state,
    origin: {
      platform: 'telegram',
      source_type: sourceTypeForReport(report),
      source_time: sourceTime,
      recorded_at: recordedAt
    },
    subject: target
      ? { type: 'telegram_user', exact: target, attributable: true, identity_certainty: 'exact_stable_id' }
      : { type: 'content', exact: `content:${String(report.content_fingerprint || '').slice(0, 24)}`, attributable: false, identity_certainty: 'content_only' },
    evidence: {
      classes: boundedList([
        'content_report',
        ...(curation.category ? [curation.category] : []),
        ...(assessment.indicators || []).map((item) => `indicator:${item}`).slice(0, 6)
      ], 10),
      reasons: reportReasons(report, assessment, curation),
      indicators: {
        domains: boundedList(indicators.domains, 8, 253),
        wallets: boundedList(indicators.wallets, 8, 128),
        patterns: boundedList(indicators.patterns, 8, 64)
      },
      content_digest: String(report.content_fingerprint || '').slice(0, 64),
      safe_excerpt: !reportSpecific && excerptPermitted ? safeEvidenceExcerpt(report.content_text) : '',
      excerpt_permitted: !reportSpecific && excerptPermitted === true,
      observed_action: 'report_submitted',
      inferred_finding: 'none',
      root_ids: boundedList([claimId], 20, 96)
    },
    authority: {
      issuer: projectionIssuer(config),
      authority_class: 'curator_promotion',
      instance_id: bounded(config.instanceId || '', 64),
      verification,
      admin_verified: false,
      human_verified: verification === 'local_human_review'
    },
    scope: {
      community_id: communityRef,
      policy_id: reportSpecific ? REPORT_PUBLICATION_POLICY_VERSION : bounded(config.policyId || 'default', 64),
      audience: COMMUNITY_EVIDENCE_AUDIENCE,
      consent: reportSpecific ? 'report_specific' : 'explicit',
      policy_version: COMMUNITY_EVIDENCE_SCHEMA
    },
    confidence: {
      content: clamp(assessment.contentScore ?? assessment.score ?? 0),
      independence: clamp((assessment.corroboration?.count || 0) * 20),
      authentication: verification === 'local_human_review' ? 100 : 0,
      source_authenticity: assessment.attribution?.attributable ? 100 : 60
    },
    coverage: {
      partial: assessment.priorEvidence?.lookup === 'partial' || report.content_truncated === true,
      prior_evidence_lookup: bounded(assessment.priorEvidence?.lookup || 'not_checked', 32),
      limitations: boundedList([
        report.content_truncated ? 'reported content was truncated' : '',
        assessment.attribution?.limitation || '',
        assessment.priorEvidence?.lookup === 'unavailable' ? 'prior-evidence lookup unavailable; absence was not assumed' : '',
        reportSpecific ? 'report-scoped publication; source-community consent was not used' : '',
        reportSpecific && !report.source_chat_id ? 'the forward wrapper did not expose a source community, so source-group opt-out could not be evaluated' : ''
      ], 6, 240)
    },
    freshness: {
      observed_at: sourceTime,
      expires_at: expiresAt
    },
    correction: {
      corrects_claim_id: '',
      supersedes_revision: revision > 1 ? revision - 1 : 0,
      reason: state === 'withdrawn'
        ? 'local report correction or reversal'
        : revisionReason
          ? bounded(revisionReason, 200)
          : revision > 1
            ? 'local human review substantiated the provisional report'
            : ''
    }
  };
}

function banReasonClass(context = {}) {
  const category = String(context.category || 'unknown');
  return category === 'unknown' ? 'admin_enforcement' : `admin_enforcement_context_${category}`;
}

const TEMPLATE_FP_RE = /^tpl_sha256:[a-f0-9]{12,64}$/;
const TG_TARGET_REF_RE = /^tg_target_sha256:[a-f0-9]{12,64}$/;

function extractTargetAliasHashes(event = {}) {
  const candidates = [];
  const collectUser = (user) => {
    if (!user || typeof user !== 'object') return;
    if (user.username) candidates.push(user.username);
    if (user.first_name) candidates.push(user.first_name);
    if (user.first_name && user.last_name) candidates.push(`${user.first_name} ${user.last_name}`);
  };
  collectUser(event.user);
  collectUser(event.payload?.target);
  collectUser(event.payload?.reviewed_target);
  if (event.payload?.reported_alias) candidates.push(event.payload.reported_alias);
  if (Array.isArray(event.payload?.target_aliases)) candidates.push(...event.payload.target_aliases);
  const hashes = new Set();
  for (const item of candidates) {
    const hash = publicTelegramAliasHash(item);
    if (hash) hashes.add(hash);
  }
  if (Array.isArray(event.payload?.public_alias_hashes)) {
    for (const h of event.payload.public_alias_hashes) {
      if (PUBLIC_ALIAS_HASH_RE.test(String(h || ''))) hashes.add(String(h));
    }
  }
  return [...hashes].slice(0, 8);
}

function sanitizeBanIndicators(payload = {}, banContext = {}) {
  const domains = boundedList([
    ...(banContext.indicators?.domains || []),
    ...(payload.domains || []),
    ...(payload.exact_hostnames || [])
  ].map((item) => normalizePublicDomain(item) || normalizeExactHostname(item)).filter((d) => DOMAIN_RE.test(d)), 8, 253);
  const wallets = boundedList([
    ...(banContext.indicators?.wallets || []),
    ...(payload.wallets || [])
  ].map((item) => normalizePublicWallet(item) || (WALLET_RE.test(String(item || '').trim()) ? String(item).trim() : '')).filter(Boolean), 8, 128);
  const patterns = boundedList([
    ...(banContext.indicators?.patterns || []),
    ...(payload.patterns || [])
  ], 8, 64);
  const templates = boundedList([
    ...(banContext.indicators?.templates || []),
    ...(payload.templates || [])
  ].map((v) => String(v || '').trim()).filter((v) => TEMPLATE_FP_RE.test(v)), 8, 96);
  const telegramTargets = boundedList([
    ...(banContext.indicators?.telegram_targets || []),
    ...(payload.telegram_target_refs || [])
  ].map((v) => String(v || '').trim()).filter((v) => TG_TARGET_REF_RE.test(v)), 8, 96);
  return {
    domains,
    wallets,
    patterns,
    ...(templates.length ? { templates } : {}),
    ...(telegramTargets.length ? { telegram_targets: telegramTargets } : {})
  };
}

function sanitizeBanContextSummary(banContext = {}) {
  if (!banContext || typeof banContext !== 'object') return null;
  const hasSignals = (banContext.category && banContext.category !== 'unknown')
    || Number(banContext.observed_message_count || 0) > 0
    || Number(banContext.history?.prior_bans || 0) > 0
    || (banContext.behavior_flags?.length || 0) > 0
    || (banContext.indicators?.domains?.length || 0) > 0
    || (banContext.indicators?.wallets?.length || 0) > 0
    || (banContext.indicators?.patterns?.length || 0) > 0;
  if (!hasSignals) return null;
  return {
    category: bounded(banContext.category || 'unknown', 64),
    severity: bounded(banContext.severity || 'unknown', 32),
    score: clamp(banContext.confidence || 0),
    observed_message_count: Math.max(0, Math.min(1000, Number(banContext.observed_message_count) || 0)),
    text_message_count: Math.max(0, Math.min(1000, Number(banContext.text_message_count) || 0)),
    chats_observed: Math.max(0, Math.min(50, Number(banContext.chats_observed) || 0)),
    prior_bans: Math.max(0, Math.min(1000, Number(banContext.history?.prior_bans) || 0)),
    behavior_flags: boundedList(banContext.behavior_flags || [], 5, 64),
    causal_link: 'unverified',
    provenance: 'recent_pre_ban_context'
  };
}

/** Build a structured, non-accusatory record from a native admin ban event. */
export function banEvidenceRecord(event = {}, { config = {}, now = Date.now(), excerptPermitted = false } = {}) {
  const payload = event.payload || {};
  const target = numeric(payload.target?.id || event.user?.id);
  const banContext = payload.ban_context || {};
  const recordedAt = iso(event.timestamp) || new Date(now).toISOString();
  const occurredAt = iso(payload.occurred_at) || recordedAt;
  const claimId = evidenceClaimId('native_admin_ban', event.id || '');
  const indicators = sanitizeBanIndicators(payload, banContext);
  const banContextSummary = sanitizeBanContextSummary(banContext);
  const aliasHashes = extractTargetAliasHashes(event);
  const reasons = boundedList([
    'Telegram chat_member observed a live ban transition by a community administrator',
    'ban reason was not provided through the Telegram Bot API',
    'pre-ban context is not the cause of the enforcement',
    banContext.category && banContext.category !== 'unknown' ? `recent observed context category: ${banContext.category}` : '',
    banContext.partial ? 'observed pre-ban context was partial' : ''
  ], 8, 240);
  return {
    schema_version: COMMUNITY_EVIDENCE_SCHEMA,
    claim_id: claimId,
    revision: 1,
    state: 'active',
    origin: {
      platform: 'telegram',
      source_type: 'native_admin_ban',
      source_time: occurredAt,
      recorded_at: recordedAt
    },
    subject: target
      ? {
          type: 'telegram_user',
          exact: target,
          attributable: true,
          identity_certainty: 'exact_stable_id',
          ...(aliasHashes.length ? { alias_hashes: aliasHashes } : {})
        }
      : {
          type: 'content',
          exact: `content:${sha256(event.id || '')}`,
          attributable: false,
          identity_certainty: 'content_only',
          ...(aliasHashes.length ? { alias_hashes: aliasHashes } : {})
        },
    evidence: {
      classes: boundedList([banReasonClass(banContext), 'native_admin_enforcement'], 6),
      reasons,
      indicators,
      ...(banContextSummary ? { ban_context: banContextSummary } : {}),
      content_digest: sha256(event.id || '').slice(0, 64),
      safe_excerpt: '',
      excerpt_permitted: false,
      observed_action: 'ban',
      inferred_finding: 'none',
      root_ids: boundedList([claimId, event.id], 20, 96)
    },
    authority: {
      issuer: projectionIssuer(config),
      authority_class: 'curator_promotion',
      instance_id: bounded(payload.instance_id || config.instanceId || '', 64),
      verification: 'telegram_chat_member_actor',
      admin_verified: false,
      human_verified: false
    },
    scope: {
      community_id: String(event.chat?.id || ''),
      policy_id: bounded(payload.policy_id || config.policyId || 'default', 64),
      audience: COMMUNITY_EVIDENCE_AUDIENCE,
      consent: 'explicit',
      policy_version: COMMUNITY_EVIDENCE_SCHEMA
    },
    confidence: {
      content: 0,
      independence: 0,
      authentication: 0,
      source_authenticity: 100
    },
    coverage: {
      partial: banContext.partial === true,
      prior_evidence_lookup: 'not_checked',
      limitations: boundedList([
        'the Telegram Bot API supplies no ban reason, Recent Actions, or pre-install history',
        banContext.observed_message_count ? `observed messages before ban: ${Number(banContext.observed_message_count)}` : 'no pre-ban messages observed',
        banContext.causal_link ? `context label: ${banContext.causal_link}` : ''
      ], 5, 240)
    },
    freshness: {
      observed_at: occurredAt,
      expires_at: iso(payload.expires_at)
        || new Date(Date.parse(recordedAt) + COMMUNITY_EVIDENCE_LIMITS.defaultTtlMs).toISOString()
    },
    correction: {
      corrects_claim_id: '',
      supersedes_revision: 0,
      reason: ''
    }
  };
}

/** Build a structured record from a bot-mediated or reviewed ban action. */
export function botBanEvidenceRecord(event = {}, { config = {}, now = Date.now() } = {}) {
  const payload = event.payload || {};
  const target = numeric(payload.target?.id || event.user?.id);
  const banContext = payload.ban_context || {};
  const recordedAt = iso(event.timestamp) || new Date(now).toISOString();
  const occurredAt = iso(payload.occurred_at) || recordedAt;
  const claimId = evidenceClaimId('bot_moderation_action', event.id || '');
  const indicators = sanitizeBanIndicators(payload, banContext);
  const banContextSummary = sanitizeBanContextSummary(banContext);
  const aliasHashes = extractTargetAliasHashes(event);
  const sourceLabel = bounded(payload.source || 'bot_moderation_action', 64);
  const isAutoBan = sourceLabel === 'confirmed_campaign_auto_ban' || sourceLabel === 'silent_join_protection';
  const verification = !isAutoBan && payload.admin_verified === true
    ? 'local_human_review'
    : 'automated_local';
  const rawReason = String(payload.reason || '').trim();
  const scrubbedReason = rawReason && rawReason !== 'reason not provided' ? safeEvidenceExcerpt(rawReason) : '';
  const reasons = boundedList([
    `Bot moderation ban executed (${sourceLabel})`,
    scrubbedReason ? `moderation summary: ${scrubbedReason}` : '',
    banContext.category && banContext.category !== 'unknown' ? `recent observed context category: ${banContext.category}` : '',
    indicators.domains.length ? `domains flagged: ${indicators.domains.length}` : '',
    indicators.wallets.length ? `wallets flagged: ${indicators.wallets.length}` : '',
    indicators.patterns.length ? `patterns flagged: ${indicators.patterns.join(', ')}` : ''
  ], 8, 240);
  const safeScamClass = payload.scam_type ? `scam:${bounded(payload.scam_type, 48).replace(/[^a-z0-9_:-]/gi, '_')}` : '';
  const safeSourceClass = `source:${sourceLabel.replace(/[^a-z0-9_:-]/gi, '_')}`;
  const contentConfidence = clamp(payload.confidence ?? banContext.confidence ?? 0);
  const independenceScore = clamp((Array.isArray(payload.evidence_root_ids) ? payload.evidence_root_ids.length : 0) * 20);
  return {
    schema_version: COMMUNITY_EVIDENCE_SCHEMA,
    claim_id: claimId,
    revision: 1,
    state: 'active',
    origin: {
      platform: 'telegram',
      source_type: 'bot_moderation_action',
      source_time: occurredAt,
      recorded_at: recordedAt
    },
    subject: target
      ? {
          type: 'telegram_user',
          exact: target,
          attributable: true,
          identity_certainty: 'exact_stable_id',
          ...(aliasHashes.length ? { alias_hashes: aliasHashes } : {})
        }
      : {
          type: 'content',
          exact: `content:${sha256(event.id || '')}`,
          attributable: false,
          identity_certainty: 'content_only',
          ...(aliasHashes.length ? { alias_hashes: aliasHashes } : {})
        },
    evidence: {
      classes: boundedList([banReasonClass(banContext), 'bot_moderation_ban', safeSourceClass, safeScamClass].filter(Boolean), 8),
      reasons,
      indicators,
      ...(banContextSummary ? { ban_context: banContextSummary } : {}),
      content_digest: sha256(event.id || '').slice(0, 64),
      safe_excerpt: '',
      excerpt_permitted: false,
      observed_action: 'ban',
      inferred_finding: isAutoBan || payload.scam_type === 'confirmed_scam' ? 'corroborated_scam' : 'moderation_ban',
      root_ids: boundedList([claimId, event.id, ...(payload.evidence_root_ids || [])], 20, 96)
    },
    authority: {
      issuer: projectionIssuer(config),
      authority_class: 'curator_promotion',
      instance_id: bounded(payload.instance_id || config.instanceId || '', 64),
      verification,
      admin_verified: false,
      human_verified: verification === 'local_human_review'
    },
    scope: {
      community_id: String(event.chat?.id || payload.target_chat_id || ''),
      policy_id: bounded(payload.policy_id || config.policyId || 'default', 64),
      audience: COMMUNITY_EVIDENCE_AUDIENCE,
      consent: 'explicit',
      policy_version: COMMUNITY_EVIDENCE_SCHEMA
    },
    confidence: {
      content: contentConfidence,
      independence: independenceScore,
      authentication: verification === 'local_human_review' ? 100 : 0,
      source_authenticity: 100
    },
    coverage: {
      partial: banContext.partial === true,
      prior_evidence_lookup: 'not_checked',
      limitations: boundedList([
        verification === 'local_human_review'
          ? 'community admin or moderation command confirmed this ban locally'
          : 'automated bot moderation enforcement; local community context only',
        banContext.observed_message_count ? `observed messages before ban: ${Number(banContext.observed_message_count)}` : 'no pre-ban messages observed'
      ], 5, 240)
    },
    freshness: {
      observed_at: occurredAt,
      expires_at: iso(payload.expires_at)
        || new Date(Date.parse(recordedAt) + COMMUNITY_EVIDENCE_LIMITS.defaultTtlMs).toISOString()
    },
    correction: {
      corrects_claim_id: '',
      supersedes_revision: 0,
      reason: ''
    }
  };
}

/** Build the correction/withdrawal revision for a previously recorded bot moderation ban. */
export function botBanWithdrawalRecord({ banEvent = {}, unbanEvent = {}, config = {}, now = Date.now() } = {}) {
  const base = botBanEvidenceRecord(banEvent, { config, now });
  return {
    ...base,
    revision: 2,
    state: 'withdrawn',
    origin: {
      ...base.origin,
      source_type: unbanEvent?.event_type === 'review_overturned' ? 'local_human_review' : 'native_admin_unban',
      source_time: iso(unbanEvent?.payload?.occurred_at || unbanEvent?.timestamp) || new Date(now).toISOString(),
      recorded_at: iso(unbanEvent?.timestamp) || new Date(now).toISOString()
    },
    evidence: {
      ...base.evidence,
      classes: boundedList([...base.evidence.classes, 'enforcement_withdrawn'], 8),
      reasons: boundedList([
        ...base.evidence.reasons,
        'a later admin unban or overturned review withdrew the prior ban claim'
      ], 10, 240),
      observed_action: 'unban',
      inferred_finding: 'none'
    },
    correction: {
      corrects_claim_id: base.claim_id,
      supersedes_revision: 1,
      reason: 'ban overturned or unbanned'
    }
  };
}

/** Build the correction/withdrawal revision for a previously recorded ban. */
export function banWithdrawalRecord({ banEvent = {}, unbanEvent = {}, config = {}, now = Date.now() } = {}) {
  const base = banEvidenceRecord(banEvent, { config, now });
  return {
    ...base,
    revision: 2,
    state: 'withdrawn',
    origin: {
      ...base.origin,
      source_type: 'native_admin_unban',
      source_time: iso(unbanEvent?.payload?.occurred_at || unbanEvent?.timestamp) || new Date(now).toISOString(),
      recorded_at: iso(unbanEvent?.timestamp) || new Date(now).toISOString()
    },
    evidence: {
      ...base.evidence,
      classes: boundedList([...base.evidence.classes, 'enforcement_withdrawn'], 8),
      reasons: boundedList([
        ...base.evidence.reasons,
        'a later Telegram chat_member update showed the ban was lifted; the earlier record is retained as history'
      ], 10, 240),
      observed_action: 'unban',
      inferred_finding: 'none'
    },
    authority: {
      ...base.authority,
      verification: 'telegram_chat_member_actor',
      human_verified: false
    },
    correction: {
      corrects_claim_id: base.claim_id,
      supersedes_revision: 1,
      reason: 'native admin unban observed'
    }
  };
}

/**
 * Convert a confirmed exact-hostname scam campaign cluster into a sanitized
 * tracabot-community-evidence-v2 record with zero raw text, PII, or invites.
 */
export function campaignEvidenceRecord(cluster = {}, { config = {}, now = Date.now(), communityId = '' } = {}) {
  if (!cluster || cluster.status !== 'confirmed_campaign') return null;
  const hostname = normalizeExactHostname(
    cluster.exactHostnames?.[0]
    || (cluster.indicatorType === 'domain' ? cluster.indicatorValue : '')
  );
  if (!hostname || !DOMAIN_RE.test(hostname)) return null;
  const claimId = evidenceClaimId('campaign_domain', hostname);
  const nowIso = new Date(now).toISOString();
  const observedAt = iso(cluster.firstSeenAt) || nowIso;
  const domains = boundedList([hostname, ...(cluster.exactHostnames || []).map(normalizeExactHostname)], 8, 253)
    .filter((item) => DOMAIN_RE.test(item));
  const wallets = boundedList((cluster.wallets || []).filter((item) => WALLET_RE.test(String(item || ''))), 8, 128);
  const patterns = boundedList(cluster.patterns || [], 8, 64);
  const humanVerified = Number(cluster.adminVerifiedCount || 0) > 0;
  return {
    schema_version: COMMUNITY_EVIDENCE_SCHEMA,
    claim_id: claimId,
    revision: Math.max(1, Number(cluster.revision || 1)),
    state: 'active',
    origin: {
      platform: 'telegram',
      source_type: 'automated_assessment',
      source_time: observedAt,
      recorded_at: nowIso
    },
    subject: {
      type: 'domain',
      exact: hostname,
      attributable: true,
      identity_certainty: 'exact_stable_id'
    },
    evidence: {
      classes: boundedList(['coordinated_scam_campaign', cluster.scamType || ''].filter(Boolean), 10),
      reasons: boundedList(cluster.reasons || [`Confirmed scam campaign targeting ${hostname}`], 8, 240),
      indicators: {
        domains,
        wallets,
        patterns
      },
      content_digest: sha256(`${cluster.campaignKey || hostname}:${hostname}`).slice(0, 64),
      safe_excerpt: '',
      excerpt_permitted: false,
      observed_action: 'campaign_detected',
      inferred_finding: 'corroborated_scam_campaign',
      root_ids: boundedList([claimId, ...(cluster.evidenceRootIds || [])], 20, 96)
    },
    authority: {
      issuer: projectionIssuer(config),
      authority_class: 'curator_promotion',
      instance_id: bounded(config.instanceId || '', 64),
      verification: humanVerified ? 'local_human_review' : 'automated_local',
      admin_verified: false,
      human_verified: humanVerified
    },
    scope: {
      community_id: String(communityId || cluster.affectedCommunityIds?.[0] || config.communityId || ''),
      policy_id: bounded(config.policyId || 'default', 64),
      audience: COMMUNITY_EVIDENCE_AUDIENCE,
      consent: 'explicit',
      policy_version: COMMUNITY_EVIDENCE_SCHEMA
    },
    confidence: {
      content: clamp(cluster.confidence || 0),
      independence: clamp((cluster.independentRootCount || 0) * 25),
      authentication: (Number(cluster.adminVerifiedCount || 0) > 0 || Number(cluster.creatorVerifiedCount || 0) > 0) ? 100 : 0,
      source_authenticity: 100
    },
    coverage: {
      partial: false,
      prior_evidence_lookup: Number(cluster.dkgRootCount || 0) > 0 ? 'available' : 'not_checked',
      limitations: [
        'Sanitized exact-hostname campaign advisory for context and review; not a remote firewall rule or automatic cross-community ban instruction.',
        'Exact hostname match only; never expands subdomains or parent domains.'
      ]
    },
    freshness: {
      observed_at: observedAt,
      expires_at: new Date(now + 30 * 24 * 60 * 60 * 1000).toISOString()
    },
    correction: {
      corrects_claim_id: '',
      supersedes_revision: 0,
      reason: ''
    }
  };
}

function scanForbidden(value, path, errors) {
  if (value === null || value === undefined) return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => scanForbidden(item, `${path}[${index}]`, errors));
    return;
  }
  if (typeof value !== 'object') return;
  for (const [key, item] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.has(String(key).toLowerCase())) errors.push(`forbidden field ${path}.${key}`);
    if (!ALLOWED_KEYS.has(String(key))) errors.push(`unknown field ${path}.${key}`);
    scanForbidden(item, `${path}.${key}`, errors);
  }
}

/**
 * Final serializer boundary. No projection may bypass this check before a graph
 * write. It rejects private/unknown fields, unsupported audiences, missing
 * consent, unsafe excerpts and forged authority booleans.
 */
export function validateGraphProjection(record = {}, { expectedIssuer = '' } = {}) {
  const errors = [];
  scanForbidden(record, 'record', errors);
  if (record.schema_version !== COMMUNITY_EVIDENCE_SCHEMA) errors.push('unsupported schema_version');
  if (!/^claim_[a-f0-9]{24}$/.test(String(record.claim_id || ''))) errors.push('invalid claim_id');
  if (!Number.isInteger(record.revision) || record.revision < 1) errors.push('invalid revision');
  if (!ALLOWED_STATES.has(record.state)) errors.push('invalid claim state');
  if (!ALLOWED_SOURCE_TYPES.has(record.origin?.source_type)) errors.push('invalid source_type');
  if (!ALLOWED_VERIFICATION.has(record.authority?.verification)) errors.push('invalid verification method');
  if (!ALLOWED_AUTHORITY_CLASSES.has(record.authority?.authority_class)) errors.push('invalid authority_class');
  if (!record.authority?.issuer) errors.push('missing issuer binding');
  if (expectedIssuer && record.authority?.issuer !== expectedIssuer) errors.push('issuer does not match the configured operator identity');
  if (record.authority?.admin_verified === true) errors.push('graph projection cannot assert admin_verified');
  if (record.authority?.human_verified === true && record.authority?.verification !== 'local_human_review') {
    errors.push('human_verified requires local_human_review');
  }
  if (record.scope?.audience !== COMMUNITY_EVIDENCE_AUDIENCE) errors.push('unsupported audience');
  if (!['explicit', 'report_specific'].includes(record.scope?.consent)) errors.push('explicit or report-scoped consent required');
  if (record.scope?.consent === 'report_specific') {
    if (record.scope?.policy_id !== REPORT_PUBLICATION_POLICY_VERSION) errors.push('report-specific consent requires the report publication policy');
    if (!/^report:[a-f0-9]{24}$/.test(String(record.scope?.community_id || ''))) errors.push('report-specific scope must use an opaque reference');
    if (record.evidence?.excerpt_permitted === true || record.evidence?.safe_excerpt) errors.push('report-specific projection cannot include an excerpt');
  }
  if (!record.subject || !['telegram_user', 'domain', 'wallet', 'content'].includes(record.subject.type)) errors.push('invalid subject');
  if (!record.subject?.exact) errors.push('missing subject');
  if (!ALLOWED_CERTAINTY.has(record.subject?.identity_certainty)) errors.push('invalid identity_certainty');
  if (record.subject?.type === 'telegram_user' && !numeric(record.subject.exact)) errors.push('invalid telegram subject');
  if (record.subject?.type === 'domain' && !DOMAIN_RE.test(String(record.subject.exact || ''))) errors.push('invalid domain subject');
  if (record.subject?.type === 'wallet' && !WALLET_RE.test(String(record.subject.exact || ''))) errors.push('invalid wallet subject');
  if (record.subject?.type === 'content' && record.subject.attributable !== false) errors.push('content subject cannot be attributable');
  const exactSubject = ['telegram_user', 'domain', 'wallet'].includes(record.subject?.type);
  if (exactSubject !== (record.subject?.identity_certainty === 'exact_stable_id')) errors.push('identity_certainty does not match subject type');
  if (!Array.isArray(record.evidence?.root_ids) || record.evidence.root_ids.length > 20) errors.push('invalid evidence.root_ids');
  if (record.subject?.alias_hashes !== undefined) {
    if (!Array.isArray(record.subject.alias_hashes) || record.subject.alias_hashes.length > 8
      || record.subject.alias_hashes.some((h) => !PUBLIC_ALIAS_HASH_RE.test(String(h || '')))) {
      errors.push('invalid subject.alias_hashes');
    }
  }
  if (record.evidence?.indicators?.templates !== undefined) {
    if (!Array.isArray(record.evidence.indicators.templates)
      || record.evidence.indicators.templates.some((t) => !TEMPLATE_FP_RE.test(String(t || '')))) {
      errors.push('invalid indicator templates');
    }
  }
  if (record.evidence?.indicators?.telegram_targets !== undefined) {
    if (!Array.isArray(record.evidence.indicators.telegram_targets)
      || record.evidence.indicators.telegram_targets.some((t) => !TG_TARGET_REF_RE.test(String(t || '')))) {
      errors.push('invalid indicator telegram_targets');
    }
  }
  if (record.evidence?.excerpt_permitted === true) {
    if (!record.evidence?.safe_excerpt) errors.push('excerpt_permitted requires safe_excerpt');
    if (String(record.evidence.safe_excerpt).length > COMMUNITY_EVIDENCE_LIMITS.maxExcerptChars) errors.push('excerpt too long');
    if (new RegExp(EMAIL_RE.source, 'i').test(record.evidence.safe_excerpt) || new RegExp(PHONE_RE.source).test(record.evidence.safe_excerpt) || new RegExp(URL_RE.source, 'i').test(record.evidence.safe_excerpt) || /@[A-Za-z0-9_]{3,32}/.test(record.evidence.safe_excerpt)) {
      errors.push('unsafe excerpt content');
    }
  }
  for (const key of ['content', 'independence', 'authentication', 'source_authenticity']) {
    const value = record.confidence?.[key];
    if (!Number.isFinite(Number(value)) || Number(value) < 0 || Number(value) > 100) errors.push(`invalid confidence.${key}`);
  }
  if (record.correction?.supersedes_revision && record.correction.supersedes_revision >= record.revision) {
    errors.push('correction must supersede an earlier revision');
  }
  return { ok: errors.length === 0, errors: [...new Set(errors)] };
}

export function sharingConsentFor(chatId = '', { config = {}, store = null } = {}) {
  const id = String(chatId || '');
  if (!id) return false;
  if ((config.artifactOptOutChats || []).map(String).includes(id)) return false;
  const setting = store?.getCommunityShareConsent?.(id);
  if (setting === false) return false;
  if ((config.shareConsentChats || []).map(String).includes(id)) return true;
  if ((config.hostedGroupAllowlist || []).map(String).includes(id) && setting === true) return true;
  return false;
}

function reportSourceOptOut(report = {}, { config = {}, store = null } = {}) {
  const source = String(report.source_chat_id || '');
  if (!source) return '';
  if ((config.artifactOptOutChats || []).map(String).includes(source)) return 'source_privacy_opt_out';
  if (store?.getCommunityShareConsent?.(source) === false) return 'source_privacy_opt_out';
  return '';
}

/**
 * Report-scoped publication eligibility. This is independent of source-wide
 * automatic sharing, but it never overrides an explicit source privacy opt-out.
 * The report row, current policy marker and current status are required.
 */
export function reportPublicationEligibility(report = {}, { config = {}, store = null, category = '' } = {}) {
  if (String(report.publication_policy || '') !== REPORT_PUBLICATION_POLICY_VERSION) {
    return { ok: false, reason: 'legacy_report_policy' };
  }
  if (!['pending', 'substantiated'].includes(String(report.status || ''))) {
    return { ok: false, reason: `report_${report.status || 'unknown'}` };
  }
  const currentCategory = String(category || report.curation?.category || '');
  if (!REPORT_PUBLICATION_CATEGORIES.includes(currentCategory)) return { ok: false, reason: 'category_not_publishable' };
  const optedOut = reportSourceOptOut(report, { config, store });
  if (optedOut) return { ok: false, reason: optedOut };
  return { ok: true, reason: 'eligible', category: currentCategory };
}

/**
 * A withdrawal may be appended only for a report that already has a sent
 * report-scoped projection. Local-only and legacy reports never gain a public
 * record through a correction.
 */
export function reportWithdrawalEligibility(report = {}, { prior = null } = {}) {
  if (String(report.publication_policy || '') !== REPORT_PUBLICATION_POLICY_VERSION) {
    return { ok: false, reason: 'legacy_report_policy' };
  }
  if (!prior || prior.status !== 'sent') return { ok: false, reason: 'no_sent_projection' };
  if (prior.publication_basis !== 'report_specific') return { ok: false, reason: 'not_report_scoped' };
  if (!['reversed', 'false_report', 'expired'].includes(String(report.status || ''))) {
    return { ok: false, reason: 'report_still_active' };
  }
  return { ok: true, reason: 'withdrawal' };
}

export function enqueueCommunityEvidence({ store, record, report = null, config = {}, now = Date.now() } = {}) {
  if (!store?.enqueueCommunityEvidence) return { enqueued: false, reason: 'store_unavailable' };
  if (config.graphProjection !== true || config.dkgWrites === false) return { enqueued: false, reason: 'graph_projection_disabled' };
  if (!config.graphProjectionGraph) return { enqueued: false, reason: 'projection_graph_not_configured' };
  const reportSpecific = record.scope?.consent === 'report_specific';
  let effective = record;
  if (reportSpecific) {
    if (!report || typeof report !== 'object') return { enqueued: false, reason: 'stored_report_required' };
    const storedClaimId = evidenceClaimId('telegram_report', report.report_id || report.fingerprint || report.content_fingerprint || '');
    if (storedClaimId !== record.claim_id) return { enqueued: false, reason: 'report_reference_mismatch' };
    // The published subject is derived from the stored row, not from a caller
    // supplied record. This blocks a mismatched or forged subject from
    // attributing a finding to another account or content.
    if (!reportSubjectMatches(record, report)) {
      return { enqueued: false, reason: 'report_subject_mismatch' };
    }
    // A correction, a human review, or a changed automated category must be a
    // new revision even if the earlier one has not been delivered yet. Reusing
    // its revision would either lose the correction or silently keep the old
    // label. Identical records still dedupe through the outbox id.
    const latest = store.latestCommunityEvidenceForClaim?.(record.claim_id) || null;
    if (latest && reportProjectionSignature(latest.record) !== reportProjectionSignature(record)) {
      const baseRevision = Number(record.revision) || 1;
      const revision = Math.max(baseRevision, Number(latest.revision || 0) + 1);
      if (revision > baseRevision) {
        effective = {
          ...record,
          revision,
          correction: { ...(record.correction || {}), supersedes_revision: revision > 1 ? revision - 1 : 0 }
        };
      }
    }
  }
  const validation = validateGraphProjection(effective, { expectedIssuer: projectionIssuer(config) });
  if (!validation.ok) return { enqueued: false, reason: 'invalid_projection', errors: validation.errors };
  if (reportSpecific) {
    if (effective.state === 'withdrawn') {
      const prior = store.latestSentCommunityEvidenceForClaim?.(effective.claim_id) || null;
      const withdrawal = reportWithdrawalEligibility(report, { prior });
      if (!withdrawal.ok) return { enqueued: false, reason: withdrawal.reason };
    } else {
      const category = reportRecordCategory(effective);
      const storedCategory = String(report.curation?.category || '');
      if (!storedCategory) return { enqueued: false, reason: 'curation_required' };
      if (storedCategory !== category) return { enqueued: false, reason: 'curation_mismatch' };
      const eligibility = reportPublicationEligibility(report, { config, store, category });
      if (!eligibility.ok) return { enqueued: false, reason: eligibility.reason };
    }
  } else {
    // A report admitted before the report-publication policy must stay local
    // even when the source group has source-wide sharing consent. Reports are
    // not passive messages, and the earlier "no external sharing" promise is
    // not reinterpreted by a later source setting.
    if (report && String(report.publication_policy || '') !== REPORT_PUBLICATION_POLICY_VERSION) {
      return { enqueued: false, reason: 'legacy_report_policy' };
    }
    if (!sharingConsentFor(effective.scope.community_id, { config, store })) {
      return { enqueued: false, reason: 'consent_required' };
    }
  }
  const outboxId = `${effective.claim_id}:r${effective.revision}`;
  const result = store.enqueueCommunityEvidence({
    outboxId,
    record: effective,
    scopeChatId: String(report?.source_chat_id || (reportSpecific ? '' : effective.scope.community_id)),
    publicationBasis: reportSpecific ? 'report_specific' : 'explicit',
    sourceReportId: reportSpecific ? String(report?.report_id || '') : '',
    now
  });
  return { enqueued: result.inserted, duplicate: result.inserted === false, reason: result.inserted ? '' : 'already_queued' };
}

function projectionEvent(record, now = Date.now(), { testMode = false } = {}) {
  const subject = record.subject || {};
  const indicators = record.evidence?.indicators || {};
  const banContextSummary = record.evidence?.ban_context || null;
  const domains = boundedList(indicators.domains || [], 8, 253);
  const exactHostnames = boundedList(domains.map(normalizeExactHostname).filter(Boolean), 8, 253);
  const wallets = boundedList(indicators.wallets || [], 8, 128);
  const patterns = boundedList(indicators.patterns || [], 8, 64);
  const templates = boundedList(indicators.templates || [], 8, 96);
  const telegramTargetRefs = boundedList(indicators.telegram_targets || [], 8, 96);
  const publicAliasHashes = boundedList((subject.alias_hashes || []).filter((h) => PUBLIC_ALIAS_HASH_RE.test(String(h || ''))), 8, 96);
  const safePayload = {
    claim_id: record.claim_id,
    claim_revision: record.revision,
    claim_state: record.state,
    authority_class: record.authority?.authority_class || '',
    curator_issuer: record.authority?.issuer || '',
    identity_certainty: record.subject?.identity_certainty || '',
    source_type: record.origin?.source_type || '',
    source_observed_at: record.origin?.source_time || '',
    recorded_at: record.origin?.recorded_at || '',
    subject_type: subject.type || '',
    subject_exact: subject.type === 'telegram_user' ? '' : (subject.exact || ''),
    subject_attributable: subject.attributable === true,
    ...(publicAliasHashes.length ? { public_alias_hashes: publicAliasHashes } : {}),
    evidence_classes: record.evidence?.classes || [],
    evidence_tier: record.authority?.human_verified === true ? 'local_human_review' : 'curator_promotion',
    reasons: record.evidence?.reasons || [],
    ...(domains.length ? { domains } : {}),
    ...(exactHostnames.length ? { exact_hostnames: exactHostnames } : {}),
    ...(wallets.length ? { wallets } : {}),
    ...(patterns.length ? { patterns } : {}),
    ...(templates.length ? { templates } : {}),
    ...(telegramTargetRefs.length ? { telegram_target_refs: telegramTargetRefs } : {}),
    ...(banContextSummary ? {
      ban_context: {
        category: banContextSummary.category || 'unknown',
        severity: banContextSummary.severity || 'unknown',
        confidence: Number(banContextSummary.score || 0),
        observed_message_count: Number(banContextSummary.observed_message_count || 0),
        text_message_count: Number(banContextSummary.text_message_count || 0),
        chats_observed: Number(banContextSummary.chats_observed || 0),
        history: { prior_bans: Number(banContextSummary.prior_bans || 0) },
        behavior_flags: boundedList(banContextSummary.behavior_flags || [], 5, 64),
        causal_link: banContextSummary.causal_link || 'unverified',
        provenance: banContextSummary.provenance || 'recent_pre_ban_context',
        indicators: { domains, wallets, patterns, templates, telegram_targets: telegramTargetRefs }
      },
      context_category: banContextSummary.category || 'unknown',
      context_severity: banContextSummary.severity || 'unknown',
      context_confidence: Number(banContextSummary.score || 0),
      context_message_count: Number(banContextSummary.observed_message_count || 0)
    } : {}),
    observed_action: record.evidence?.observed_action || '',
    inferred_finding: record.evidence?.inferred_finding || 'none',
    root_ids: record.evidence?.root_ids || [],
    verification_method: record.authority?.verification || 'unknown',
    authority_scope: record.scope?.policy_id || '',
    audience: record.scope?.audience || '',
    consent_basis: record.scope?.consent === 'report_specific' ? 'report_submission_policy' : 'explicit_community_consent',
    policy_id: record.scope?.policy_id || '',
    community_id: record.scope?.community_id || '',
    content_digest: record.evidence?.content_digest || '',
    safe_excerpt: record.evidence?.excerpt_permitted ? record.evidence.safe_excerpt : '',
    excerpt_permitted: record.evidence?.excerpt_permitted === true,
    confidence_content: record.confidence?.content ?? 0,
    confidence_independence: record.confidence?.independence ?? 0,
    confidence_authentication: record.confidence?.authentication ?? 0,
    confidence_source_authenticity: record.confidence?.source_authenticity ?? 0,
    coverage_limits: record.coverage?.limitations || [],
    expires_at: record.freshness?.expires_at || '',
    corrects_claim_id: record.correction?.corrects_claim_id || '',
    revision_reason: record.correction?.reason || '',
    test_mode: testMode === true,
    provenance: 'community_evidence_projection',
    publication_status: 'shared_memory',
    evidence_policy_version: record.schema_version,
    consent_to_share: true
  };
  return {
    id: `community-evidence-${record.claim_id}-r${record.revision}`,
    event_type: 'community_evidence',
    timestamp: new Date(now).toISOString(),
    agentDid: record.authority?.issuer || '',
    chat: { id: record.scope?.community_id || '' },
    user: subject.type === 'telegram_user' ? { id: subject.exact } : { id: '' },
    payload: safePayload
  };
}

/**
 * Drain a bounded outbox batch. The feature flag is off by default; a disabled
 * configuration leaves rows untouched and returns an explicit state.
 */
export async function projectCommunityEvidence({
  store,
  dkg,
  config = {},
  now = Date.now(),
  limit = config.graphProjectionBatch || COMMUNITY_EVIDENCE_LIMITS.batch,
  logger = console
} = {}) {
  if (!store?.listCommunityEvidenceDue) return { disabled: true, reason: 'store_unavailable', processed: 0 };
  if (config.graphProjection !== true || config.dkgWrites === false) {
    return { disabled: true, reason: 'graph_projection_disabled', processed: 0 };
  }
  if (!config.graphProjectionGraph) return { disabled: true, reason: 'projection_graph_not_configured', processed: 0 };
  if (!dkg?.writeEvent) return { disabled: true, reason: 'dkg_unavailable', processed: 0 };
  if (typeof dkg.verifyProjectionGraph !== 'function') {
    return { disabled: true, reason: 'projection_graph_unverified', error: 'verification_unavailable', processed: 0 };
  }
  const verified = await dkg.verifyProjectionGraph();
  if (!verified?.ok) {
    return { disabled: true, reason: 'projection_graph_unverified', error: verified?.error || 'unavailable', processed: 0 };
  }
  const expectedIssuer = projectionIssuer(config);
  const rows = store.listCommunityEvidenceDue({ now, limit: Math.max(1, Math.min(20, Number(limit) || COMMUNITY_EVIDENCE_LIMITS.batch)) });
  const results = [];
  for (const row of rows) {
    const record = row.record;
    const outboxId = row.outbox_id;
    const reportSpecific = row.publication_basis === 'report_specific' || record?.scope?.consent === 'report_specific';
    if (reportSpecific) {
      const found = store.getForwardedReport?.(row.source_report_id) || { found: false, report: null };
      const report = found.report;
      if (!report) {
        store.markCommunityEvidenceWithheld({ outboxId, reason: 'report_reference_missing', now });
        results.push({ outboxId, status: 'withheld', reason: 'report_reference_missing' });
        continue;
      }
      if (!reportSubjectMatches(record, report)) {
        store.markCommunityEvidenceWithheld({ outboxId, reason: 'report_subject_mismatch', now });
        results.push({ outboxId, status: 'withheld', reason: 'report_subject_mismatch' });
        continue;
      }
      if (record.state === 'withdrawn') {
        // A correction built from the pre-decision row can carry the old
        // possible_* category. The stored row is authoritative; withhold such
        // a stale withdrawal instead of publishing a contradictory label.
        const currentCategory = String(report.curation?.category || '');
        const expectedCategory = REPORT_PUBLICATION_CATEGORIES.includes(currentCategory) ? currentCategory : '';
        if (reportRecordCategory(record) !== expectedCategory) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: 'withdrawal_category_mismatch', now });
          results.push({ outboxId, status: 'withheld', reason: 'withdrawal_category_mismatch' });
          continue;
        }
        const prior = store.latestSentCommunityEvidenceForClaim?.(record.claim_id, outboxId) || null;
        const withdrawal = reportWithdrawalEligibility(report, { prior });
        if (!withdrawal.ok) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: withdrawal.reason, now });
          results.push({ outboxId, status: 'withheld', reason: withdrawal.reason });
          continue;
        }
      } else {
        const currentCategory = String(report.curation?.category || '');
        if (!currentCategory) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: 'curation_required', now });
          results.push({ outboxId, status: 'withheld', reason: 'curation_required' });
          continue;
        }
        const recordCategory = reportRecordCategory(record);
        const eligibility = reportPublicationEligibility(report, { config, store, category: currentCategory });
        if (!eligibility.ok) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: eligibility.reason, now });
          results.push({ outboxId, status: 'withheld', reason: eligibility.reason });
          continue;
        }
        // A newer revision may already carry a changed category or the human
        // review that happened after this row was queued. Do not publish the
        // stale label while the superseding revision is still pending.
        if (recordCategory !== currentCategory) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: 'category_superseded', now });
          results.push({ outboxId, status: 'withheld', reason: 'category_superseded' });
          continue;
        }
        const expectedVerification = report.status === 'substantiated' ? 'local_human_review' : 'automated_local';
        if (record.authority?.verification !== expectedVerification) {
          store.markCommunityEvidenceWithheld({ outboxId, reason: 'report_review_superseded', now });
          results.push({ outboxId, status: 'withheld', reason: 'report_review_superseded' });
          continue;
        }
      }
    } else if (!sharingConsentFor(record?.scope?.community_id, { config, store })) {
      store.markCommunityEvidenceWithheld({ outboxId, reason: 'consent_revoked_or_missing', now });
      results.push({ outboxId, status: 'withheld' });
      continue;
    }
    const validation = validateGraphProjection(record, { expectedIssuer });
    if (!validation.ok) {
      store.failCommunityEvidence({ outboxId, error: `invalid projection: ${validation.errors.join('; ')}`, terminal: true, now });
      results.push({ outboxId, status: 'error', errors: validation.errors });
      continue;
    }
    const claimed = store.claimCommunityEvidence({ outboxId, now });
    if (!claimed) continue;
    const event = projectionEvent(record, now, { testMode: config.testMode === true });
    try {
      const write = await dkg.writeEvent(event, { graph: config.graphProjectionGraph });
      if (write?.skipped) {
        store.markCommunityEvidenceWithheld({ outboxId, reason: write.reason || 'skipped', now });
        results.push({ outboxId, status: 'withheld' });
        continue;
      }
      if (write?.swmDegraded) {
        throw new Error('shared-working-memory unavailable; local working-memory write only');
      }
      const expectedIssuer = String(config.graphProjectionIssuer || '');
      if (write?.authorAddress && String(write.authorAddress).toLowerCase() !== expectedIssuer.replace(/^did:dkg:agent:/, '').toLowerCase()) {
        throw new Error('projection write author does not match the configured curator issuer');
      }
      const reportedGraph = String(write?.graph || '');
      if (reportedGraph && !reportedGraph.startsWith(`did:dkg:context-graph:${config.graphProjectionGraph}`)) {
        throw new Error('projection write returned an unexpected graph');
      }
      store.completeCommunityEvidence({
        outboxId,
        now,
        reference: String(write?.graph || write?.ual || write?.eventId || event.id),
        note: write?.publish_error ? `shared write completed; verified publish failed: ${bounded(write.publish_error, 200)}` : ''
      });
      results.push({ outboxId, status: 'sent', reference: String(write?.graph || write?.ual || write?.eventId || event.id) });
    } catch (error) {
      const attempts = Number(row.attempts || 0) + 1;
      const terminal = attempts >= COMMUNITY_EVIDENCE_LIMITS.maxAttempts;
      const backoff = COMMUNITY_EVIDENCE_LIMITS.backoffMs[Math.min(attempts - 1, COMMUNITY_EVIDENCE_LIMITS.backoffMs.length - 1)];
      store.failCommunityEvidence({
        outboxId,
        error: error instanceof Error ? error.message : String(error),
        terminal,
        nextAt: terminal ? '' : new Date(now + backoff).toISOString(),
        now
      });
      logger?.error?.(`community evidence projection failed for ${record.claim_id}: ${error instanceof Error ? error.message : String(error)}`);
      results.push({ outboxId, status: terminal ? 'error_terminal' : 'error' });
    }
  }
  return { disabled: false, processed: rows.length, results };
}

function rootSet(item = {}) {
  return new Set([
    item.claim_id, item.eventId, item.event_id, item.report_id,
    item.correction?.corrects_claim_id,
    item.targetEventId, item.target_event_id, item.sourceEventId, item.source_event_id,
    ...(item.evidenceRootIds || item.evidence_root_ids || [])
  ].map((value) => String(value || '')).filter(Boolean));
}

function independentRootCount(items = []) {
  const sets = items.map(rootSet);
  const seen = new Set();
  let count = 0;
  for (let index = 0; index < sets.length; index += 1) {
    if (seen.has(index)) continue;
    count += 1;
    seen.add(index);
    const stack = [index];
    while (stack.length) {
      const current = stack.pop();
      for (let other = 0; other < sets.length; other += 1) {
        if (seen.has(other)) continue;
        for (const value of sets[current]) {
          if (sets[other].has(value)) {
            seen.add(other);
            stack.push(other);
            break;
          }
        }
      }
    }
  }
  return count;
}

function sameSubject(item = {}, subject = {}) {
  if (subject.type === 'telegram_user') {
    const id = numeric(item.subject?.exact || item.target_user_id || item.payload?.target?.id || item.user?.id);
    return Boolean(id && id === subject.exact);
  }
  return String(item.subject?.exact || '') === subject.exact;
}

/**
 * Read-only reconciliation for an exact subject. It extends the existing
 * protection policy rather than replacing it. No path here sanctions a user.
 */
export function reconcileCommunityEvidence({
  subject = {},
  reports = [],
  bans = [],
  history = [],
  graphEvidence = [],
  graphError = '',
  graphChecked = true,
  now = Date.now()
} = {}) {
  const normalized = normalizeEvidenceSubject(subject);
  if (!normalized.attributable) {
    return {
      subject: normalized,
      tier: 'unknown',
      action: 'collect',
      graphStatus: 'not_checked',
      reasons: ['an exact stable subject is required; usernames and display names are not identity'],
      distinctLocalContributions: 0,
      distinctReporters: 0,
      localReports: 0,
      localBans: 0,
      graphItems: 0,
      humanVerified: 0,
      expiresAt: '',
      limitations: ['no exact subject was checked']
    };
  }
  const overturned = new Set();
  for (const item of history || []) {
    const isOverturn = item.event_type === 'review_overturned'
      || (item.event_type === 'appeal_resolved' && item.payload?.decision === 'overturn');
    if (!isOverturn) continue;
    for (const value of [item.payload?.target_event_id, item.payload?.ban_event_id, ...(item.payload?.evidence_root_ids || [])]) {
      if (value) overturned.add(String(value));
    }
  }
  const activeReports = (reports || []).filter((report) => {
    if (!sameSubject({ target_user_id: report.target_user_id, subject: { exact: report.target_user_id } }, normalized)) return false;
    if (['expired', 'reversed', 'false_report'].includes(String(report.status || ''))) return false;
    if (Date.parse(report.metadata_expires_at || '') && Date.parse(report.metadata_expires_at) <= now) return false;
    return true;
  });
  const activeBans = (bans || []).filter((event) => {
    if (event.event_type !== 'ban_executed') return false;
    if (event.payload?.provenance === 'automatic_evidence_policy') return false;
    if (overturned.has(String(event.id || ''))) return false;
    return sameSubject(event, normalized);
  });
  const graphItems = (graphEvidence || []).filter((item) => item?.exactActorMatch === true);
  const authenticatedGraph = graphItems.filter((item) => item.publisherApprovalVerified === true && item.issuerAuthenticated === true);
  const curatorAttributedGraph = graphItems.filter((item) => item.curatorAttributed === true && item.publisherApprovalVerified !== true);
  const humanReports = activeReports.filter((report) => report.status === 'substantiated');
  const reviewed = humanReports.length > 0
    || authenticatedGraph.some((item) => item.claimLevel === 'confirmed_scam' || item.eventType === 'review_upheld');
  const knownReporters = new Set();
  let unknownReporterReports = 0;
  for (const report of activeReports) {
    const submitter = String(report.submitter_id || '').trim();
    if (submitter) knownReporters.add(submitter);
    else unknownReporterReports += 1;
  }
  const distinctReporters = knownReporters.size;
  // Repeated reports from one submitter are one local contribution. All
  // reports with no submitter ID are one unknown contribution, never more.
  const distinctLocalContributions = independentRootCount([
    ...[...knownReporters].map((submitter) => ({ eventId: `reporter:${submitter}` })),
    ...(unknownReporterReports ? [{ eventId: 'reporter:unknown' }] : []),
    ...activeBans.map((event) => ({ eventId: event.id, claim_id: evidenceClaimId('native_admin_ban', event.id) })),
    ...authenticatedGraph.map((item) => ({ eventId: item.eventId }))
  ]);
  const supportedSuspicion = !reviewed && distinctLocalContributions >= 2
    && (activeBans.length > 0 || distinctReporters >= 2);
  const tier = reviewed
    ? 'high_assurance_local'
    : supportedSuspicion
      ? 'supported_suspicion'
      : (activeReports.length || activeBans.length || graphItems.length)
        ? 'collected'
        : 'unknown';
  const action = reviewed
    ? 'review_and_consider_local_action'
    : supportedSuspicion
      ? 'private_admin_review'
      : 'collect';
  const graphStatus = graphChecked === false
    ? 'not_checked'
    : graphError
      ? 'unavailable'
      : authenticatedGraph.length
        ? 'authenticated_private_issuer'
        : curatorAttributedGraph.length
          ? 'curator_attributed_context'
          : graphItems.length
            ? 'context_only_unattributed'
            : 'no_match';
  const reasons = [];
  if (reviewed) reasons.push('an exact local human review substantiated this subject; the claim stays scoped to this community');
  if (supportedSuspicion) reasons.push('multiple distinct local contributions support suspicion; this is not a confirmed scam and not a cross-community sanction');
  if (activeReports.length) reasons.push(`${activeReports.length} active local report(s)`);
  if (activeBans.length) reasons.push(`${activeBans.length} observed native admin ban(s); the reason may be unknown and context is not cause`);
  if (curatorAttributedGraph.length) reasons.push('shared records are curator-attributed application context; public SWM does not enforce curator-only writes and authorship is not cryptographic approval');
  if (graphItems.length && !authenticatedGraph.length && !curatorAttributedGraph.length) reasons.push('shared graph records are context only: no curator attribution and no authenticated publisher approval');
  if (graphError) reasons.push('graph lookup was unavailable; absence of a match was not assumed');
  if (graphChecked === false) reasons.push('shared graph was not queried for this subject type');
  if (!reasons.length) reasons.push('no exact active local or authenticated shared evidence was found; unknown is not safe');
  const expiryCandidates = [
    ...activeReports.map((report) => report.metadata_expires_at),
    ...activeBans.map((event) => event.payload?.expires_at),
    ...authenticatedGraph.map((item) => item.expiresAt)
  ].filter(Boolean).sort();
  return {
    subject: normalized,
    tier,
    action,
    graphStatus,
    reasons,
    distinctLocalContributions,
    distinctReporters,
    localReports: activeReports.length,
    localBans: activeBans.length,
    graphItems: graphItems.length,
    authenticatedGraphItems: authenticatedGraph.length,
    curatorAttributedGraphItems: curatorAttributedGraph.length,
    humanVerified: reviewed ? 1 : 0,
    expiresAt: expiryCandidates[0] || '',
    limitations: [
      'no automatic sanction is created by this view',
      'two reports, two bans, copied text, reporter volume or an LLM score are not proof',
      'a username or display name is never treated as identity',
      'public Shared Working Memory admits other otherwise-valid writers; curator identity is application-level attribution, not a platform write lock'
    ]
  };
}

export function formatCommunityCheck(view = {}) {
  const subject = view.subject?.type === 'telegram_user'
    ? `Telegram user ${view.subject.exact}`
    : view.subject?.type === 'content'
      ? 'content-only report (no user identity)'
      : `${view.subject?.type || 'unknown'} ${view.subject?.exact || ''}`.trim();
  const tierLabels = {
    high_assurance_local: 'high-assurance local evidence (scoped; not a global label)',
    supported_suspicion: 'supported suspicion (not confirmed)',
    collected: 'collected context only',
    unknown: 'no exact active evidence'
  };
  const graphLabels = {
    unavailable: 'unavailable (unknown, not safe)',
    context_only_unattributed: 'context only; no curator attribution or publisher approval',
    curator_attributed_context: 'curator-attributed application context; public SWM is not curator-only',
    authenticated_private_issuer: 'private issuer-bound evidence (not a public-graph claim)',
    no_match: 'no matching record',
    not_checked: 'not checked'
  };
  return [
    `Check: ${subject}`,
    `Assessment: ${tierLabels[view.tier] || view.tier}`,
    `Local: ${view.localReports || 0} active report(s), ${view.localBans || 0} observed ban(s), ${view.distinctReporters || 0} distinct reporter(s), ${view.distinctLocalContributions || 0} distinct local contribution(s)`,
    `Shared graph: ${graphLabels[view.graphStatus] || view.graphStatus || 'unknown'}`,
    `Action: ${view.action === 'review_and_consider_local_action' ? 'local admin review; no automatic sanction' : view.action === 'private_admin_review' ? 'private admin review suggested; no automatic sanction' : 'collect only; no automatic sanction'}`,
    ...(view.reasons?.length ? [`Reasons: ${view.reasons.join('; ')}`] : []),
    ...(view.expiresAt ? [`Freshness: active evidence expires by ${view.expiresAt}`] : []),
    `Limits: ${(view.limitations || []).join('; ')}`
  ].join('\n');
}
