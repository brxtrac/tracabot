import { existsSync, readFileSync } from 'node:fs';
import { createHmac } from 'node:crypto';
import { homedir } from 'node:os';
import { resolve as resolvePath } from 'node:path';
import { canonicalizeMessageText, extractScamPatterns } from './message-patterns.js';
import { normalizeExactHostname, publicTelegramTargetRef } from './campaign-detector.js';
import {
  PUBLIC_ALIAS_HASH_RE,
  publicTelegramAliasHash,
  publicTelegramUserHash
} from './public-identifiers.js';
import {
  ADAPTER_PACKAGE,
  ADAPTER_PATHS,
  adapterCandidatePaths,
  buildDkgHealthSnapshot,
  loadOpenClawAdapter,
  parseWriteOutput
} from './dkg-adapter.js';
export { parseWriteOutput };
import {
  CLAIM_LEVELS,
  isLocalOnlyEventType,
  publicBanContextCategory,
  publicBanContextSeverity,
  publicBehaviorFlags,
  publicCampaignKey,
  publicEvidencePattern,
  publicIdFor,
  publicScamType
} from './evidence-policy.js';

const NS = 'https://tracabot.org/ontology#';
const DCTERMS_CREATED = 'http://purl.org/dc/terms/created';
const DCTERMS_CREATOR = 'http://purl.org/dc/terms/creator';
const MAX_EVIDENCE_ITEMS = 12;
const MAX_EVIDENCE_LENGTH = 500;
const MAX_FACT_ID_LENGTH = 80;
const MAX_INDICATORS = 20;
const SHARE_RETRY_DELAYS_MS = [250, 1000];
const DKG_QUERY_COOLDOWN_MS = 60 * 1000;
const UAL_RE = /^did:dkg:[A-Za-z0-9._:/-]{8,256}$/i;
const SPARQL_IRI_RE = /^[a-z][a-z0-9+.-]*:[^\s<>"{}|\\^`\x00-\x1f\x7f]+$/i;
const TEMPLATE_FP_RE = /^tpl_sha256:[a-f0-9]{12,64}$/;
const TG_TARGET_REF_RE = /^tg_target_sha256:[a-f0-9]{12,64}$/;

/** Per-message cap on extracted wallets, domains and patterns sent to the DKG. */
export const MAX_INDICATORS_PER_KIND = 10;

function literal(value) {
  return JSON.stringify(String(value));
}

function cleanValue(value = '') {
  if (value && typeof value === 'object' && 'value' in value) return cleanValue(value.value);
  return String(value).replace(/^"/, '').replace(/"(?:\^\^<[^>]+>)?$/, '');
}

function numeric(value = '') {
  const match = cleanValue(value).match(/\d+/);
  return match ? Number(match[0]) : 0;
}

function sharingDenied(event = {}) {
  const payload = event?.payload || {};
  return payload.consent_to_share === false || payload.privacy_opt_out === true;
}

function eventIdFromSource(source = '') {
  return cleanValue(source).split('/').pop() || '';
}

function normalizeCampaignFingerprint(value = '') {
  return cleanValue(value)
    .normalize('NFKC')
    .toLowerCase()
    .replace(/^alias:/, '')
    .replace(/^@/, '')
    .replace(/[^a-z0-9]/g, '');
}

function actorAliases(user = {}) {
  const aliases = new Set();
  for (const raw of [user.username, user.first_name, [user.first_name, user.last_name].filter(Boolean).join(' ')]) {
    if (!raw) continue;
    const base = String(raw).normalize('NFKC').toLowerCase().replace(/^@/, '');
    const withPunct = base.replace(/[^\p{L}\p{N}_-]/gu, '');
    const alphaNum = base.replace(/[^a-z0-9]/g, '');
    if (withPunct) aliases.add(withPunct);
    if (alphaNum) aliases.add(alphaNum);
  }
  return [...aliases];
}

function normalizedIdentity(value = '') {
  return String(value).toLowerCase().replace(/^@/, '').replace(/[^\p{L}\p{N}_-]/gu, '');
}

export function pseudonym(key, kind, value = '') {
  const normalized = normalizedIdentity(value);
  if (!normalized) return '';
  return `hmac:v1:${createHmac('sha256', key).update(`${kind}:${normalized}`).digest('hex')}`;
}

function actorIdentityClauses(pseudonymKey, { username = '', userId = '', aliases = [] } = {}, { includeTargets = false } = {}) {
  const exact = [];
  const fallback = [];
  const normalizedUserId = normalizedIdentity(userId);
  if (normalizedUserId) {
    const token = pseudonym(pseudonymKey, 'telegram-user', normalizedUserId);
    exact.push(`{ ?s <${NS}actorIdentity> ${literal(token)} . }`);
    exact.push(`{ ?s <${NS}telegramUserId> ${literal(normalizedUserId)} . }`);
    if (includeTargets) {
      exact.push(`{ ?s <${NS}targetIdentity> ${literal(token)} . }`);
      exact.push(`{ ?s <${NS}targetTelegramUserId> ${literal(normalizedUserId)} . }`);
      exact.push(`{ ?s <${NS}targetKey> ${literal(normalizedUserId)} . }`);
    }
  }
  const pubUserHash = publicTelegramUserHash(userId);
  if (pubUserHash) {
    exact.push(`{ ?s <${NS}publicActorHash> ${literal(pubUserHash)} . }`);
    if (includeTargets) exact.push(`{ ?s <${NS}publicTargetHash> ${literal(pubUserHash)} . }`);
  }
  const identifiers = [...new Set([username, ...aliases].map(normalizedIdentity).filter(Boolean))];
  for (const identifier of identifiers) {
    fallback.push(`{ ?s <${NS}actorAliasToken> ${literal(pseudonym(pseudonymKey, 'telegram-alias', identifier))} . }`);
    fallback.push(`{ ?s <${NS}username> ${literal(identifier)} . }`);
    fallback.push(`{ ?s <${NS}actorAlias> ${literal(identifier)} . }`);
    if (includeTargets) {
      fallback.push(`{ ?s <${NS}targetAliasToken> ${literal(pseudonym(pseudonymKey, 'telegram-alias', identifier))} . }`);
      fallback.push(`{ ?s <${NS}targetUsername> ${literal(identifier)} . }`);
      fallback.push(`{ ?s <${NS}targetKey> ${literal(identifier)} . }`);
    }
  }
  const pubAliasHashes = [...new Set([username, ...aliases].map((item) => publicTelegramAliasHash(item)).filter(Boolean))];
  for (const pubAliasHash of pubAliasHashes) {
    fallback.push(`{ ?s <${NS}publicAliasHash> ${literal(pubAliasHash)} . }`);
  }
  return { exact, fallback };
}

function reviewedTarget(event = {}) {
  return event.payload?.reviewed_target || event.payload?.target || {};
}

function normalizeDomain(value = '') {
  let raw = String(value).trim().toLowerCase();
  if (!raw) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      return '';
    }
  } else {
    raw = raw.split(/[\/?#]/)[0].split('@').pop().split(':')[0];
  }
  const domain = raw.replace(/^www\./, '').replace(/[^a-z0-9.-]/g, '');
  if (!domain.includes('.') || domain.length > 253) return '';
  return domain;
}

function normalizeContextWallet(value = '') {
  const wallet = String(value).trim();
  if (/^0x[a-f0-9]{40}$/i.test(wallet)) return wallet.toLowerCase();
  if (/^(?:bc1|[13])[a-hj-np-z0-9]{25,62}$/i.test(wallet)) return wallet;
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(wallet) && /[0-9]/.test(wallet) && /[a-z]/.test(wallet) && /[A-Z]/.test(wallet)) {
    return wallet;
  }
  return '';
}

function normalizeTemplateFingerprint(value = '') {
  const fp = cleanValue(value).trim();
  return TEMPLATE_FP_RE.test(fp) ? fp : '';
}

function normalizeTelegramTargetRef(value = '') {
  const raw = cleanValue(value).trim();
  if (!raw) return '';
  if (TG_TARGET_REF_RE.test(raw)) return raw;
  const stripped = raw.replace(/^https?:\/\//i, '');
  if (/^(?:t\.me|telegram\.me)\/.+/i.test(stripped)) {
    const canonical = stripped.replace(/^telegram\.me\//i, 't.me/');
    const normalized = canonical.startsWith('t.me/+') || /^t\.me\/joinchat\//i.test(canonical)
      ? canonical
      : canonical.toLowerCase();
    return publicTelegramTargetRef(normalized);
  }
  return '';
}

function publicHmacRef(value = '') {
  const ref = cleanValue(value);
  return /^hmac:v1:[a-f0-9]{64}$/.test(ref) ? ref : '';
}

function publicFingerprint(value = '') {
  const fingerprint = cleanValue(value);
  return /^sha256:[a-f0-9]{64}$/.test(fingerprint) ? fingerprint : '';
}

function publicClaimLevel(value = '') {
  const claimLevel = cleanValue(value);
  return CLAIM_LEVELS.includes(claimLevel) ? claimLevel : '';
}

function publicTimestamp(value = '') {
  const parsed = Date.parse(cleanValue(value));
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : '';
}

function boundedList(values = [], limit = MAX_INDICATORS, itemLength = 160) {
  return values
    .filter((value) => value !== null && value !== undefined)
    .slice(0, limit)
    .map((value) => String(value).slice(0, itemLength));
}

function isCredibleRiskBinding(binding = {}) {
  const eventType = cleanValue(binding.eventType || '');
  const confidence = numeric(binding.confidence || '0');
  const localConfidence = numeric(binding.localConfidence || '0');
  if (eventType === 'ban_executed') return confidence >= 80;
  if (['fraud_finding', 'report_submitted', 'dm_scam_report'].includes(eventType)) return confidence >= 80 && localConfidence >= 60;
  return false;
}

function graphBelongsToContext(binding = {}, contextGraph = '') {
  const graph = cleanValue(binding.g || '');
  const expected = `did:dkg:context-graph:${contextGraph}`;
  return graph === expected || graph.startsWith(`${expected}/`);
}

function isTestStatsBinding(binding = {}) {
  const chatId = cleanValue(binding.chatId || '');
  const username = cleanValue(binding.username || '');
  const source = cleanValue(binding.eventSource || '');
  const testMode = cleanValue(binding.testMode || '');
  return testMode === 'true' || source === 'test-command-loop' || chatId === '-100777' || /^scamadmin\d+/i.test(username);
}

function isProductionBindingForContext(binding = {}, contextGraph = '') {
  return graphBelongsToContext(binding, contextGraph) && !isTestStatsBinding(binding);
}

function bindingCreatedAt(binding = {}) {
  const value = Date.parse(cleanValue(binding.created || ''));
  return Number.isNaN(value) ? 0 : value;
}

function uniqueCredibleBindings(bindings = [], contextGraph = '') {
  const byEvent = new Map();
  for (const binding of bindings) {
    if (!isProductionBindingForContext(binding, contextGraph) || !isCredibleRiskBinding(binding)) continue;
    const eventId = eventIdFromSource(binding.s);
    if (!eventId) continue;
    const existing = byEvent.get(eventId);
    if (!existing || bindingCreatedAt(binding) > bindingCreatedAt(existing)) byEvent.set(eventId, binding);
  }
  return [...byEvent.values()];
}

function shouldAutoPublishEvent(event = {}) {
  if (event.config?.dkgPublishVerified === false) return false;
  const confidence = Number(event.payload?.confidence || 0);
  const localConfidence = Number(event.payload?.local_confidence || 0);
  const verifiedByAdmin = Boolean(event.payload?.admin_verified || event.payload?.community_verified_flag);
  if (event.event_type === 'ban_executed') return confidence >= 80;
  if (event.event_type === 'review_upheld') return verifiedByAdmin;
  if (event.event_type === 'review_overturned') return verifiedByAdmin && event.payload?.publish_false_positive === true;
  if (event.event_type === 'fraud_finding') return confidence >= 80 && localConfidence >= 60;
  if (event.event_type === 'fraud_campaign') return confidence >= 85 && boundedList(event.payload?.evidence_root_ids || event.payload?.related_event_ids || []).length >= 2;
  if (event.event_type === 'report_submitted') return confidence >= 80 && localConfidence >= 60 && event.payload?.report_decision === 'accepted';
  if (event.event_type === 'unsafe_chat_event') return verifiedByAdmin || (confidence >= 95 && localConfidence >= 80);
  if (event.event_type === 'channel_observation') return false;
  return false;
}

function lifecycleStage(event = {}) {
  if (event.payload?.lifecycle_stage) {
    return event.payload.lifecycle_stage === 'verified_memory' ? 'verified_memory_candidate' : String(event.payload.lifecycle_stage);
  }
  if (shouldAutoPublishEvent(event)) return 'verified_memory_candidate';
  if (event.payload?.review_decision || event.payload?.report_decision) return 'admin_reviewed';
  return 'shared_memory';
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout(promise, ms, label = 'operation') {
  let timeout;
  const timer = new Promise((_, reject) => {
    timeout = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timer]).finally(() => clearTimeout(timeout));
}

function assertionNameForEvent(event = {}) {
  return `tracabot-event-${String(event.id || 'unknown').toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'event'}`;
}

function isRetryableDkgError(error) {
  const message = error instanceof Error ? error.message : String(error || '');
  return /timeout|timed?\s*out|econnreset|econnrefused|enetunreach|socket|fetch failed|temporar|503|502|504|429/i.test(message);
}

function isSharePrerequisiteUnavailable(error) {
  const message = error instanceof Error ? error.message : String(error || '');
  return /promote prerequisite|no-swm|shared working memory|swm/i.test(message) && isRetryableDkgError(error);
}

function readPackageVersion(path = '') {
  try {
    if (!path || !existsSync(path)) return '';
    return JSON.parse(readFileSync(path, 'utf8')).version || '';
  } catch {
    return '';
  }
}

function adapterPackagePath(candidate = '') {
  if (!candidate.startsWith('/')) return '';
  const marker = '/dist/index.js';
  return candidate.endsWith(marker) ? `${candidate.slice(0, -marker.length)}/package.json` : '';
}

function eventTriples(event, pseudonymKey = '') {
  const subject = `${NS}event/${event.id}`;
  const evidence = boundedList(event.payload?.evidence || [], MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_LENGTH);
  const status = shouldAutoPublishEvent(event) ? 'context_graph_auto_publish_eligible' : 'shared_memory';
  const reviewed = reviewedTarget(event);
  const reviewedKey = event.payload?.reviewed_target_key || event.payload?.target_key || event.payload?.watch_target_key || '';
  const verifiedMemoryCandidate = Boolean(event.payload?.verified_memory_authority || event.payload?.trac_backed_global_authority);
  const decisionScope = verifiedMemoryCandidate ? 'global_verified_memory_candidate' : event.payload?.decision_scope || '';
  const trustBasis = verifiedMemoryCandidate ? 'bot_owner_verified_memory_candidate' : event.payload?.trust_basis || '';
  // Keep local campaign dedup keys unchanged; never share text-derived source words.
  const campaignKey = String(event.payload?.campaign_key || '');
  const triples = [
    { subject, predicate: 'rdf:type', object: `${NS}${event.event_type}` },
    { subject, predicate: `${NS}eventId`, object: literal(event.id) },
    { subject, predicate: `${NS}eventType`, object: literal(event.event_type) },
    { subject, predicate: `${NS}lifecycleStage`, object: literal(lifecycleStage(event)) },
    { subject, predicate: 'dcterms:created', object: literal(event.timestamp) },
    { subject, predicate: 'dcterms:creator', object: literal(event.agentDid) },
    { subject, predicate: `${NS}communityId`, object: literal(event.payload?.community_id || event.chat?.id || '') },
    { subject, predicate: `${NS}communityName`, object: literal(event.payload?.community_name || '') },
    { subject, predicate: `${NS}communityType`, object: literal(event.payload?.community_type || 'telegram_group') },
    { subject, predicate: `${NS}policyId`, object: literal(event.payload?.policy_id || 'default') },
    { subject, predicate: `${NS}telegramChatId`, object: literal(event.chat?.id || '') },
    { subject, predicate: `${NS}telegramUserId`, object: literal(event.user?.id || '') },
    { subject, predicate: `${NS}username`, object: literal(event.user?.username || '') },
    { subject, predicate: `${NS}reporterTelegramUserId`, object: literal(event.payload?.reporter?.id || '') },
    { subject, predicate: `${NS}reporterUsername`, object: literal(event.payload?.reporter?.username || '') },
    { subject, predicate: `${NS}reportDecision`, object: literal(event.payload?.report_decision || '') },
    { subject, predicate: `${NS}targetTelegramUserId`, object: literal(reviewed?.id || event.payload?.target_user_id || event.user?.id || '') },
    { subject, predicate: `${NS}targetUsername`, object: literal(reviewed?.username || event.user?.username || '') },
    { subject, predicate: `${NS}targetLabel`, object: literal(reviewed?.label || reviewed?.first_name || '') },
    { subject, predicate: `${NS}targetKey`, object: literal(reviewedKey) },
    { subject, predicate: `${NS}moderatorTelegramUserId`, object: literal(event.payload?.moderator?.id || event.payload?.reviewer?.id || '') },
    { subject, predicate: `${NS}moderatorUsername`, object: literal(event.payload?.moderator?.username || event.payload?.reviewer?.username || '') },
    { subject, predicate: `${NS}reviewDecision`, object: literal(event.payload?.review_decision || '') },
    { subject, predicate: `${NS}adminVerified`, object: literal(event.payload?.admin_verified && !verifiedMemoryCandidate ? 'true' : '') },
    { subject, predicate: `${NS}localAdminVerified`, object: literal(event.payload?.local_admin_verified ? 'true' : '') },
    { subject, predicate: `${NS}trustedGlobalClear`, object: literal('') },
    { subject, predicate: `${NS}decisionScope`, object: literal(decisionScope) },
    { subject, predicate: `${NS}trustBasis`, object: literal(trustBasis) },
    { subject, predicate: `${NS}verifiedMemoryAuthority`, object: literal('') },
    { subject, predicate: `${NS}tracBackedGlobalAuthority`, object: literal('') },
    { subject, predicate: `${NS}verifiedMemoryCandidate`, object: literal(verifiedMemoryCandidate ? 'true' : '') },
    { subject, predicate: `${NS}publicationStatus`, object: literal(event.payload?.publication_status || status) },
    { subject, predicate: `${NS}commitReceiptId`, object: literal(event.payload?.commit_receipt_id || '') },
    { subject, predicate: `${NS}commitPolicy`, object: literal(event.payload?.commit_policy || '') },
    { subject, predicate: `${NS}commitAuthority`, object: literal(event.payload?.commit_authority || '') },
    { subject, predicate: `${NS}appealReceiptId`, object: literal(event.payload?.appeal_receipt_id || '') },
    { subject, predicate: `${NS}provenance`, object: literal(event.payload?.provenance || '') },
    { subject, predicate: `${NS}implicitDetection`, object: literal(event.payload?.implicit_detection ? 'true' : '') },
    { subject, predicate: `${NS}detectionMethod`, object: literal(event.payload?.detection_method || '') },
    { subject, predicate: `${NS}llmIntent`, object: literal(event.payload?.llm_intent || '') },
    { subject, predicate: `${NS}llmConfidence`, object: literal(event.payload?.llm_confidence ?? '') },
    { subject, predicate: `${NS}naturalLanguageSource`, object: literal(String(event.payload?.natural_language_source || '').slice(0, MAX_EVIDENCE_LENGTH)) },
    { subject, predicate: `${NS}replyToEventId`, object: literal(event.payload?.reply_to_event_id || event.payload?.reply_to_flag_event_id || event.payload?.original_flag_event || '') },
    { subject, predicate: `${NS}summaryReason`, object: literal(String(event.payload?.summary_reason || '').slice(0, MAX_EVIDENCE_LENGTH)) },
    { subject, predicate: `${NS}shortContext`, object: literal(String(event.payload?.short_context || '').slice(0, MAX_EVIDENCE_LENGTH)) },
    { subject, predicate: `${NS}targetEventId`, object: literal(event.payload?.target_event_id || '') },
    { subject, predicate: `${NS}targetChatId`, object: literal(event.payload?.target_chat_id || event.chat?.id || '') },
    { subject, predicate: `${NS}targetChatTitle`, object: literal(event.payload?.target_chat_title || event.chat?.title || '') },
    { subject, predicate: `${NS}targetChatType`, object: literal(event.payload?.target_chat_type || event.chat?.type || '') },
    { subject, predicate: `${NS}reviewChatId`, object: literal(event.payload?.review_chat_id || '') },
    { subject, predicate: `${NS}reviewChatTitle`, object: literal(event.payload?.review_chat_title || '') },
    { subject, predicate: `${NS}reviewScope`, object: literal(event.payload?.review_scope || '') },
    { subject, predicate: `${NS}reviewJurisdiction`, object: literal(event.payload?.review_jurisdiction || '') },
    { subject, predicate: `${NS}reviewWeight`, object: literal(event.payload?.review_weight ?? '') },
    { subject, predicate: `${NS}decisionThreshold`, object: literal(event.payload?.decision_threshold ?? '') },
    { subject, predicate: `${NS}resolvesTargetPendingReviews`, object: literal(event.payload?.resolves_target_pending_reviews ? 'true' : '') },
    { subject, predicate: `${NS}sourceMessageId`, object: literal(event.payload?.source_message_id || event.payload?.message_id || '') },
    { subject, predicate: `${NS}sourceMessageTextExcerpt`, object: literal(String(event.payload?.source_message_text_excerpt || event.payload?.message_text || '').slice(0, MAX_EVIDENCE_LENGTH)) },
    { subject, predicate: `${NS}detectedAt`, object: literal(event.payload?.detected_at || '') },
    { subject, predicate: `${NS}evidenceBasis`, object: literal(event.payload?.evidence_basis || '') },
    { subject, predicate: `${NS}priorAdminActionId`, object: literal(event.payload?.prior_admin_action_id || '') },
    { subject, predicate: `${NS}similarityBasis`, object: literal(event.payload?.similarity_basis || '') },
    { subject, predicate: `${NS}urgentAdminAlert`, object: literal(event.payload?.urgent_admin_alert ? 'true' : '') },
    { subject, predicate: `${NS}restrictedUntil`, object: literal(event.payload?.restricted_until || '') },
    { subject, predicate: `${NS}actionDurationSeconds`, object: literal(event.payload?.action_duration_seconds || '') },
    { subject, predicate: `${NS}campaignKey`, object: literal(campaignKey && !/^(?:domain|wallet):/i.test(campaignKey) ? publicCampaignKey(campaignKey) : campaignKey) },
    { subject, predicate: `${NS}reportedAlias`, object: literal(event.payload?.reported_alias || event.payload?.reportedAlias || '') },
    { subject, predicate: `${NS}claimedRole`, object: literal(event.payload?.claimed_role || event.payload?.claimedRole || '') },
    { subject, predicate: `${NS}claimedOrganization`, object: literal(event.payload?.claimed_organization || event.payload?.claimedOrganization || '') },
    { subject, predicate: `${NS}dmPlatform`, object: literal(event.payload?.dm_platform || '') },
    { subject, predicate: `${NS}screenshotCaption`, object: literal(event.payload?.screenshot_caption || '') },
    { subject, predicate: `${NS}sangmataOldName`, object: literal(event.payload?.target?.sangmata?.oldName || '') },
    { subject, predicate: `${NS}sangmataNewName`, object: literal(event.payload?.target?.sangmata?.newName || '') },
    { subject, predicate: `${NS}source`, object: literal(event.payload?.source || '') },
    { subject, predicate: `${NS}messageText`, object: literal(String(event.payload?.message_text || '').slice(0, MAX_EVIDENCE_LENGTH)) },
    { subject, predicate: `${NS}observationType`, object: literal(event.payload?.observation_type || '') },
    { subject, predicate: `${NS}messageId`, object: literal(event.payload?.message_id || '') },
    { subject, predicate: `${NS}replyToMessageId`, object: literal(event.payload?.reply_to_message_id || '') },
    { subject, predicate: `${NS}textFingerprint`, object: literal(event.payload?.text_fingerprint || '') },
    { subject, predicate: `${NS}testMode`, object: literal(event.payload?.test_mode ? 'true' : '') },
    { subject, predicate: `${NS}confidence`, object: literal(event.payload?.confidence ?? '') },
    { subject, predicate: `${NS}localConfidence`, object: literal(event.payload?.local_confidence ?? '') },
    { subject, predicate: `${NS}dkgConfidence`, object: literal(event.payload?.dkg_confidence ?? '') },
    { subject, predicate: `${NS}scamType`, object: literal(publicScamType(event.payload?.scam_type)) },
    { subject, predicate: `${NS}claimLevel`, object: literal(event.payload?.claim_level || '') },
    { subject, predicate: `${NS}evidenceFingerprint`, object: literal(event.payload?.evidence_fingerprint || '') },
    { subject, predicate: `${NS}instanceId`, object: literal(event.payload?.instance_id || event.instanceId || '') },
    { subject, predicate: `${NS}evidencePolicyVersion`, object: literal(event.payload?.evidence_policy_version || '') },
    { subject, predicate: `${NS}sourceEventType`, object: literal(event.payload?.source_event_type || '') },
    { subject, predicate: `${NS}evidence`, object: literal(JSON.stringify(evidence)) },
    { subject, predicate: `${NS}status`, object: literal(event.payload?.publication_status || status) }
  ];
  if (event.payload?.enforcement_action || event.payload?.enforcement_observed_from) {
    triples.push(
      { subject, predicate: `${NS}enforcementAction`, object: literal(event.payload?.enforcement_action || '') },
      { subject, predicate: `${NS}enforcementObservedFrom`, object: literal(event.payload?.enforcement_observed_from || '') },
      { subject, predicate: `${NS}reasonProvided`, object: literal(event.payload?.reason_provided === true ? 'true' : 'false') },
      { subject, predicate: `${NS}enforcementReasonStatus`, object: literal(event.payload?.reason_provided === true ? 'recorded_not_published' : 'not_provided') },
      { subject, predicate: `${NS}enforcementActorRecorded`, object: literal(event.payload?.performed_by_recorded || event.payload?.performed_by?.id || event.payload?.performed_by?.username ? 'true' : 'false') },
      { subject, predicate: `${NS}occurredAt`, object: literal(event.payload?.occurred_at || '') }
    );
  }
  if (event.payload?.ban_context || event.payload?.context_category) {
    triples.push(
      { subject, predicate: `${NS}banContextCategory`, object: literal(publicBanContextCategory(event.payload?.ban_context?.category || event.payload?.context_category || 'unknown')) },
      { subject, predicate: `${NS}banContextSeverity`, object: literal(publicBanContextSeverity(event.payload?.ban_context?.severity || event.payload?.context_severity || 'unknown')) },
      { subject, predicate: `${NS}banContextConfidence`, object: literal(event.payload?.ban_context?.confidence ?? event.payload?.context_confidence ?? '') },
      { subject, predicate: `${NS}banContextMessageCount`, object: literal(event.payload?.ban_context?.observed_message_count ?? event.payload?.context_message_count ?? '') },
      { subject, predicate: `${NS}banContextTextMessageCount`, object: literal(event.payload?.ban_context?.text_message_count ?? '') },
      { subject, predicate: `${NS}banContextMediaOnly`, object: literal(event.payload?.ban_context?.media_only ? 'true' : 'false') },
      { subject, predicate: `${NS}banContextPartial`, object: literal(event.payload?.ban_context?.partial ? 'true' : 'false') },
      { subject, predicate: `${NS}banContextCausalLink`, object: literal(event.payload?.ban_context?.causal_link || 'unverified') },
      { subject, predicate: `${NS}banContextProvenance`, object: literal(event.payload?.ban_context?.provenance || '') },
      { subject, predicate: `${NS}banContextLabel`, object: literal(event.payload?.ban_context?.label || '') },
      { subject, predicate: `${NS}banContextChatsObserved`, object: literal(Math.max(0, Math.min(50, Number(event.payload?.ban_context?.chats_observed) || 0))) },
      { subject, predicate: `${NS}banContextPriorBans`, object: literal(Math.max(0, Math.min(1000, Number(event.payload?.ban_context?.history?.prior_bans) || 0))) }
    );
  }
  if (['fraud_finding', 'ban_executed', 'report_submitted', 'dm_scam_report', 'unsafe_chat_event', 'fraud_campaign', 'channel_observation', 'conversation_artifact', 'appeal_submitted'].includes(event.event_type)) {
    triples.push({ subject, predicate: 'rdf:type', object: 'http://dkg.io/ontology#KnowledgeAsset' });
  }
  if (event.event_type === 'fraud_campaign') {
    triples.push({ subject, predicate: 'rdf:type', object: `${NS}FraudCampaign` });
    triples.push({ subject, predicate: `${NS}campaignEventCount`, object: literal(event.payload?.campaign_event_count || boundedList(event.payload?.related_event_ids || []).length) });
    triples.push({ subject, predicate: `${NS}campaignCommunityCount`, object: literal(event.payload?.campaign_community_count || boundedList(event.payload?.affected_community_ids || []).length) });
    if (event.payload?.campaign_status) {
      triples.push({ subject, predicate: `${NS}campaignStatus`, object: literal(String(event.payload.campaign_status).slice(0, 64)) });
    }
    if (Number(event.payload?.campaign_actor_count || 0) > 0) {
      triples.push({ subject, predicate: `${NS}campaignActorCount`, object: literal(Math.max(0, Number(event.payload.campaign_actor_count))) });
    }
    if (event.payload?.campaign_indicator_type) {
      triples.push({ subject, predicate: `${NS}campaignIndicatorType`, object: literal(String(event.payload.campaign_indicator_type).slice(0, 32)) });
    }
    for (const host of boundedList(event.payload?.exact_hostnames || [])) {
      const normalizedHost = normalizeExactHostname(host);
      if (normalizedHost) triples.push({ subject, predicate: `${NS}exactHostname`, object: literal(normalizedHost) });
    }
  }
  for (const alias of boundedList(actorAliases(event.user))) {
    triples.push({ subject, predicate: `${NS}actorAlias`, object: literal(alias) });
  }
  const reportedAlias = event.payload?.reported_alias || event.payload?.reportedAlias || '';
  if (reportedAlias) {
    for (const alias of boundedList(actorAliases({ username: reportedAlias, first_name: reportedAlias }))) {
      triples.push({ subject, predicate: `${NS}actorAlias`, object: literal(alias) });
    }
  }
  evidence.forEach((item, index) => {
    const fact = `${subject}/evidence/${index + 1}`;
    triples.push({ subject, predicate: `${NS}hasEvidence`, object: fact });
    triples.push({ subject: fact, predicate: 'rdf:type', object: `${NS}EvidenceItem` });
    triples.push({ subject: fact, predicate: `${NS}evidenceText`, object: literal(item) });
    triples.push({ subject: fact, predicate: `${NS}evidenceIndex`, object: literal(index + 1) });
  });
  for (const signal of boundedList(event.payload?.signals || [], MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_LENGTH)) {
    triples.push({ subject, predicate: `${NS}detectionSignal`, object: literal(signal) });
  }
  for (const tactic of boundedList(event.payload?.teaches_tactics || [])) {
    triples.push({ subject, predicate: `${NS}teachesTactic`, object: literal(tactic) });
  }
  for (const ref of boundedList(event.payload?.source_event_ids || [])) {
    triples.push({ subject, predicate: `${NS}sourceEventId`, object: literal(ref) });
  }
  if (event.payload?.artifact_kind) triples.push({ subject, predicate: `${NS}artifactKind`, object: literal(event.payload.artifact_kind) });
  if (event.payload?.artifact_quality) triples.push({ subject, predicate: `${NS}artifactQuality`, object: literal(event.payload.artifact_quality) });
  if (event.payload?.conversation_role) triples.push({ subject, predicate: `${NS}conversationRole`, object: literal(event.payload.conversation_role) });
  if (event.payload?.redaction_level) triples.push({ subject, predicate: `${NS}redactionLevel`, object: literal(event.payload.redaction_level) });
  if (event.payload?.normalized_text) triples.push({ subject, predicate: `${NS}normalizedText`, object: literal(String(event.payload.normalized_text).slice(0, MAX_EVIDENCE_LENGTH)) });
  if (event.payload?.learning_value) triples.push({ subject, predicate: `${NS}learningValue`, object: literal(event.payload.learning_value) });
  if (event.payload?.operator_note) triples.push({ subject, predicate: `${NS}operatorNote`, object: literal(String(event.payload.operator_note).slice(0, MAX_EVIDENCE_LENGTH)) });
  if (event.payload?.false_positive_reason) triples.push({ subject, predicate: `${NS}falsePositiveReason`, object: literal(String(event.payload.false_positive_reason).slice(0, MAX_EVIDENCE_LENGTH)) });
  if (event.payload?.claim_id) {
    const projection = event.payload;
    const addProjection = (predicate, value) => {
      if (value === undefined || value === null || value === '') return;
      triples.push({ subject, predicate: `${NS}${predicate}`, object: literal(String(value).slice(0, MAX_EVIDENCE_LENGTH)) });
    };
    addProjection('evidenceSchemaVersion', event.payload.evidence_policy_version || '');
    addProjection('claimId', projection.claim_id);
    addProjection('claimRevision', projection.claim_revision);
    addProjection('claimState', projection.claim_state);
    addProjection('authorityClass', projection.authority_class);
    addProjection('curatorIssuer', projection.curator_issuer);
    addProjection('identityCertainty', projection.identity_certainty);
    addProjection('evidenceSourceType', projection.source_type);
    addProjection('sourceObservedAt', projection.source_observed_at);
    addProjection('evidenceRecordedAt', projection.recorded_at);
    addProjection('evidenceSubjectType', projection.subject_type);
    addProjection('evidenceSubjectAttributable', projection.subject_attributable === true ? 'true' : 'false');
    if (projection.subject_type !== 'telegram_user') addProjection('evidenceSubjectValue', projection.subject_exact);
    for (const evidenceClass of boundedList(projection.evidence_classes || [])) addProjection('evidenceClass', evidenceClass);
    for (const reason of boundedList(projection.reasons || [], 8, 240)) addProjection('evidenceReason', reason);
    for (const rootId of boundedList(projection.root_ids || [])) addProjection('evidenceRootId', rootId);
    addProjection('evidenceTier', projection.evidence_tier);
    addProjection('observedAction', projection.observed_action);
    addProjection('inferredFinding', projection.inferred_finding);
    addProjection('verificationMethod', projection.verification_method);
    addProjection('authorityScope', projection.authority_scope);
    addProjection('audience', projection.audience);
    addProjection('consentBasis', projection.consent_basis);
    addProjection('contentDigest', projection.content_digest);
    addProjection('confidenceContent', projection.confidence_content);
    addProjection('confidenceIndependence', projection.confidence_independence);
    addProjection('confidenceAuthentication', projection.confidence_authentication);
    addProjection('confidenceSourceAuthenticity', projection.confidence_source_authenticity);
    addProjection('evidenceCoverageLimits', JSON.stringify(boundedList(projection.coverage_limits || [], 5)));
    addProjection('expiresAt', projection.expires_at);
    addProjection('correctsClaimId', projection.corrects_claim_id);
    addProjection('revisionReason', projection.revision_reason);
    if (projection.excerpt_permitted === true) addProjection('safeExcerpt', projection.safe_excerpt);
  }
  for (const url of boundedList(event.payload?.urls || [], MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_LENGTH)) {
    triples.push({ subject, predicate: `${NS}suspiciousUrl`, object: literal(url) });
  }
  for (const wallet of boundedList(event.payload?.wallets || [])) {
    triples.push({ subject, predicate: `${NS}wallet`, object: literal(wallet) });
  }
  for (const domain of boundedList(event.payload?.domains || [])) {
    const normalized = normalizeDomain(domain);
    if (!normalized) continue;
    const domainSubject = `${NS}domain/${encodeURIComponent(normalized).slice(0, MAX_FACT_ID_LENGTH)}`;
    triples.push({ subject, predicate: `${NS}scamDomain`, object: literal(normalized) });
    triples.push({ subject, predicate: `${NS}observedDomain`, object: domainSubject });
    triples.push({ subject: domainSubject, predicate: 'rdf:type', object: `${NS}ScamDomain` });
    triples.push({ subject: domainSubject, predicate: `${NS}domainName`, object: literal(normalized) });
  }
  for (const host of boundedList(event.payload?.exact_hostnames || [])) {
    const exact = normalizeExactHostname(host);
    if (exact) triples.push({ subject, predicate: `${NS}exactHostname`, object: literal(exact) });
  }
  const templateValues = [...new Set([
    event.payload?.template_fingerprint,
    ...(Array.isArray(event.payload?.templates) ? event.payload.templates : [])
  ].map(normalizeTemplateFingerprint).filter(Boolean))].slice(0, MAX_INDICATORS);
  for (const templateFp of templateValues) {
    triples.push({ subject, predicate: `${NS}templateFingerprint`, object: literal(templateFp) });
  }
  const telegramRefs = [...new Set([
    ...(Array.isArray(event.payload?.telegram_target_refs) ? event.payload.telegram_target_refs : []),
    ...(Array.isArray(event.payload?.telegram_targets) ? event.payload.telegram_targets : [])
  ].map(normalizeTelegramTargetRef).filter(Boolean))].slice(0, MAX_INDICATORS);
  for (const tgRef of telegramRefs) {
    triples.push({ subject, predicate: `${NS}telegramTargetRef`, object: literal(tgRef) });
  }
  for (const pattern of boundedList(event.payload?.patterns || [])) {
    const publicPattern = publicEvidencePattern(pattern);
    if (!publicPattern) continue;
    const patternSubject = `${NS}pattern/${encodeURIComponent(publicPattern).slice(0, MAX_FACT_ID_LENGTH)}`;
    triples.push({ subject, predicate: `${NS}scamPattern`, object: literal(publicPattern) });
    triples.push({ subject, predicate: `${NS}observedPattern`, object: patternSubject });
    triples.push({ subject: patternSubject, predicate: 'rdf:type', object: `${NS}ScamPattern` });
    triples.push({ subject: patternSubject, predicate: `${NS}patternName`, object: literal(publicPattern) });
  }
  const contextIndicators = event.payload?.ban_context?.indicators || {};
  for (const domain of boundedList(contextIndicators.domains || [])) {
    const normalized = normalizeDomain(domain);
    if (normalized) triples.push({ subject, predicate: `${NS}banContextDomain`, object: literal(normalized) });
  }
  for (const wallet of boundedList(contextIndicators.wallets || [])) {
    const normalized = normalizeContextWallet(wallet);
    if (normalized) triples.push({ subject, predicate: `${NS}banContextWallet`, object: literal(normalized) });
  }
  for (const pattern of boundedList(contextIndicators.patterns || [])) {
    const normalized = publicEvidencePattern(pattern);
    if (normalized) triples.push({ subject, predicate: `${NS}banContextPattern`, object: literal(normalized) });
  }
  for (const templateFp of boundedList(contextIndicators.templates || [])) {
    const normalized = normalizeTemplateFingerprint(templateFp);
    if (normalized) triples.push({ subject, predicate: `${NS}banContextTemplate`, object: literal(normalized) });
  }
  for (const tgTarget of boundedList(contextIndicators.telegram_targets || contextIndicators.telegramTargets || [])) {
    const normalized = normalizeTelegramTargetRef(tgTarget);
    if (normalized) triples.push({ subject, predicate: `${NS}banContextTelegramTarget`, object: literal(normalized) });
  }
  for (const flag of publicBehaviorFlags(event.payload?.ban_context?.behavior_flags || [], 5)) {
    triples.push({ subject, predicate: `${NS}banContextBehaviorFlag`, object: literal(flag) });
  }
  for (const relatedEventId of boundedList(event.payload?.related_event_ids || [])) {
    triples.push({ subject, predicate: `${NS}relatedEventId`, object: literal(relatedEventId) });
  }
  for (const rootId of boundedList(event.payload?.evidence_root_ids || [])) {
    triples.push({ subject, predicate: `${NS}evidenceRootId`, object: literal(rootId) });
    triples.push({ subject, predicate: `${NS}evidenceRoot`, object: `${NS}event/${rootId}` });
  }
  for (const fileId of boundedList(event.payload?.screenshot_file_ids || [])) {
    triples.push({ subject, predicate: `${NS}screenshotFileId`, object: literal(fileId) });
  }
  for (const url of boundedList(event.payload?.evidence_urls || [], MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_LENGTH)) {
    triples.push({ subject, predicate: `${NS}appealEvidenceUrl`, object: literal(url) });
  }
  if (event.payload?.community_verified_flag) {
    triples.push({ subject, predicate: `${NS}communityVerifiedFlag`, object: literal(event.payload.community_verified_flag) });
  }
  const privatePredicates = new Set([
    'communityId', 'communityName', 'telegramChatId', 'telegramUserId', 'username',
    'reporterTelegramUserId', 'reporterUsername', 'targetTelegramUserId', 'targetUsername',
    'targetLabel', 'targetKey', 'moderatorTelegramUserId', 'moderatorUsername',
    'naturalLanguageSource', 'summaryReason', 'shortContext', 'targetChatId', 'targetChatTitle',
    'reviewChatId', 'reviewChatTitle', 'sourceMessageId', 'sourceMessageTextExcerpt',
    'reportedAlias', 'screenshotCaption', 'sangmataOldName', 'sangmataNewName', 'messageText',
    'messageId', 'replyToMessageId', 'actorAlias', 'hasEvidence', 'evidenceText', 'evidenceIndex', 'screenshotFileId',
    'appealEvidenceUrl', 'operatorNote', 'falsePositiveReason', 'normalizedText', 'evidence', 'suspiciousUrl'
  ].map((name) => `${NS}${name}`));
  const evidenceSubjectPrefix = `${subject}/evidence/`;
  const shared = triples.filter((triple) => !privatePredicates.has(triple.predicate) && !triple.subject.startsWith(evidenceSubjectPrefix));
  const addToken = (predicate, kind, value) => {
    const token = pseudonym(pseudonymKey, kind, value);
    if (token) shared.push({ subject, predicate: `${NS}${predicate}`, object: literal(token) });
  };
  const communityId = event.payload?.community_id || event.chat?.id || '';
  const targetId = reviewed?.id || event.payload?.target_user_id || event.user?.id || '';
  addToken('communityToken', 'community', communityId);
  addToken('actorIdentity', 'telegram-user', event.user?.id);
  addToken('reporterIdentity', 'telegram-user', event.payload?.reporter?.id);
  addToken('targetIdentity', 'telegram-user', targetId);
  addToken('moderatorIdentity', 'telegram-user', event.payload?.moderator?.id || event.payload?.reviewer?.id);
  for (const alias of boundedList(actorAliases(event.user))) addToken('actorAliasToken', 'telegram-alias', alias);
  for (const alias of boundedList(actorAliases(reviewed))) addToken('targetAliasToken', 'telegram-alias', alias);
  if (reportedAlias) {
    for (const alias of boundedList(actorAliases({ username: reportedAlias, first_name: reportedAlias }))) addToken('actorAliasToken', 'telegram-alias', alias);
  }
  for (const affectedCommunityId of boundedList(event.payload?.affected_community_ids || [])) {
    addToken('affectedCommunityToken', 'community', affectedCommunityId);
  }
  const pubActorHash = publicTelegramUserHash(event.user?.id);
  if (pubActorHash) shared.push({ subject, predicate: `${NS}publicActorHash`, object: literal(pubActorHash) });
  const pubTargetHash = publicTelegramUserHash(targetId);
  if (pubTargetHash) shared.push({ subject, predicate: `${NS}publicTargetHash`, object: literal(pubTargetHash) });
  const aliasHashes = new Set();
  const collectAliasHashes = (candidates = []) => {
    for (const candidate of candidates) {
      const hash = publicTelegramAliasHash(candidate);
      if (hash) aliasHashes.add(hash);
    }
  };
  collectAliasHashes(actorAliases(event.user));
  collectAliasHashes(actorAliases(reviewed));
  if (reportedAlias) collectAliasHashes(actorAliases({ username: reportedAlias, first_name: reportedAlias }));
  if (Array.isArray(event.payload?.target_aliases)) collectAliasHashes(event.payload.target_aliases);
  if (Array.isArray(event.payload?.public_alias_hashes)) {
    for (const h of event.payload.public_alias_hashes) {
      if (PUBLIC_ALIAS_HASH_RE.test(String(h || ''))) aliasHashes.add(String(h));
    }
  }
  for (const aliasHash of [...aliasHashes].slice(0, MAX_INDICATORS)) {
    shared.push({ subject, predicate: `${NS}publicAliasHash`, object: literal(aliasHash) });
  }
  return shared;
}

function sanitizedConversationTriples(draft = {}, review = {}) {
  const artifactId = String(draft.id || '').slice(0, 160);
  const subject = `${NS}event/${artifactId}`;
  const reviewCategory = ['fraud', 'impersonation', 'harmful', 'insufficient'].includes(String(review.category || '').toLowerCase())
    ? String(review.category).toLowerCase()
    : 'unknown';
  const text = String(draft.text || '');
  const indicatorText = text.replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, ' ');
  const triples = [
    { subject, predicate: 'rdf:type', object: `${NS}KnowledgeAsset` },
    { subject, predicate: `${NS}eventId`, object: literal(artifactId) },
    { subject, predicate: `${NS}eventType`, object: literal('conversation_artifact') },
    { subject, predicate: `${NS}publicationStatus`, object: literal('shared_memory') },
    { subject, predicate: `${NS}lifecycleStage`, object: literal('shared_memory') },
    { subject, predicate: `${NS}claimLevel`, object: literal('observation') },
    { subject, predicate: `${NS}confidence`, object: literal(Math.max(0, Math.min(100, Number(draft.confidence) || 0))) },
    { subject, predicate: `${NS}artifactQuality`, object: literal(Math.max(0, Math.min(100, Number(draft.quality) || 0))) },
    { subject, predicate: `${NS}scamType`, object: literal(publicScamType(draft.scamType || draft.scam_type)) },
    { subject, predicate: `${NS}curatorDecision`, object: literal('promote') },
    { subject, predicate: `${NS}curatorCategory`, object: literal(reviewCategory) },
    { subject, predicate: `${NS}evidencePolicyVersion`, object: literal('tracabot-evidence-v1') },
    { subject, predicate: `${NS}redactionLevel`, object: literal('bounded_indicators') },
    { subject, predicate: `${NS}provenance`, object: literal('scheduled_curator') },
    { subject, predicate: `${DCTERMS_CREATED}`, object: literal(publicTimestamp(draft.created) || new Date().toISOString()) }
  ];
  for (const domain of [...new Set(extractDomains(indicatorText))].slice(0, 10)) {
    const normalized = normalizeDomain(domain);
    if (normalized) triples.push({ subject, predicate: `${NS}scamDomain`, object: literal(normalized) });
  }
  for (const wallet of [...new Set(extractWallets(indicatorText))].slice(0, 10)) {
    const normalized = normalizeContextWallet(wallet);
    if (normalized) triples.push({ subject, predicate: `${NS}wallet`, object: literal(normalized) });
  }
  for (const pattern of [...new Set(extractPatterns(indicatorText))].slice(0, 10)) {
    const normalized = publicEvidencePattern(pattern);
    if (normalized) triples.push({ subject, predicate: `${NS}scamPattern`, object: literal(normalized) });
  }
  return triples;
}

export class DkgClient {
  constructor(config, { adapterClient = null, projectionAdapterClient = null, adapterLoader = loadOpenClawAdapter } = {}) {
    this.config = config;
    this.pseudonymKey = config.dkgPseudonymKey || `tracabot-context:${config.contextGraph}`;
    this.contextReady = false;
    this.adapterClient = adapterClient;
    this.projectionAdapterClient = projectionAdapterClient;
    this.adapterLoader = adapterLoader;
    this.queryDisabledUntil = 0;
    this._swmBanSummaryCache = { value: null, expiresAt: 0 };
  }

  async client() {
    if (this.adapterClient) return this.adapterClient;
    const { DkgDaemonClient } = await this.adapterLoader(this.config);
    this.adapterClient = new DkgDaemonClient({
      baseUrl: this.config.dkgNodeUrl,
      apiToken: this.config.dkgAuthToken,
      timeoutMs: this.config.telegramTimeoutMs || 30000
    });
    return this.adapterClient;
  }

  /**
   * The projection graph uses its own agent-scoped token. A node-operator token
   * bypasses per-agent read/write authority, so it cannot prove which issuer
   * wrote a record.
   */
  async projectionClient() {
    if (this.projectionAdapterClient) return this.projectionAdapterClient;
    if (!this.config.graphProjectionAuthToken) throw new Error('projection graph auth token is not configured');
    const { DkgDaemonClient } = await this.adapterLoader(this.config);
    this.projectionAdapterClient = new DkgDaemonClient({
      baseUrl: this.config.dkgNodeUrl,
      apiToken: this.config.graphProjectionAuthToken,
      timeoutMs: this.config.telegramTimeoutMs || 30000
    });
    return this.projectionAdapterClient;
  }

  /**
   * Verify that the configured projection target is the expected public
   * Shared Working Memory graph on this node, that it is subscribed, and that
   * the write token resolves to the configured curator agent.
   *
   * The installed public policy does NOT make SWM curator-only, so this check
   * binds target identity and writer identity; it does not prove that every
   * record already present in the graph was curator approved.
   */
  async verifyProjectionGraph() {
    const graphId = String(this.config.graphProjectionGraph || '').trim();
    const issuer = String(this.config.graphProjectionIssuer || '').trim();
    if (!graphId || !issuer) return { ok: false, error: 'projection_graph_not_configured' };
    const expectedAgent = issuer.replace(/^did:dkg:agent:/, '');
    if (!/^0x[0-9a-fA-F]{40}$/.test(expectedAgent)) return { ok: false, error: 'invalid_projection_issuer' };
    const nodeToken = String(this.config.dkgAuthToken || '').trim();
    if (!this.config.graphProjectionAuthToken) return { ok: false, error: 'projection_token_not_configured' };
    if (nodeToken && this.config.graphProjectionAuthToken === nodeToken) {
      return { ok: false, error: 'projection_token_is_node_operator_token' };
    }
    try {
      const client = await this.projectionClient();
      if (typeof client.listContextGraphs !== 'function' || typeof client.getAgentIdentity !== 'function') {
        return { ok: false, error: 'adapter_capability_unavailable' };
      }
      const identity = await client.getAgentIdentity();
      if (!identity?.ok) return { ok: false, error: `projection_writer_identity_unavailable: ${identity?.error || 'unknown'}` };
      if (String(identity.identity?.agentDid || '').toLowerCase() !== issuer.toLowerCase()) {
        return { ok: false, error: 'projection_writer_identity_mismatch' };
      }
      // The installed daemon exposes a node-admin-only subscription route. A
      // node-level token succeeds there; an agent-scoped token is refused. Use
      // it only as a positive signal: an unknown/absent route does not pass a
      // node token.
      if (typeof client.get === 'function') {
        try {
          await client.get('/api/context-graph/subscriptions');
          return { ok: false, error: 'projection_token_is_node_operator_token' };
        } catch {
          // Expected for an agent-scoped token.
        }
      }
      const list = await client.listContextGraphs();
      const row = (list?.contextGraphs || []).find((graph) => graph?.id === graphId);
      if (!row) return { ok: false, error: 'projection_graph_not_found' };
      if (row.accessPolicy !== 'public') return { ok: false, error: 'projection_graph_not_public' };
      if (row.subscribed !== true) return { ok: false, error: 'projection_graph_not_subscribed' };
      if (row.curator && String(row.curator).toLowerCase() !== issuer.toLowerCase()) {
        return { ok: false, error: 'projection_graph_curator_mismatch' };
      }
      return {
        ok: true,
        graphId,
        accessPolicy: 'public',
        issuer,
        agentAddress: expectedAgent,
        curatorWriterBound: true,
        curatorOnlyWrites: false
      };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }
  }

  async runtimeStatus() {
    const status = {
      mode: 'openclaw-dkg-adapter',
      contextGraph: this.config.contextGraph,
      dkgNodeUrlConfigured: Boolean(this.config.dkgNodeUrl),
      adapterPackage: ADAPTER_PACKAGE,
      adapterVersion: '',
      adapterPath: '',
      dkgReleaseVersion: [
        process.env.DKG_HOME ? resolvePath(String(process.env.DKG_HOME).trim(), 'releases/current/node_modules/@origintrail-official/dkg/package.json') : '',
        resolvePath(homedir(), '.dkg/releases/current/node_modules/@origintrail-official/dkg/package.json'),
        '/usr/lib/node_modules/@origintrail-official/dkg/package.json',
        '/root/.dkg/releases/current/node_modules/@origintrail-official/dkg/package.json'
      ].map((candidate) => (candidate ? readPackageVersion(candidate) : '')).find(Boolean) || '',
      capabilities: {
        workingMemoryAssertions: false,
        sharedWorkingMemory: false,
        verifiedMemoryPublish: false,
        query: false
      },
      ok: false,
      error: ''
    };
    for (const candidate of adapterCandidatePaths(this.config)) {
      const packagePath = adapterPackagePath(candidate);
      const version = readPackageVersion(packagePath);
      if (version) {
        status.adapterPath = candidate;
        status.adapterVersion = version;
        break;
      }
    }
    try {
      const client = await this.client();
      status.capabilities = {
        workingMemoryAssertions: typeof client.createKnowledgeAsset === 'function',
        sharedWorkingMemory: typeof client.knowledgeAssetShare === 'function' || typeof client.createKnowledgeAsset === 'function',
        verifiedMemoryPublish: typeof client.knowledgeAssetPublish === 'function',
        query: typeof client.query === 'function'
      };
      status.ok = status.capabilities.query && (status.capabilities.workingMemoryAssertions || status.capabilities.sharedWorkingMemory);
    } catch (error) {
      status.error = error instanceof Error ? error.message : String(error);
    }
    return status;
  }

  async ensureContextGraph() {
    if (this.config.dkgWrites === false) {
      this.contextReady = true;
      return;
    }
    if (this.contextReady) return;
    try {
      const client = await this.client();
      await client.createContextGraph(
        this.config.contextGraph,
        'TRACaBot Fraud Intelligence',
        'DKG v10 Shared Memory Context Graph for evidence-backed Telegram scam reports, findings, reviews, and moderation actions.'
      );
    } catch (error) {
      const output = error instanceof Error ? error.message : String(error);
      if (/timeout|timed?\s*out|aborted due to timeout/i.test(output)) {
        return;
      }
      if (!/exists|already|duplicate/i.test(output)) throw error;
    }
    this.contextReady = true;
  }

  async writeEvent(event, { graph = '' } = {}) {
    if (isLocalOnlyEventType(event?.event_type)) {
      return {
        mode: 'local-only',
        output: 'Provisional private intake events are never written to DKG',
        skipped: true,
        reason: 'local_only_provisional_report',
        eventId: event.id
      };
    }
    if (sharingDenied(event)) throw new Error('DKG shared write blocked by explicit privacy denial');
    const targetGraph = String(graph || event?.graph || '').trim() || this.config.contextGraph;
    const communityEvidence = event?.event_type === 'community_evidence';
    if (communityEvidence) {
      if (!this.config.graphProjectionGraph || targetGraph !== this.config.graphProjectionGraph) {
        throw new Error('community evidence writes require the configured public projection graph');
      }
      if (!this.config.graphProjectionAuthToken) throw new Error('projection graph auth token is not configured');
    }
    if (this.config.dkgWrites === false) {
      return {
        mode: 'dkg-disabled',
        output: 'DKG writes disabled by TRACABOT_DKG_WRITES=false',
        subject: `${NS}event/${event.id}`,
        eventId: event.id,
        triples: eventTriples(event, this.pseudonymKey)
      };
    }
    if (Buffer.byteLength(this.config.dkgPseudonymKey || '', 'utf8') < 32) {
      throw new Error('TRACABOT_DKG_PSEUDONYM_KEY must be at least 32 bytes when DKG writes are enabled');
    }
    if (!communityEvidence) await this.ensureContextGraph();
    const triples = eventTriples(event, this.pseudonymKey);
    const client = communityEvidence ? await this.projectionClient() : await this.client();
    const subject = `${NS}event/${event.id}`;
    const assertionName = assertionNameForEvent(event);
    const write = await this.writeThroughMemoryLifecycle(client, assertionName, triples, targetGraph);
    const output = JSON.stringify(write);
    const result = {
      mode: 'openclaw-dkg-adapter',
      output,
      ...parseWriteOutput(output),
      ...write,
      shareOperation: write.shareOperationId || write.workspaceOperationId || '',
      // Only adapter-returned values: never synthesize a _shared_memory graph.
      graph: write.graph || '',
      ual: write.graph || '',
      share_status: write.graph || write.shareOperationId || write.workspaceOperationId ? 'confirmed' : 'unconfirmed',
      subject,
      assertionName,
      eventId: event.id,
      triples
    };
    if (write.swmDegraded || this.config.dkgPublishVerified === false || !shouldAutoPublishEvent({ ...event, config: this.config })) return result;
    try {
      result.publish = await this.publishEvent(assertionName, subject, targetGraph);
    } catch (error) {
      result.publish_error = error instanceof Error ? error.message : String(error);
    }
    return result;
  }

  async stageConversationArtifact(event) {
    if (this.config.dkgWrites === false) return null;
    if (Buffer.byteLength(this.config.dkgPseudonymKey || '', 'utf8') < 32) throw new Error('TRACABOT_DKG_PSEUDONYM_KEY must be at least 32 bytes when DKG writes are enabled');
    await this.ensureContextGraph();
    const client = await this.client();
    const name = `tracabot-draft-${event.id}`;
    if (typeof client.createKnowledgeAsset !== 'function') throw new Error('DKG adapter cannot stage Working Memory Knowledge Assets');
    const subject = `${NS}event/${event.id}`;
    await client.createKnowledgeAsset(this.config.contextGraph, name, {
      finalize: false,
      alsoShareSwm: false,
      quads: [
        { subject, predicate: 'rdf:type', object: `${NS}conversation_artifact` },
        { subject, predicate: `${NS}eventId`, object: literal(event.id) },
        { subject, predicate: `${NS}eventType`, object: literal('conversation_artifact') },
        { subject, predicate: `${NS}publicationStatus`, object: literal('working_memory') },
        { subject, predicate: `${NS}sourceMessageId`, object: literal(event.payload.source_message_id || '') },
        { subject, predicate: `${NS}communityId`, object: literal(event.payload.community_id || '') },
        { subject, predicate: `${NS}telegramChatId`, object: literal(String(event.chat?.id || '').startsWith('hmac:v1:') ? event.chat.id : pseudonym(this.pseudonymKey, 'telegram-chat', event.chat?.id || '')) },
        { subject, predicate: `${NS}actorIdentity`, object: literal(String(event.user?.id || '').startsWith('hmac:v1:') ? event.user.id : pseudonym(this.pseudonymKey, 'telegram-user', event.user?.id || '')) },
        { subject, predicate: `${NS}messageText`, object: literal(String(event.payload.message_text || '').slice(0, 500)) },
        { subject, predicate: `${NS}confidence`, object: literal(event.payload.confidence || 0) },
        { subject, predicate: `${NS}scamType`, object: literal(event.payload.scam_type || '') },
        ...(event.payload?.consent_to_share === true || event.payload?.consent_to_share === false
          ? [{ subject, predicate: `${NS}consentToShare`, object: literal(String(event.payload.consent_to_share)) }]
          : []),
        ...(event.payload?.privacy_opt_out === true || event.payload?.privacy_opt_out === false
          ? [{ subject, predicate: `${NS}privacyOptOut`, object: literal(String(event.payload.privacy_opt_out)) }]
          : []),
        { subject, predicate: `${NS}artifactQuality`, object: literal(event.payload.artifact_quality || 0) },
        { subject, predicate: `${NS}expiresAt`, object: literal(event.payload.expires_at || '') },
        { subject, predicate: DCTERMS_CREATED, object: literal(event.timestamp) }
      ]
    });
    return { name, subject, layer: 'working-memory' };
  }

  async pendingConversationArtifacts({ limit = 25 } = {}) {
    if (this.config.dkgReads === false) throw new Error('DKG reads disabled; cannot curate Working Memory');
    const candidateLimit = Math.min(100, Math.max(1, Number(limit) || 25));
    const bindingLimit = 16;
    const client = await this.client();
    const query = async (sparql) => client.query(sparql, {
      contextGraphId: this.config.contextGraph,
      view: 'working-memory',
      includeSharedMemory: false
    });
    // Bound the number of candidate artifacts first. Each joined row below is
    // then fetched per selected artifact so a global row LIMIT cannot hide a
    // conflicting consent/privacy binding outside the page.
    const candidateResponse = await query(`SELECT DISTINCT ?id WHERE { GRAPH ?g {
      ?s <${NS}eventType> "conversation_artifact" ; <${NS}eventId> ?id ; <${NS}messageText> ?text ; <${NS}expiresAt> ?expires .
    } } LIMIT ${candidateLimit}`);
    const candidateBindings = candidateResponse?.result?.bindings || candidateResponse?.bindings;
    if (!Array.isArray(candidateBindings)) throw new Error('DKG Working Memory query unavailable; curation stopped');
    const candidateIds = [...new Set(candidateBindings.map((row) => cleanValue(row.id)).filter(Boolean))]
      .slice(0, candidateLimit);
    const bool = (value) => String(value ?? '') === 'true' ? true : String(value ?? '') === 'false' ? false : null;
    const drafts = [];
    for (const id of candidateIds) {
      let rows;
      try {
        const response = await query(`SELECT ?s ?id ?text ?confidence ?quality ?expires ?chat ?user ?username ?scamType ?consent ?privacy ?created WHERE { GRAPH ?g {
          VALUES ?id { ${literal(id)} }
          ?s <${NS}eventType> "conversation_artifact" ; <${NS}eventId> ?id ; <${NS}messageText> ?text ; <${NS}expiresAt> ?expires .
          OPTIONAL { ?s <${NS}confidence> ?confidence . } OPTIONAL { ?s <${NS}artifactQuality> ?quality . }
          OPTIONAL { ?s <${NS}telegramChatId> ?chat . } OPTIONAL { ?s <${NS}actorIdentity> ?user . }
          OPTIONAL { ?s <${NS}username> ?username . } OPTIONAL { ?s <${NS}scamType> ?scamType . }
          OPTIONAL { ?s <${NS}consentToShare> ?consent . } OPTIONAL { ?s <${NS}privacyOptOut> ?privacy . }
          OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
        } } LIMIT ${bindingLimit + 1}`);
        const bindings = response?.result?.bindings || response?.bindings;
        if (!Array.isArray(bindings)) continue;
        rows = bindings.filter((row) => cleanValue(row.id) === id);
      } catch {
        // An unavailable per-artifact authorization read is incomplete; keep
        // the artifact private instead of promoting on partial data.
        continue;
      }
      // Sentinel row means the bounded authorization page is saturated and we
      // cannot prove completeness. Drop the candidate rather than first-row-win.
      if (!rows.length || rows.length > bindingLimit) continue;
      const distinct = (key) => new Set(rows.map((row) => cleanValue(row[key])).filter(Boolean));
      if (['text', 'expires', 'chat', 'user', 'username', 'created', 'scamType', 'confidence', 'quality']
        .some((key) => distinct(key).size > 1)) continue;
      const consentValues = rows.map((row) => bool(cleanValue(row.consent)));
      const privacyValues = rows.map((row) => bool(cleanValue(row.privacy)));
      drafts.push({
        id,
        text: cleanValue(rows[0].text),
        confidence: numeric(rows[0].confidence),
        quality: numeric(rows[0].quality),
        expires: cleanValue(rows[0].expires),
        chatId: cleanValue(rows[0].chat),
        userId: cleanValue(rows[0].user),
        username: cleanValue(rows[0].username),
        scamType: cleanValue(rows[0].scamType),
        created: cleanValue(rows[0].created),
        // Denial dominates regardless of binding order; any missing consent
        // value leaves authorization unknown and therefore non-shareable.
        consentToShare: consentValues.some((value) => value === false)
          ? false
          : consentValues.every((value) => value === true) ? true : null,
        privacyOptOut: privacyValues.some((value) => value === true)
      });
    }
    return drafts.sort((a, b) => String(a.expires).localeCompare(String(b.expires)));
  }

  async resolveConversationArtifact(id, { share = false, draft = null, review = null } = {}) {
    const client = await this.client();
    const name = `tracabot-draft-${id}`;
    if (share) {
      if (!draft || !review) throw new Error('Sanitized artifact draft and review are required before sharing');
      const consent = draft.payload?.consent_to_share ?? draft.consentToShare ?? draft.consent_to_share;
      const privacyOptOut = draft.payload?.privacy_opt_out ?? draft.privacyOptOut ?? draft.privacy_opt_out;
      if (consent === false || privacyOptOut === true) throw new Error('DKG shared write blocked by explicit privacy denial');
      if (consent !== true) throw new Error('DKG shared write blocked: staged artifact has no explicit sharing consent');
      if (this.config.dkgWrites === false) throw new Error('DKG writes disabled');
      const sharedName = `tracabot-shared-${id}`;
      const write = await this.writeThroughMemoryLifecycle(client, sharedName, sanitizedConversationTriples(draft, review));
      let rawDiscarded = false;
      if (typeof client.knowledgeAssetDiscard === 'function') {
        try {
          await client.knowledgeAssetDiscard(this.config.contextGraph, name);
          rawDiscarded = true;
        } catch {
          // The raw asset remains private Working Memory; never share it.
        }
      }
      return { ...write, sharedName, sanitized: true, rawDiscarded };
    }
    if (typeof client.knowledgeAssetDiscard !== 'function') throw new Error('DKG adapter cannot discard Working Memory asset');
    return client.knowledgeAssetDiscard(this.config.contextGraph, name);
  }

  async annotateConversationArtifact(id, review) {
    if (this.config.dkgWrites === false) throw new Error('DKG writes disabled');
    const client = await this.client();
    if (typeof client.knowledgeAssetWrite !== 'function') throw new Error('DKG adapter cannot annotate WM draft');
    const subject = `${NS}event/${id}`;
    const curatorModel = String(review?.model || `${this.config?.curatorModel || '9router/cx/gpt-6-sol'}:${this.config?.curatorModelVariant || 'medium'}`);
    return client.knowledgeAssetWrite(this.config.contextGraph, `tracabot-draft-${id}`, [
      { subject, predicate: `${NS}curatorModel`, object: literal(curatorModel) },
      { subject, predicate: `${NS}curatorDecision`, object: literal(review.action) },
      { subject, predicate: `${NS}curatorCategory`, object: literal(review.category) },
      { subject, predicate: `${NS}curatorReason`, object: literal(review.reason) },
      { subject, predicate: `${NS}curatorEvidence`, object: literal(review.evidence) }
    ]);
  }

  async writeThroughMemoryLifecycle(client, name, triples, contextGraph = this.config.contextGraph) {
    if (typeof client.createKnowledgeAsset !== 'function') {
      return this.shareWithRetry(client, triples, contextGraph);
    }
    return this.knowledgeAssetWithRetry(client, name, triples, contextGraph);
  }

  async knowledgeAssetWithRetry(client, name, triples, contextGraph = this.config.contextGraph) {
    const attempts = [0, ...SHARE_RETRY_DELAYS_MS];
    let lastError;
    for (let index = 0; index < attempts.length; index += 1) {
      if (attempts[index] > 0) await sleep(attempts[index]);
      try {
        const created = await client.createKnowledgeAsset(contextGraph, name, {
          quads: triples,
          alsoShareSwm: true
        });
        return {
          assertionName: name,
          assertionUri: created?.assertionUri || created?.knowledgeAssetUri || '',
          shareOperationId: created?.shareOperationId || created?.workspaceOperationId || '',
          graph: created?.graph || '',
          triplesWritten: created?.triplesWritten ?? created?.written ?? triples.length,
          knowledgeAsset: created
        };
      } catch (error) {
        lastError = error;
        if (!isRetryableDkgError(error)) throw error;
        if (index === attempts.length - 1) {
          if (isSharePrerequisiteUnavailable(error)) return this.knowledgeAssetWorkingMemoryFallback(client, name, triples, error, contextGraph);
          throw error;
        }
      }
    }
    throw lastError;
  }

  async knowledgeAssetWorkingMemoryFallback(client, name, triples, shareError, contextGraph = this.config.contextGraph) {
    const created = await client.createKnowledgeAsset(contextGraph, name, {
      quads: triples,
      alsoShareSwm: false
    });
    return {
      assertionName: name,
      assertionUri: created?.assertionUri || created?.knowledgeAssetUri || '',
      shareOperationId: '',
      graph: created?.graph || `did:dkg:context-graph:${contextGraph}/_working_memory`,
      triplesWritten: created?.triplesWritten ?? created?.written ?? triples.length,
      swmDegraded: true,
      shareError: shareError instanceof Error ? shareError.message : String(shareError || ''),
      knowledgeAsset: created
    };
  }

  async shareWithRetry(client, triples, contextGraph = this.config.contextGraph) {
    const attempts = [0, ...SHARE_RETRY_DELAYS_MS];
    let lastError;
    for (let index = 0; index < attempts.length; index += 1) {
      if (attempts[index] > 0) await sleep(attempts[index]);
      try {
        return await client.share(contextGraph, triples, { localOnly: false });
      } catch (error) {
        lastError = error;
        if (!isRetryableDkgError(error) || index === attempts.length - 1) throw error;
      }
    }
    throw lastError;
  }

  async publishEvent(assertionName, subject, contextGraph = this.config.contextGraph) {
    const client = await this.client();
    if (typeof client.knowledgeAssetPublish !== 'function') throw new Error('DKG adapter does not support named Knowledge Asset publication');
    const attempts = [0, ...SHARE_RETRY_DELAYS_MS];
    let lastError;
    for (let index = 0; index < attempts.length; index += 1) {
      if (attempts[index] > 0) await sleep(attempts[index]);
      try {
        const publish = await client.knowledgeAssetPublish(contextGraph, assertionName);
        return { mode: 'openclaw-dkg-adapter-context-graph', output: JSON.stringify(publish), subject, ...publish };
      } catch (error) {
        lastError = error;
        if (!isRetryableDkgError(error) || index === attempts.length - 1) throw error;
      }
    }
    throw lastError;
  }

  async queryBindings(sparql, options = {}) {
    if (this.config.dkgReads === false) return [];
    if (Date.now() < this.queryDisabledUntil) return [];
    try {
      const client = await this.client();
      const response = await withTimeout(client.query(sparql, {
        contextGraphId: this.config.contextGraph,
        includeSharedMemory: options.includeSharedMemory ?? true,
        ...(options.view ? { view: options.view } : {})
      }), this.config.dkgQueryTimeoutMs || 4000, 'DKG query');
      return response?.result?.bindings || response?.bindings || [];
    } catch (error) {
      console.error(`DKG query failed: ${error instanceof Error ? error.message : String(error)}`);
      if (isRetryableDkgError(error)) this.queryDisabledUntil = Date.now() + DKG_QUERY_COOLDOWN_MS;
      return [];
    }
  }

  async queryBindingsStrict(sparql, options = {}) {
    if (this.config.dkgReads === false) throw new Error('DKG reads disabled');
    const client = await this.client();
    const response = await withTimeout(client.query(sparql, {
      contextGraphId: this.config.contextGraph,
      includeSharedMemory: options.includeSharedMemory ?? false,
      ...(options.view ? { view: options.view } : {})
    }), this.config.dkgQueryTimeoutMs || 4000, 'DKG protection query');
    const bindings = response?.result?.bindings || response?.bindings;
    if (!Array.isArray(bindings)) throw new Error('DKG protection query returned an incomplete response');
    return bindings;
  }

  async queryProjectionBindingsStrict(sparql, options = {}) {
    if (this.config.dkgReads === false) throw new Error('DKG reads disabled');
    if (!this.config.graphProjectionGraph) throw new Error('projection graph is not configured');
    const client = await this.projectionClient();
    const response = await withTimeout(client.query(sparql, {
      contextGraphId: this.config.graphProjectionGraph,
      includeSharedMemory: true,
      view: options.view || 'shared-working-memory'
    }), this.config.dkgQueryTimeoutMs || 4000, 'DKG projection query');
    const bindings = response?.result?.bindings || response?.bindings;
    if (!Array.isArray(bindings)) throw new Error('DKG projection query returned an incomplete response');
    return bindings;
  }

  /**
   * Exact stable-identity evidence for automatic join protection.
   * No username or alias fallback: display names are nonunique and spoofable.
   * Returns ok:false on missing identity/key or graph outage so callers can fail closed.
   */
  async queryProtectionEvidence({ userId = '' } = {}) {
    const normalizedUserId = normalizedIdentity(userId);
    if (!normalizedUserId) return { ok: false, error: 'missing_stable_identity', evidence: [] };
    if (!this.config.dkgPseudonymKey) return { ok: false, error: 'pseudonym_key_not_configured', evidence: [] };
    const identity = pseudonym(this.pseudonymKey, 'telegram-user', normalizedUserId);
    const sparql = `SELECT ?g ?s ?eventType ?claimId ?claimRevision ?claimState ?authorityClass ?curatorIssuer ?claimLevel ?confidence ?adminVerified ?source ?provenance ?created ?communityToken ?targetEventId ?sourceEventId ?evidenceRootId ?targetIdentity ?actorIdentity ?evidenceFingerprint ?testMode ?creator ?creatorUri ?creatorPrefixed ?observedAction ?inferredFinding ?expiresAt WHERE { GRAPH ?g {
      { ?s <${NS}actorIdentity> ${literal(identity)} . }
      UNION
      { ?s <${NS}targetIdentity> ${literal(identity)} . }
      OPTIONAL { ?s <${NS}eventType> ?eventType . }
      OPTIONAL { ?s <${NS}claimId> ?claimId . }
      OPTIONAL { ?s <${NS}claimRevision> ?claimRevision . }
      OPTIONAL { ?s <${NS}claimState> ?claimState . }
      OPTIONAL { ?s <${NS}authorityClass> ?authorityClass . }
      OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
      OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
      OPTIONAL { ?s <${NS}confidence> ?confidence . }
      OPTIONAL { ?s <${NS}adminVerified> ?adminVerified . }
      OPTIONAL { ?s <${NS}source> ?source . }
      OPTIONAL { ?s <${NS}provenance> ?provenance . }
      OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
      OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
      OPTIONAL { ?s <${NS}targetEventId> ?targetEventId . }
      OPTIONAL { ?s <${NS}sourceEventId> ?sourceEventId . }
      OPTIONAL { ?s <${NS}evidenceRootId> ?evidenceRootId . }
      OPTIONAL { ?s <${NS}targetIdentity> ?targetIdentity . }
      OPTIONAL { ?s <${NS}actorIdentity> ?actorIdentity . }
      OPTIONAL { ?s <${NS}evidenceFingerprint> ?evidenceFingerprint . }
      OPTIONAL { ?s <${NS}testMode> ?testMode . }
      OPTIONAL { ?s <${DCTERMS_CREATOR}> ?creatorUri . }
      OPTIONAL { ?s <dcterms:creator> ?creatorPrefixed . }
      OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
      OPTIONAL { ?s <${NS}inferredFinding> ?inferredFinding . }
      OPTIONAL { ?s <${NS}expiresAt> ?expiresAt . }
    } } LIMIT 100`;
    try {
      const [vm, swm] = await Promise.all([
        this.queryBindingsStrict(sparql, { view: 'verifiable-memory' }),
        this.queryBindingsStrict(sparql, { view: 'shared-working-memory' })
      ]);
      let projection = [];
      let projectionError = '';
      if (this.config.graphProjection === true && this.config.graphProjectionGraph) {
        const verified = await this.verifyProjectionGraph();
        if (!verified.ok) {
          projectionError = verified.error || 'projection_unavailable';
        } else {
          try {
            projection = await this.queryProjectionBindingsStrict(sparql);
          } catch (error) {
            projectionError = error instanceof Error ? error.message : String(error);
          }
        }
      }
      const expectedIssuer = String(this.config.graphProjectionIssuer || '');
      const byEvent = new Map();
      const load = (bindings, trustLayer, contextGraph, { curatorBound = false } = {}) => {
        for (const binding of bindings) {
          if (!isProductionBindingForContext(binding, contextGraph)) continue;
          if (cleanValue(binding.testMode).toLowerCase() === 'true') continue;
          if (cleanValue(binding.source) === 'test-command-loop') continue;
          if (curatorBound) {
            if (cleanValue(binding.creator || binding.creatorUri || binding.creatorPrefixed) !== expectedIssuer) continue;
            if (cleanValue(binding.curatorIssuer) !== expectedIssuer) continue;
            if (cleanValue(binding.authorityClass) !== 'curator_promotion') continue;
            if (!cleanValue(binding.claimId)) continue;
          }
          const createdAt = Date.parse(cleanValue(binding.created || ''));
          if (Number.isFinite(createdAt) && createdAt > Date.now() + 5 * 60 * 1000) continue;
          const eventType = cleanValue(binding.eventType);
          // Review events must match the reviewed subject, never the moderator
          // who happened to be stored as the event actor.
          if (['review_upheld', 'review_overturned'].includes(eventType)
            && cleanValue(binding.targetIdentity) !== identity) continue;
          const eventId = eventIdFromSource(binding.s);
          if (!eventId) continue;
          let item = byEvent.get(eventId);
          if (!item) {
            item = {
              eventId,
              eventType,
              claimId: cleanValue(binding.claimId),
              claimRevision: numeric(binding.claimRevision || '0'),
              claimState: cleanValue(binding.claimState),
              authorityClass: cleanValue(binding.authorityClass),
              claimLevel: cleanValue(binding.claimLevel),
              confidence: numeric(binding.confidence || '0'),
              adminVerified: cleanValue(binding.adminVerified).toLowerCase() === 'true',
              source: cleanValue(binding.source),
              provenance: cleanValue(binding.provenance),
              created: cleanValue(binding.created),
              communityId: cleanValue(binding.communityToken),
              targetEventId: cleanValue(binding.targetEventId),
              sourceEventId: '',
              evidenceRootIds: [],
              evidenceFingerprint: cleanValue(binding.evidenceFingerprint),
              observedAction: cleanValue(binding.observedAction),
              inferredFinding: cleanValue(binding.inferredFinding),
              expiresAt: cleanValue(binding.expiresAt),
              trustLayer,
              exactActorMatch: true,
              // An author string bound to the curator agent is application-level
              // attribution, not graph-enforced approval. Public SWM admits other
              // otherwise-valid writers, so approval stays false.
              issuerAuthenticated: curatorBound,
              curatorAttributed: curatorBound,
              publisherApprovalVerified: false,
              localApproval: false
            };
            byEvent.set(eventId, item);
          }
          if (curatorBound) {
            item.curatorAttributed = true;
            item.issuerAuthenticated = true;
            item.authorityClass = cleanValue(binding.authorityClass) || item.authorityClass;
            item.claimId = cleanValue(binding.claimId) || item.claimId;
            item.claimRevision = numeric(binding.claimRevision || '0') || item.claimRevision;
            item.claimState = cleanValue(binding.claimState) || item.claimState;
          }
          if (!item.sourceEventId && cleanValue(binding.sourceEventId)) item.sourceEventId = cleanValue(binding.sourceEventId);
          const root = cleanValue(binding.evidenceRootId);
          if (root && !item.evidenceRootIds.includes(root)) item.evidenceRootIds.push(root);
        }
      };
      load(vm, 'verified-memory', this.config.contextGraph);
      load(swm, 'shared-working-memory', this.config.contextGraph);
      if (projection.length) load(projection, 'shared-working-memory', this.config.graphProjectionGraph, { curatorBound: true });
      const evidence = [...byEvent.values()].sort((a, b) => Date.parse(b.created || '') - Date.parse(a.created || ''));
      const complete = vm.length < 100 && swm.length < 100 && projection.length < 100 && !projectionError;
      return { ok: true, evidence, complete, projectionError, error: projectionError };
    } catch (error) {
      return { ok: false, error: error instanceof Error ? error.message : String(error), evidence: [], complete: false };

    }
  }

  async validateUal(ual = '') {
    if (this.config.dkgReads === false) return { ok: false, reason: 'dkg_reads_disabled' };
    const value = String(ual || '').trim();
    if (!UAL_RE.test(value)) return { ok: false, reason: 'invalid_ual_format' };
    const timeoutMs = Math.max(1000, Number(this.config.dkgTimeoutMs) || 8000);
    const client = await withTimeout(this.client(), timeoutMs, 'validateUal client');
    try {
      if (typeof client.resolve === 'function') {
        const result = await withTimeout(client.resolve(value), timeoutMs, 'validateUal resolve');
        return { ok: Boolean(result), reason: result ? 'resolved' : 'not_found' };
      }
      if (typeof client.query === 'function') {
        const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
        const result = await withTimeout(client.query(`ASK WHERE { GRAPH <${escaped}> { ?s ?p ?o } }`), timeoutMs, 'validateUal query');
        const bindings = result?.result?.bindings || result?.bindings || [];
        return { ok: result?.boolean === true || result?.result?.boolean === true || bindings.length > 0, reason: 'queried' };
      }
      return { ok: false, reason: 'dkg_validation_unavailable' };
    } catch (error) {
      return { ok: false, reason: error instanceof Error ? error.message : String(error) };
    }
  }

  async queryActor({ username = '', userId = '', aliases = [] } = {}) {
    const { exact, fallback } = actorIdentityClauses(this.pseudonymKey, { username, userId, aliases });
    if (!exact.length && !fallback.length) return { reportsAcrossCommunities: 0, evidence: [] };
    const query = (clauses) => this.queryBindings(`SELECT ?g ?s ?eventType ?type ?confidence ?localConfidence ?evidence ?chatId ?communityToken ?eventSource ?testMode ?created WHERE { GRAPH ?g { ${clauses.join(' UNION ')} OPTIONAL { ?s <${NS}eventType> ?eventType . } OPTIONAL { ?s <${NS}scamType> ?type . } OPTIONAL { ?s <${NS}confidence> ?confidence . } OPTIONAL { ?s <${NS}localConfidence> ?localConfidence . } OPTIONAL { ?s <${NS}evidence> ?evidence . } OPTIONAL { ?s <${NS}telegramChatId> ?chatId . } OPTIONAL { ?s <${NS}communityToken> ?communityToken . } OPTIONAL { ?s <${NS}source> ?eventSource . } OPTIONAL { ?s <${NS}testMode> ?testMode . } OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . } } } LIMIT 50`, { view: 'verifiable-memory', includeSharedMemory: false });
    let bindings = exact.length ? await query(exact) : [];
    if (!bindings.length && fallback.length) bindings = await query(fallback);
    const credible = uniqueCredibleBindings(bindings, this.config.contextGraph);
    const communities = new Set(credible.map((binding) => cleanValue(binding.communityToken || binding.chatId || '')).filter(Boolean));
    return {
      reportsAcrossCommunities: communities.size,
      evidence: credible.map((binding) => ({
        source: binding.s,
        eventId: eventIdFromSource(binding.s),
        ual: cleanValue(binding.g || ''),
        eventType: cleanValue(binding.eventType || ''),
        type: binding.type,
        confidence: binding.confidence,
        evidence: binding.evidence
      }))
    };
  }

  // Phase 4: Query prior high-severity admin actions on this actor across the Tracabot graph
  async queryAdminHistoryForActor({ userId = '', username = '', aliases = [] } = {}) {
    const { exact, fallback } = actorIdentityClauses(this.pseudonymKey, { userId, username, aliases }, { includeTargets: true });
    if (!exact.length && !fallback.length) return { hasPriorAdminAction: false, events: [] };

    // Build SPARQL to find high-severity events involving this actor
    const query = (clauses, view = 'verifiable-memory') => this.queryBindings(`
      SELECT ?g ?s ?eventType ?confidence ?scamType ?created ?chatId ?username ?eventSource ?testMode ?adminVerified ?trustedGlobalClear ?verifiedMemoryAuthority ?tracBackedGlobalAuthority ?verifiedMemoryCandidate ?communityVerifiedFlag WHERE {
        GRAPH ?g {
          ${clauses.join(' UNION ')}
          OPTIONAL { ?s <${NS}eventType> ?eventType . }
          OPTIONAL { ?s <${NS}confidence> ?confidence . }
          OPTIONAL { ?s <${NS}scamType> ?scamType . }
          OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
          OPTIONAL { ?s <${NS}telegramChatId> ?chatId . }
          OPTIONAL { ?s <${NS}username> ?username . }
          OPTIONAL { ?s <${NS}source> ?eventSource . }
          OPTIONAL { ?s <${NS}testMode> ?testMode . }
          OPTIONAL { ?s <${NS}adminVerified> ?adminVerified . }
          OPTIONAL { ?s <${NS}trustedGlobalClear> ?trustedGlobalClear . }
          OPTIONAL { ?s <${NS}verifiedMemoryAuthority> ?verifiedMemoryAuthority . }
          OPTIONAL { ?s <${NS}tracBackedGlobalAuthority> ?tracBackedGlobalAuthority . }
          OPTIONAL { ?s <${NS}verifiedMemoryCandidate> ?verifiedMemoryCandidate . }
          OPTIONAL { ?s <${NS}communityVerifiedFlag> ?communityVerifiedFlag . }
        }
      } LIMIT 30
    `, { view, includeSharedMemory: false });

    let bindings = exact.length ? await query(exact) : [];
    if (exact.length) bindings.push(...await query(exact, 'shared-working-memory'));
    const exactActorMatch = exact.length > 0 && bindings.length > 0;
    if (!bindings.length && fallback.length) bindings = await query(fallback);
    if (!bindings.length && fallback.length) bindings = await query(fallback, 'shared-working-memory');

    const severeTypes = ['ban_executed', 'review_upheld', 'fraud_finding'];
    const severeEvents = bindings
      .filter(b => isProductionBindingForContext(b, this.config.contextGraph))
      .map(b => ({
        eventId: eventIdFromSource(b.s),
        eventType: cleanValue(b.eventType),
        exactActorMatch,
        confidence: Number(cleanValue(b.confidence)) || 0,
        scamType: cleanValue(b.scamType),
        adminVerified: cleanValue(b.adminVerified) === 'true',
        ual: cleanValue(b.g),
        trustLayer: cleanValue(b.g).includes('_verifiable_memory') ? 'verified-memory' : 'shared-working-memory',
        created: cleanValue(b.created)
      }))
      .filter(e => severeTypes.includes(e.eventType) && e.confidence >= 70);
    const falsePositiveEvents = bindings
      .filter(b => isProductionBindingForContext(b, this.config.contextGraph))
      .map(b => ({
        eventId: eventIdFromSource(b.s),
        eventType: cleanValue(b.eventType),
        exactActorMatch,
        confidence: Number(cleanValue(b.confidence)) || 0,
        scamType: cleanValue(b.scamType),
        adminVerified: cleanValue(b.adminVerified) === 'true',
        trustedGlobalClear: cleanValue(b.trustedGlobalClear) === 'true',
        verifiedMemoryAuthority: cleanValue(b.verifiedMemoryAuthority) === 'true',
        tracBackedGlobalAuthority: cleanValue(b.tracBackedGlobalAuthority) === 'true',
        verifiedMemoryCandidate: cleanValue(b.verifiedMemoryCandidate) === 'true',
        communityVerifiedFlag: cleanValue(b.communityVerifiedFlag),
        ual: cleanValue(b.g),
        created: cleanValue(b.created)
      }))
      .filter(e => e.eventType === 'review_overturned' && (e.adminVerified || e.trustedGlobalClear || e.verifiedMemoryAuthority || e.tracBackedGlobalAuthority || e.verifiedMemoryCandidate || e.communityVerifiedFlag === 'verified_memory_trac_spend'));

    const datedDecisions = [...severeEvents, ...falsePositiveEvents]
      .filter((event) => !Number.isNaN(Date.parse(event.created || '')))
      .sort((a, b) => Date.parse(b.created) - Date.parse(a.created));
    const latestDecision = datedDecisions[0];

    return {
      hasPriorAdminAction: severeEvents.length > 0 && (!latestDecision || latestDecision.eventType !== 'review_overturned'),
      hasPriorFalsePositive: falsePositiveEvents.length > 0 && (!latestDecision || latestDecision.eventType === 'review_overturned'),
      events: severeEvents,
      falsePositiveEvents
    };
  }

  async queryCampaignModerationRoots({ fingerprints = [] } = {}) {
    const needles = new Set(fingerprints.map(normalizeCampaignFingerprint).filter(Boolean));
    if (!needles.size) return { events: [] };
    const fingerprintValues = [...needles].map(literal).join(' ');

    const labelClauses = [
      'actorAlias',
      'targetLabel',
      'targetUsername',
      'username',
      'campaignKey',
      'sangmataNewName'
    ].map((predicate) => `{ ?s <${NS}${predicate}> ?campaignLabel . }`);
    const tokenToFp = new Map();
    if (this.pseudonymKey) {
      for (const fp of needles) {
        const token = pseudonym(this.pseudonymKey, 'telegram-alias', fp);
        if (token) tokenToFp.set(token, fp);
      }
    }
    const labelBranch = `
      {
        ${labelClauses.join(' UNION ')}
        VALUES ?campaignFingerprint { ${fingerprintValues} }
        FILTER(REPLACE(REPLACE(LCASE(STR(?campaignLabel)), "^alias:", ""), "[^a-z0-9]", "") = ?campaignFingerprint)
      }
    `;
    const tokenBranch = tokenToFp.size
      ? ` UNION {
        VALUES ?aliasToken { ${[...tokenToFp.keys()].map(literal).join(' ')} }
        { ?s <${NS}actorAliasToken> ?aliasToken . } UNION { ?s <${NS}targetAliasToken> ?aliasToken . }
      }`
      : '';
    const sparql = `
      SELECT ?g ?s ?eventType ?confidence ?campaignLabel ?aliasToken ?claimState ?adminVerified ?testMode ?created ?communityId ?scamDomain ?banContextDomain ?scamWallet ?banContextWallet WHERE {
        GRAPH ?g {
          ${labelBranch}${tokenBranch}
          OPTIONAL { ?s <${NS}eventType> ?eventType . }
          OPTIONAL { ?s <${NS}confidence> ?confidence . }
          OPTIONAL { ?s <${NS}claimState> ?claimState . }
          OPTIONAL { ?s <${NS}adminVerified> ?adminVerified . }
          OPTIONAL { ?s <${NS}testMode> ?testMode . }
          OPTIONAL { ?s <${NS}communityId> ?communityId . }
          OPTIONAL { ?s <${NS}scamDomain> ?scamDomain . }
          OPTIONAL { ?s <${NS}banContextDomain> ?banContextDomain . }
          OPTIONAL { ?s <${NS}wallet> ?scamWallet . }
          OPTIONAL { ?s <${NS}banContextWallet> ?banContextWallet . }
          OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
        }
      } LIMIT 150
    `;
    const [vm, swm] = await Promise.all([
      this.queryBindings(sparql, { view: 'verifiable-memory', includeSharedMemory: false }),
      this.queryBindings(sparql, { view: 'shared-working-memory', includeSharedMemory: false })
    ]);
    const byEvent = new Map();
    for (const [bindings, trustLayer] of [[vm, 'verifiable_memory'], [swm, 'admin_reviewed_shared_memory']]) {
      for (const binding of bindings) {
        if (!isProductionBindingForContext(binding, this.config.contextGraph)) continue;
        const claimState = cleanValue(binding.claimState).toLowerCase();
        if (claimState === 'retracted' || claimState === 'withdrawn') continue;
        const eventType = cleanValue(binding.eventType);
        const confidence = numeric(binding.confidence || '0');
        const adminVerified = cleanValue(binding.adminVerified).toLowerCase() === 'true';
        const matchedFingerprint = tokenToFp.get(cleanValue(binding.aliasToken))
          || normalizeCampaignFingerprint(binding.campaignLabel);
        const eventId = eventIdFromSource(binding.s);
        if (!eventId || !needles.has(matchedFingerprint)) continue;
        if (!['ban_executed', 'review_upheld'].includes(eventType)) continue;
        if (trustLayer !== 'verifiable_memory' && !adminVerified) continue;
        if (confidence < 70 && !(eventType === 'ban_executed' && adminVerified)) continue;
        const rowIndicators = [
          cleanValue(binding.scamDomain),
          cleanValue(binding.banContextDomain),
          cleanValue(binding.scamWallet),
          cleanValue(binding.banContextWallet)
        ].filter(Boolean);
        let entry = byEvent.get(eventId);
        if (!entry) {
          entry = {
            eventId,
            eventType,
            confidence,
            campaignLabel: cleanValue(binding.campaignLabel) || matchedFingerprint,
            matchedFingerprint,
            adminVerified,
            communityId: cleanValue(binding.communityId),
            indicators: [],
            trustLayer,
            ual: cleanValue(binding.g),
            created: cleanValue(binding.created)
          };
          byEvent.set(eventId, entry);
        }
        for (const indicator of rowIndicators) {
          if (!entry.indicators.includes(indicator)) entry.indicators.push(indicator);
        }
      }
    }
    return { events: [...byEvent.values()] };
  }

  async queryCampaignIndicators({ domains = [], wallets = [], templates = [], telegramTargets = [], aliases = [] } = {}) {
    if (this.config.dkgReads === false) return { ok: true, campaigns: [] };
    const normalizedDomains = [...new Set((domains || []).map((d) => normalizeExactHostname(d)).filter(Boolean))].slice(0, MAX_INDICATORS_PER_KIND);
    const normalizedWallets = [...new Set((wallets || []).map(normalizeContextWallet).filter(Boolean))].slice(0, MAX_INDICATORS_PER_KIND);
    const normalizedTemplates = [...new Set((templates || []).map(normalizeTemplateFingerprint).filter(Boolean))].slice(0, MAX_INDICATORS_PER_KIND);
    const normalizedTgRefs = [...new Set((telegramTargets || []).map(normalizeTelegramTargetRef).filter(Boolean))].slice(0, MAX_INDICATORS_PER_KIND);
    const aliasTokenMap = new Map();
    if (this.pseudonymKey) {
      for (const alias of (aliases || []).slice(0, MAX_INDICATORS_PER_KIND)) {
        const baseAlias = String(alias || '').normalize('NFKC').toLowerCase().replace(/^@/, '');
        const cleanAlias = baseAlias.replace(/[^a-z0-9]/g, '');
        const punctAlias = baseAlias.replace(/[^\p{L}\p{N}_-]/gu, '');
        if (!cleanAlias || cleanAlias.length < 5 || cleanAlias.length > 40 || /^\d+$/.test(cleanAlias)) continue;
        for (const variant of new Set([cleanAlias, punctAlias].filter(Boolean))) {
          const token = pseudonym(this.pseudonymKey, 'telegram-alias', variant);
          if (token) aliasTokenMap.set(token, cleanAlias);
        }
      }
    }
    if (!normalizedDomains.length && !normalizedWallets.length && !normalizedTemplates.length && !normalizedTgRefs.length && !aliasTokenMap.size) {
      return { ok: true, campaigns: [] };
    }

    const clauses = [];
    if (normalizedDomains.length) {
      const domainValues = normalizedDomains.map(literal).join(' ');
      clauses.push(`{ VALUES ?indicator { ${domainValues} } { ?s <${NS}scamDomain> ?indicator . } UNION { ?s <${NS}exactHostname> ?indicator . } UNION { ?s <${NS}banContextDomain> ?indicator . } BIND("domain" AS ?kind) }`);
    }
    if (normalizedWallets.length) {
      const walletValues = normalizedWallets.map(literal).join(' ');
      clauses.push(`{ VALUES ?indicator { ${walletValues} } { ?s <${NS}wallet> ?indicator . } UNION { ?s <${NS}banContextWallet> ?indicator . } BIND("wallet" AS ?kind) }`);
    }
    if (normalizedTemplates.length) {
      const tplValues = normalizedTemplates.map(literal).join(' ');
      clauses.push(`{ VALUES ?indicator { ${tplValues} } { ?s <${NS}templateFingerprint> ?indicator . } UNION { ?s <${NS}banContextTemplate> ?indicator . } BIND("template" AS ?kind) }`);
    }
    if (normalizedTgRefs.length) {
      const tgValues = normalizedTgRefs.map(literal).join(' ');
      clauses.push(`{ VALUES ?indicator { ${tgValues} } { ?s <${NS}telegramTargetRef> ?indicator . } UNION { ?s <${NS}banContextTelegramTarget> ?indicator . } BIND("tg_target" AS ?kind) }`);
    }
    if (aliasTokenMap.size) {
      const aliasTokens = [...aliasTokenMap.keys()].map(literal).join(' ');
      clauses.push(`{ VALUES ?indicator { ${aliasTokens} } { ?s <${NS}actorAliasToken> ?indicator . } UNION { ?s <${NS}targetAliasToken> ?indicator . } BIND("alias_token" AS ?kind) }`);
    }
    const sparql = `
      SELECT ?g ?s ?indicator ?kind ?eventType ?claimLevel ?claimState ?confidence ?adminVerified ?communityToken ?actorIdentity ?targetIdentity ?banContextCategory ?scamPattern ?banContextPattern ?campaignEventCount ?campaignCommunityCount ?created ?testMode ?eventSource ?chatId ?username WHERE {
        GRAPH ?g {
          ${clauses.join(' UNION ')}
          OPTIONAL { ?s <${NS}eventType> ?eventType . }
          OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
          OPTIONAL { ?s <${NS}claimState> ?claimState . }
          OPTIONAL { ?s <${NS}confidence> ?confidence . }
          OPTIONAL { ?s <${NS}adminVerified> ?adminVerified . }
          OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
          OPTIONAL { ?s <${NS}actorIdentity> ?actorIdentity . }
          OPTIONAL { ?s <${NS}targetIdentity> ?targetIdentity . }
          OPTIONAL { ?s <${NS}banContextCategory> ?banContextCategory . }
          OPTIONAL { ?s <${NS}scamPattern> ?scamPattern . }
          OPTIONAL { ?s <${NS}banContextPattern> ?banContextPattern . }
          OPTIONAL { ?s <${NS}campaignEventCount> ?campaignEventCount . }
          OPTIONAL { ?s <${NS}campaignCommunityCount> ?campaignCommunityCount . }
          OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
          OPTIONAL { ?s <${NS}testMode> ?testMode . }
          OPTIONAL { ?s <${NS}source> ?eventSource . }
          OPTIONAL { ?s <${NS}telegramChatId> ?chatId . }
          OPTIONAL { ?s <${NS}username> ?username . }
        }
      } LIMIT 200
    `;
    try {
      const [vm, swm] = await Promise.all([
        this.queryBindings(sparql, { view: 'verifiable-memory', includeSharedMemory: false }),
        this.queryBindings(sparql, { view: 'shared-working-memory', includeSharedMemory: false })
      ]);
      const byEvent = new Map();
      for (const [bindings, trustLayer] of [[vm, 'verifiable_memory'], [swm, 'shared_working_memory']]) {
        for (const binding of bindings) {
          if (!isProductionBindingForContext(binding, this.config.contextGraph)) continue;
          const claimState = cleanValue(binding.claimState).toLowerCase();
          if (claimState === 'withdrawn' || claimState === 'retracted') continue;
          const eventType = cleanValue(binding.eventType);
          const claimLevel = publicClaimLevel(binding.claimLevel);
          const confidence = numeric(binding.confidence || '0');
          if (!['fraud_campaign', 'review_upheld', 'fraud_finding', 'community_evidence', 'ban_executed'].includes(eventType)) continue;
          const isBanRoot = eventType === 'ban_executed' || claimLevel === 'admin_enforcement';
          if (!isBanRoot && confidence < 70 && !['confirmed_scam', 'high_confidence_flag'].includes(claimLevel)) continue;
          const eventId = eventIdFromSource(binding.s);
          if (!eventId) continue;
          let entry = byEvent.get(eventId);
          if (!entry) {
            const actorIdentity = publicHmacRef(binding.targetIdentity) || publicHmacRef(binding.actorIdentity);
            entry = {
              eventId,
              eventType,
              claimLevel: claimLevel || (isBanRoot ? 'admin_enforcement' : (confidence >= 85 ? 'high_confidence_flag' : 'observation')),
              claimState: claimState || 'active',
              confidence,
              adminVerified: cleanValue(binding.adminVerified).toLowerCase() === 'true',
              communityId: publicHmacRef(binding.communityToken),
              actorId: actorIdentity,
              banContextCategory: publicBanContextCategory(binding.banContextCategory || ''),
              eventCount: numeric(binding.campaignEventCount || '0'),
              communityCount: numeric(binding.campaignCommunityCount || '0'),
              domains: [],
              exactHostnames: [],
              wallets: [],
              templates: [],
              telegramTargetRefs: [],
              matchedAliases: [],
              patterns: [],
              trustLayer,
              ual: cleanValue(binding.g),
              created: cleanValue(binding.created)
            };
            byEvent.set(eventId, entry);
          }
          const kind = cleanValue(binding.kind);
          const indicator = cleanValue(binding.indicator);
          if (kind === 'domain') {
            const host = normalizeExactHostname(indicator);
            if (host && !entry.exactHostnames.includes(host)) {
              entry.exactHostnames.push(host);
              entry.domains.push(host);
            }
          } else if (kind === 'wallet') {
            const wallet = normalizeContextWallet(indicator);
            if (wallet && !entry.wallets.includes(wallet)) entry.wallets.push(wallet);
          } else if (kind === 'template') {
            const fp = normalizeTemplateFingerprint(indicator);
            if (fp && !entry.templates.includes(fp)) entry.templates.push(fp);
          } else if (kind === 'tg_target') {
            const ref = normalizeTelegramTargetRef(indicator);
            if (ref && !entry.telegramTargetRefs.includes(ref)) entry.telegramTargetRefs.push(ref);
          } else if (kind === 'alias_token') {
            const alias = aliasTokenMap.get(indicator);
            if (alias && !entry.matchedAliases.includes(alias)) entry.matchedAliases.push(alias);
          }
          for (const pat of [publicEvidencePattern(binding.scamPattern || ''), publicEvidencePattern(binding.banContextPattern || '')].filter(Boolean)) {
            if (!entry.patterns.includes(pat)) entry.patterns.push(pat);
          }
        }
      }
      return { ok: true, campaigns: [...byEvent.values()] };
    } catch (error) {
      return { ok: false, campaigns: [], error: error instanceof Error ? error.message : String(error) };
    }
  }

  async querySwmBanCampaignSummary({ maxAgeMs = 120_000 } = {}) {
    const empty = {
      ok: false,
      banCount: 0,
      upheldCount: 0,
      campaignCount: 0,
      distinctBannedActors: 0,
      repeatedAliasClusters: 0
    };
    if (this.config.dkgReads === false) return { ...empty, ok: true };
    const now = Date.now();
    if (this._swmBanSummaryCache?.value && now < this._swmBanSummaryCache.expiresAt) {
      return this._swmBanSummaryCache.value;
    }
    const sparql = `
      SELECT ?g ?s ?eventType ?claimLevel ?claimState ?actorIdentity ?targetIdentity ?actorAliasToken ?targetAliasToken ?testMode ?eventSource ?chatId ?username WHERE {
        GRAPH ?g {
          VALUES ?eventType { "ban_executed" "review_upheld" "fraud_campaign" "community_evidence" }
          ?s <${NS}eventType> ?eventType .
          OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
          OPTIONAL { ?s <${NS}claimState> ?claimState . }
          OPTIONAL { ?s <${NS}actorIdentity> ?actorIdentity . }
          OPTIONAL { ?s <${NS}targetIdentity> ?targetIdentity . }
          OPTIONAL { ?s <${NS}actorAliasToken> ?actorAliasToken . }
          OPTIONAL { ?s <${NS}targetAliasToken> ?targetAliasToken . }
          OPTIONAL { ?s <${NS}testMode> ?testMode . }
          OPTIONAL { ?s <${NS}source> ?eventSource . }
          OPTIONAL { ?s <${NS}telegramChatId> ?chatId . }
          OPTIONAL { ?s <${NS}username> ?username . }
        }
      } LIMIT 500
    `;
    try {
      const bindings = await this.queryBindings(sparql, { view: 'shared-working-memory', includeSharedMemory: false });
      const banIds = new Set();
      const upheldIds = new Set();
      const campaignIds = new Set();
      const bannedActors = new Set();
      const aliasActors = new Map();
      for (const binding of bindings) {
        if (!isProductionBindingForContext(binding, this.config.contextGraph)) continue;
        const claimState = cleanValue(binding.claimState).toLowerCase();
        if (claimState === 'withdrawn' || claimState === 'retracted') continue;
        const eventId = eventIdFromSource(binding.s);
        if (!eventId) continue;
        const eventType = cleanValue(binding.eventType);
        const claimLevel = publicClaimLevel(binding.claimLevel);
        if (eventType === 'fraud_campaign') {
          campaignIds.add(eventId);
          continue;
        }
        if (eventType === 'review_upheld') upheldIds.add(eventId);
        const isBanEvent = eventType === 'ban_executed'
          || (eventType === 'community_evidence' && claimLevel === 'admin_enforcement');
        if (isBanEvent) banIds.add(eventId);
        if (isBanEvent || eventType === 'review_upheld') {
          const actorToken = publicHmacRef(binding.targetIdentity) || publicHmacRef(binding.actorIdentity);
          if (actorToken) bannedActors.add(actorToken);
          for (const aliasToken of [publicHmacRef(binding.targetAliasToken), publicHmacRef(binding.actorAliasToken)].filter(Boolean)) {
            if (!aliasActors.has(aliasToken)) aliasActors.set(aliasToken, new Set());
            aliasActors.get(aliasToken).add(actorToken || eventId);
          }
        }
      }
      const repeatedAliasClusters = [...aliasActors.values()].filter((set) => set.size >= 2).length;
      const summary = {
        ok: true,
        banCount: banIds.size,
        upheldCount: upheldIds.size,
        campaignCount: campaignIds.size,
        distinctBannedActors: bannedActors.size,
        repeatedAliasClusters
      };
      this._swmBanSummaryCache = { value: summary, expiresAt: now + Math.max(5_000, Number(maxAgeMs) || 120_000) };
      return summary;
    } catch {
      return empty;
    }
  }

  /**
   * Sanitized read for the public site. Returns only public campaign fields;
   * never actor usernames, raw community ids, message text, or private evidence.
   */
  async queryPublicCampaigns({ limit = 20 } = {}) {
    const max = Math.min(100, Math.max(1, Number(limit) || 20));
    const view = { view: 'shared-working-memory', includeSharedMemory: false };
    // Step 1: one row per campaign. Only single-valued fields are joined here,
    // so multi-valued indicators cannot multiply rows and push campaigns past
    // the LIMIT.
    const campaignSparql = `
      SELECT ?g ?s ?confidence ?scamType ?created ?campaignKey ?campaignStatus ?campaignEventCount ?campaignCommunityCount ?communityToken ?actorIdentity ?claimLevel ?evidenceFingerprint WHERE {
        GRAPH ?g {
          ?s <${NS}eventType> "fraud_campaign" .
          OPTIONAL { ?s <${NS}confidence> ?confidence . }
          OPTIONAL { ?s <${NS}scamType> ?scamType . }
          OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
          OPTIONAL { ?s <${NS}campaignKey> ?campaignKey . }
          OPTIONAL { ?s <${NS}campaignStatus> ?campaignStatus . }
          OPTIONAL { ?s <${NS}campaignEventCount> ?campaignEventCount . }
          OPTIONAL { ?s <${NS}campaignCommunityCount> ?campaignCommunityCount . }
          OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
          OPTIONAL { ?s <${NS}actorIdentity> ?actorIdentity . }
          OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
          OPTIONAL { ?s <${NS}evidenceFingerprint> ?evidenceFingerprint . }
        }
      } ORDER BY DESC(?created) LIMIT ${max * 5}
    `;
    const campaignRows = await this.queryBindings(campaignSparql, view);
    const iriOf = (value) => cleanValue(value).replace(/^<(.*)>$/, '$1');
    const subjectOf = (binding) => iriOf(binding.s);
    const selected = new Map();
    for (const binding of campaignRows) {
      const subject = subjectOf(binding);
      if (selected.size >= max || selected.has(subject) || !SPARQL_IRI_RE.test(subject) || !SPARQL_IRI_RE.test(iriOf(binding.g))) continue;
      if (!isProductionBindingForContext(binding, this.config.contextGraph) || !eventIdFromSource(binding.s)) continue;
      const confidence = Math.max(0, Math.min(100, numeric(binding.confidence || '0')));
      if (confidence < 70 && !['confirmed_scam', 'high_confidence_flag', 'admin_enforcement'].includes(publicClaimLevel(binding.claimLevel))) continue;
      selected.set(subject, binding);
    }
    // Step 2: indicators for the selected campaigns, one row per indicator
    // (UNION, not OPTIONAL), so the row count is bounded by the write-side cap.
    // Each subject is bound to its campaign's own graph, so another graph in the
    // same context cannot attach indicators to someone else's campaign.
    const indicatorRows = selected.size ? await this.queryBindings(`
      SELECT ?g ?s ?domain ?exactHostname ?wallet ?pattern WHERE {
        VALUES (?g ?s) { ${[...selected.entries()].map(([subject, binding]) => `(<${iriOf(binding.g)}> <${subject}>)`).join(' ')} }
        GRAPH ?g {
          { ?s <${NS}scamDomain> ?domain . } UNION { ?s <${NS}exactHostname> ?exactHostname . } UNION { ?s <${NS}wallet> ?wallet . } UNION { ?s <${NS}scamPattern> ?pattern . }
        }
      } LIMIT ${selected.size * 4 * MAX_INDICATORS}
    `, view) : [];
    const rows = [...selected.values()];
    for (const binding of indicatorRows) {
      const campaign = selected.get(subjectOf(binding));
      // Defence in depth: never trust an indicator row from another graph, and
      // never let it overwrite the campaign's own graph.
      if (!campaign || iriOf(binding.g) !== iriOf(campaign.g)) continue;
      rows.push({ ...campaign, domain: binding.domain, exactHostname: binding.exactHostname, wallet: binding.wallet, pattern: binding.pattern });
    }
    const byEvent = new Map();
    for (const binding of rows) {
      if (!isProductionBindingForContext(binding, this.config.contextGraph)) continue;
      const eventId = eventIdFromSource(binding.s);
      if (!eventId) continue;
      const confidence = Math.max(0, Math.min(100, numeric(binding.confidence || '0')));
      const claimLevel = publicClaimLevel(binding.claimLevel);
      if (confidence < 70 && !['confirmed_scam', 'high_confidence_flag', 'admin_enforcement'].includes(claimLevel)) continue;
      let record = byEvent.get(eventId);
      if (!record) {
        const rawStatus = cleanValue(binding.campaignStatus);
        const ual = cleanValue(binding.g);
        record = {
          publicId: publicIdFor({ id: eventId }),
          ...(ual ? { ual } : {}),
          eventType: 'fraud_campaign',
          claimLevel: claimLevel || (confidence >= 85 ? 'high_confidence_flag' : 'observation'),
          confidence,
          scamType: publicScamType(cleanValue(binding.scamType)),
          createdAt: publicTimestamp(binding.created),
          campaignKey: publicCampaignKey(cleanValue(binding.campaignKey)),
          ...(rawStatus && ['confirmed_campaign', 'suspected_campaign'].includes(rawStatus) ? { campaignStatus: rawStatus } : {}),
          eventCount: Math.max(0, Math.min(1000000, numeric(binding.campaignEventCount || '0'))),
          communityCount: Math.max(0, Math.min(1000000, numeric(binding.campaignCommunityCount || '0'))),
          exactHostnames: [],
          indicators: { domains: [], wallets: [], patterns: [] },
          actorRef: publicHmacRef(binding.actorIdentity),
          communityRef: publicHmacRef(binding.communityToken),
          evidenceFingerprint: publicFingerprint(binding.evidenceFingerprint),
          evidenceRefs: [],
          provenance: { policy: 'tracabot-evidence-v1', layer: 'shared_working_memory', source: 'context_graph' }
        };
        byEvent.set(eventId, record);
      }
      const domain = normalizeDomain(cleanValue(binding.domain));
      const exactHostname = normalizeExactHostname(cleanValue(binding.exactHostname || binding.domain));
      const wallet = normalizeContextWallet(cleanValue(binding.wallet));
      const pattern = publicEvidencePattern(cleanValue(binding.pattern));
      if (domain && !record.indicators.domains.includes(domain)) record.indicators.domains.push(domain);
      if (exactHostname && !record.exactHostnames.includes(exactHostname)) record.exactHostnames.push(exactHostname);
      if (wallet && !record.indicators.wallets.includes(wallet)) record.indicators.wallets.push(wallet);
      if (pattern && !record.indicators.patterns.includes(pattern)) record.indicators.patterns.push(pattern);
    }
    return [...byEvent.values()]
      .sort((a, b) => Date.parse(b.createdAt || '') - Date.parse(a.createdAt || ''))
      .slice(0, max)
      .map((record) => ({
        ...record,
        summary: `Corroborated ${record.scamType} campaign shared across ${record.communityCount || 'multiple'} community reference${record.communityCount === 1 ? '' : 's'}.`,
        evidenceCount: record.eventCount,
        evidenceRootCount: record.eventCount
      }));
  }

  async queryContextOracle({ userId = '', username = '', aliases = [], text = '' } = {}) {
    const indicators = [...new Set([
      ...extractWallets(text).slice(0, 5),
      ...extractDomains(text).slice(0, 5),
      ...extractPatterns(text).slice(0, 5)
    ])].slice(0, 10);
    const identity = actorIdentityClauses(this.pseudonymKey, { userId, username, aliases }, { includeTargets: true });
    const indicatorClauses = [];
    for (const indicator of indicators) {
      indicatorClauses.push(`{ ?s <${NS}wallet> ${literal(indicator)} . }`);
      indicatorClauses.push(`{ ?s <${NS}scamDomain> ${literal(indicator)} . }`);
      indicatorClauses.push(`{ ?s <${NS}scamPattern> ${literal(indicator)} . }`);
    }
    if (!identity.exact.length && !identity.fallback.length && !indicatorClauses.length) return { verdict: 'insufficient_evidence', trustLayer: 'local_only', confidence: 0, evidence: [] };

    const query = (clauses, view) => this.queryBindings(`SELECT ?g ?s ?eventType ?confidence ?localConfidence ?scamType ?evidence ?adminVerified ?trustedGlobalClear ?verifiedMemoryAuthority ?tracBackedGlobalAuthority ?verifiedMemoryCandidate ?communityVerifiedFlag ?chatId ?username ?eventSource ?testMode ?created WHERE { GRAPH ?g { ${clauses.slice(0, 20).join(' UNION ')} OPTIONAL { ?s <${NS}eventType> ?eventType . } OPTIONAL { ?s <${NS}confidence> ?confidence . } OPTIONAL { ?s <${NS}localConfidence> ?localConfidence . } OPTIONAL { ?s <${NS}scamType> ?scamType . } OPTIONAL { ?s <${NS}evidence> ?evidence . } OPTIONAL { ?s <${NS}adminVerified> ?adminVerified . } OPTIONAL { ?s <${NS}trustedGlobalClear> ?trustedGlobalClear . } OPTIONAL { ?s <${NS}verifiedMemoryAuthority> ?verifiedMemoryAuthority . } OPTIONAL { ?s <${NS}tracBackedGlobalAuthority> ?tracBackedGlobalAuthority . } OPTIONAL { ?s <${NS}verifiedMemoryCandidate> ?verifiedMemoryCandidate . } OPTIONAL { ?s <${NS}communityVerifiedFlag> ?communityVerifiedFlag . } OPTIONAL { ?s <${NS}telegramChatId> ?chatId . } OPTIONAL { ?s <${NS}username> ?username . } OPTIONAL { ?s <${NS}source> ?eventSource . } OPTIONAL { ?s <${NS}testMode> ?testMode . } OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . } } } LIMIT 50`, { view, includeSharedMemory: false });
    let clauses = [...identity.exact, ...indicatorClauses];
    let vm = clauses.length ? await query(clauses, 'verifiable-memory') : [];
    let swm = clauses.length ? await query(clauses, 'shared-working-memory') : [];
    if (!vm.length && !swm.length && identity.fallback.length) {
      clauses = [...identity.fallback, ...indicatorClauses];
      vm = await query(clauses, 'verifiable-memory');
      swm = await query(clauses, 'shared-working-memory');
    }
    const ranked = [
      ...vm.map((binding) => ({ binding, trustLayer: 'verifiable_memory', rank: 4 })),
      ...swm.map((binding) => {
        const adminReviewed = cleanValue(binding.adminVerified) === 'true' || cleanValue(binding.communityVerifiedFlag) === 'group_admin_verified';
        return { binding, trustLayer: adminReviewed ? 'admin_reviewed' : 'shared_memory', rank: adminReviewed ? 3 : 2 };
      })
    ].filter(({ binding }) => isProductionBindingForContext(binding, this.config.contextGraph));

    const evidence = ranked.map(({ binding, trustLayer, rank }) => ({
      eventId: eventIdFromSource(binding.s),
      eventType: cleanValue(binding.eventType),
      confidence: numeric(binding.confidence || '0'),
      localConfidence: numeric(binding.localConfidence || '0'),
      scamType: cleanValue(binding.scamType),
      evidence: cleanValue(binding.evidence),
      ual: cleanValue(binding.g),
      created: cleanValue(binding.created),
      trustLayer,
      rank,
      clear: trustLayer === 'verifiable_memory' && (cleanValue(binding.adminVerified) === 'true' || cleanValue(binding.trustedGlobalClear) === 'true' || cleanValue(binding.verifiedMemoryAuthority) === 'true' || cleanValue(binding.tracBackedGlobalAuthority) === 'true' || cleanValue(binding.verifiedMemoryCandidate) === 'true' || cleanValue(binding.communityVerifiedFlag) === 'verified_memory_trac_spend')
    })).sort((a, b) => b.rank - a.rank || Date.parse(b.created || '') - Date.parse(a.created || '') || b.confidence - a.confidence);

    const authoritative = evidence.filter((item) => item.trustLayer === 'verifiable_memory' && (item.clear || ['ban_executed', 'review_upheld', 'fraud_finding'].includes(item.eventType)))
      .sort((a, b) => Date.parse(b.created || '') - Date.parse(a.created || ''));
    const clear = authoritative[0]?.eventType === 'review_overturned' && authoritative[0].clear ? authoritative[0] : null;
    if (clear) return { verdict: 'verified_clear', trustLayer: clear.trustLayer, confidence: clear.confidence, evidence: [clear, ...evidence.filter((item) => item !== clear)].slice(0, 8) };
    const risk = authoritative[0]?.eventType !== 'review_overturned'
      ? authoritative.find((item) => ['ban_executed', 'review_upheld', 'fraud_finding'].includes(item.eventType) && item.confidence >= 80)
      : null;
    const warning = evidence.find((item) => item.trustLayer !== 'verifiable_memory' && ['ban_executed', 'review_upheld', 'fraud_finding', 'dm_scam_report', 'report_submitted'].includes(item.eventType) && item.confidence >= 80);
    if (risk) return { verdict: risk.trustLayer === 'shared_memory' ? 'shared_warning' : 'verified_risk', trustLayer: risk.trustLayer, confidence: risk.confidence, evidence: [risk, ...evidence.filter((item) => item !== risk)].slice(0, 8) };
    if (warning) return { verdict: 'shared_warning', trustLayer: warning.trustLayer, confidence: warning.confidence, evidence: [warning, ...evidence.filter((item) => item !== warning)].slice(0, 8) };
    if (evidence.length) return { verdict: 'needs_review', trustLayer: evidence[0].trustLayer, confidence: evidence[0].confidence, evidence: evidence.slice(0, 8) };
    return { verdict: 'insufficient_evidence', trustLayer: 'local_only', confidence: 0, evidence: [] };
  }

  /**
   * One VALUES-bound query per indicator kind (never one query per indicator), so a
   * message stuffed with hundreds of domains costs at most one DKG round-trip.
   */
  async queryIndicatorEvidence(predicate, values, key) {
    if (!values.length) return [];
    const sparql = `SELECT ?g ?s ?indicator ?eventType ?confidence ?localConfidence ?evidence ?chatId ?username ?eventSource ?testMode WHERE { VALUES ?indicator { ${values.map(literal).join(' ')} } GRAPH ?g { ?s <${NS}${predicate}> ?indicator . OPTIONAL { ?s <${NS}eventType> ?eventType . } OPTIONAL { ?s <${NS}confidence> ?confidence . } OPTIONAL { ?s <${NS}localConfidence> ?localConfidence . } OPTIONAL { ?s <${NS}evidence> ?evidence . } OPTIONAL { ?s <${NS}telegramChatId> ?chatId . } OPTIONAL { ?s <${NS}username> ?username . } OPTIONAL { ?s <${NS}source> ?eventSource . } OPTIONAL { ?s <${NS}testMode> ?testMode . } } } LIMIT ${10 * values.length}`;
    const bindings = await this.queryBindings(sparql, { view: 'verifiable-memory', includeSharedMemory: false });
    return bindings.map(({ indicator, ...binding }) => ({ [key]: cleanValue(indicator || ''), ...binding, eventId: eventIdFromSource(binding.s), ual: cleanValue(binding.g || '') }));
  }

  async queryRiskIndicators({ username = '', userId = '', aliases = [], text = '' } = {}) {
    const cap = (items) => [...new Set(items)].slice(0, MAX_INDICATORS_PER_KIND);
    const wallets = cap(extractWallets(text));
    const domains = cap(extractDomains(text));
    const patterns = cap(extractPatterns(text));
    const actorIntel = await this.queryActor({ username, userId, aliases });
    const walletEvidence = await this.queryIndicatorEvidence('wallet', wallets, 'wallet');
    const patternEvidence = await this.queryIndicatorEvidence('scamPattern', patterns, 'pattern');
    const domainEvidence = await this.queryIndicatorEvidence('scamDomain', domains, 'domain');
    const credibleWalletEvidence = uniqueCredibleBindings(walletEvidence, this.config.contextGraph);
    const crediblePatternEvidence = uniqueCredibleBindings(patternEvidence, this.config.contextGraph);
    const credibleDomainEvidence = uniqueCredibleBindings(domainEvidence, this.config.contextGraph);
    const artifactEvidence = [...walletEvidence, ...domainEvidence, ...patternEvidence]
      .filter((binding) => isProductionBindingForContext(binding, this.config.contextGraph) && cleanValue(binding.eventType || '') === 'conversation_artifact')
      .slice(0, 5);
    const evidenceByEvent = new Map();
    for (const item of actorIntel.evidence) evidenceByEvent.set(item.eventId, { score: 25, item });
    for (const [items, score] of [[credibleWalletEvidence, 25], [credibleDomainEvidence, 20], [crediblePatternEvidence, 10]]) {
      for (const item of items) {
        const eventId = eventIdFromSource(item.s);
        const current = evidenceByEvent.get(eventId);
        if (!current || score > current.score) evidenceByEvent.set(eventId, { score, item });
      }
    }
    const riskScore = Math.min(100, [...evidenceByEvent.values()].reduce((sum, entry) => sum + entry.score, 0));
    return {
      riskScore,
      reportsAcrossCommunities: actorIntel.reportsAcrossCommunities,
      wallets,
      domains,
      patterns,
      evidence: [...evidenceByEvent.values()].map((entry) => entry.item),
      artifactEvidence
    };
  }

  async getStats(days = 7, { includeSources = true } = {}) {
    const sparql = `SELECT ?g ?s ?eventType ?created ?confidence ?scamType ?chatId ?username ?eventSource ?testMode WHERE { GRAPH ?g { ?s <${NS}eventType> ?eventType . OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . } OPTIONAL { ?s <${NS}confidence> ?confidence . } OPTIONAL { ?s <${NS}scamType> ?scamType . } OPTIONAL { ?s <${NS}telegramChatId> ?chatId . } OPTIONAL { ?s <${NS}username> ?username . } OPTIONAL { ?s <${NS}source> ?eventSource . } OPTIONAL { ?s <${NS}testMode> ?testMode . } } } LIMIT 1000`;
    const bindings = await this.queryBindings(sparql);
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    const production = bindings.filter((binding) => isProductionBindingForContext(binding, this.config.contextGraph) && !isTestStatsBinding(binding));
    const recent = production.filter((binding) => {
      if (!binding.created) return true;
      const createdAt = Date.parse(cleanValue(binding.created));
      return Number.isNaN(createdAt) || createdAt >= cutoff;
    });
    const byEventType = {};
    const byRiskType = {};
    let highConfidence = 0;
    for (const binding of recent) {
      const eventType = cleanValue(binding.eventType || 'unknown');
      const scamType = cleanValue(binding.scamType || 'unknown');
      const confidence = numeric(binding.confidence || '0');
      byEventType[eventType] = (byEventType[eventType] || 0) + 1;
      byRiskType[scamType] = (byRiskType[scamType] || 0) + 1;
      if (confidence >= 80) highConfidence += 1;
    }
    return {
      source: 'dkg',
      graph: this.config.contextGraph,
      total: recent.length,
      highConfidence,
      byEventType,
      byRiskType,
      excluded: bindings.length - recent.length,
      sources: includeSources ? recent
        .slice()
        .sort((a, b) => Date.parse(cleanValue(b.created || '')) - Date.parse(cleanValue(a.created || '')))
        .slice(0, 8)
        .map((binding) => ({
          graph: cleanValue(binding.g || ''),
          eventId: eventIdFromSource(binding.s),
          eventType: cleanValue(binding.eventType || 'unknown'),
          created: cleanValue(binding.created || ''),
          confidence: numeric(binding.confidence || '0'),
          scamType: cleanValue(binding.scamType || 'unknown')
        })) : []
    };
  }

  healthSnapshot(now = Date.now()) {
    return buildDkgHealthSnapshot({
      config: this.config,
      queryCooldownUntil: this.queryDisabledUntil,
      now
    });
  }
}

export function extractWallets(text = '') {
  const evm = text.match(/0x[a-fA-F0-9]{40}/g) || [];
  const btc = text.match(/\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b/g) || [];
  return [...new Set([...evm, ...btc])];
}

const NON_DOMAIN_FILE_EXT_RE = /\.(?:md|txt|json|yaml|yml|toml|js|mjs|cjs|ts|tsx|jsx|py|rs|go|java|cpp|cc|c|h|sh|css|html|xml|csv|log|lock|env|sql|sqlite|db|png|jpg|jpeg|gif|webp|svg|pdf|zip|tar|gz|exe|dll|so|wasm)$/i;

export function extractDomains(text = '') {
  const domains = [];
  const raw = String(text || '');
  const urlMatches = raw.matchAll(/https?:\/\/([^\s/)]+)/gi);
  for (const match of urlMatches) {
    // Drop userinfo, port, query, and fragment before treating the value as a host.
    const authority = match[1].split(/[?#]/)[0];
    const host = authority.split('@').pop().split(':')[0];
    const domain = normalizeDomain(host);
    if (domain && !NON_DOMAIN_FILE_EXT_RE.test(domain)) domains.push(domain);
  }
  const telegramMatches = raw.matchAll(/\bt\.me\/([A-Za-z0-9_+.-]+)/gi);
  for (const match of telegramMatches) {
    if (match[1]) domains.push('t.me');
  }
  const bareText = raw.replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, ' ');
  const bareMatches = bareText.matchAll(/\b((?:[a-z0-9-]+\.)+[a-z]{2,})(?:\/\S*)?/gi);
  for (const match of bareMatches) {
    const domain = normalizeDomain(match[1]);
    if (domain && !NON_DOMAIN_FILE_EXT_RE.test(domain)) domains.push(domain);
  }
  return [...new Set(domains)];
}

export function extractPatterns(text = '') {
  return extractScamPatterns(text);
}
