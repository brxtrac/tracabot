// SPDX-License-Identifier: GPL-3.0-or-later
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import {
  canonicalizeMessageText,
  deobfuscateMixedScript,
  extractScamPatterns,
  isWarningOrQuotedContext,
  scamTemplateFingerprint
} from './message-patterns.js';
import { analyzeMessage } from './scam-analyzer.js';
import { publicCampaignKey, publicEvidencePattern, publicScamType } from './evidence-policy.js';

export const CAMPAIGN_DETECTOR_VERSION = 'tracabot-campaign-detector-v1';
export const SUITE1_ADVISORY_SCHEMA = 'tracabot-suite1-campaign-advisory-v1';

export const DEFAULT_SAFE_DOMAINS = Object.freeze(new Set([
  't.me',
  'telegram.me',
  'telegram.dog',
  'telegram.org',
  'x.com',
  'twitter.com',
  'youtube.com',
  'youtu.be',
  'github.com',
  'google.com',
  'docs.google.com',
  'drive.google.com',
  'bit.ly',
  'tinyurl.com',
  't.co',
  'cutt.ly',
  'rb.gy',
  'linktr.ee',
  'discord.gg',
  'discord.com',
  'medium.com',
  'reddit.com',
  'origintrail.io',
  'dkg.origintrail.io',
  'opendkg.org'
]));

const TELEGRAM_SYSTEM_PATHS = new Set([
  'share', 'addstickers', 'addtheme', 'addemoji', 'proxy', 'socks',
  'iv', 'c', 's', 'login', 'confirm', 'setlanguage', 'bg', 'boost'
]);
const RFC_HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const EVM_WALLET_RE = /\b0x[a-fA-F0-9]{40}\b/g;
const BTC_WALLET_RE = /\b(?:bc1|[13])[a-zA-HJ-NP-Za-km-z]{25,62}\b/g;
const TRON_WALLET_RE = /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g;
const CODE_EXTENSION_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|json)$/i;
const NUMERIC_ID_RE = /^\d{4,24}$/;

function sha256(value = '') {
  return createHash('sha256').update(String(value)).digest('hex');
}

function hashRef(value = '') {
  return `ref_${sha256(value).slice(0, 16)}`;
}

function numericId(value = '') {
  const normalized = String(value ?? '').trim();
  return NUMERIC_ID_RE.test(normalized) ? normalized : '';
}

function eventMs(value = '') {
  if (typeof value === 'number') return Number.isFinite(value) ? value : 0;
  const parsed = Date.parse(String(value || ''));
  return Number.isFinite(parsed) ? parsed : 0;
}

/**
 * Strict Suite 1 / W1 exact-host normalizer:
 * lowercase canonical ASCII with at most one trailing dot removed.
 * Rejects schemes, credentials, ports, paths, queries, fragments, wildcards,
 * IP literals, single-label hosts, and overlong/malformed inputs.
 * Never strips `www.` or expands subdomains/parents.
 */
export function normalizeExactHostname(value = '') {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const raw = String(value).trim();
  if (!raw || raw.length > 254) return '';
  if (/[\s/:?#@*\\[\]\x00-\x1f\x7f]/.test(raw)) return '';
  if (raw.startsWith('.') || raw.includes('..')) return '';
  const stripped = raw.endsWith('.') ? raw.slice(0, -1) : raw;
  if (!stripped || stripped.length > 253 || stripped.endsWith('.')) return '';
  if (isIP(stripped) !== 0) return '';
  let parsed;
  try {
    parsed = new URL(`http://${stripped}`);
  } catch {
    return '';
  }
  if (parsed.username || parsed.password || parsed.port) return '';
  const ascii = parsed.hostname.toLowerCase();
  if (!ascii || ascii.length > 253 || isIP(ascii) !== 0) return '';
  if (!RFC_HOSTNAME_RE.test(ascii)) return '';
  return ascii;
}

function buildSafeDomainSet(safeDomains = []) {
  const set = new Set(DEFAULT_SAFE_DOMAINS);
  for (const domain of safeDomains || []) {
    const normalized = normalizeExactHostname(domain);
    if (normalized) set.add(normalized);
  }
  return set;
}

function isSafeHostname(hostname = '', safeSet = DEFAULT_SAFE_DOMAINS) {
  if (!hostname) return true;
  if (safeSet.has(hostname)) return true;
  const withoutWww = hostname.replace(/^www\./, '');
  return safeSet.has(withoutWww);
}

export function extractTronWallets(text = '') {
  const matches = String(text || '').match(TRON_WALLET_RE) || [];
  return [...new Set(matches.filter((addr) => /[0-9]/.test(addr) && /[a-z]/.test(addr) && /[A-Z]/.test(addr)))];
}

function normalizeWalletAddress(value = '') {
  const wallet = String(value || '').trim();
  if (/^0x[a-f0-9]{40}$/i.test(wallet)) return wallet.toLowerCase();
  if (/^(?:bc1|[13])[a-hj-np-z0-9]{25,62}$/i.test(wallet)) return wallet;
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(wallet) && /[0-9]/.test(wallet) && /[a-z]/.test(wallet) && /[A-Z]/.test(wallet)) {
    return wallet;
  }
  return '';
}

function extractAllWallets(text = '') {
  const source = String(text || '');
  const evm = (source.match(EVM_WALLET_RE) || []).map((w) => w.toLowerCase());
  const btc = source.match(BTC_WALLET_RE) || [];
  const tron = extractTronWallets(source);
  return [...new Set([...evm, ...btc, ...tron])];
}

export function extractTelegramTargets(text = '', { ownBotUsername = '' } = {}) {
  const source = deobfuscateMixedScript(String(text || '').normalize('NFKC'));
  const own = String(ownBotUsername || '').replace(/^@/, '').trim().toLowerCase();
  const regex = /\b(?:https?:\/\/)?(?:t\.me|telegram\.me)\/(\+[A-Za-z0-9_-]{6,64}|joinchat\/[A-Za-z0-9_-]{6,64}|[A-Za-z0-9_]{3,64}(?:\/[0-9]{1,12})?)/gi;
  const targets = [];
  for (const match of source.matchAll(regex)) {
    const rawSlug = String(match[1] || '');
    if (!rawSlug) continue;
    if (rawSlug.startsWith('+')) {
      targets.push(`t.me/${rawSlug}`);
      continue;
    }
    if (/^joinchat\//i.test(rawSlug)) {
      targets.push(`t.me/joinchat/${rawSlug.slice('joinchat/'.length)}`);
      continue;
    }
    const slug = rawSlug.split('/')[0].toLowerCase();
    if (!slug || slug.length < 3 || TELEGRAM_SYSTEM_PATHS.has(slug)) continue;
    if (own && slug === own) continue;
    targets.push(`t.me/${slug}`);
  }
  return [...new Set(targets)].slice(0, 10);
}

export function publicTelegramTargetRef(target = '') {
  return `tg_target_sha256:${sha256(`tracabot:tg-target:v1\0${String(target || '')}`).slice(0, 24)}`;
}

function extractExactHostnamesFromText(text = '', safeSet = DEFAULT_SAFE_DOMAINS) {
  const source = deobfuscateMixedScript(canonicalizeMessageText(text));
  const hosts = [];
  for (const match of source.matchAll(/https?:\/\/([^\s/)]+)/gi)) {
    const authority = String(match[1] || '').split(/[?#]/)[0];
    const host = authority.split('@').pop().split(':')[0];
    const normalized = normalizeExactHostname(host);
    if (normalized && !isSafeHostname(normalized, safeSet)) hosts.push(normalized);
  }
  for (const match of source.matchAll(/\b((?:[a-z0-9-]+\.)+[a-z]{2,63})\b/gi)) {
    const index = Number(match.index || 0);
    if (index > 0 && source[index - 1] === '@') continue;
    const rawHost = String(match[1] || '');
    if (CODE_EXTENSION_RE.test(rawHost)) continue;
    const normalized = normalizeExactHostname(rawHost);
    if (normalized && !isSafeHostname(normalized, safeSet)) hosts.push(normalized);
  }
  return [...new Set(hosts)].slice(0, 15);
}

/**
 * Extract normalized, safe-domain-filtered campaign indicators from text and
 * existing risk/event payloads without ever expanding subdomains or parents.
 */
export function extractCampaignIndicators({
  text = '',
  target = {},
  risk = {},
  safeDomains = [],
  ownBotUsername = ''
} = {}) {
  const safeSet = buildSafeDomainSet(safeDomains);
  const normalizedText = deobfuscateMixedScript(canonicalizeMessageText(text));
  const warningContext = risk.warning_context === true || isWarningOrQuotedContext(text);

  const hostCandidates = [
    ...extractExactHostnamesFromText(normalizedText, safeSet),
    ...(Array.isArray(risk.exact_hostnames) ? risk.exact_hostnames : []),
    ...(Array.isArray(risk.domains) ? risk.domains : [])
  ];
  const exactHostnames = [...new Set(
    hostCandidates
      .map((host) => normalizeExactHostname(host))
      .filter((host) => host && !isSafeHostname(host, safeSet))
  )].slice(0, 15);

  const wallets = [...new Set([
    ...extractAllWallets(normalizedText),
    ...(Array.isArray(risk.wallets) ? risk.wallets : [])
  ].map(normalizeWalletAddress).filter(Boolean))].slice(0, 10);

  const telegramTargets = [...new Set([
    ...extractTelegramTargets(normalizedText, { ownBotUsername }),
    ...(Array.isArray(risk.telegram_targets) ? risk.telegram_targets : [])
  ].filter((item) => /^t\.me\/.+/.test(String(item || ''))))].slice(0, 10);

  const patterns = [...new Set([
    ...extractScamPatterns(normalizedText),
    ...(Array.isArray(risk.patterns) ? risk.patterns : [])
  ].map((p) => publicEvidencePattern(p) || String(p || '').trim()).filter(Boolean))].slice(0, 10);

  const hasScamContent = !warningContext && Boolean(
    risk.is_scam
    || Number(risk.confidence || 0) >= 40
    || patterns.length > 0
  );

  const templateFingerprint = hasScamContent
    ? (String(risk.template_fingerprint || '') || scamTemplateFingerprint(normalizedText))
    : '';

  const campaignKeys = [
    ...exactHostnames.map((host) => `domain:${host}`),
    ...wallets.map((wallet) => `wallet:${wallet}`),
    ...telegramTargets.map((tg) => `tg_target:${tg}`),
    ...(templateFingerprint ? [`template:${templateFingerprint}`] : [])
  ];

  return {
    exactHostnames,
    domains: exactHostnames,
    wallets,
    telegramTargets,
    patterns,
    templateFingerprint,
    warningContext,
    hasScamContent,
    campaignKeys: [...new Set(campaignKeys)],
    targetId: numericId(target?.id)
  };
}

function keyMeta(campaignKey = '') {
  const idx = campaignKey.indexOf(':');
  if (idx <= 0) return { indicatorType: 'unknown', indicatorValue: campaignKey };
  return {
    indicatorType: campaignKey.slice(0, idx),
    indicatorValue: campaignKey.slice(idx + 1)
  };
}

function publicKeyForCluster(campaignKey = '') {
  const { indicatorType } = keyMeta(campaignKey);
  if (indicatorType === 'tg_target') return publicTelegramTargetRef(campaignKey);
  if (indicatorType === 'template' || indicatorType === 'text') return publicCampaignKey(campaignKey);
  return campaignKey;
}

function eventLineageIds(event = {}) {
  const p = event.payload || {};
  return [
    event.id,
    p.target_event_id,
    p.source_event_id,
    ...(Array.isArray(p.evidence_root_ids) ? p.evidence_root_ids : []),
    ...(Array.isArray(p.source_event_ids) ? p.source_event_ids : [])
  ].map((item) => String(item || '')).filter(Boolean);
}

function retractedEventIds(events = []) {
  const retracted = new Set();
  for (const event of events) {
    if (!event) continue;
    const p = event.payload || {};
    if (event.event_type === 'review_overturned' || p.retracted === true) {
      if (event.id && p.retracted === true) retracted.add(String(event.id));
      for (const id of [p.target_event_id, p.source_event_id, ...(p.evidence_root_ids || [])]) {
        if (id) retracted.add(String(id));
      }
    } else if (event.event_type === 'appeal_resolved' && p.decision === 'overturn' && p.ban_event_id) {
      retracted.add(String(p.ban_event_id));
    }
  }
  return retracted;
}

function addSignalToBucket(buckets, campaignKey, signal) {
  let bucket = buckets.get(campaignKey);
  if (!bucket) {
    const meta = keyMeta(campaignKey);
    bucket = {
      campaignKey,
      indicatorType: meta.indicatorType,
      indicatorValue: meta.indicatorValue,
      roots: new Map(),
      actorIds: new Set(),
      waveActorIds: new Set(),
      communityIds: new Set(),
      exactHostnames: new Set(),
      wallets: new Set(),
      telegramTargets: new Set(),
      patterns: new Set(),
      waveParticipants: new Map(),
      scamTypes: new Map(),
      adminVerifiedCount: 0,
      creatorVerifiedCount: 0,
      dkgRootCount: 0,
      corroboratedRootCount: 0,
      firstSeenMs: 0,
      lastSeenMs: 0
    };
    buckets.set(campaignKey, bucket);
  }
  const seenAt = Number(signal.timestampMs || 0);
  if (seenAt > 0) {
    bucket.firstSeenMs = bucket.firstSeenMs ? Math.min(bucket.firstSeenMs, seenAt) : seenAt;
    bucket.lastSeenMs = Math.max(bucket.lastSeenMs, seenAt);
  }
  if (signal.actorId) {
    bucket.actorIds.add(signal.actorId);
    if (signal.countsAsWaveActor) bucket.waveActorIds.add(signal.actorId);
  }
  if (signal.communityId) bucket.communityIds.add(String(signal.communityId));
  if (signal.syntheticCommunities > 0) {
    for (let i = 0; i < Math.min(signal.syntheticCommunities, 10); i += 1) {
      bucket.communityIds.add(`remote:${signal.rootKey}:${i}`);
    }
  }
  for (const host of signal.exactHostnames || []) bucket.exactHostnames.add(host);
  for (const wallet of signal.wallets || []) bucket.wallets.add(wallet);
  for (const tg of signal.telegramTargets || []) bucket.telegramTargets.add(tg);
  for (const pattern of signal.patterns || []) bucket.patterns.add(pattern);
  if (signal.scamType && !['unknown', 'other', 'admin_enforcement'].includes(signal.scamType)) {
    bucket.scamTypes.set(signal.scamType, (bucket.scamTypes.get(signal.scamType) || 0) + 1);
  }
  if (signal.waveParticipant?.userId && signal.waveParticipant?.chatId) {
    const key = `${signal.waveParticipant.chatId}:${signal.waveParticipant.userId}`;
    const existing = bucket.waveParticipants.get(key);
    if (!existing || (signal.waveParticipant.observedAtMs || 0) >= (existing.observedAtMs || 0)) {
      bucket.waveParticipants.set(key, signal.waveParticipant);
    }
  }
  const rootKey = String(signal.rootKey || '');
  if (rootKey && !bucket.roots.has(rootKey)) {
    bucket.roots.set(rootKey, signal);
    if (signal.corroborated) bucket.corroboratedRootCount += 1;
    if (signal.adminVerified) bucket.adminVerifiedCount += 1;
    if (signal.creatorVerified) bucket.creatorVerifiedCount += 1;
    if (signal.dkgRoot) bucket.dkgRootCount += 1;
  } else if (rootKey && bucket.roots.has(rootKey)) {
    const existing = bucket.roots.get(rootKey);
    if (signal.adminVerified && !existing.adminVerified) {
      existing.adminVerified = true;
      bucket.adminVerifiedCount += 1;
    }
    if (signal.creatorVerified && !existing.creatorVerified) {
      existing.creatorVerified = true;
      bucket.creatorVerifiedCount += 1;
    }
    if (signal.corroborated && !existing.corroborated) {
      existing.corroborated = true;
      bucket.corroboratedRootCount += 1;
    }
  }
}

/**
 * Cluster local events, recent observed wave messages, DKG campaign roots, and
 * creator-curator indicators into evidence-backed scam campaigns.
 */
export function detectCampaignClusters({
  events = [],
  observedMessages = [],
  dkgCampaigns = [],
  creatorCampaigns = [],
  now = Date.now(),
  windowMs = 7 * 24 * 60 * 60 * 1000,
  waveWindowMs = 24 * 60 * 60 * 1000,
  minWaveActors = 2,
  safeDomains = [],
  ownBotUsername = ''
} = {}) {
  const safeSet = buildSafeDomainSet(safeDomains);
  const allEvents = Array.isArray(events) ? events : [];
  const byId = new Map(allEvents.filter((e) => e?.id).map((e) => [String(e.id), e]));
  const retracted = retractedEventIds(allEvents);
  const buckets = new Map();
  const minActors = Math.max(2, Number(minWaveActors) || 2);

  for (const event of allEvents) {
    if (!event?.id || !event.event_type) continue;
    if (['fraud_campaign', 'autonomous_campaign_detected'].includes(event.event_type)) continue;
    const p = event.payload || {};
    if (p.test_mode === true || p.source === 'test-command-loop') continue;
    const lineage = eventLineageIds(event);
    if (lineage.some((id) => retracted.has(id))) continue;
    const ts = eventMs(p.occurred_at || event.timestamp);
    if (ts && now - ts > windowMs) continue;

    let eligible = false;
    let corroborated = false;
    let adminVerified = false;
    let countsAsWaveActor = false;
    let sourceRisk = p;
    let textSource = [p.message_text, p.normalized_text, ...(Array.isArray(p.evidence) ? p.evidence : [])].filter(Boolean).join('\n');

    if (event.event_type === 'review_upheld') {
      if (p.admin_verified === true || p.local_approval === true || p.review_decision === 'upheld') {
        eligible = true;
        corroborated = true;
        adminVerified = true;
        const parent = p.target_event_id ? byId.get(String(p.target_event_id)) : null;
        if (parent?.payload) {
          sourceRisk = {
            ...parent.payload,
            ...p,
            domains: [...(p.domains || []), ...(parent.payload.domains || [])],
            wallets: [...(p.wallets || []), ...(parent.payload.wallets || [])],
            patterns: [...(p.patterns || []), ...(parent.payload.patterns || [])],
            exact_hostnames: [...(p.exact_hostnames || []), ...(parent.payload.exact_hostnames || [])],
            telegram_targets: [...(p.telegram_targets || []), ...(parent.payload.telegram_targets || [])]
          };
          textSource = [
            textSource,
            parent.payload.message_text,
            ...(Array.isArray(parent.payload.evidence) ? parent.payload.evidence : [])
          ].filter(Boolean).join('\n');
        }
      }
    } else if (['fraud_finding', 'unsafe_chat_event', 'channel_observation', 'dm_scam_report'].includes(event.event_type)) {
      if (Number(p.confidence || 0) >= 60 && p.warning_context !== true) {
        eligible = true;
        corroborated = true;
        countsAsWaveActor = event.event_type !== 'dm_scam_report';
      }
    } else if (event.event_type === 'report_submitted') {
      if (p.report_decision === 'accepted' && Number(p.local_confidence ?? p.confidence ?? 0) >= 60) {
        eligible = true;
        corroborated = true;
        countsAsWaveActor = true;
      }
    } else if (event.event_type === 'scam_detection') {
      if (Number(p.confidence || 0) >= 60 && p.warning_context !== true) {
        eligible = true;
        corroborated = true;
        countsAsWaveActor = true;
      }
    } else if (event.event_type === 'ban_executed') {
      if (p.campaign_root_eligible === false) {
        const ctx = p.ban_context || {};
        const ctxDomains = ctx.indicators?.domains || [];
        const ctxWallets = ctx.indicators?.wallets || [];
        if (['suspected_scam', 'suspected_campaign'].includes(ctx.category) && (ctxDomains.length || ctxWallets.length)) {
          eligible = true;
          corroborated = false;
          sourceRisk = { domains: ctxDomains, wallets: ctxWallets, patterns: ctx.indicators?.patterns || [] };
          textSource = '';
        }
      } else if (p.warning_context !== true) {
        eligible = true;
        corroborated = true;
        // Native/explicit bans only count as admin-verified campaign roots when concrete indicators exist
        adminVerified = p.admin_verified === true;
        countsAsWaveActor = p.source === 'autonomous_campaign_auto_ban';
      }
    }
    if (!eligible) continue;

    const targetObj = p.reviewed_target || p.target || (event.event_type === 'review_upheld' ? {} : event.user) || {};
    const actorId = targetObj?.is_bot === true ? '' : numericId(targetObj?.id);
    const indicators = extractCampaignIndicators({
      text: textSource,
      target: targetObj,
      risk: sourceRisk,
      safeDomains,
      ownBotUsername
    });
    if (indicators.warningContext) continue;
    const keys = event.event_type === 'ban_executed' && p.campaign_root_eligible === false
      ? indicators.campaignKeys.filter((key) => key.startsWith('domain:') || key.startsWith('wallet:'))
      : indicators.campaignKeys;
    if (!keys.length) continue;

    const rootKey = String(p.source_event_id || p.target_event_id || event.id);
    const communityId = String(p.community_id || p.target_chat_id || event.chat?.id || '');
    const chatId = String(p.target_chat_id || event.chat?.id || '');
    const waveParticipant = countsAsWaveActor && actorId && chatId ? {
      chatId,
      userId: actorId,
      messageId: Number(p.source_message_id || p.message_id || 0) || 0,
      observedAtMs: ts || now
    } : null;

    for (const key of keys) {
      addSignalToBucket(buckets, key, {
        rootKey,
        actorId,
        countsAsWaveActor: countsAsWaveActor && Boolean(actorId),
        communityId,
        corroborated,
        adminVerified,
        creatorVerified: false,
        dkgRoot: false,
        timestampMs: ts || now,
        exactHostnames: indicators.exactHostnames,
        wallets: indicators.wallets,
        telegramTargets: indicators.telegramTargets,
        patterns: indicators.patterns,
        scamType: p.scam_type || '',
        waveParticipant
      });
    }
  }

  for (const msg of observedMessages || []) {
    if (!msg) continue;
    const userId = numericId(msg.user_id ?? msg.userId ?? msg.from?.id);
    if (!userId || msg.from?.is_bot === true) continue;
    const ts = msg.message_date ? Number(msg.message_date) * 1000 : eventMs(msg.observed_at || msg.timestamp);
    if (ts && now - ts > waveWindowMs) continue;
    const text = [msg.text, msg.caption].filter(Boolean).join('\n').trim();
    if (!text) continue;
    const analysis = analyzeMessage({ text, user: { id: userId } });
    const indicators = extractCampaignIndicators({
      text,
      target: { id: userId },
      risk: analysis,
      safeDomains,
      ownBotUsername
    });
    if (indicators.warningContext || !indicators.hasScamContent || !indicators.campaignKeys.length) continue;
    const chatId = String(msg.chat_id ?? msg.chatId ?? msg.chat?.id ?? '');
    const messageId = Number(msg.message_id ?? msg.messageId ?? 0) || 0;
    for (const key of indicators.campaignKeys) {
      addSignalToBucket(buckets, key, {
        rootKey: `wave:${chatId}:${userId}:${messageId || ts || sha256(text).slice(0, 12)}`,
        actorId: userId,
        countsAsWaveActor: true,
        communityId: chatId,
        corroborated: true,
        adminVerified: false,
        creatorVerified: false,
        dkgRoot: false,
        timestampMs: ts || now,
        exactHostnames: indicators.exactHostnames,
        wallets: indicators.wallets,
        telegramTargets: indicators.telegramTargets,
        patterns: indicators.patterns,
        scamType: analysis.scam_type || '',
        waveParticipant: chatId ? { chatId, userId, messageId, observedAtMs: ts || now } : null
      });
    }
  }

  for (const remote of dkgCampaigns || []) {
    if (!remote) continue;
    if (remote.claimState === 'withdrawn' || remote.retracted === true) continue;
    const hostList = [...(remote.exactHostnames || []), ...(remote.domains || []), ...(remote.indicators?.domains || [])]
      .map((host) => normalizeExactHostname(host))
      .filter((host) => host && !isSafeHostname(host, safeSet));
    const walletList = [...(remote.wallets || []), ...(remote.indicators?.wallets || [])]
      .map(normalizeWalletAddress)
      .filter(Boolean);
    const keys = [
      ...hostList.map((host) => `domain:${host}`),
      ...walletList.map((wallet) => `wallet:${wallet}`)
    ];
    if (!keys.length) continue;
    const ts = eventMs(remote.created || remote.createdAt);
    if (ts && now - ts > windowMs) continue;
    const remoteId = String(remote.eventId || remote.publicId || remote.claimId || sha256(JSON.stringify(keys)).slice(0, 16));
    const corroborated = remote.claimLevel !== 'admin_enforcement' && remote.eventType !== 'ban_executed'
      ? true
      : remote.adminVerified === true;
    for (const key of [...new Set(keys)]) {
      addSignalToBucket(buckets, key, {
        rootKey: `dkg:${remoteId}`,
        actorId: '',
        countsAsWaveActor: false,
        communityId: String(remote.communityId || remote.communityRef || ''),
        syntheticCommunities: Number(remote.communityCount || 0) >= 2 && !remote.communityId ? Number(remote.communityCount) : 0,
        corroborated,
        adminVerified: false,
        creatorVerified: false,
        dkgRoot: true,
        timestampMs: ts || now,
        exactHostnames: hostList,
        wallets: walletList,
        telegramTargets: [],
        patterns: remote.patterns || remote.indicators?.patterns || [],
        scamType: remote.scamType || remote.scam_type || ''
      });
    }
  }

  for (const creator of creatorCampaigns || []) {
    if (!creator || (creator.verified !== true && creator.signatureVerified !== true)) continue;
    const hostList = [...(creator.exactHostnames || []), ...(creator.domains || [])]
      .map((host) => normalizeExactHostname(host))
      .filter((host) => host && !isSafeHostname(host, safeSet));
    const walletList = [...(creator.wallets || [])].map(normalizeWalletAddress).filter(Boolean);
    const keys = [
      ...hostList.map((host) => `domain:${host}`),
      ...walletList.map((wallet) => `wallet:${wallet}`)
    ];
    if (!keys.length) continue;
    const ts = eventMs(creator.created || creator.issuedAt) || now;
    const creatorId = String(creator.id || creator.eventId || sha256(JSON.stringify(keys)).slice(0, 16));
    for (const key of [...new Set(keys)]) {
      addSignalToBucket(buckets, key, {
        rootKey: `creator:${creatorId}`,
        actorId: '',
        countsAsWaveActor: false,
        communityId: String(creator.communityId || 'creator-curator'),
        corroborated: true,
        adminVerified: false,
        creatorVerified: true,
        dkgRoot: false,
        timestampMs: ts,
        exactHostnames: hostList,
        wallets: walletList,
        telegramTargets: [],
        patterns: creator.patterns || [],
        scamType: creator.scamType || 'fraud'
      });
    }
  }

  const clusters = [];
  for (const bucket of buckets.values()) {
    const independentRootCount = bucket.roots.size;
    if (!independentRootCount) continue;
    const localWaveActorCount = bucket.waveActorIds.size;
    const distinctActorCount = bucket.actorIds.size;
    const distinctCommunityCount = bucket.communityIds.size;
    const isStrongRemoteType = bucket.indicatorType === 'domain' || bucket.indicatorType === 'wallet';
    const confirmed = bucket.adminVerifiedCount >= 1
      || bucket.creatorVerifiedCount >= 1
      || localWaveActorCount >= minActors
      || (distinctCommunityCount >= 2 && bucket.corroboratedRootCount >= 2 && isStrongRemoteType);
    const status = confirmed ? 'confirmed_campaign' : 'suspected_campaign';

    let confidence = 55
      + Math.min(30, bucket.corroboratedRootCount * 15)
      + Math.min(20, Math.max(0, distinctActorCount - 1) * 10)
      + ((bucket.adminVerifiedCount > 0 || bucket.creatorVerifiedCount > 0) ? 15 : 0)
      + (distinctCommunityCount >= 2 ? 10 : 0);
    confidence = confirmed ? Math.max(85, Math.min(100, confidence)) : Math.max(0, Math.min(79, confidence));

    const scamType = [...bucket.scamTypes.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || 'coordinated_campaign';
    const reasons = [];
    if (localWaveActorCount >= minActors) {
      reasons.push(`${localWaveActorCount} distinct accounts promoted the same ${bucket.indicatorType} indicator`);
    }
    if (bucket.adminVerifiedCount >= 1) {
      reasons.push(`${bucket.adminVerifiedCount} upheld local admin review(s) corroborated this ${bucket.indicatorType}`);
    }
    if (bucket.creatorVerifiedCount >= 1) {
      reasons.push(`${bucket.creatorVerifiedCount} verified creator-curator indicator(s) matched`);
    }
    if (distinctCommunityCount >= 2 && bucket.corroboratedRootCount >= 2) {
      reasons.push(`Observed across ${distinctCommunityCount} independent communities with ${bucket.corroboratedRootCount} corroborated roots`);
    }
    if (!reasons.length) {
      reasons.push(`Single-root ${bucket.indicatorType} signal awaiting independent corroboration`);
    }

    clusters.push({
      detectorVersion: CAMPAIGN_DETECTOR_VERSION,
      campaignKey: bucket.campaignKey,
      publicCampaignKey: publicKeyForCluster(bucket.campaignKey),
      indicatorType: bucket.indicatorType,
      indicatorValue: bucket.indicatorValue,
      status,
      confidence,
      scamType: publicScamType(scamType),
      distinctActorCount,
      distinctActorIds: [...bucket.actorIds],
      localWaveActorCount,
      distinctCommunityCount,
      affectedCommunityIds: [...bucket.communityIds],
      independentRootCount,
      corroboratedRootCount: bucket.corroboratedRootCount,
      adminVerifiedCount: bucket.adminVerifiedCount,
      creatorVerifiedCount: bucket.creatorVerifiedCount,
      dkgRootCount: bucket.dkgRootCount,
      evidenceRootIds: [...bucket.roots.keys()].slice(0, 20),
      exactHostnames: [...bucket.exactHostnames].slice(0, 15),
      domains: [...bucket.exactHostnames].slice(0, 15),
      wallets: [...bucket.wallets].slice(0, 10),
      telegramTargets: [...bucket.telegramTargets].slice(0, 10),
      patterns: [...bucket.patterns].slice(0, 10),
      waveParticipants: [...bucket.waveParticipants.values()].sort((a, b) => (b.observedAtMs || 0) - (a.observedAtMs || 0)),
      firstSeenAt: bucket.firstSeenMs ? new Date(bucket.firstSeenMs).toISOString() : '',
      lastSeenAt: bucket.lastSeenMs ? new Date(bucket.lastSeenMs).toISOString() : '',
      reasons
    });
  }

  return clusters.sort((a, b) => (
    (b.status === 'confirmed_campaign' ? 1 : 0) - (a.status === 'confirmed_campaign' ? 1 : 0)
    || b.confidence - a.confidence
    || b.localWaveActorCount - a.localWaveActorCount
    || b.corroboratedRootCount - a.corroboratedRootCount
    || a.campaignKey.localeCompare(b.campaignKey)
  ));
}

export function matchMessageToCampaigns({
  text = '',
  target = {},
  risk = {},
  clusters = [],
  safeDomains = [],
  ownBotUsername = ''
} = {}) {
  const indicators = extractCampaignIndicators({ text, target, risk, safeDomains, ownBotUsername });
  if (indicators.warningContext) {
    return {
      matched: false,
      reason: 'warning_context',
      indicators,
      matches: [],
      bestMatch: null,
      confirmedMatch: null
    };
  }
  const byKey = new Map((clusters || []).map((cluster) => [cluster.campaignKey, cluster]));
  const matches = indicators.campaignKeys
    .map((key) => byKey.get(key))
    .filter(Boolean)
    .sort((a, b) => (
      (b.status === 'confirmed_campaign' ? 1 : 0) - (a.status === 'confirmed_campaign' ? 1 : 0)
      || b.confidence - a.confidence
      || b.corroboratedRootCount - a.corroboratedRootCount
    ));
  const bestMatch = matches[0] || null;
  const confirmedMatch = matches.find((cluster) => cluster.status === 'confirmed_campaign') || null;
  return {
    matched: matches.length > 0,
    reason: confirmedMatch ? 'confirmed_campaign_match' : bestMatch ? 'suspected_campaign_match' : 'no_campaign_match',
    indicators,
    matches,
    bestMatch,
    confirmedMatch
  };
}

/**
 * Build a sanitized Suite 1 exact-host / wallet campaign advisory with zero
 * raw message text, usernames, raw Telegram IDs, or private t.me invite links.
 */
export function buildSuite1CampaignAdvisory(cluster = {}, { config = {}, now = Date.now(), ttlDays = 30 } = {}) {
  if (!cluster?.campaignKey) return null;
  const ttlMs = Math.max(1, Number(ttlDays) || 30) * 24 * 60 * 60 * 1000;
  const issuer = String(config.graphProjectionIssuer || config.agentDid || 'did:dkg:agent:tracabot').slice(0, 160);
  const layer = cluster.creatorVerifiedCount > 0
    ? 'creator_curator'
    : cluster.dkgRootCount > 0
      ? 'shared_working_memory'
      : 'local_corroborated';
  const exactHostnames = [...new Set((cluster.exactHostnames || []).map(normalizeExactHostname).filter(Boolean))].slice(0, 15);
  const wallets = [...new Set((cluster.wallets || []).map(normalizeWalletAddress).filter(Boolean))].slice(0, 10);
  const patterns = [...new Set((cluster.patterns || []).map((p) => publicEvidencePattern(p)).filter(Boolean))].slice(0, 10);
  const safeIndicatorType = ['domain', 'wallet', 'tg_target', 'template'].includes(cluster.indicatorType)
    ? cluster.indicatorType
    : 'other';

  return {
    schemaVersion: SUITE1_ADVISORY_SCHEMA,
    campaignKey: publicKeyForCluster(cluster.campaignKey),
    status: cluster.status === 'confirmed_campaign' ? 'confirmed_campaign' : 'suspected_campaign',
    confidence: Math.max(0, Math.min(100, Number(cluster.confidence || 0))),
    scamType: publicScamType(cluster.scamType),
    indicatorType: safeIndicatorType,
    exactHostnames,
    wallets,
    patterns,
    distinctCommunityCount: Math.max(0, Number(cluster.distinctCommunityCount || 0)),
    evidenceRootCount: Math.max(0, Number(cluster.independentRootCount || 0)),
    evidenceRootRefs: (cluster.evidenceRootIds || []).slice(0, 10).map(hashRef),
    firstSeenAt: cluster.firstSeenAt || new Date(now).toISOString(),
    lastSeenAt: cluster.lastSeenAt || new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    provenance: {
      policy: CAMPAIGN_DETECTOR_VERSION,
      layer,
      issuer
    },
    limitations: [
      'Derived sanitized campaign advisory for context and review; not a remote firewall rule or automatic cross-community ban instruction.'
    ]
  };
}
