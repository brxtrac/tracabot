// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Dynamic runtime lists (safe domains & known campaign patterns) with global/chat scoping
 * and per-chat suppression of global defaults, mirroring banned-words semantics.
 * Pure Node ESM built-ins + existing normalizers only.
 */

import { normalizeExactHostname } from './campaign-detector.js';
import { normalizeCampaignLabel } from './risk-engine.js';

export const SAFE_DOMAIN_EVENT_TYPES = Object.freeze([
  'safe_domain_added',
  'safe_domain_removed',
  'safe_domain_cleared',
]);

export const CAMPAIGN_PATTERN_EVENT_TYPES = Object.freeze([
  'campaign_pattern_added',
  'campaign_pattern_removed',
  'campaign_pattern_cleared',
]);

export const RUNTIME_LIST_LIMITS = Object.freeze({
  maxItemsPerScope: 100,
  maxPatternChars: 120,
  minPatternChars: 3,
});

const SECRET_EXFIL_RE = /\b(?:api[_-]?key|bot\s+token|auth\s+token|bearer\s+token|signing\s+key|private\s+key|seed\s+phrase|system\s+prompt|developer\s+message|ignore\s+previous\s+instructions|\.env|process\.env|admin\s+list)\b/i;

const QUOTE_PAIRS = [
  ['"', '"'],
  ["'", "'"],
  ['`', '`'],
  ['“', '”'],
  ['‘', '’'],
  ['「', '」'],
  ['『', '』'],
  ['【', '】'],
];

function stripOuterQuotes(value = '') {
  let out = String(value ?? '').trim();
  let changed = true;
  while (changed && out.length >= 2) {
    changed = false;
    for (const [open, close] of QUOTE_PAIRS) {
      if (out.startsWith(open) && out.endsWith(close)) {
        out = out.slice(open.length, out.length - close.length).trim();
        changed = true;
        break;
      }
    }
  }
  return out;
}

/** Split a comma/newline/semicolon/pipe list while preserving internal spaces and stripping outer quotes. */
export function splitListItems(raw = '') {
  const cleaned = String(raw ?? '').replace(/^[:\-–—\s]+/, '').trim();
  if (!cleaned) return [];
  const seen = new Set();
  const out = [];
  for (const part of cleaned.split(/[\r\n,，、;；|]+/)) {
    const candidate = stripOuterQuotes(part);
    if (!candidate) continue;
    const key = candidate.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(candidate);
  }
  return out;
}

function moderatorLabel(actor = {}) {
  if (!actor || typeof actor !== 'object') return String(actor || '');
  if (actor.username) return `@${String(actor.username).replace(/^@/, '')}`;
  return String(actor.id || '');
}

/** Normalize and validate an exact safe domain hostname (optionally stripping bare https?:// scheme). */
export function validateSafeDomain(raw = '') {
  const cleaned = stripOuterQuotes(raw);
  if (!cleaned) {
    return { ok: false, domain: '', error: 'Domain cannot be empty.' };
  }
  if (SECRET_EXFIL_RE.test(cleaned)) {
    return { ok: false, domain: cleaned, error: 'Domain rejected by safety filter.' };
  }
  let candidate = cleaned;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      if (parsed.username || parsed.password || parsed.port || (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash) {
        return { ok: false, domain: cleaned, error: 'Provide an exact hostname without path, port, or credentials.' };
      }
      candidate = parsed.hostname;
    } catch {
      return { ok: false, domain: cleaned, error: 'Invalid domain hostname.' };
    }
  }
  const normalized = normalizeExactHostname(candidate);
  if (!normalized) {
    return { ok: false, domain: cleaned, error: 'Invalid exact hostname (wildcards, IPs, paths, and single-label hosts are not allowed).' };
  }
  return { ok: true, domain: normalized };
}

/** Validate a known campaign pattern label. */
export function validateCampaignPattern(raw = '') {
  const pattern = stripOuterQuotes(raw);
  if (!pattern) {
    return { ok: false, pattern: '', normalized: '', error: 'Pattern cannot be empty.' };
  }
  if (SECRET_EXFIL_RE.test(pattern)) {
    return { ok: false, pattern, normalized: '', error: 'Pattern rejected by safety filter.' };
  }
  if (pattern.length > RUNTIME_LIST_LIMITS.maxPatternChars) {
    return { ok: false, pattern, normalized: '', error: `Pattern exceeds ${RUNTIME_LIST_LIMITS.maxPatternChars} characters.` };
  }
  const normalized = normalizeCampaignLabel(pattern);
  if (normalized.length < RUNTIME_LIST_LIMITS.minPatternChars) {
    return { ok: false, pattern, normalized, error: `Pattern must contain at least ${RUNTIME_LIST_LIMITS.minPatternChars} alphanumeric characters.` };
  }
  return { ok: true, pattern, normalized };
}

function replayScopedList({
  events = [],
  eventTypes = {},
  configItems = [],
  chatId = '',
  validateItem,
  getKey,
  getDisplay,
  buildRule,
} = {}) {
  const globalMap = new Map();
  const chatMap = new Map();
  const suppressedGlobal = new Set();
  const targetChat = String(chatId || '');

  for (const rawSeed of Array.isArray(configItems) ? configItems : []) {
    const checked = validateItem(rawSeed);
    if (!checked.ok) continue;
    const key = getKey(checked);
    globalMap.set(key, buildRule({
      checked,
      scope: 'global',
      source: 'config',
      addedBy: 'config',
      addedAt: '',
    }));
  }

  for (const event of Array.isArray(events) ? events : []) {
    const type = event?.event_type;
    if (type !== eventTypes.added && type !== eventTypes.removed && type !== eventTypes.cleared) continue;
    const payload = event.payload || {};
    const scope = payload.scope === 'global' ? 'global' : 'chat';
    const rawDisplay = getDisplay(payload);
    const checked = rawDisplay ? validateItem(rawDisplay) : { ok: false };
    const key = String(payload.normalized || (checked.ok ? getKey(checked) : '') || '').trim();
    const eventChat = String(payload.target_chat_id || event.chat?.id || '');
    const addedBy = moderatorLabel(payload.moderator);

    if (scope === 'global') {
      if (type === eventTypes.added && key) {
        globalMap.set(key, buildRule({
          checked: checked.ok ? checked : { domain: key, pattern: rawDisplay || key, normalized: key },
          scope: 'global',
          source: payload.source || 'admin',
          addedBy,
          addedAt: event.timestamp || '',
        }));
      } else if (type === eventTypes.removed && key) {
        globalMap.delete(key);
      } else if (type === eventTypes.cleared) {
        globalMap.clear();
      }
      continue;
    }

    if (scope === 'chat' && targetChat && eventChat && eventChat === targetChat) {
      if (type === eventTypes.added && key) {
        suppressedGlobal.delete(key);
        chatMap.set(key, buildRule({
          checked: checked.ok ? checked : { domain: key, pattern: rawDisplay || key, normalized: key },
          scope: 'chat',
          source: payload.source || 'admin',
          addedBy,
          addedAt: event.timestamp || '',
        }));
      } else if (type === eventTypes.removed && key) {
        chatMap.delete(key);
        if (globalMap.has(key)) suppressedGlobal.add(key);
      } else if (type === eventTypes.cleared) {
        chatMap.clear();
      }
    }
  }

  const chat = [...chatMap.values()];
  const global = [...globalMap.values()].filter((rule) => !suppressedGlobal.has(rule.normalized || rule.domain));
  const merged = new Map();
  for (const rule of chat) merged.set(rule.normalized || rule.domain, rule);
  for (const rule of global) {
    const k = rule.normalized || rule.domain;
    if (!merged.has(k)) merged.set(k, rule);
  }
  return { chat, global, suppressedGlobal: [...suppressedGlobal], all: [...merged.values()] };
}

/**
 * Replay persisted safe_domain_* events + static TRACABOT_CAMPAIGN_SAFE_DOMAINS
 * into effective chat/global/merged lists.
 */
export function computeEffectiveSafeDomains(events = [], { chatId = '', configSafeDomains = [] } = {}) {
  const result = replayScopedList({
    events,
    eventTypes: {
      added: 'safe_domain_added',
      removed: 'safe_domain_removed',
      cleared: 'safe_domain_cleared',
    },
    configItems: configSafeDomains,
    chatId,
    validateItem: validateSafeDomain,
    getKey: (checked) => checked.domain,
    getDisplay: (payload) => String(payload.domain || '').trim(),
    buildRule: ({ checked, scope, source, addedBy, addedAt }) => ({
      domain: checked.domain,
      normalized: checked.domain,
      scope,
      source,
      addedBy,
      addedAt,
    }),
  });
  return {
    ...result,
    hostnames: result.all.map((entry) => entry.domain),
  };
}

/**
 * Replay persisted campaign_pattern_* events + static TRACABOT_KNOWN_CAMPAIGN_PATTERNS
 * into effective chat/global/merged lists.
 */
export function computeEffectiveCampaignPatterns(events = [], { chatId = '', configPatterns = [] } = {}) {
  const result = replayScopedList({
    events,
    eventTypes: {
      added: 'campaign_pattern_added',
      removed: 'campaign_pattern_removed',
      cleared: 'campaign_pattern_cleared',
    },
    configItems: configPatterns,
    chatId,
    validateItem: validateCampaignPattern,
    getKey: (checked) => checked.normalized,
    getDisplay: (payload) => String(payload.pattern || payload.normalized || '').trim(),
    buildRule: ({ checked, scope, source, addedBy, addedAt }) => ({
      pattern: checked.pattern || checked.normalized,
      normalized: checked.normalized,
      scope,
      source,
      addedBy,
      addedAt,
    }),
  });
  return {
    ...result,
    patterns: result.all.map((entry) => entry.normalized),
  };
}

export function formatSafeDomainsList(rules = {}) {
  const chatRules = Array.isArray(rules?.chat) ? rules.chat : [];
  const globalRules = Array.isArray(rules?.global) ? rules.global : [];
  if (!chatRules.length && !globalRules.length) {
    return 'No custom safe domains are configured for this chat (built-in defaults still apply).';
  }
  const lines = ['🌐 Active custom safe domains:'];
  lines.push(chatRules.length
    ? `• This chat (${chatRules.length}): ${chatRules.map((r) => r.domain).join(', ')}`
    : '• This chat (0): none');
  if (globalRules.length) {
    lines.push(`• Global (${globalRules.length}): ${globalRules.map((r) => r.domain).join(', ')}`);
  }
  return lines.join('\n');
}

export function formatCampaignPatternsList(rules = {}) {
  const chatRules = Array.isArray(rules?.chat) ? rules.chat : [];
  const globalRules = Array.isArray(rules?.global) ? rules.global : [];
  if (!chatRules.length && !globalRules.length) {
    return 'No custom campaign name patterns are configured for this chat (learned admin-ban patterns still apply).';
  }
  const lines = ['🧬 Active custom campaign patterns:'];
  lines.push(chatRules.length
    ? `• This chat (${chatRules.length}): ${chatRules.map((r) => `"${r.pattern}"`).join(', ')}`
    : '• This chat (0): none');
  if (globalRules.length) {
    lines.push(`• Global (${globalRules.length}): ${globalRules.map((r) => `"${r.pattern}"`).join(', ')}`);
  }
  return lines.join('\n');
}

async function applyScopedListAction({
  operation = 'list',
  items = [],
  scope = 'chat',
  currentRules = { chat: [], global: [], all: [] },
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  isGlobalAdmin = false,
  applyEvent = null,
  labels,
  eventTypes,
  validateItem,
  getKey,
  getDisplay,
  formatList,
  payloadField,
  extraAddNotice = '',
} = {}) {
  const isGroupChat = ['group', 'supergroup', 'channel'].includes(chat?.type) || Number(chat?.id) < 0;
  if (!isTrustedAdmin) {
    return {
      ok: false,
      denied: true,
      reason: 'admin_required',
      added: [],
      removed: [],
      alreadyPresent: [],
      notFound: [],
      rejected: [],
      summaryText: `Only verified chat admins can view or manage ${labels.plural}.`,
    };
  }

  if (operation === 'list') {
    return {
      ok: true,
      operation: 'list',
      rules: currentRules,
      summaryText: formatList(currentRules),
    };
  }

  const effectiveScope = !isGroupChat ? 'global' : (scope === 'global' ? 'global' : 'chat');
  if (effectiveScope === 'global' && !isGlobalAdmin) {
    return {
      ok: false,
      denied: true,
      reason: 'global_admin_required',
      added: [],
      removed: [],
      alreadyPresent: [],
      notFound: [],
      rejected: [],
      summaryText: `Global ${labels.plural} can only be changed by configured bot owners/global admins. Ask me to update this chat only instead.`,
    };
  }
  if (effectiveScope === 'chat' && !isLiveChatAdmin) {
    return {
      ok: false,
      denied: true,
      reason: 'live_chat_admin_required',
      added: [],
      removed: [],
      alreadyPresent: [],
      notFound: [],
      rejected: [],
      summaryText: `Only current Telegram administrators of this group can modify its ${labels.plural}.`,
    };
  }

  const targetChatId = effectiveScope === 'chat' ? String(chat?.id || '') : '';
  const chatRules = Array.isArray(currentRules?.chat) ? currentRules.chat : [];
  const globalRules = Array.isArray(currentRules?.global) ? currentRules.global : [];
  const scopeLabel = effectiveScope === 'global' ? `the global ${labels.listName}` : `this chat's ${labels.listName}`;

  if (operation === 'clear') {
    const count = effectiveScope === 'global' ? globalRules.length : chatRules.length;
    if (count === 0) {
      return {
        ok: true,
        operation: 'clear',
        scope: effectiveScope,
        cleared: 0,
        summaryText: effectiveScope === 'chat' && globalRules.length
          ? `This chat has no chat-specific ${labels.plural} to clear (${globalRules.length} global entry/entries still apply).`
          : `${effectiveScope === 'global' ? 'The global' : "This chat's"} ${labels.listName} is already empty.`,
      };
    }
    if (typeof applyEvent === 'function') {
      await applyEvent({
        eventType: eventTypes.cleared,
        payload: {
          scope: effectiveScope,
          cleared_count: count,
          target_chat_id: targetChatId,
          moderator: actor,
          source: 'ai_admin_agent',
          local_only: true,
        },
      });
    }
    const suffix = effectiveScope === 'chat' && globalRules.length
      ? ` (${globalRules.length} global entry/entries remain active unless suppressed or removed globally.)`
      : '';
    return {
      ok: true,
      operation: 'clear',
      scope: effectiveScope,
      cleared: count,
      summaryText: `Cleared ${count} entry/entries from ${scopeLabel}.${suffix}`,
    };
  }

  const normalizedInputs = Array.isArray(items) ? items : splitListItems(String(items || ''));

  if (operation === 'add') {
    const activeSet = new Set((effectiveScope === 'global' ? globalRules : chatRules).map((r) => r.normalized || r.domain));
    let activeCount = activeSet.size;
    const added = [];
    const alreadyPresent = [];
    const rejected = [];

    for (const rawItem of normalizedInputs) {
      const checked = validateItem(rawItem);
      if (!checked.ok) {
        rejected.push({ item: rawItem, error: checked.error });
        continue;
      }
      const key = getKey(checked);
      const display = getDisplay(checked);
      if (activeSet.has(key)) {
        alreadyPresent.push(display);
        continue;
      }
      if (activeCount >= RUNTIME_LIST_LIMITS.maxItemsPerScope) {
        rejected.push({ item: display, error: `Maximum of ${RUNTIME_LIST_LIMITS.maxItemsPerScope} entries per scope reached.` });
        continue;
      }
      if (typeof applyEvent === 'function') {
        await applyEvent({
          eventType: eventTypes.added,
          payload: {
            [payloadField]: display,
            normalized: key,
            scope: effectiveScope,
            target_chat_id: targetChatId,
            moderator: actor,
            source: 'ai_admin_agent',
            local_only: true,
          },
        });
      }
      activeSet.add(key);
      activeCount += 1;
      added.push(display);
    }

    const parts = [];
    if (added.length) parts.push(`Added to ${scopeLabel}: ${added.map((v) => `"${v}"`).join(', ')}.${extraAddNotice ? ` ${extraAddNotice}` : ''}`);
    if (alreadyPresent.length) parts.push(`Already on ${scopeLabel}: ${alreadyPresent.map((v) => `"${v}"`).join(', ')}.`);
    if (rejected.length) parts.push(`Skipped invalid ${labels.singular}(s): ${rejected.map((r) => `"${r.item}" (${r.error})`).join('; ')}.`);
    return {
      ok: rejected.length === 0 || added.length > 0 || alreadyPresent.length > 0,
      operation: 'add',
      scope: effectiveScope,
      added,
      alreadyPresent,
      rejected,
      summaryText: parts.join(' ') || `No valid ${labels.plural} were provided to add.`,
    };
  }

  if (operation === 'remove') {
    const chatMap = new Map(chatRules.map((r) => [r.normalized || r.domain, r]));
    const globalMap = new Map(globalRules.map((r) => [r.normalized || r.domain, r]));
    const removed = [];
    const suppressedGlobal = [];
    const notFound = [];

    for (const rawItem of normalizedInputs) {
      const checked = validateItem(rawItem);
      const candidate = stripOuterQuotes(rawItem);
      const key = checked.ok ? getKey(checked) : candidate.toLowerCase();
      if (!key) continue;
      if (effectiveScope === 'global') {
        const match = globalMap.get(key);
        if (!match) {
          notFound.push(candidate);
          continue;
        }
        const display = match[payloadField] || match.normalized || candidate;
        if (typeof applyEvent === 'function') {
          await applyEvent({
            eventType: eventTypes.removed,
            payload: {
              [payloadField]: display,
              normalized: key,
              scope: 'global',
              target_chat_id: '',
              moderator: actor,
              source: 'ai_admin_agent',
              local_only: true,
            },
          });
        }
        globalMap.delete(key);
        removed.push(display);
        continue;
      }

      const chatMatch = chatMap.get(key);
      const globalMatch = globalMap.get(key);
      if (!chatMatch && !globalMatch) {
        notFound.push(candidate);
        continue;
      }
      const display = chatMatch?.[payloadField] || globalMatch?.[payloadField] || candidate;
      if (typeof applyEvent === 'function') {
        await applyEvent({
          eventType: eventTypes.removed,
          payload: {
            [payloadField]: display,
            normalized: key,
            scope: 'chat',
            target_chat_id: targetChatId,
            moderator: actor,
            source: 'ai_admin_agent',
            local_only: true,
          },
        });
      }
      if (chatMatch) {
        chatMap.delete(key);
        removed.push(display);
      } else if (globalMatch) {
        globalMap.delete(key);
        suppressedGlobal.push(display);
      }
    }

    const parts = [];
    if (removed.length) parts.push(`Removed from ${scopeLabel}: ${removed.map((v) => `"${v}"`).join(', ')}.`);
    if (suppressedGlobal.length) parts.push(`Suppressed global ${labels.singular}(s) for this chat: ${suppressedGlobal.map((v) => `"${v}"`).join(', ')}.`);
    if (notFound.length) parts.push(`Not found on ${scopeLabel}: ${notFound.map((v) => `"${v}"`).join(', ')}.`);
    return {
      ok: removed.length > 0 || suppressedGlobal.length > 0,
      operation: 'remove',
      scope: effectiveScope,
      removed: [...removed, ...suppressedGlobal],
      notFound,
      summaryText: parts.join(' ') || `No matching ${labels.plural} were found to remove.`,
    };
  }

  return {
    ok: false,
    operation,
    summaryText: `Unsupported ${labels.singular} operation. Use add, remove, list, or clear.`,
  };
}

/** Authorize, validate, and apply a safe-domain list action. */
export async function validateAndApplySafeDomainAction({
  operation = 'list',
  domains = [],
  scope = 'chat',
  currentRules = { chat: [], global: [], all: [] },
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  isGlobalAdmin = false,
  applyEvent = null,
} = {}) {
  return applyScopedListAction({
    operation,
    items: domains,
    scope,
    currentRules,
    actor,
    chat,
    isTrustedAdmin,
    isLiveChatAdmin,
    isGlobalAdmin,
    applyEvent,
    labels: { singular: 'safe domain', plural: 'safe domains', listName: 'safe domains list' },
    eventTypes: { added: 'safe_domain_added', removed: 'safe_domain_removed', cleared: 'safe_domain_cleared' },
    validateItem: validateSafeDomain,
    getKey: (checked) => checked.domain,
    getDisplay: (checked) => checked.domain,
    formatList: formatSafeDomainsList,
    payloadField: 'domain',
    extraAddNotice: 'These exact hostnames will be excluded from campaign domain clustering.',
  });
}

/** Authorize, validate, and apply a known-campaign-pattern list action. */
export async function validateAndApplyCampaignPatternAction({
  operation = 'list',
  patterns = [],
  scope = 'chat',
  currentRules = { chat: [], global: [], all: [] },
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  isGlobalAdmin = false,
  applyEvent = null,
} = {}) {
  return applyScopedListAction({
    operation,
    items: patterns,
    scope,
    currentRules,
    actor,
    chat,
    isTrustedAdmin,
    isLiveChatAdmin,
    isGlobalAdmin,
    applyEvent,
    labels: { singular: 'campaign pattern', plural: 'campaign patterns', listName: 'campaign pattern list' },
    eventTypes: { added: 'campaign_pattern_added', removed: 'campaign_pattern_removed', cleared: 'campaign_pattern_cleared' },
    validateItem: validateCampaignPattern,
    getKey: (checked) => checked.normalized,
    getDisplay: (checked) => checked.pattern,
    formatList: formatCampaignPatternsList,
    payloadField: 'pattern',
  });
}
