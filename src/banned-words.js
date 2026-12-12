// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Admin-managed ban-on-sight words & phrases engine.
 * Pure Node ESM built-ins + message-patterns normalization only.
 */

import { canonicalizeMessageText, deobfuscateMixedScript } from './message-patterns.js';

export const BANNED_WORD_EVENT_TYPES = Object.freeze([
  'banned_word_added',
  'banned_word_removed',
  'banned_word_cleared',
]);

export const BANNED_WORDS_LIMITS = Object.freeze({
  maxPhraseChars: 120,
  maxRulesPerScope: 100,
  minCjkChars: 2,
  minAsciiChars: 3,
});

const CJK_OR_NON_SPACE_RE = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}]/u;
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

const PLACEHOLDER_PHRASE_RE = /^(?:this|these|that|those|a|an|the|some)?\s*(?:words?|phrases?|keywords?|terms?|texts?|rules?|items?)$/i;
const USER_BAN_GUARD_RE = /\b(?:ban|unban)\s+(?:@\w+|(?:user\s+)?\d{5,})\b/i;
const HISTORY_GUARD_RE = /\b(?:ban\s+history|bans?\s+history|who\s+(?:got|was|has\s+been)\s+(?:auto-?)?banned|recent\s+bans?|show\s+banlist)\b/i;
const SETTING_TOGGLE_GUARD_RE = /\b(?:turn\s+(?:on|off)|switch\s+(?:on|off)|enable|disable|toggle|pause|resume|unpause)\b.*\b(?:auto[- ]?ban|autoban|autonomous\s+scam\s+campaigns)\b/i;

const LIST_DIRECTIVE_RE = /\b(?:list|show|view|check|which|what(?:'s|\s+is|\s+are)?|tell\s+me)\b.*\b(?:banned\s+(?:words?|phrases?|keywords?|terms?)|(?:words?|phrases?|keywords?|terms?)\s+(?:are\s+|currently\s+)?banned|ban[- ]?on[- ]?sight\s+(?:words?|phrases?|list|rules?)|word\s+ban\s*list|phrase\s+ban\s*list|block\s*list|black\s*list)\b/i;

const DIRECTIVE_PATTERNS = [
  /\bban\s+(?:this|these|the|that|those)?\s*(?:word|words|phrase|phrases|keyword|keywords|term|terms|text)\b/i,
  /\bban\s+on\s+sight\b/i,
  /\bban\s+[^\r\n]{2,140}\s+on\s+sight\b/i,
  /\b(?:auto[- ]?ban|ban)\s+(?:anyone|users?|members?|people|messages?)\s+(?:saying|posting|sending|using|with|containing)\b/i,
  /\b(?:add|put)\b.*\b(?:to|on|into)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:word\s+|phrase\s+)?(?:ban[- ]?on[- ]?sight|ban\s*list|banned\s+(?:words?|phrases?|keywords?|terms?|list)|block\s*list|black\s*list)\b/i,
  /\b(?:remove|delete|drop|take)\b.*\b(?:from|off)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:word\s+|phrase\s+)?(?:ban[- ]?on[- ]?sight|ban\s*list|banned\s+(?:words?|phrases?|keywords?|terms?|list)|block\s*list|black\s*list)\b/i,
  /\b(?:unban|stop\s+(?:auto[- ]?)?banning)\s+(?:the\s+)?(?:word|words|phrase|phrases|keyword|keywords|term|terms)\b/i,
  /\bstop\s+(?:auto[- ]?)?banning\s+(?:anyone|users?|members?|people|messages?)\s+(?:saying|posting|sending|using|with|containing)\b/i,
  /\b(?:blocklist|blacklist)\s+(?:(?:the\s+)?(?:word|words|phrase|phrases|keyword|keywords|term|terms)\s*)?[:\s]\s*\S+/i,
  LIST_DIRECTIVE_RE,
  /\b(?:clear|wipe|reset|remove\s+all|delete\s+all)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:banned\s+(?:words?|phrases?|keywords?|terms?)|word\s+ban\s*list|ban[- ]?on[- ]?sight\s+(?:words?|phrases?|list|rules?)|block\s*list|black\s*list)\b/i,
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

function escapeRegExp(value = '') {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function detectScope(text = '') {
  return /\b(?:global(?:ly)?|all\s+(?:groups?|chats?|channels?)|every\s+(?:group|chat|channel)|across\s+all\s+(?:groups?|chats?|channels?)|everywhere)\b/i.test(String(text || ''))
    ? 'global'
    : 'chat';
}

function stripScopeModifiers(raw = '') {
  let out = String(raw || '').trim();
  const tailRe = /(?:^|\s+)(?:on\s+sight|globally|global|in\s+all\s+(?:groups?|chats?|channels?)|across\s+all\s+(?:groups?|chats?|channels?)|for\s+all\s+(?:groups?|chats?|channels?)|in\s+this\s+(?:group|chat)|from\s+this\s+(?:group|chat)|everywhere|here)\s*$/i;
  while (tailRe.test(out)) {
    const next = out.replace(tailRe, '').trim();
    if (next === out) break;
    out = next;
  }
  return out;
}

/** Normalize a banned phrase or candidate text using NFKC, zero-width stripping, and mixed-script folding. */
export function normalizeBannedPhrase(value = '') {
  return deobfuscateMixedScript(canonicalizeMessageText(String(value ?? ''))).toLowerCase();
}

/** Validate a single user-supplied phrase before storing or matching. */
export function validateBannedPhrase(raw = '') {
  const phrase = stripOuterQuotes(raw);
  const normalized = normalizeBannedPhrase(phrase);
  if (!normalized) {
    return { ok: false, phrase, normalized, error: 'Phrase cannot be empty.' };
  }
  if (SECRET_EXFIL_RE.test(normalized)) {
    return { ok: false, phrase, normalized, error: 'Phrase rejected by safety filter.' };
  }
  if (phrase.length > BANNED_WORDS_LIMITS.maxPhraseChars) {
    return { ok: false, phrase, normalized, error: `Phrase exceeds ${BANNED_WORDS_LIMITS.maxPhraseChars} characters.` };
  }
  if (!/[\p{L}\p{N}]/u.test(normalized)) {
    return { ok: false, phrase, normalized, error: 'Phrase must contain at least one letter or digit.' };
  }
  if (CJK_OR_NON_SPACE_RE.test(normalized)) {
    const compact = normalized.replace(/\s+/g, '');
    if (compact.length < BANNED_WORDS_LIMITS.minCjkChars) {
      return { ok: false, phrase, normalized, error: `Phrase must be at least ${BANNED_WORDS_LIMITS.minCjkChars} characters.` };
    }
  } else if (normalized.length < BANNED_WORDS_LIMITS.minAsciiChars) {
    return { ok: false, phrase, normalized, error: `Phrase must be at least ${BANNED_WORDS_LIMITS.minAsciiChars} characters.` };
  }
  return { ok: true, phrase, normalized };
}

/** Split a comma/newline/semicolon-delimited list of phrases while preserving spaces inside multi-word phrases. */
export function splitPhraseList(raw = '') {
  const cleaned = String(raw ?? '').replace(/^[:\-–—\s]+/, '').trim();
  if (!cleaned) return [];
  const seen = new Set();
  const out = [];
  for (const part of cleaned.split(/[\r\n,，、;；|]+/)) {
    const candidate = stripOuterQuotes(part);
    if (!candidate) continue;
    const norm = normalizeBannedPhrase(candidate);
    if (!norm || seen.has(norm)) continue;
    seen.add(norm);
    out.push(candidate);
  }
  return out;
}

/**
 * Replay persisted banned-word events + static config seed into the active rule sets
 * for a given chatId (`chat`, `global`, `suppressedGlobal`, and merged `all`).
 */
export function computeEffectiveBannedWords(events = [], { chatId = '', configBannedWords = [] } = {}) {
  const globalMap = new Map();
  const chatMap = new Map();
  const suppressedGlobal = new Set();
  const targetChat = String(chatId || '');

  for (const rawSeed of Array.isArray(configBannedWords) ? configBannedWords : []) {
    const checked = validateBannedPhrase(rawSeed);
    if (!checked.ok) continue;
    globalMap.set(checked.normalized, {
      phrase: checked.phrase,
      normalized: checked.normalized,
      scope: 'global',
      source: 'config',
      addedBy: 'config',
      addedAt: '',
    });
  }

  for (const event of Array.isArray(events) ? events : []) {
    const type = event?.event_type;
    if (!BANNED_WORD_EVENT_TYPES.includes(type)) continue;
    const payload = event.payload || {};
    const scope = payload.scope === 'global' ? 'global' : 'chat';
    const norm = normalizeBannedPhrase(payload.normalized || payload.phrase || '');
    const phrase = String(payload.phrase || '').trim();
    const eventChat = String(payload.target_chat_id || event.chat?.id || '');
    const moderator = payload.moderator?.username
      ? `@${String(payload.moderator.username).replace(/^@/, '')}`
      : String(payload.moderator?.id || '');

    if (scope === 'global') {
      if (type === 'banned_word_added' && norm) {
        globalMap.set(norm, {
          phrase: phrase || norm,
          normalized: norm,
          scope: 'global',
          source: payload.source || 'admin',
          addedBy: moderator,
          addedAt: event.timestamp || '',
        });
      } else if (type === 'banned_word_removed' && norm) {
        globalMap.delete(norm);
      } else if (type === 'banned_word_cleared') {
        globalMap.clear();
      }
      continue;
    }

    if (scope === 'chat' && targetChat && eventChat && eventChat === targetChat) {
      if (type === 'banned_word_added' && norm) {
        suppressedGlobal.delete(norm);
        chatMap.set(norm, {
          phrase: phrase || norm,
          normalized: norm,
          scope: 'chat',
          source: payload.source || 'admin',
          addedBy: moderator,
          addedAt: event.timestamp || '',
        });
      } else if (type === 'banned_word_removed' && norm) {
        chatMap.delete(norm);
        if (globalMap.has(norm)) suppressedGlobal.add(norm);
      } else if (type === 'banned_word_cleared') {
        chatMap.clear();
      }
    }
  }

  const chat = [...chatMap.values()];
  const global = [...globalMap.values()].filter((rule) => !suppressedGlobal.has(rule.normalized));
  const merged = new Map();
  for (const rule of chat) merged.set(rule.normalized, rule);
  for (const rule of global) {
    if (!merged.has(rule.normalized)) merged.set(rule.normalized, rule);
  }
  return {
    chat,
    global,
    suppressedGlobal: [...suppressedGlobal],
    all: [...merged.values()],
  };
}

/**
 * Match incoming message text against active ban-on-sight rules.
 * CJK/Thai phrases catch separator obfuscation; Latin/Cyrillic enforce Unicode word boundaries.
 */
export function matchBannedWord(text = '', rules = []) {
  const normalizedText = normalizeBannedPhrase(text);
  if (!normalizedText || !Array.isArray(rules) || !rules.length) return null;
  const collapsedText = normalizedText.replace(/[\s\u00B7·._\-|]+/g, '');
  for (const rule of rules) {
    const norm = rule?.normalized || normalizeBannedPhrase(rule?.phrase || '');
    if (!norm) continue;
    if (CJK_OR_NON_SPACE_RE.test(norm)) {
      const collapsedRule = norm.replace(/[\s\u00B7·._\-|]+/g, '');
      if (normalizedText.includes(norm) || (collapsedRule.length >= BANNED_WORDS_LIMITS.minCjkChars && collapsedText.includes(collapsedRule))) {
        return rule;
      }
      continue;
    }
    const pattern = escapeRegExp(norm).replace(/\\\s+|\s+/g, '\\s+');
    const boundaryRe = new RegExp(`(?<![\\p{L}\\p{N}])${pattern}(?![\\p{L}\\p{N}])`, 'u');
    if (boundaryRe.test(normalizedText)) return rule;
  }
  return null;
}

/** Return true if text looks like an admin directive to manage ban-on-sight words/phrases. */
export function isBannedWordDirectiveText(text = '') {
  const value = String(text ?? '').trim();
  if (!value || SECRET_EXFIL_RE.test(value)) return false;
  if (USER_BAN_GUARD_RE.test(value) || HISTORY_GUARD_RE.test(value) || SETTING_TOGGLE_GUARD_RE.test(value)) {
    return false;
  }
  return DIRECTIVE_PATTERNS.some((re) => re.test(value));
}

function stripPolitePrefix(text = '') {
  return String(text ?? '')
    .trim()
    .replace(/^(?:(?:can|could|would|will)\s+you\s+(?:please\s+)?|please\s+)/i, '')
    .trim();
}

/** Deterministically parse natural-language ban-on-sight directives when unambiguous. */
export function parseDeterministicBannedWordAction(text = '') {
  const empty = { matched: false, operation: null, phrases: [], scope: 'chat', ambiguous: false, clarificationQuestion: null };
  const raw = String(text ?? '').trim();
  if (!raw || SECRET_EXFIL_RE.test(raw)) return empty;
  if (USER_BAN_GUARD_RE.test(raw) || HISTORY_GUARD_RE.test(raw) || SETTING_TOGGLE_GUARD_RE.test(raw)) return empty;

  const cleaned = stripPolitePrefix(raw);
  const scope = detectScope(cleaned);

  if (LIST_DIRECTIVE_RE.test(cleaned)) {
    return { matched: true, operation: 'list', phrases: [], scope, ambiguous: false, clarificationQuestion: null };
  }

  if (/\b(?:clear|wipe|reset|empty|remove\s+all|delete\s+all)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:banned\s+(?:words?|phrases?|keywords?|terms?)|word\s+ban\s*list|ban[- ]?on[- ]?sight\s+(?:words?|phrases?|list|rules?)|block\s*list|black\s*list)\b/i.test(cleaned)) {
    return { matched: true, operation: 'clear', phrases: [], scope, ambiguous: false, clarificationQuestion: null };
  }

  const removeMatch = cleaned.match(/^(?:remove|delete|drop|take)\s+(.+?)\s+(?:from|off)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:word\s+|phrase\s+)?(?:ban[- ]?on[- ]?sight(?:\s+list)?|ban\s*list|banned\s+(?:words?|phrases?|keywords?|terms?|list)|block\s*list|black\s*list)\b/i)
    || cleaned.match(/^(?:unban|stop\s+(?:auto[- ]?)?banning)\s+(?:(?:the\s+)?(?:words?|phrases?|keywords?|terms?)\s*[:\-–—]?\s*|(?:anyone|users?|members?|people|messages?)\s+(?:saying|posting|sending|using|with|containing)\s*[:\-–—]?\s*)(.+)$/i)
    || cleaned.match(/^remove\s+(?:from|off)\s+(?:the\s+)?(?:banned\s+(?:words?|phrases?|keywords?)|ban\s*list|block\s*list)\s*[:\-–—]\s*(.+)$/i);
  if (removeMatch) {
    const rawFragment = stripScopeModifiers(removeMatch[1]);
    if (!rawFragment || PLACEHOLDER_PHRASE_RE.test(stripOuterQuotes(rawFragment))) {
      return {
        matched: true,
        operation: 'remove',
        phrases: [],
        scope,
        ambiguous: true,
        clarificationQuestion: 'Which word or phrase should I remove from the ban-on-sight list?',
      };
    }
    const phrases = splitPhraseList(rawFragment);
    if (!phrases.length) {
      return {
        matched: true,
        operation: 'remove',
        phrases: [],
        scope,
        ambiguous: true,
        clarificationQuestion: 'Which word or phrase should I remove from the ban-on-sight list?',
      };
    }
    return { matched: true, operation: 'remove', phrases, scope, ambiguous: false, clarificationQuestion: null };
  }

  const addMatch = cleaned.match(/^ban\s+(?:this|these|the|that|those)?\s*(?:words?|phrases?|keywords?|terms?|text)\s*(?:on\s+sight)?(?:\s+(?:globally|global|in\s+all\s+(?:groups?|chats?|channels?)|across\s+all\s+(?:groups?|chats?|channels?)|in\s+this\s+(?:group|chat)|here))?\s*[:\-–—]\s*(.+)$/i)
    || cleaned.match(/^ban\s+(?:this|these|the|that|those)\s+(?:words?|phrases?|keywords?|terms?|text)\s+(?!on\s+sight\b)(.+?)(?:\s+on\s+sight)?(?:\s+(?:globally|global|in\s+all\s+(?:groups?|chats?|channels?)|across\s+all\s+(?:groups?|chats?|channels?)|in\s+this\s+(?:group|chat)|here))?$/i)
    || cleaned.match(/^ban\s+(.+?)\s+on\s+sight(?:\s+(?:globally|global|in\s+all\s+(?:groups?|chats?|channels?)|across\s+all\s+(?:groups?|chats?|channels?)|in\s+this\s+(?:group|chat)|here))?$/i)
    || cleaned.match(/^(?:auto[- ]?ban|ban)\s+(?:anyone|users?|members?|people|messages?)\s+(?:saying|posting|sending|using|with|containing)\s*[:\-–—]?\s*(.+)$/i)
    || cleaned.match(/^(?:add|put)\s+(.+?)\s+(?:to|on|into)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:word\s+|phrase\s+)?(?:ban[- ]?on[- ]?sight(?:\s+list)?|ban\s*list|banned\s+(?:words?|phrases?|keywords?|terms?|list)|block\s*list|black\s*list)\b/i)
    || cleaned.match(/^(?:add|put)\s+(?:to|on|into)\s+(?:the\s+)?(?:global\s+|chat\s+|group\s+)?(?:word\s+|phrase\s+)?(?:ban[- ]?on[- ]?sight(?:\s+list)?|ban\s*list|banned\s+(?:words?|phrases?|keywords?|terms?|list)|block\s*list|black\s*list)\s*[:\-–—]\s*(.+)$/i)
    || cleaned.match(/^(?:blocklist|blacklist)\s+(?:(?:the\s+)?(?:words?|phrases?|keywords?|terms?)\s*)?[:\-–—]?\s*(.+)$/i);
  if (addMatch) {
    const candidate = String(addMatch[1] || '').trim();
    if (/^@\w+|^\d{5,}$/.test(candidate)) return empty;
    const rawFragment = stripScopeModifiers(candidate);
    if (!rawFragment || PLACEHOLDER_PHRASE_RE.test(stripOuterQuotes(rawFragment))) {
      return {
        matched: true,
        operation: 'add',
        phrases: [],
        scope,
        ambiguous: true,
        clarificationQuestion: 'Which word or phrase should I add to the ban-on-sight list?',
      };
    }
    const phrases = splitPhraseList(rawFragment);
    if (!phrases.length) {
      return {
        matched: true,
        operation: 'add',
        phrases: [],
        scope,
        ambiguous: true,
        clarificationQuestion: 'Which word or phrase should I add to the ban-on-sight list?',
      };
    }
    return { matched: true, operation: 'add', phrases, scope, ambiguous: false, clarificationQuestion: null };
  }

  if (isBannedWordDirectiveText(cleaned)) {
    const isRemove = /\b(?:remove|delete|drop|take|unban|stop)\b/i.test(cleaned);
    return {
      matched: true,
      operation: isRemove ? 'remove' : 'add',
      phrases: [],
      scope,
      ambiguous: true,
      clarificationQuestion: isRemove
        ? 'Which word or phrase should I remove from the ban-on-sight list?'
        : 'Which word or phrase should I add to the ban-on-sight list?',
    };
  }

  return empty;
}

/** Format active chat + global ban-on-sight phrases into a concise admin reply. */
export function formatBannedWordsList(rules = {}) {
  const chatRules = Array.isArray(rules?.chat) ? rules.chat : [];
  const globalRules = Array.isArray(rules?.global) ? rules.global : [];
  if (!chatRules.length && !globalRules.length) {
    return 'No ban-on-sight words or phrases are active for this chat.';
  }
  const lines = ['🚫 Active ban-on-sight phrases:'];
  if (chatRules.length) {
    lines.push(`• This chat (${chatRules.length}): ${chatRules.map((r) => `"${r.phrase}"`).join(', ')}`);
  } else {
    lines.push('• This chat (0): none');
  }
  if (globalRules.length) {
    lines.push(`• Global (${globalRules.length}): ${globalRules.map((r) => `"${r.phrase}"`).join(', ')}`);
  }
  return lines.join('\n');
}

/** Authorize, validate, and apply an admin ban-on-sight list action. */
export async function validateAndApplyBannedWordAction({
  operation = 'list',
  phrases = [],
  scope = 'chat',
  currentRules = { chat: [], global: [], all: [] },
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  isGlobalAdmin = false,
  applyEvent = null,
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
      summaryText: 'Only verified chat admins can view or manage the ban-on-sight word list.',
    };
  }

  if (operation === 'list') {
    return {
      ok: true,
      operation: 'list',
      rules: currentRules,
      summaryText: formatBannedWordsList(currentRules),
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
      summaryText: 'Global ban-on-sight rules can only be changed by configured bot owners/global admins. Ask me to update this chat only instead.',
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
      summaryText: 'Only current Telegram administrators of this group can modify its ban-on-sight word list.',
    };
  }

  const targetChatId = effectiveScope === 'chat' ? String(chat?.id || '') : '';
  const chatRules = Array.isArray(currentRules?.chat) ? currentRules.chat : [];
  const globalRules = Array.isArray(currentRules?.global) ? currentRules.global : [];
  const scopeLabel = effectiveScope === 'global' ? 'the global ban-on-sight list' : "this chat's ban-on-sight list";

  if (operation === 'clear') {
    const count = effectiveScope === 'global' ? globalRules.length : chatRules.length;
    if (count === 0) {
      return {
        ok: true,
        operation: 'clear',
        scope: effectiveScope,
        cleared: 0,
        summaryText: effectiveScope === 'chat' && globalRules.length
          ? `This chat has no chat-specific ban-on-sight phrases to clear (${globalRules.length} global phrase(s) still apply).`
          : `${effectiveScope === 'global' ? 'The global' : "This chat's"} ban-on-sight list is already empty.`,
      };
    }
    if (typeof applyEvent === 'function') {
      await applyEvent({
        eventType: 'banned_word_cleared',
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
      ? ` (${globalRules.length} global phrase(s) remain active unless suppressed or removed globally.)`
      : '';
    return {
      ok: true,
      operation: 'clear',
      scope: effectiveScope,
      cleared: count,
      summaryText: `Cleared ${count} phrase(s) from ${scopeLabel}.${suffix}`,
    };
  }

  const normalizedInputs = Array.isArray(phrases) ? phrases : splitPhraseList(String(phrases || ''));

  if (operation === 'add') {
    const activeSet = new Set((effectiveScope === 'global' ? globalRules : chatRules).map((r) => r.normalized));
    let activeCount = activeSet.size;
    const added = [];
    const alreadyPresent = [];
    const rejected = [];

    for (const rawPhrase of normalizedInputs) {
      const checked = validateBannedPhrase(rawPhrase);
      if (!checked.ok) {
        rejected.push({ phrase: rawPhrase, error: checked.error });
        continue;
      }
      if (activeSet.has(checked.normalized)) {
        alreadyPresent.push(checked.phrase);
        continue;
      }
      if (activeCount >= BANNED_WORDS_LIMITS.maxRulesPerScope) {
        rejected.push({ phrase: checked.phrase, error: `Maximum of ${BANNED_WORDS_LIMITS.maxRulesPerScope} phrases per scope reached.` });
        continue;
      }
      if (typeof applyEvent === 'function') {
        await applyEvent({
          eventType: 'banned_word_added',
          payload: {
            phrase: checked.phrase,
            normalized: checked.normalized,
            scope: effectiveScope,
            target_chat_id: targetChatId,
            moderator: actor,
            source: 'ai_admin_agent',
            local_only: true,
          },
        });
      }
      activeSet.add(checked.normalized);
      activeCount += 1;
      added.push(checked.phrase);
    }

    const parts = [];
    if (added.length) parts.push(`Added to ${scopeLabel}: ${added.map((p) => `"${p}"`).join(', ')}. Matching messages from non-admins will now trigger an immediate ban and cleanup.`);
    if (alreadyPresent.length) parts.push(`Already on ${scopeLabel}: ${alreadyPresent.map((p) => `"${p}"`).join(', ')}.`);
    if (rejected.length) parts.push(`Skipped invalid phrase(s): ${rejected.map((r) => `"${r.phrase}" (${r.error})`).join('; ')}.`);
    return {
      ok: rejected.length === 0 || added.length > 0 || alreadyPresent.length > 0,
      operation: 'add',
      scope: effectiveScope,
      added,
      alreadyPresent,
      rejected,
      summaryText: parts.join(' ') || 'No valid phrases were provided to add.',
    };
  }

  if (operation === 'remove') {
    const chatMap = new Map(chatRules.map((r) => [r.normalized, r]));
    const globalMap = new Map(globalRules.map((r) => [r.normalized, r]));
    const removed = [];
    const suppressedGlobal = [];
    const notFound = [];

    for (const rawPhrase of normalizedInputs) {
      const candidate = stripOuterQuotes(rawPhrase);
      const norm = normalizeBannedPhrase(candidate);
      if (!norm) continue;
      if (effectiveScope === 'global') {
        const match = globalMap.get(norm);
        if (!match) {
          notFound.push(candidate);
          continue;
        }
        if (typeof applyEvent === 'function') {
          await applyEvent({
            eventType: 'banned_word_removed',
            payload: {
              phrase: match.phrase,
              normalized: norm,
              scope: 'global',
              target_chat_id: '',
              moderator: actor,
              source: 'ai_admin_agent',
              local_only: true,
            },
          });
        }
        globalMap.delete(norm);
        removed.push(match.phrase);
        continue;
      }

      const chatMatch = chatMap.get(norm);
      const globalMatch = globalMap.get(norm);
      if (!chatMatch && !globalMatch) {
        notFound.push(candidate);
        continue;
      }
      if (typeof applyEvent === 'function') {
        await applyEvent({
          eventType: 'banned_word_removed',
          payload: {
            phrase: chatMatch?.phrase || globalMatch?.phrase || candidate,
            normalized: norm,
            scope: 'chat',
            target_chat_id: targetChatId,
            moderator: actor,
            source: 'ai_admin_agent',
            local_only: true,
          },
        });
      }
      if (chatMatch) {
        chatMap.delete(norm);
        removed.push(chatMatch.phrase);
      } else if (globalMatch) {
        globalMap.delete(norm);
        suppressedGlobal.push(globalMatch.phrase);
      }
    }

    const parts = [];
    if (removed.length) parts.push(`Removed from ${scopeLabel}: ${removed.map((p) => `"${p}"`).join(', ')}.`);
    if (suppressedGlobal.length) parts.push(`Suppressed global rule(s) for this chat: ${suppressedGlobal.map((p) => `"${p}"`).join(', ')}.`);
    if (notFound.length) parts.push(`Not found on ${scopeLabel}: ${notFound.map((p) => `"${p}"`).join(', ')}.`);
    return {
      ok: removed.length > 0 || suppressedGlobal.length > 0,
      operation: 'remove',
      scope: effectiveScope,
      removed: [...removed, ...suppressedGlobal],
      notFound,
      summaryText: parts.join(' ') || 'No matching banned phrases were found to remove.',
    };
  }

  return {
    ok: false,
    operation,
    summaryText: 'Unsupported banned-word operation. Use add, remove, list, or clear.',
  };
}
