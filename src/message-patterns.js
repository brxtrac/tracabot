import { createHash } from 'node:crypto';

const KEYCAP_MARKS = /[\uFE0F\u20E3]/g;
const ZERO_WIDTH_MARKS = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;
const CONFUSABLE_CHAR_MAP = Object.freeze({
  а: 'a', А: 'A', е: 'e', Е: 'E', о: 'o', О: 'O', р: 'p', Р: 'P',
  с: 'c', С: 'C', х: 'x', Х: 'X', у: 'y', У: 'Y', і: 'i', І: 'I',
  к: 'k', К: 'K', м: 'm', М: 'M', н: 'h', Н: 'H', т: 't', Т: 'T',
  α: 'a', Α: 'A', ε: 'e', Ε: 'E', ο: 'o', Ο: 'O', ρ: 'p', Ρ: 'P',
  τ: 't', Τ: 'T', χ: 'x', Χ: 'X'
});
const GAMBLING_CONTEXT = /\b(?:casino|gambl(?:e|ing)|sportsbooks?|bet(?:s|ting)?|wager(?:s|ing)?|slots?|jackpots?|roulette|poker)\b/i;
const PROMOTIONAL_OFFER = /\b(?:bonuses?|free\s+(?:money|cash|credit)|giveaways?|new\s+(?:players?|users?|customers?)|sign[ -]?up|welcome\s+(?:offers?|bonuses?)|dropping\s+\$?\s*\d|claim\s+\$?\s*\d)\b/i;
const PRESSURE_OR_PAYMENT = /\b(?:urgent|hurry|last chance|limited|now|expires?|instant(?:ly)?|get in|hit(?:s)?\s+(?:your\s+)?wallet|funds?\s+(?:hit|arrive|credit))\b/i;
const PROMOTIONAL_ACTION = /\b(?:claim\s+(?:the\s+)?bonus|claim\s+\$?\s*\d|sign[ -]?up\s+now|join\s+now|get\s+in\s+now|funds?\s+(?:hit|arrive|credit)(?:s)?\s+(?:your\s+)?wallet|wallet\s+instant(?:ly)?)\b/i;
const WARNING_CONTEXT = /\b(?:do not|don't|never)\s+(?:click|trust|send|share|pay|invest|connect|approve|claim|join|sign|visit|open|follow|use|enter|scan)\b|\b(?:admins?|mods?|moderators?|please|we)\s+warn\b|\b(?:warning|warned|beware|heads?\s*up|scam alert|scammers?\s+(?:are|is|will|may|have|say)|report(?:ed|ing)?\s+(?:this|these)|example of)\b/i;
const QUOTED_CONTEXT = /(^|\n)\s*>|```|\b(?:they|scammers?)\s+(?:said|wrote|sent|asked)\b/i;
const TRADING_CONTEXT_RE = /\b(?:forex|fx|expert advisor|automated trading|trading bot|trade copier|trading signals?)\b|\bEA\b(?=[^.!?\n]{0,48}\b(?:trad(?:e|ing|er)|forex|account|broker|investor|robot|expert|seller)\b)/i;
const TRADING_PROFIT_RE = /\b(?:guaranteed|daily|weekly|monthly)\s+(?:profit|returns?|roi|income)\b/i;
const TRADING_PROMO_LINK_RE = /\b(?:dm|pm|message|inbox|join|click)\b/i;
const RECOVERY_ACTION_RE = /\b(?:recover(?:y|ed)?|retrieve|reclaim)\s+(?:your\s+)?(?:stolen|lost|hacked|scammed)?\s*(?:crypto|funds|usdt|btc|eth|wallet|assets?)\b|\b(?:crypto|funds|usdt|btc|eth|wallet|assets?)\s+(?:recovery|reclaim|retrieval)\b/i;
const RECOVERY_LURE_RE = /\b(?:dm|pm|message|inbox|contact|reach out|expert|specialist|hacker|cyber\s*security|agent|support|telegram)\b|@[a-z0-9_]{3,32}|\bt\.me\/|https?:\/\//i;
const STOP_WORDS = new Set([
  'the', 'and', 'for', 'are', 'with', 'this', 'that', 'from', 'your', 'you',
  'our', 'have', 'has', 'was', 'were', 'will', 'can', 'all', 'new', 'get',
  'out', 'not', 'but', 'use', 'any', 'how', 'who', 'why', 'now'
]);

export function canonicalizeMessageText(value = '') {
  return String(value)
    .normalize('NFKC')
    .replace(KEYCAP_MARKS, '')
    .replace(ZERO_WIDTH_MARKS, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Fold Cyrillic and Greek confusable lookalikes only inside tokens that mix
 * Latin letters with Cyrillic/Greek scripts so pure non-Latin text stays intact.
 */
export function deobfuscateMixedScript(value = '') {
  return String(value ?? '').replace(/[\p{L}\p{N}]+/gu, (token) => {
    if (!/[A-Za-z]/.test(token) || !/[\u0400-\u04FF\u0370-\u03FF]/.test(token)) return token;
    return token.replace(/./gu, (ch) => CONFUSABLE_CHAR_MAP[ch] ?? ch);
  });
}

export function isWarningOrQuotedContext(value = '') {
  const raw = String(value ?? '');
  const text = deobfuscateMixedScript(canonicalizeMessageText(raw));
  return WARNING_CONTEXT.test(text) || QUOTED_CONTEXT.test(raw) || QUOTED_CONTEXT.test(text);
}

export function detectGamblingPromotion(value = '') {
  const text = deobfuscateMixedScript(canonicalizeMessageText(value));
  const gambling = GAMBLING_CONTEXT.test(text);
  const offer = PROMOTIONAL_OFFER.test(text);
  const pressureOrPayment = PRESSURE_OR_PAYMENT.test(text);
  const promotionalAction = PROMOTIONAL_ACTION.test(text);
  const warning = isWarningOrQuotedContext(value);
  return {
    matched: gambling && offer && pressureOrPayment && promotionalAction && !warning,
    gambling,
    offer,
    pressureOrPayment,
    promotionalAction,
    warning
  };
}

export function detectTradingOrRecoveryScam(value = '') {
  const text = deobfuscateMixedScript(canonicalizeMessageText(value));
  const warning = isWarningOrQuotedContext(value);
  if (warning) return { matched: false, kind: '', warning: true };
  const recoveryMatched = RECOVERY_ACTION_RE.test(text) && RECOVERY_LURE_RE.test(text);
  const tradingContext = TRADING_CONTEXT_RE.test(text);
  const tradingMatched = tradingContext && (
    TRADING_PROFIT_RE.test(text)
    || (TRADING_PROMO_LINK_RE.test(text) && /(?:https?:\/\/|\bt\.me\/)/i.test(text) && /\b(?:profit|returns?|earn|roi|income)\b/i.test(text))
  );
  if (!recoveryMatched && !tradingMatched) return { matched: false, kind: '', warning: false };
  return {
    matched: true,
    kind: recoveryMatched ? 'crypto_recovery' : 'trading_solicitation',
    warning: false
  };
}

export function scamTemplateFingerprint(value = '') {
  const normalized = deobfuscateMixedScript(canonicalizeMessageText(value));
  if (!normalized) return '';
  const templated = normalized
    .replace(/https?:\/\/\S+/gi, ' [url] ')
    .replace(/\b(?:t\.me|telegram\.me)\/\S+/gi, ' [tglink] ')
    .replace(/\b(?:0x[a-fA-F0-9]{40}|(?:bc1|[13])[a-zA-HJ-NP-Za-km-z]{25,62}|T[1-9A-HJ-NP-Za-km-z]{33})\b/g, ' [wallet] ')
    .replace(/@[A-Za-z0-9_]{3,32}\b/g, ' [mention] ')
    .replace(/[$€£]?\s*\d[\d,.]*\s*[kKmM]?/g, ' [num] ')
    .toLowerCase();
  const tokens = (templated.match(/\[(?:url|tglink|wallet|mention|num)\]|[a-z0-9]{3,}/g) || [])
    .filter((token) => token.startsWith('[') || !STOP_WORDS.has(token));
  if (tokens.length < 5) return '';
  const joined = tokens.join(' ');
  if (joined.length < 28) return '';
  return `tpl_sha256:${createHash('sha256').update(joined).digest('hex').slice(0, 24)}`;
}

export function extractScamPatterns(value = '') {
  const normalized = deobfuscateMixedScript(canonicalizeMessageText(value));
  const lower = normalized.toLowerCase();
  const patterns = [];
  if (/airdrop|free\s+(?:usdt|eth|btc)|giveaway/.test(lower)) patterns.push('fake-airdrop');
  if (/seed phrase|private key|verify wallet|connect wallet/.test(lower)) patterns.push('wallet-drain');
  if (/seed phrase|recovery phrase|private key/.test(lower)) patterns.push('seed-phrase-theft');
  if (/admin|support|moderator|official/.test(lower)) patterns.push('impersonation');
  if (/institutional investment|investment partnership|\bvc\b|venture capital|serious investors?|serious partners?|collab(?:oration)?|partnership proposal/.test(lower)) {
    patterns.push('investment-partnership-lure');
  }
  if (/urgent|hurry|claim now|limited/.test(lower)) patterns.push('urgency-pressure');
  if (detectGamblingPromotion(normalized).matched) patterns.push('gambling-promotion');
  const tradingOrRecovery = detectTradingOrRecoveryScam(normalized);
  if (tradingOrRecovery.kind === 'crypto_recovery') patterns.push('crypto-recovery-scam');
  if (tradingOrRecovery.kind === 'trading_solicitation') patterns.push('trading-bot-solicitation');
  return [...new Set(patterns)];
}
