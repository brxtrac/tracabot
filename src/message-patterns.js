import { createHash } from 'node:crypto';

const KEYCAP_MARKS = /[\uFE0F\u20E3]/g;
const ZERO_WIDTH_MARKS = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0E\uFEFF]/g;
const CONFUSABLE_CHAR_MAP = Object.freeze({
  а: 'a', А: 'A', е: 'e', Е: 'E', о: 'o', О: 'O', р: 'p', Р: 'P',
  с: 'c', С: 'C', х: 'x', Х: 'X', у: 'y', У: 'Y', і: 'i', І: 'I',
  к: 'k', К: 'K', м: 'm', М: 'M', н: 'h', Н: 'H', т: 't', Т: 'T',
  α: 'a', Α: 'A', ε: 'e', Ε: 'E', ο: 'o', Ο: 'O', ρ: 'p', Ρ: 'P',
  τ: 't', Τ: 'T', χ: 'x', Χ: 'X'
});
const GAMBLING_CONTEXT = /\b(?:casino|gambl(?:e|ing)|sportsbooks?|bet(?:s|ting)?|wager(?:s|ing)?|slots?|jackpots?|roulette|poker)\b/i;
const PROMOTIONAL_OFFER = /\b(?:bonus(?:es)?|free\s+(?:money|cash|credit)|giveaways?|new\s+(?:players?|users?|customers?)|sign[ -]?up|welcome\s+(?:offers?|bonus(?:es)?)|dropping\s+\$?\s*\d|claim\s+\$?\s*\d)\b/i;
const PRESSURE_OR_PAYMENT = /\b(?:urgent|hurry|last chance|limited|now|expires?|instant(?:ly)?|get in|hit(?:s)?\s+(?:your\s+)?wallet|funds?\s+(?:hit|arrive|credit))\b/i;
const PROMOTIONAL_ACTION = /\b(?:claim\s+(?:the\s+)?bonus|claim\s+\$?\s*\d|sign[ -]?up\s+now|join\s+now|get\s+in\s+now|funds?\s+(?:hit|arrive|credit)(?:s)?\s+(?:your\s+)?wallet|wallet\s+instant(?:ly)?)\b/i;
const WARNING_CONTEXT = /\b(?:do not|don't|never)\s+(?:click|trust|send|share|pay|invest|connect|approve|claim|join|sign|visit|open|follow|use|enter|scan)\b|\b(?:admins?|mods?|moderators?|please|we)\s+warn\b|\b(?:scam alert|scammers?\s+(?:are|is|will|may|have|say)|report(?:ed|ing)?\s+(?:this|these)|example of)\b|\b(?:warning|warned|beware|heads?\s*up)\b(?=.{0,80}\b(?:scam(?:mer)?s?|phish(?:ing)?|fraud|fake|impersonat|drainer|malicious|suspicious|do not|don't|never|avoid|watch out|not real|be careful)\b)|\b(?:scam(?:mer)?s?|phish(?:ing)?|fraud|fake|impersonat|drainer|malicious|suspicious|do not|don't|never|avoid|watch out|not real|be careful)\b.{0,80}\b(?:warning|warned|beware|heads?\s*up)\b/i;
const QUOTED_CONTEXT = /(^|\n)\s*>|```|\b(?:they|scammers?)\s+(?:said|wrote|sent|asked)\b/i;
const MULTILINGUAL_WARNING_CONTEXT = /мошенник|осторожно|не переходите|не отправляйте|не доверяйте|cuidado.{0,20}estafa|no conf[ií]en|no env[ií]en|attention.{0,20}arnaque|ne cliquez|ne partagez|诈骗|骗局|不要点击|不要相信|不要转账|تحذير|احتيال|لا تضغط|لا ترسل|dolandırıcı|dikkat.{0,20}tıklamayın/i;
const NON_LATIN_SCRIPT = /[\u0400-\u04FF\u0600-\u06FF\u0900-\u097F\u0E00-\u0E7F\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF\u0370-\u03FF]/;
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
const UNICODE_TOKEN_RE = /\[(?:url|tglink|wallet|mention|num)\]|[\p{L}\p{N}]{2,}/gu;
const SHINGLE_SCRIPT_RE = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}]/u;
const ML_ACTION_VERB = /enviar|env[ií]a(?:r|te|ron)?|compart(?:e|ir|a|an|ilhe)|manda(?:r|ndo)?|confirma(?:r|ndo)?|verifica(?:r|ndo)?|valida(?:r|ndo)?|introduce|escrib(?:e|a|ir)|pasa(?:r)?|envie|compartilhe|confirme|verifique|valide|digite|informe|envoyez|envoyer|partagez|partager|confirmez|confirmer|v[eé]rifiez|v[eé]rifier|validez|saisissez|entrez|отправьте|отправить|пришлите|пришли|поделитесь|поделиться|сообщите|введите|введи|подтвердите|подтвердить|проверьте|скиньте|发送|发|提供|输入|填写|提交|分享|告诉|验证|确认|点击|领取|转账|打款|أرسل|ارسل|شارك|أكد|ادخل|أدخل|اكتب|تحقق|وفر|g[oö]nder(?:in)?|payla[sş](?:in)?|onayla(?:y[ıi]n)?|girin|yaz[ıi]n|iletin|do[gğ]rula(?:y[ıi]n)?|senden|sendet|schicken|schicke|teilen|teile|best[aä]tigen|best[aä]tige|eingeben|verifizieren/i;
const ML_SEED_PHRASE = /frase\s+semilla|frase\s+de\s+recuperaci[oó]n|clave\s+privada|chave\s+privada|phrase\s+secr[eè]te|phrase\s+de\s+r[eé]cup[eé]ration|cl[eé]\s+priv[eé]e|сид[- ]?фраз|приватн(?:ый|ого)\s+ключ|фраз[ауы]\s+восстановлен|助记词|私钥|恢复短语|عبارة\s+الاسترداد|المفتاح\s+الخاص|kurtarma\s+ifadesi|[öo]zel\s+anahtar/i;
const ML_CASINO_TERM = /bono\s+de\s+casino|b[oô]nus\s+de\s+cassino|bonus\s+casino|казино|слот|бонус.*ставк|赌场|娱乐城|彩金|كازينو|مكافأة|casino\s+bonusu|deneme\s+bonusu/i;
const ML_BONUS_TERM = /bono|b[oô]nus|regalo|бонус|промокод|акци|фриспин|奖金|彩金|首存|领取|بونص|مكافأة|bonus|çevrim/i;
const ML_GIVEAWAY_TERM = /airdrop|regalo|sorteo|recompensa|concours|аирдроп|раздач|розыгрыш|空投|福利|免费领取|توزيع\s+مجاني|إيردروب|çekiliş|ücretsiz/i;
const ML_CLAIM_TERM = /reclamar|reclama|billetera|conectar|r[eé]clamer|portefeuille|забрать|получить|кошелек|привя|领取|钱包|连接|طالب|محفظة|cüzdan|katıl/i;
const ML_TRADING_TERM = /ganancias?\s+garantizadas?|rentabilidad\s+diaria|se[nñ]ales\s+vip|bot\s+de\s+trading|lucro\s+garantido|signaux\s+vip|rendement\s+garanti|гарантированн(?:ая|ой)\s+прибыл|доход.{0,20}(?:день|недел)|вип\s+сигнал|торгов(?:ый|ого)\s+бот|稳赚|保本|每日收益|带单|量化机器人|ربح\s+مضمون|توصيات\s+vip|garantili\s+kazan[cç]|vip\s+sinyal/i;
const ML_RECOVERY_TERM = /recuperar?\s+(?:cripto|fondos|usdt|cartera)|recuperaci[oó]n\s+de\s+cripto|r[eé]cup[eé]rer\s+(?:vos\s+)?(?:fonds|crypto)|вернуть\s+(?:крипт|средств|деньг|usdt)|возврат\s+крипт|追回.{0,12}(?:资金|usdt|币)|استرداد\s+(?:الأموال|العملات)|kripto\s+kurtarma/i;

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

export function hasNonLatinScript(value = '') {
  return NON_LATIN_SCRIPT.test(String(value ?? ''));
}

export function isWarningOrQuotedContext(value = '') {
  const raw = String(value ?? '');
  const text = deobfuscateMixedScript(canonicalizeMessageText(raw));
  return WARNING_CONTEXT.test(text)
    || MULTILINGUAL_WARNING_CONTEXT.test(text)
    || QUOTED_CONTEXT.test(raw)
    || QUOTED_CONTEXT.test(text);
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
  const asciiTokens = (templated.match(/\[(?:url|tglink|wallet|mention|num)\]|[a-z0-9]{3,}/g) || [])
    .filter((token) => token.startsWith('[') || !STOP_WORDS.has(token));
  if (asciiTokens.length >= 5 && asciiTokens.join(' ').length >= 28) {
    return `tpl_sha256:${createHash('sha256').update(asciiTokens.join(' ')).digest('hex').slice(0, 24)}`;
  }

  // Preserve pure-ASCII English behavior exactly: such text without enough
  // ASCII tokens historically produced no fingerprint.
  const hasNonAsciiWordChar = Array.from(templated).some(
    (ch) => ch.charCodeAt(0) > 0x7F && /[\p{L}\p{N}]/u.test(ch)
  );
  if (!hasNonAsciiWordChar) return '';

  const unicodeTokens = [];
  for (const token of templated.match(UNICODE_TOKEN_RE) || []) {
    if (token.startsWith('[')) {
      unicodeTokens.push(token);
      continue;
    }
    if (STOP_WORDS.has(token)) continue;
    if (SHINGLE_SCRIPT_RE.test(token)) {
      const chars = Array.from(token);
      if (chars.length >= 4) {
        for (let index = 0; index + 1 < chars.length; index += 1) {
          unicodeTokens.push(`${chars[index]}${chars[index + 1]}`);
        }
        continue;
      }
    }
    unicodeTokens.push(token);
  }
  if (unicodeTokens.length < 5) return '';
  const unicodeJoined = unicodeTokens.join(' ');
  if (unicodeJoined.length < 20) return '';
  return `tpl_sha256:${createHash('sha256').update(unicodeJoined).digest('hex').slice(0, 24)}`;
}

export function detectMultilingualScamOffer(value = '') {
  const text = deobfuscateMixedScript(canonicalizeMessageText(value));
  if (isWarningOrQuotedContext(value)) {
    return { matched: false, kind: '', patterns: [], warning: true };
  }
  const hasLinkOrTg = /https?:\/\/\S+|\bt\.me\/\S+|\btelegram\.me\/\S+/i.test(text);
  const hasWallet = /\b(?:0x[a-fA-F0-9]{40}|(?:bc1|[13])[a-zA-HJ-NP-Za-km-z]{25,62}|T[1-9A-HJ-NP-Za-km-z]{33})\b/.test(text);
  const hasMention = /@[A-Za-z0-9_]{3,32}\b/.test(text);
  const hasDelivery = hasLinkOrTg || hasWallet || hasMention;

  if (ML_SEED_PHRASE.test(text) && (ML_ACTION_VERB.test(text) || hasDelivery)) {
    return { matched: true, kind: 'phishing', patterns: ['seed-phrase-theft', 'wallet-drain'], warning: false };
  }
  if (hasDelivery && ML_CASINO_TERM.test(text) && ML_BONUS_TERM.test(text)) {
    return { matched: true, kind: 'gambling_promotion', patterns: ['gambling-promotion'], warning: false };
  }
  if (hasDelivery && ML_GIVEAWAY_TERM.test(text) && ML_CLAIM_TERM.test(text)) {
    return { matched: true, kind: 'giveaway', patterns: ['fake-airdrop'], warning: false };
  }
  if (hasDelivery && ML_TRADING_TERM.test(text)) {
    return { matched: true, kind: 'trading_solicitation', patterns: ['trading-bot-solicitation'], warning: false };
  }
  if (hasDelivery && ML_RECOVERY_TERM.test(text)) {
    return { matched: true, kind: 'crypto_recovery', patterns: ['crypto-recovery-scam'], warning: false };
  }
  return { matched: false, kind: '', patterns: [], warning: false };
}

export function extractScamPatterns(value = '') {
  const normalized = deobfuscateMixedScript(canonicalizeMessageText(value));
  const lower = normalized.toLowerCase();
  const patterns = [];
  if (/\b(?:airdrops?|free\s+(?:usdt|eth|btc)|giveaways?)\b/.test(lower)) patterns.push('fake-airdrop');
  if (/\b(?:seed phrase|private key|verify\s+(?:your\s+)?wallet|connect\s+(?:your\s+)?wallet)\b/.test(lower)) patterns.push('wallet-drain');
  if (/\b(?:seed phrase|recovery phrase|private key)\b/.test(lower)) patterns.push('seed-phrase-theft');
  if (/\b(?:admins?|support|moderators?|official)\b/.test(lower)) patterns.push('impersonation');
  if (/\b(?:institutional investment|investment partnership|vc|venture capital|serious investors?|serious partners?|collab(?:oration)?|partnership proposal)\b/.test(lower)) {
    patterns.push('investment-partnership-lure');
  }
  if (/\b(?:urgent|urgently|hurry|claim now|limited)\b/.test(lower)) patterns.push('urgency-pressure');
  if (detectGamblingPromotion(normalized).matched) patterns.push('gambling-promotion');
  const tradingOrRecovery = detectTradingOrRecoveryScam(normalized);
  if (tradingOrRecovery.kind === 'crypto_recovery') patterns.push('crypto-recovery-scam');
  if (tradingOrRecovery.kind === 'trading_solicitation') patterns.push('trading-bot-solicitation');
  const multilingual = detectMultilingualScamOffer(normalized);
  if (multilingual.matched) patterns.push(...multilingual.patterns);
  return [...new Set(patterns)];
}
