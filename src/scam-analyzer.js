import {
  canonicalizeMessageText,
  deobfuscateMixedScript,
  detectGamblingPromotion,
  detectMultilingualScamOffer,
  detectTradingOrRecoveryScam,
  isWarningOrQuotedContext,
  scamTemplateFingerprint
} from './message-patterns.js';

const URGENCY = ['urgent', 'urgently', 'hurry', 'fast', 'last chance', 'limited', 'now', 'expires'];
const CRYPTO_LURES = ['airdrop', 'free usdt', 'giveaway', 'double your', 'seed phrase', 'private key'];
const WALLET_LURE_PATTERNS = [
  /\b(?:verify|validate|sync|connect|link|unlock|restore)\s+(?:your\s+)?wallet\b/i,
  /\bwallet\s+(?:verification|validation|sync|connect|drain(?:er)?)\b/i,
  /\b(?:claim|airdrop|giveaway)\b.*\bwallet\b/i,
  /\bwallet\b.*\b(?:claim|airdrop|giveaway)\b/i,
  /\b(?:seed phrase|private key|recovery phrase)\b/i
];
const IMPERSONATION = ['admin', 'support', 'moderator', 'mod', 'official', 'verify me'];
const LINK_PATTERNS = [/https?:\/\/\S+/i, /\bt\.me\/\S+/i, /\bbit\.ly\/\S+/i, /\bclaim\b.*\blink\b/i];
const INVESTMENT_TESTIMONIAL_PATTERNS = [
  /\bfrom\s+(zero|nothing)\s+to\s+[$€£]?\s?\d[\d,.]*\s?[kKmM]?\s+(profit|earned|income|returns?)\b/i,
  /\b(i\s+)?(joined|started with)\b.*\b(trading|signals?|alpha|investment|forex|crypto)\b.*\b(months?|weeks?|days?)\s+ago\b/i,
  /\bwithin\s+(the\s+past\s+)?\d+\s+(months?|weeks?|days?)\b.*\b(earned|made|profit|returns?)\b/i,
  /\b(earned|made|profit|returns?)\b.*[$€£]\s?\d[\d,.]*\s?[kKmM]?\b/i,
  /\b(thanks to|coach(?:ing)?|mentor|education|strategy|community support|signals?)\b.*\b(profit|earned|trading|investment|returns?)\b/i,
  /\bmr\s+[a-z]+\b.*\b(provides|coach(?:ing)?|strategy|signals?)\b/i
];
const PARTNERSHIP_LURE_PATTERNS = [
  /\b(institutional|strategic|vc|venture capital|investment)\s+(investment\s+)?partnership\b/i,
  /\b(who|whom)\s+can\s+i\s+(discuss|speak|talk|connect)\b.*\b(partnership|collab(?:oration)?|investment|vc|venture capital)\b/i,
  /\b(vc|venture capital|institutional|serious)\s+(partners?|investors?|funds?)\b.*\b(interested|exploring|discuss|partner|partnership|project)\b/i,
  /\b(interested|exploring)\b.*\b(investment|partnership|collab(?:oration)?|vc|venture capital)\b.*\b(project|protocol|community)\b/i,
  /\b(partnership|collab(?:oration)?|listing|marketing)\s+(proposal|offer|opportunity)\b/i
];
const DM_HELP_PATTERNS = [
  /\b(?:dm|pm|message|inbox|contact|reach out to)\s+(?:support|admin|moderator|mod)\b/i,
  /\b(?:dm|pm|message|inbox|contact|reach out to)\s+(?:me|us)\b[^.!?\n]{0,60}\b(?:help|support|assist(?:ance)?|wallet|fix|resolve|verify|validate|sync|connect|claim|recover(?:y)?|account|funds|refund|airdrop|bonus|reward|giveaway|signal|profit|invest(?:ment)?|withdraw(?:al)?|deposit|unlock|restore|ticket)\b/i,
  /\b(?:need\s+help|can\s+help|here\s+to\s+help|for\s+help|help\s+with|support|wallet\s+issue|account\s+issue|claim|recover(?:y)?|funds)\b[^.!?\n]{0,60}\b(?:dm|pm|message|inbox|contact|reach out to)\s+(?:me|us|support|admin|moderator|mod)\b/i
];

function matchesAny(text, terms) {
  const lower = text.toLowerCase();
  return terms.filter((term) => lower.includes(term));
}

function matchesWholeTerm(text, terms) {
  const lower = text.toLowerCase();
  return terms.filter((term) => new RegExp(`\\b${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(lower));
}

function normalizeHandle(value = '') {
  return String(value).normalize('NFKC').toLowerCase().replace(/^@/, '').replace(/[^a-z0-9]/g, '');
}

function adminImpersonationMatches(user = {}) {
  const handles = [user.username, user.first_name, [user.first_name, user.last_name].filter(Boolean).join(' ')]
    .map(normalizeHandle)
    .filter((handle) => handle.length >= 4);
  if (!handles.length) return [];
  return (user.adminUsernames || [])
    .map(normalizeHandle)
    .filter((admin) => admin.length >= 4 && handles.some((handle) => handle !== admin && (handle.includes(admin) || admin.includes(handle))));
}

export function analyzeMessage({ text = '', user = {}, globalIntel = null }) {
  const normalizedText = deobfuscateMixedScript(canonicalizeMessageText(text));
  const warningContext = isWarningOrQuotedContext(text);
  const multilingualOffer = warningContext ? { matched: false, kind: '', patterns: [], warning: warningContext } : detectMultilingualScamOffer(normalizedText);
  const evidence = [];
  const urgency = warningContext ? [] : matchesWholeTerm(normalizedText, URGENCY);
  const lures = warningContext ? [] : matchesAny(normalizedText, CRYPTO_LURES);
  const walletLures = warningContext ? [] : WALLET_LURE_PATTERNS.filter((pattern) => pattern.test(normalizedText));
  const userIdentityText = deobfuscateMixedScript(`${user.username || ''} ${user.first_name || ''}`);
  const impersonation = warningContext ? [] : matchesWholeTerm(normalizedText, IMPERSONATION);
  const identityImpersonation = matchesWholeTerm(userIdentityText, IMPERSONATION);
  const links = warningContext ? [] : LINK_PATTERNS.filter((pattern) => pattern.test(normalizedText));
  const investmentTestimonials = warningContext ? [] : INVESTMENT_TESTIMONIAL_PATTERNS.filter((pattern) => pattern.test(normalizedText));
  const partnershipLures = warningContext ? [] : PARTNERSHIP_LURE_PATTERNS.filter((pattern) => pattern.test(normalizedText));
  const dmHelp = warningContext ? [] : DM_HELP_PATTERNS.filter((pattern) => pattern.test(normalizedText));
  const gamblingPromotion = detectGamblingPromotion(normalizedText);
  const tradingOrRecovery = detectTradingOrRecoveryScam(normalizedText);
  const adminCopycats = adminImpersonationMatches(user);
  const adminRenameCopycat = Boolean(user.adminRenameCopycat);
  const explicitSeedTheft = !warningContext && /\b(?:seed phrase|private key|recovery phrase)\b/i.test(normalizedText);

  let score = 0;
  let concreteSignalCount = 0;
  if (urgency.length) {
    score += 20;
    concreteSignalCount += 1;
    evidence.push(`Urgency language: ${urgency.slice(0, 3).join(', ')}`);
  }
  if (lures.length || walletLures.length) {
    score += 30;
    concreteSignalCount += 1;
    evidence.push(`Crypto lure terms: ${[...lures, walletLures.length ? 'wallet verification/claim phrase' : ''].filter(Boolean).slice(0, 3).join(', ')}`);
  }
  if (explicitSeedTheft) {
    score += 35;
    concreteSignalCount += 1;
    evidence.push('Explicit seed-phrase or private-key solicitation');
  }
  if (!warningContext && multilingualOffer.matched) {
    score += multilingualOffer.patterns.includes('seed-phrase-theft') ? 75 : 70;
    concreteSignalCount += 1;
    evidence.push(multilingualOffer.patterns.includes('seed-phrase-theft')
      ? 'Explicit multilingual seed-phrase/private-key solicitation'
      : 'Multilingual scam offer with concrete delivery vector');
  }
  if (impersonation.length) {
    score += 25;
    concreteSignalCount += 1;
    evidence.push(`Impersonation indicators: ${impersonation.slice(0, 3).join(', ')}`);
  }
  if (identityImpersonation.length && (links.length || walletLures.length || lures.length || dmHelp.length)) {
    score += 25;
    concreteSignalCount += 1;
    evidence.push(`Identity impersonation indicators: ${identityImpersonation.slice(0, 3).join(', ')}`);
  }
  if (links.length) {
    score += 15;
    concreteSignalCount += 1;
    evidence.push('Suspicious link or claim-link pattern');
  }
  if (investmentTestimonials.length) {
    score += 75;
    concreteSignalCount += 1;
    evidence.push('Investment-profit testimonial lure');
  }
  if (partnershipLures.length) {
    score += 55;
    concreteSignalCount += 1;
    evidence.push('Investment/partnership outreach lure');
  }
  if (gamblingPromotion.matched) {
    score += 85;
    concreteSignalCount += 1;
    evidence.push('High-confidence gambling bonus promotion');
  }
  if (tradingOrRecovery.matched) {
    score += 70;
    concreteSignalCount += 1;
    evidence.push(tradingOrRecovery.kind === 'crypto_recovery'
      ? 'Crypto funds-recovery scam lure'
      : 'Trading-bot/forex solicitation lure');
  }
  if (dmHelp.length) {
    score += 40;
    concreteSignalCount += 1;
    evidence.push('Suspicious request to move help/support into DMs');
  }
  if (adminCopycats.length) {
    score += 45;
    concreteSignalCount += 1;
    evidence.push(`Username resembles configured admin: ${adminCopycats.slice(0, 2).join(', ')}`);
  }
  if (adminRenameCopycat) {
    score += 50;
    concreteSignalCount += 1;
    evidence.push('User changed identity after joining to resemble a configured admin');
  }
  if (!warningContext && globalIntel?.reportsAcrossCommunities > 0) {
    const boost = Math.min(20, globalIntel.reportsAcrossCommunities * 5);
    score += boost;
    evidence.push(`DKG Shared Memory reports for this actor: ${globalIntel.reportsAcrossCommunities}`);
  }

  const hasHardScamSignal = !warningContext && Boolean(
    lures.length
    || walletLures.length
    || explicitSeedTheft
    || multilingualOffer.matched
    || investmentTestimonials.length
    || gamblingPromotion.matched
    || tradingOrRecovery.matched
    || adminCopycats.length
    || adminRenameCopycat
    || (identityImpersonation.length && (links.length || walletLures.length || lures.length || dmHelp.length))
  );
  const rawConfidence = Math.max(0, Math.min(99, score));
  const hasGlobalIntel = !warningContext && Number(globalIntel?.reportsAcrossCommunities || 0) > 0;
  const confidence = (!hasHardScamSignal && !partnershipLures.length && !hasGlobalIntel && rawConfidence >= 70)
    ? 69
    : rawConfidence;
  const looksLikeTestimonial = /\bfrom\s+(?:zero|nothing)\b|\bwithin\s+(?:the\s+past\s+)?\d+\s+(?:months?|weeks?|days?)\b|\b(?:months?|weeks?|days?)\s+ago\b|\bmr\s+[a-z]+\b/i.test(normalizedText);
  const scamType = (tradingOrRecovery.kind && !partnershipLures.length && !looksLikeTestimonial)
    ? tradingOrRecovery.kind
    : investmentTestimonials.length || partnershipLures.length
      ? 'investment_scam'
      : gamblingPromotion.matched
        ? 'gambling_promotion'
        : tradingOrRecovery.kind
          ? tradingOrRecovery.kind
        : impersonation.length || identityImpersonation.length || adminCopycats.length || adminRenameCopycat || dmHelp.length
          ? 'impersonation'
          : lures.length || walletLures.length
            ? 'giveaway'
            : multilingualOffer.kind
              ? multilingualOffer.kind
              : links.length
                ? 'phishing'
                : 'other';
  const isScam = confidence >= 70;
  const recommendedAction = confidence >= 90 ? 'ban' : confidence >= 70 ? 'warn' : 'ignore';
  const templateFingerprint = !warningContext && ((hasHardScamSignal && confidence >= 60) || multilingualOffer.matched)
    ? scamTemplateFingerprint(normalizedText)
    : '';

  return {
    is_scam: isScam,
    confidence,
    scam_type: scamType,
    evidence,
    recommended_action: recommendedAction,
    warning_context: warningContext,
    concrete_signal_count: concreteSignalCount,
    has_hard_scam_signal: hasHardScamSignal,
    template_fingerprint: templateFingerprint,
    explanation: isScam
      ? `Likely ${scamType} scam based on message content and shared intelligence.`
      : warningContext
        ? 'Warning or quoted scam context detected; not treated as an active scam.'
        : 'No high-confidence scam pattern detected.'
  };
}
