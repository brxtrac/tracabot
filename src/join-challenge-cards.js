// SPDX-License-Identifier: GPL-3.0-or-later
import { createHash, randomInt } from 'node:crypto';

const USE_TEXT = 'warns communities when repeat scam patterns appear across DKG memory';
const MEMORY_QUESTION = 'Which scam tactic is recorded in this live DKG memory card?';
const SPOT_QUESTION = 'Which message matches this live DKG scam pattern?';
const LIVE_ALERT = 'Live DKG memory shows a repeat scam pattern; verify before acting.';
const LIVE_SOURCE = 'dkg-live';
const STATIC_SOURCE = 'static-fallback';
const JOIN_TYPES = new Set(['fraud_campaign', 'review_upheld', 'ban_executed']);

export const SCAM_SCENARIO_CATALOG = {
  impersonation: { label: 'Impersonation', scamSnippet: 'Hi, I am from the official support team. Send your seed phrase here and we will restore your account today.', explanation: 'Impersonators pose as trusted staff to extract secrets or payments.' },
  wallet_drain: { label: 'Wallet drain', scamSnippet: 'Connect your wallet to this airdrop and approve the unlimited spend request to claim your reward.', explanation: 'A malicious approval can let an attacker drain the wallet later.' },
  giveaway: { label: 'Giveaway lure', scamSnippet: 'The first 50 people to send a small verification deposit win double back. Act now before spots run out.', explanation: 'Fake giveaways use urgency and an upfront payment to bait victims.' },
  gambling_promotion: { label: 'Gambling promotion', scamSnippet: 'Our private betting group guarantees daily profit. Deposit now and the host will double your balance.', explanation: 'Guaranteed returns from betting groups are a classic advance-fee lure.' },
  trading_solicitation: { label: 'Trading solicitation', scamSnippet: 'Message me and I will trade your funds for you. Guaranteed 20 percent weekly returns with no risk.', explanation: 'Unlicensed traders promise impossible returns to obtain funds or account access.' },
  crypto_recovery: { label: 'Crypto recovery', scamSnippet: 'We recover lost crypto for a small upfront fee. Share your wallet history and pay to unlock the recovery.', explanation: 'Recovery fraud charges upfront fees and asks for sensitive wallet details.' },
  investment_scam: { label: 'Investment scam', scamSnippet: 'Limited presale allocation for insiders only. Send funds today and receive ten times the tokens at launch.', explanation: 'Fake presales pressure victims to send funds for tokens that never arrive.' },
  phishing: { label: 'Phishing', scamSnippet: 'Your account will be suspended. Verify your login details in the message link we sent to keep access.', explanation: 'Phishing messages imitate trusted services to capture credentials.' },
  coordinated_campaign: { label: 'Coordinated campaign', scamSnippet: 'Several new accounts are posting the same guaranteed offer and praising each other as proof it works.', explanation: 'Coordinated accounts manufacture fake consensus to build false trust.' },
};

export const BENIGN_COMMUNITY_SNIPPETS = [
  'How do I run an OriginTrail node and connect it to the DKG?',
  'What is a UAL and where can I find mine after publishing an asset?',
  'Can someone explain the difference between a knowledge asset and a public campaign?',
  'I am setting up DKG locally. Which ports should stay open for peers?',
];

const TACTIC_KEYS = Object.keys(SCAM_SCENARIO_CATALOG);

function staticCard(id, field, value, signal, alert, question, options, explanation) {
  return { id, field, value, memoryId: `did:dkg:tracabot:${id}`, signal, alert, use: USE_TEXT, question, options: options.slice(), answerIndex: 0, explanation, source: STATIC_SOURCE, cardKind: 'memory-card' };
}

export const STATIC_MEMORY_CARD_CHALLENGES = [
  staticCard('mem-id', 'ID', 'did:dkg:tracabot:mem-id', 'Impersonation', 'Check the DID prefix before trusting a sender.', 'Which risk does a reusable DID help communities spot?', ['Impersonation', 'Wallet drain', 'Giveaway lure'], 'Scam memories bind claims to a DID so reused sender identities are easier to spot.'),
  staticCard('signal', 'Signal', 'Urgency plus payment request', 'Giveaway lure', 'Urgent free-money offers usually hide an upfront payment.', 'Which tactic uses urgency and a small deposit to bait people?', ['Giveaway lure', 'Phishing', 'Investment scam'], 'Fake giveaways create urgency and ask for a fee before any reward.'),
  staticCard('use', 'Use', 'Warns repeat targets', 'Coordinated campaign', 'Clusters of identical posts can signal a coordinated push.', 'Which tactic relies on many accounts repeating the same claim?', ['Coordinated campaign', 'Impersonation', 'Phishing'], 'Coordinated campaigns manufacture consensus across fake accounts.'),
  staticCard('prefix', 'Prefix', 'did:dkg:', 'Phishing', 'Look-alike links are the common phishing tell.', 'Which tactic copies trusted login pages to steal access?', ['Phishing', 'Trading solicitation', 'Gambling promotion'], 'Phishing messages imitate trusted services to capture credentials.'),
  staticCard('scope', 'Scope', 'Community-shared', 'Investment scam', 'Guaranteed returns are a warning sign in any message.', 'Which tactic promises impossible returns to collect funds?', ['Investment scam', 'Crypto recovery', 'Wallet drain'], 'Fake presales and insider allocations pressure victims into sending funds.'),
  staticCard('decision', 'Decision', 'Uphold review', 'Coordinated campaign', 'Review outcomes should cite shared signals, not one report.', 'Which tactic becomes clearer when many reports share one signal?', ['Coordinated campaign', 'Giveaway lure', 'Impersonation'], 'Shared signals help reviewers confirm coordinated abuse.'),
  staticCard('record', 'Record', 'Ban executed', 'Wallet drain', 'Never approve spending requests from unknown contracts.', 'Which tactic abuses token approvals to empty a wallet?', ['Wallet drain', 'Phishing', 'Investment scam'], 'Malicious approvals can let an attacker drain funds later.'),
  staticCard('pattern', 'Pattern', 'Repeat across communities', 'Crypto recovery', 'Recovery offers that ask for upfront fees are high risk.', 'Which tactic charges upfront to recover lost funds?', ['Crypto recovery', 'Coordinated campaign', 'Trading solicitation'], 'Recovery fraud collects fees and sensitive wallet details.'),
  staticCard('purpose', 'Purpose', 'Protect newcomers', 'Trading solicitation', 'Be cautious of anyone offering to trade on your behalf.', 'Which tactic asks victims to hand over funds for managed trades?', ['Trading solicitation', 'Gambling promotion', 'Wallet drain'], 'Unlicensed traders promise impossible returns to obtain funds.'),
  staticCard('evidence', 'Evidence', 'Sanitized indicators only', 'Gambling promotion', 'Guaranteed betting profit is a classic advance-fee lure.', 'Which tactic promises daily betting profit for a deposit?', ['Gambling promotion', 'Investment scam', 'Phishing'], 'Betting groups that guarantee profit are using an advance-fee lure.'),
  staticCard('trait', 'Trait', 'High-pressure tone', 'Impersonation', 'Pressure to act now is a reason to slow down.', 'Which tactic poses as trusted staff to extract secrets?', ['Impersonation', 'Wallet drain', 'Giveaway lure'], 'Impersonators pose as support or staff to extract secrets.'),
  staticCard('shared', 'Shared', 'Cross-community memory', 'Giveaway lure', 'Shared memory helps the same lure get caught faster.', 'Which tactic spreads quickly across communities as a shared lure?', ['Giveaway lure', 'Coordinated campaign', 'Crypto recovery'], 'Giveaway lures are reused widely and get flagged through shared memory.'),
];

function normalizeTactic(value) {
  if (typeof value !== 'string') return '';
  return value.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}

function resolveTactic(record = {}) {
  const candidates = [record.scamType, record.scam_type, Array.isArray(record.patterns) ? record.patterns[0] : null];
  for (const candidate of candidates) {
    const key = normalizeTactic(candidate);
    if (!key) continue;
    if (SCAM_SCENARIO_CATALOG[key]) return key;
    if (key.includes('drain')) return 'wallet_drain';
    if (key.includes('imperson') || key.includes('support')) return 'impersonation';
    if (key.includes('giveaway') || key.includes('airdrop') || key.includes('prize')) return 'giveaway';
    if (key.includes('gambl') || key.includes('bet')) return 'gambling_promotion';
    if (key.includes('trad')) return 'trading_solicitation';
    if (key.includes('recover')) return 'crypto_recovery';
    if (key.includes('invest') || key.includes('presale')) return 'investment_scam';
    if (key.includes('phish') || key.includes('login') || key.includes('verify')) return 'phishing';
    if (key.includes('coord') || key.includes('campaign') || key.includes('repeat')) return 'coordinated_campaign';
  }
  return 'coordinated_campaign';
}

function hashRecord(record = {}, index = 0) {
  const seed = [record.ual, record.publicId, index, record.scamType || record.scam_type || ''].map((value) => String(value ?? '')).join('|');
  return createHash('sha256').update(seed).digest('hex');
}

function sanitizeMemoryId(record = {}, shortHash6) {
  const ual = typeof record.ual === 'string' ? record.ual.trim() : '';
  if (ual.startsWith('did:dkg:')) return ual.split(/[?#]/)[0].slice(0, 60);
  if (typeof record.publicId === 'string' && record.publicId.trim()) return 'did:dkg:tracabot:' + shortHash6;
  return 'did:dkg:tracabot:live';
}

function pickOtherSignals(signal, seedHex) {
  const pool = TACTIC_KEYS.map((key) => SCAM_SCENARIO_CATALOG[key].label).filter((label) => label !== signal);
  const one = pool.splice(parseInt(seedHex.slice(0, 2), 16) % pool.length, 1)[0];
  return [one, pool[parseInt(seedHex.slice(2, 4), 16) % pool.length]];
}

export function reshuffleJoinCard(card) {
  const base = card && typeof card === 'object' ? card : {};
  const options = Array.isArray(base.options) ? base.options.slice() : [];
  const choices = Array.isArray(base.choices) ? base.choices.slice() : undefined;
  const answerIndex = Number.isInteger(base.answerIndex) ? base.answerIndex : 0;
  if (Array.isArray(choices) && choices.length === options.length && options.length > 0) {
    const items = options.map((option, idx) => ({ option, choice: choices[idx], originalIndex: idx }));
    for (let i = items.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1);
      [items[i], items[j]] = [items[j], items[i]];
    }
    const target = items.find((item) => item.choice && item.choice.isScam === true) ?? items.find((item) => item.originalIndex === answerIndex) ?? items[0];
    return { ...base, options: items.map((_, idx) => `Message ${'ABC'[idx] ?? idx + 1}`), choices: items.map((item) => item.choice), answerIndex: Math.max(items.indexOf(target), 0) };
  }
  const items = options.map((option, idx) => ({ option, originalIndex: idx }));
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    [items[i], items[j]] = [items[j], items[i]];
  }
  const target = items.find((item) => item.originalIndex === answerIndex) ?? items[0];
  const next = { ...base, options: items.map((item) => item.option), answerIndex: Math.max(items.indexOf(target), 0) };
  if (Array.isArray(choices)) next.choices = choices;
  return next;
}

export function buildLiveMemoryCardFromRecord(record = {}, index = 0) {
  const seedHex = hashRecord(record, index);
  const entry = SCAM_SCENARIO_CATALOG[resolveTactic(record)];
  const signal = entry.label;
  const [otherA, otherB] = pickOtherSignals(signal, seedHex);
  return {
    id: 'dkg-mc-' + seedHex.slice(0, 5),
    field: 'Signal',
    value: signal,
    memoryId: sanitizeMemoryId(record, seedHex.slice(0, 6)),
    signal,
    alert: LIVE_ALERT,
    use: USE_TEXT,
    question: MEMORY_QUESTION,
    options: [signal, otherA, otherB],
    answerIndex: 0,
    explanation: entry.explanation,
    source: LIVE_SOURCE,
    cardKind: 'memory-card',
  };
}

export function buildSpotTheScamCardFromRecord(record = {}, index = 0) {
  const seedHex = hashRecord(record, index);
  const entry = SCAM_SCENARIO_CATALOG[resolveTactic(record)];
  const count = BENIGN_COMMUNITY_SNIPPETS.length;
  const first = parseInt(seedHex.slice(0, 2), 16) % count;
  let second = parseInt(seedHex.slice(2, 4), 16) % count;
  if (second === first) second = (second + 1) % count;
  return {
    id: 'dkg-sc-' + seedHex.slice(0, 5),
    field: 'Message',
    value: 'Spot the scam',
    memoryId: sanitizeMemoryId(record, seedHex.slice(0, 6)),
    signal: entry.label,
    alert: LIVE_ALERT,
    use: USE_TEXT,
    question: SPOT_QUESTION,
    choices: [
      { text: entry.scamSnippet, isScam: true },
      { text: BENIGN_COMMUNITY_SNIPPETS[first], isScam: false },
      { text: BENIGN_COMMUNITY_SNIPPETS[second], isScam: false },
    ],
    options: ['Message A', 'Message B', 'Message C'],
    answerIndex: 0,
    explanation: entry.explanation,
    source: LIVE_SOURCE,
    cardKind: 'spot-the-scam',
  };
}

export function formatJoinCardText(card = {}) {
  const safe = card && typeof card === 'object' ? card : {};
  const kind = safe.cardKind || 'memory-card';
  const lines = ['🧠 Memory Check', `Memory card: ${kind}`];
  if (safe.source === LIVE_SOURCE) {
    lines.push('Source: Live DKG Shared Memory');
    if (safe.memoryId) lines.push(`ID: ${safe.memoryId}`);
  }
  if (kind === 'spot-the-scam' && Array.isArray(safe.choices)) {
    const choiceLines = safe.choices.map((choice, idx) => `${String.fromCharCode(65 + idx)}) ${choice?.text ?? ''}`);
    lines.push(`Signal: ${safe.signal ?? 'Unknown'}`, `Use: ${safe.use ?? USE_TEXT}`, ...choiceLines, '', safe.question ?? SPOT_QUESTION);
  } else {
    const idLine = safe.memoryId ? `ID: ${safe.memoryId}` : '';
    if (idLine && safe.field !== 'ID' && !lines.includes(idLine)) lines.push(idLine);
    const fieldLabel = safe.field ?? 'Signal';
    const primaryValue = safe.value ?? safe.signal ?? 'Unknown';
    lines.push(`${fieldLabel}: ${primaryValue}`);
    if (fieldLabel !== 'Signal' || !safe.signal || primaryValue !== safe.signal) {
      lines.push(`Signal: ${safe.signal ?? 'Unknown'}`);
    }
    lines.push(`Alert: ${safe.alert ?? 'Treat unsolicited requests with caution.'}`, `Use: ${safe.use ?? USE_TEXT}`, '', safe.question ?? MEMORY_QUESTION);
  }
  return lines.join('\n');
}

function safeText(value, pattern, limit = 80) {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return pattern.test(trimmed) ? trimmed.slice(0, limit) : undefined;
}

function normalizeInput(record = {}) {
  const event = record.event && typeof record.event === 'object' ? record.event : {};
  const eventPayload = event.payload && typeof event.payload === 'object' ? event.payload : {};
  const eventDkg = event.dkg && typeof event.dkg === 'object' ? event.dkg : {};
  const payload = Object.keys(eventPayload).length > 0 ? eventPayload : record.payload && typeof record.payload === 'object' ? record.payload : {};
  const dkg = Object.keys(eventDkg).length > 0 ? eventDkg : record.dkg && typeof record.dkg === 'object' ? record.dkg : {};
  const indicatorPatterns = record.indicators && typeof record.indicators === 'object' ? record.indicators.patterns : undefined;
  return {
    ual: dkg.ual ?? record.ual,
    publicId: dkg.publicId ?? payload.publicId ?? record.publicId,
    scamType: payload.scamType ?? payload.scam_type ?? event.scamType ?? event.scam_type ?? record.scamType ?? record.scam_type,
    scam_type: payload.scam_type ?? event.scam_type ?? record.scam_type,
    patterns: payload.patterns ?? indicatorPatterns ?? event.patterns ?? record.patterns,
    confidence: payload.confidence ?? event.confidence ?? record.confidence,
    communityCount: payload.communityCount ?? event.communityCount ?? record.communityCount,
    eventCount: payload.eventCount ?? event.eventCount ?? record.eventCount,
  };
}

function sanitizeRecord(record = {}) {
  const numeric = (value) => (Number.isFinite(Number(value)) ? Number(value) : undefined);
  const tactic = (value) => {
    if (typeof value !== 'string') return undefined;
    const normalized = normalizeTactic(value).slice(0, 40);
    return normalized || undefined;
  };
  return {
    ual: safeText(record.ual, /^did:dkg:[a-z0-9:._/?#=&%-]{1,160}$/i, 160),
    publicId: safeText(record.publicId, /^[a-z0-9:._-]{1,80}$/i, 80),
    scamType: tactic(record.scamType),
    scam_type: tactic(record.scam_type),
    patterns: Array.isArray(record.patterns) ? record.patterns.map(tactic).filter(Boolean).slice(0, 4) : undefined,
    confidence: numeric(record.confidence),
    communityCount: numeric(record.communityCount),
    eventCount: numeric(record.eventCount),
  };
}

export function createLiveJoinCardProvider({ dkg = null, store = null, config = null, staticFallback = STATIC_MEMORY_CARD_CHALLENGES, cacheTtlMs = 300_000 } = {}) {
  let liveCards = [];
  let lastRefreshAt = 0;
  let inflight = null;
  function buildCards(records) {
    const cards = [];
    for (let index = 0; index < records.length && cards.length < 16; index += 1) {
      try {
        const safe = sanitizeRecord(normalizeInput(records[index]));
        if (!safe.ual && !safe.publicId && !safe.scamType && !safe.scam_type && !(safe.patterns?.length)) continue;
        cards.push(buildLiveMemoryCardFromRecord(safe, cards.length));
        if (cards.length < 16) cards.push(buildSpotTheScamCardFromRecord(safe, cards.length));
      } catch {
        // skip malformed record
      }
    }
    return cards;
  }
  async function doRefresh({ force = false } = {}) {
    const now = Date.now();
    if (!force && lastRefreshAt > 0 && now - lastRefreshAt < cacheTtlMs) return liveCards;
    const records = [];
    let remoteFailed = false;
    const readsEnabled = config?.dkgReads !== false && dkg?.config?.dkgReads !== false;
    try {
      if (readsEnabled && dkg?.queryPublicCampaigns) {
        const result = await dkg.queryPublicCampaigns({ limit: 12 });
        const list = Array.isArray(result) ? result : Array.isArray(result?.campaigns) ? result.campaigns : [];
        for (const item of list) if (item && typeof item === 'object' && !Array.isArray(item)) records.push(item);
      }
    } catch {
      remoteFailed = true;
    }
    try {
      const all = typeof store?.all === 'function' ? store.all() : [];
      const list = Array.isArray(all) ? all : all instanceof Map ? Array.from(all.values()) : [];
      const overturnedIds = new Set();
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        if (item.event_type === 'review_overturned' || (item.event_type === 'appeal_resolved' && item.payload?.decision === 'overturn')) {
          const refId = item.payload?.target_event_id || item.payload?.ban_event_id;
          if (refId) overturnedIds.add(String(refId));
        }
      }
      for (let idx = list.length - 1; idx >= 0; idx -= 1) {
        const record = list[idx];
        if (!record || typeof record !== 'object') continue;
        const kind = record.event_type ?? record.type ?? record.eventType;
        if (!JOIN_TYPES.has(kind)) continue;
        const event = record.event && typeof record.event === 'object' ? record.event : record;
        const payload = event.payload && typeof event.payload === 'object' ? event.payload : {};
        if (payload.test_mode === true || payload.retracted === true || payload.provenance === 'automatic_evidence_policy') continue;
        if (event.id && overturnedIds.has(String(event.id))) continue;
        const dkgMeta = event.dkg && typeof event.dkg === 'object' ? event.dkg : {};
        const scamType = payload.scamType ?? payload.scam_type ?? record.scamType ?? record.scam_type;
        const meaningfulType = typeof scamType === 'string' && !['unknown', 'other', 'admin_action', 'benign_conversation_flow'].includes(scamType);
        if (!dkgMeta.ual && !meaningfulType) continue;
        records.push({ ual: dkgMeta.ual ?? null, publicId: dkgMeta.publicId ?? payload.publicId ?? null, scamType, scam_type: payload.scam_type ?? record.scam_type, patterns: payload.patterns ?? record.patterns, confidence: payload.confidence ?? record.confidence, communityCount: payload.communityCount ?? record.communityCount, eventCount: payload.eventCount ?? record.eventCount });
        if (records.length >= 24) break;
      }
    } catch {
      // local store reads are best-effort
    }
    if (remoteFailed && records.length === 0 && liveCards.length > 0) {
      lastRefreshAt = now - cacheTtlMs + Math.min(cacheTtlMs, 15_000);
      return liveCards;
    }
    let cards = [];
    try { cards = buildCards(records); } catch { cards = []; }
    liveCards = Array.isArray(cards) ? cards : [];
    lastRefreshAt = now;
    return liveCards;
  }
  async function refresh(options = {}) {
    if (inflight && !options?.force) return inflight;
    const promise = doRefresh(options).finally(() => {
      if (inflight === promise) inflight = null;
    });
    inflight = promise;
    return promise;
  }
  function selectCard({ allowLive = true } = {}) {
    const fallback = Array.isArray(staticFallback) && staticFallback.length > 0 ? staticFallback : STATIC_MEMORY_CARD_CHALLENGES;
    const usingLive = allowLive === true && liveCards.length > 0;
    const pool = usingLive ? liveCards : fallback;
    const picked = reshuffleJoinCard(pool[randomInt(pool.length)]);
    if (!picked.source) picked.source = usingLive ? LIVE_SOURCE : STATIC_SOURCE;
    if (typeof picked.id === 'string' && picked.id.length > 14) picked.id = picked.id.slice(0, 14);
    const size = Array.isArray(picked.options) ? picked.options.length : 0;
    if (!Number.isInteger(picked.answerIndex) || picked.answerIndex < 0 || picked.answerIndex >= size) picked.answerIndex = 0;
    return picked;
  }
  return { refresh, selectCard, get liveCards() { return liveCards; }, get lastRefreshAt() { return lastRefreshAt; } };
}
