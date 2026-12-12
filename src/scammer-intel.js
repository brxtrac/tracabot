import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { extractDomains, extractPatterns, extractWallets } from './dkg-client.js';
import { fetchService, validateServiceUrl } from './secure-transport.js';
import {
  DEFAULT_CURATOR_ISSUER,
  DEFAULT_PUBLIC_CONTEXT_GRAPH,
  PUBLIC_HASH_SPEC,
  normalizePublicDomain,
  normalizePublicWallet,
  publicTelegramAliasHash,
  publicTelegramUserHash
} from './public-identifiers.js';

const NS = 'https://tracabot.org/ontology#';
const DCTERMS_CREATED = 'http://purl.org/dc/terms/created';
const SYNTHETIC_FIXTURE_CLAIM = 'claim_a14f3aba74600cd03d8f28b9';

function readLocalDkgToken() {
  const tokenPath = resolve(homedir(), '.dkg', 'auth.token');
  try {
    if (!existsSync(tokenPath)) return '';
    return readFileSync(tokenPath, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line && !line.startsWith('#')) || '';
  } catch {
    return '';
  }
}

export function resolveDkgConnection(options = {}, env = process.env) {
  const nodeUrl = String(options.nodeUrl || env.DKG_NODE_URL || 'http://127.0.0.1:9200').trim().replace(/\/+$/, '');
  validateServiceUrl(nodeUrl, 'DKG_NODE_URL', { allowPrivateHttp: true });
  const contextGraphId = String(
    options.contextGraphId
    || options.contextGraph
    || env.TRACABOT_GRAPH_PROJECTION_GRAPH
    || env.TRACABOT_CONTEXT_GRAPH
    || DEFAULT_PUBLIC_CONTEXT_GRAPH
  ).trim();
  const authToken = String(
    options.authToken
    ?? (env.TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN || env.DKG_AUTH_TOKEN || readLocalDkgToken())
  ).trim();
  const curatorIssuer = String(
    options.curatorIssuer
    || env.TRACABOT_GRAPH_PROJECTION_ISSUER
    || DEFAULT_CURATOR_ISSUER
  ).trim();
  const timeoutMs = Math.max(1000, Math.min(60000, Number(options.timeoutMs) || 15000));
  return { nodeUrl, contextGraphId, authToken, curatorIssuer, timeoutMs };
}

/**
 * Unwrap SPARQL JSON binding terms and RDF lexical literals into plain JS strings.
 */
export function cleanRdfValue(raw = '') {
  if (raw === null || raw === undefined) return '';
  if (typeof raw === 'object' && 'value' in raw) return cleanRdfValue(raw.value);
  const str = String(raw).trim();
  if (!str) return '';
  if (str.startsWith('<') && str.endsWith('>')) return str.slice(1, -1);
  const match = str.match(/^("(?:[^"\\]|\\.)*")(?:\^\^<[^>]+>|@[a-zA-Z-]+)?$/s);
  if (match) {
    try {
      return String(JSON.parse(match[1]));
    } catch {
      return match[1].slice(1, -1);
    }
  }
  return str;
}

function numVal(value = '') {
  const parsed = Number(cleanRdfValue(value));
  return Number.isFinite(parsed) ? parsed : 0;
}

function sparqlLiteral(value = '') {
  return JSON.stringify(String(value));
}

function isSafeIri(iri = '') {
  return /^https?:\/\/[^\s<>"{}|\\^`\x00-\x1f\x7f]+$/.test(String(iri || ''));
}

function clampLimit(limit, fallback = 50, max = 100) {
  const parsed = Number(limit);
  if (!Number.isFinite(parsed) || parsed < 1) return fallback;
  return Math.min(max, Math.floor(parsed));
}

function isSyntheticTestRow(row = {}) {
  const testMode = cleanRdfValue(row.testMode).toLowerCase();
  const claimId = cleanRdfValue(row.claimId);
  const source = cleanRdfValue(row.source);
  const eventId = cleanRdfValue(row.s).split('/').pop() || '';
  return testMode === 'true'
    || claimId === SYNTHETIC_FIXTURE_CLAIM
    || source === 'test-command-loop'
    || eventId.includes(SYNTHETIC_FIXTURE_CLAIM);
}

const MULTI_PREDICATES = [
  'scamDomain',
  'exactHostname',
  'banContextDomain',
  'wallet',
  'banContextWallet',
  'scamPattern',
  'banContextPattern',
  'templateFingerprint',
  'banContextTemplate',
  'telegramTargetRef',
  'banContextTelegramTarget',
  'banContextBehaviorFlag',
  'evidenceClass',
  'evidenceReason',
  'evidenceRootId',
  'correctsClaimId',
  'publicAliasHash'
];

const INLINE_MULTI_KEYS = {
  scamDomain: 'domains',
  domain: 'domains',
  banContextDomain: 'domains',
  exactHostname: 'exactHostnames',
  wallet: 'wallets',
  banContextWallet: 'wallets',
  scamPattern: 'patterns',
  banContextPattern: 'patterns',
  templateFingerprint: 'templates',
  banContextTemplate: 'templates',
  telegramTargetRef: 'telegramTargetRefs',
  banContextTelegramTarget: 'telegramTargetRefs',
  banContextBehaviorFlag: 'behaviorFlags',
  evidenceClass: 'evidenceClasses',
  evidenceReason: 'reasons',
  evidenceRootId: 'evidenceRootIds',
  publicAliasHash: 'publicAliasHashes'
};

function emptyMultiBag() {
  return {
    domains: new Set(),
    exactHostnames: new Set(),
    wallets: new Set(),
    patterns: new Set(),
    templates: new Set(),
    telegramTargetRefs: new Set(),
    behaviorFlags: new Set(),
    evidenceClasses: new Set(),
    reasons: new Set(),
    evidenceRootIds: new Set(),
    correctsClaimIds: new Set(),
    publicAliasHashes: new Set()
  };
}

function mergeRowMultiFields(bag, row) {
  for (const [col, target] of Object.entries(INLINE_MULTI_KEYS)) {
    const val = cleanRdfValue(row[col]);
    if (val) bag[target].add(val);
  }
  const cci = cleanRdfValue(row.correctsClaimId);
  if (cci) bag.correctsClaimIds.add(cci);
}

function parseIsoMs(isoStr = '') {
  const ms = Date.parse(String(isoStr || ''));
  return Number.isFinite(ms) ? ms : 0;
}

function resolveRecordsFromRows(scalarRows = [], detailRows = [], { curatorIssuer = DEFAULT_CURATOR_ISSUER } = {}) {
  const bySubject = new Map();
  const detailBags = new Map();

  for (const row of detailRows || []) {
    const s = cleanRdfValue(row.s);
    const p = cleanRdfValue(row.p);
    const o = cleanRdfValue(row.o);
    if (!s || !p || !o) continue;
    const localPred = p.startsWith(NS) ? p.slice(NS.length) : p;
    if (!detailBags.has(s)) detailBags.set(s, emptyMultiBag());
    const bag = detailBags.get(s);
    if (localPred === 'correctsClaimId') bag.correctsClaimIds.add(o);
    else if (INLINE_MULTI_KEYS[localPred]) bag[INLINE_MULTI_KEYS[localPred]].add(o);
  }

  for (const row of scalarRows || []) {
    if (isSyntheticTestRow(row)) continue;
    const s = cleanRdfValue(row.s);
    if (!s) continue;
    const existing = bySubject.get(s) || {
      subject: s,
      eventId: s.split('/').pop() || '',
      graph: cleanRdfValue(row.g),
      eventType: '',
      claimId: '',
      claimRevision: 0,
      claimState: '',
      claimLevel: '',
      scamType: '',
      confidence: 0,
      observedAction: '',
      inferredFinding: '',
      sourceType: '',
      verificationMethod: '',
      curatorIssuer: '',
      communityToken: '',
      createdAt: '',
      expiresAt: '',
      correctsClaimId: '',
      revisionReason: '',
      targetEventId: '',
      publicActorHash: '',
      publicTargetHash: '',
      banContext: null,
      multi: detailBags.get(s) || emptyMultiBag()
    };

    const setIfNonEmpty = (field, rawVal) => {
      const v = cleanRdfValue(rawVal);
      if (v && !existing[field]) existing[field] = v;
    };
    setIfNonEmpty('graph', row.g);
    setIfNonEmpty('eventType', row.eventType);
    setIfNonEmpty('claimId', row.claimId);
    setIfNonEmpty('claimState', row.claimState);
    setIfNonEmpty('claimLevel', row.claimLevel);
    setIfNonEmpty('scamType', row.scamType);
    setIfNonEmpty('observedAction', row.observedAction);
    setIfNonEmpty('inferredFinding', row.inferredFinding);
    setIfNonEmpty('sourceType', row.evidenceSourceType);
    setIfNonEmpty('verificationMethod', row.verificationMethod);
    setIfNonEmpty('curatorIssuer', row.curatorIssuer);
    setIfNonEmpty('communityToken', row.communityToken);
    setIfNonEmpty('createdAt', row.created);
    setIfNonEmpty('expiresAt', row.expiresAt);
    setIfNonEmpty('correctsClaimId', row.correctsClaimId);
    setIfNonEmpty('revisionReason', row.revisionReason);
    setIfNonEmpty('targetEventId', row.targetEventId);
    setIfNonEmpty('publicActorHash', row.publicActorHash);
    setIfNonEmpty('publicTargetHash', row.publicTargetHash);

    const rev = numVal(row.claimRevision);
    if (rev > existing.claimRevision) existing.claimRevision = rev;
    const conf = numVal(row.confidence);
    if (conf > existing.confidence) existing.confidence = conf;

    const banCat = cleanRdfValue(row.banContextCategory);
    const banMsgCount = numVal(row.banContextMessageCount);
    const banPriorBans = numVal(row.banContextPriorBans);
    if (banCat || banMsgCount > 0 || banPriorBans > 0) {
      existing.banContext = {
        category: banCat || existing.banContext?.category || 'unknown',
        severity: cleanRdfValue(row.banContextSeverity) || existing.banContext?.severity || 'unknown',
        confidence: Math.max(numVal(row.banContextConfidence), existing.banContext?.confidence || 0),
        observedMessageCount: Math.max(banMsgCount, existing.banContext?.observedMessageCount || 0),
        priorBans: Math.max(banPriorBans, existing.banContext?.priorBans || 0),
        causalLink: cleanRdfValue(row.banContextCausalLink) || 'unverified'
      };
    }

    mergeRowMultiFields(existing.multi, row);
    bySubject.set(s, existing);
  }

  // Collapse claim revisions cleanly (highest claimRevision wins for a claimId)
  // and mark superseded/overturned/withdrawn claims as retracted.
  const retractedClaimIds = new Set();
  const overturnedTargetEvents = new Set();
  const latestByClaimId = new Map();

  for (const item of bySubject.values()) {
    for (const cci of [item.correctsClaimId, ...item.multi.correctsClaimIds]) {
      if (cci) retractedClaimIds.add(cci);
    }
    if (item.claimState === 'withdrawn' && item.claimId) retractedClaimIds.add(item.claimId);
    if (item.eventType === 'review_overturned' && item.targetEventId) overturnedTargetEvents.add(item.targetEventId);
    if (item.claimId) {
      const prev = latestByClaimId.get(item.claimId);
      if (!prev || item.claimRevision > prev.claimRevision
        || (item.claimRevision === prev.claimRevision && parseIsoMs(item.createdAt) >= parseIsoMs(prev.createdAt))) {
        latestByClaimId.set(item.claimId, item);
      }
    }
  }

  const normalizedRecords = [];
  for (const item of bySubject.values()) {
    if (item.claimId && latestByClaimId.get(item.claimId)?.subject !== item.subject) continue;
    const isWithdrawn = item.claimState === 'withdrawn'
      || item.claimLevel === 'retracted'
      || item.eventType === 'review_overturned'
      || (item.claimId && retractedClaimIds.has(item.claimId))
      || (item.targetEventId && overturnedTargetEvents.has(item.targetEventId))
      || [...item.multi.evidenceRootIds].some((id) => overturnedTargetEvents.has(id))
      || overturnedTargetEvents.has(item.eventId);

    const curatorAttributed = Boolean(
      item.curatorIssuer
      && (!curatorIssuer || item.curatorIssuer.toLowerCase() === curatorIssuer.toLowerCase())
    );
    const indicators = {
      domains: [...item.multi.domains],
      exactHostnames: [...item.multi.exactHostnames],
      wallets: [...item.multi.wallets],
      patterns: [...item.multi.patterns],
      templates: [...item.multi.templates],
      telegramTargetRefs: [...item.multi.telegramTargetRefs],
      behaviorFlags: [...item.multi.behaviorFlags]
    };
    normalizedRecords.push({
      eventId: item.eventId,
      subject: item.subject,
      eventType: item.eventType,
      claimId: item.claimId || '',
      claimRevision: item.claimRevision || 1,
      claimState: isWithdrawn ? 'withdrawn' : (item.claimState || 'active'),
      retracted: isWithdrawn,
      claimLevel: isWithdrawn ? 'retracted' : (item.claimLevel || ''),
      scamType: item.scamType || '',
      confidence: item.confidence || 0,
      observedAction: item.observedAction || (item.eventType === 'ban_executed' ? 'ban' : ''),
      inferredFinding: item.inferredFinding || 'none',
      sourceType: item.sourceType || '',
      verificationMethod: item.verificationMethod || '',
      curatorIssuer: item.curatorIssuer || '',
      curatorAttributed,
      communityToken: item.communityToken || '',
      createdAt: item.createdAt || '',
      expiresAt: item.expiresAt || '',
      correctsClaimId: item.correctsClaimId || '',
      revisionReason: item.revisionReason || '',
      publicActorHash: item.publicActorHash || '',
      publicTargetHash: item.publicTargetHash || '',
      publicAliasHashes: [...item.multi.publicAliasHashes],
      banContext: item.banContext,
      indicators,
      evidenceClasses: [...item.multi.evidenceClasses],
      reasons: [...item.multi.reasons],
      evidenceRootIds: [...item.multi.evidenceRootIds]
    });
  }

  normalizedRecords.sort((a, b) => parseIsoMs(b.createdAt) - parseIsoMs(a.createdAt));
  return normalizedRecords;
}

function aggregateIndicators(records = []) {
  const domains = new Set();
  const exactHostnames = new Set();
  const wallets = new Set();
  const patterns = new Set();
  const templates = new Set();
  const telegramTargetRefs = new Set();
  const behaviorFlags = new Set();
  const evidenceClasses = new Set();
  const reasons = new Set();
  const banContexts = [];

  for (const rec of records) {
    for (const d of rec.indicators.domains) domains.add(d);
    for (const h of rec.indicators.exactHostnames) exactHostnames.add(h);
    for (const w of rec.indicators.wallets) wallets.add(w);
    for (const p of rec.indicators.patterns) patterns.add(p);
    for (const t of rec.indicators.templates) templates.add(t);
    for (const g of rec.indicators.telegramTargetRefs) telegramTargetRefs.add(g);
    for (const b of rec.indicators.behaviorFlags) behaviorFlags.add(b);
    for (const c of rec.evidenceClasses) evidenceClasses.add(c);
    for (const r of rec.reasons) reasons.add(r);
    if (rec.banContext) {
      banContexts.push({
        eventId: rec.eventId,
        claimId: rec.claimId,
        ...rec.banContext,
        createdAt: rec.createdAt
      });
    }
  }

  return {
    indicators: {
      domains: [...domains],
      exactHostnames: [...exactHostnames],
      wallets: [...wallets],
      patterns: [...patterns],
      templates: [...templates],
      telegramTargetRefs: [...telegramTargetRefs],
      behaviorFlags: [...behaviorFlags]
    },
    evidenceClasses: [...evidenceClasses],
    reasons: [...reasons],
    banContexts
  };
}

function classifyPosture({ activeRecords = [], retractedRecords = [], matchType = 'none', distinctCommunities = 0 }) {
  if (activeRecords.length === 0 && retractedRecords.length > 0) {
    return { riskTier: 'retracted', recommendedPosture: 'clear_retracted' };
  }
  if (activeRecords.length === 0) {
    return { riskTier: 'no_record', recommendedPosture: 'unknown_not_safe' };
  }
  if (matchType === 'alias_only') {
    return { riskTier: 'reported_or_contextual', recommendedPosture: 'flag_only' };
  }
  const hasConfirmedScam = activeRecords.some((r) => r.claimLevel === 'confirmed_scam'
    || (r.verificationMethod === 'local_human_review' && (r.inferredFinding === 'corroborated_scam' || r.scamType === 'confirmed_scam')));
  if (hasConfirmedScam) {
    return { riskTier: 'confirmed_scam', recommendedPosture: 'block_or_escalate' };
  }
  const hasScamIndicators = activeRecords.some((r) => (
    r.indicators.domains.length > 0
    || r.indicators.wallets.length > 0
    || r.indicators.patterns.length > 0
    || r.banContext?.category === 'suspected_scam'
    || r.banContext?.category === 'suspected_campaign'
    || r.inferredFinding === 'corroborated_scam'
  ));
  const hasHighConfidence = activeRecords.some((r) => r.claimLevel === 'high_confidence_flag'
    || r.eventType === 'fraud_finding' && r.confidence >= 80
    || r.inferredFinding === 'corroborated_scam');
  if (hasHighConfidence || (distinctCommunities >= 2 && hasScamIndicators)) {
    return { riskTier: 'high_confidence_scam', recommendedPosture: 'block_or_escalate' };
  }
  const activeBanCount = activeRecords.filter((r) => r.observedAction === 'ban' || r.eventType === 'ban_executed').length;
  if (activeBanCount >= 1 && distinctCommunities >= 2) {
    return { riskTier: 'multi_community_banned', recommendedPosture: 'warn_and_review' };
  }
  if (activeBanCount >= 1) {
    return { riskTier: 'single_community_enforcement', recommendedPosture: 'flag_only' };
  }
  return { riskTier: 'reported_or_contextual', recommendedPosture: 'flag_only' };
}

const DEFAULT_CAVEATS = Object.freeze([
  'Served from DKG Shared Working Memory (Verifiable Memory publishing is disabled by operator choice).',
  'Single-community admin bans without indicators carry flag_only posture and may lack a Bot API ban reason.',
  'Username/alias hashes can collide if a scammer reuses someone else’s handle; prefer exact Telegram user ID hashes for identity checks.'
]);

/**
 * Read-only query client for external agents (MCP, skills, HTTP tools) against TRACaBot's Context Graph.
 */
export class ScammerIntelClient {
  constructor(options = {}) {
    this.connection = resolveDkgConnection(options);
    this.queryFn = typeof options.queryFn === 'function' ? options.queryFn : null;
  }

  get contextGraphId() {
    return this.connection.contextGraphId;
  }

  get curatorIssuer() {
    return this.connection.curatorIssuer;
  }

  async sparqlQuery(sparql, { view = '' } = {}) {
    if (this.queryFn) {
      const raw = await this.queryFn(sparql, { contextGraphId: this.connection.contextGraphId, view });
      if (Array.isArray(raw)) return raw;
      return raw?.result?.bindings || raw?.bindings || [];
    }
    const headers = { 'Content-Type': 'application/json' };
    if (this.connection.authToken) headers.Authorization = `Bearer ${this.connection.authToken}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.connection.timeoutMs);
    try {
      const response = await fetchService(`${this.connection.nodeUrl}/api/query`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          sparql,
          contextGraphId: this.connection.contextGraphId,
          includeSharedMemory: true,
          ...(view ? { view } : {})
        }),
        signal: controller.signal
      }, { label: 'DKG query endpoint', allowPrivateHttp: true });
      if (!response.ok) {
        const text = await response.text().catch(() => '');
        throw new Error(`DKG query HTTP ${response.status}: ${text.slice(0, 200)}`);
      }
      const data = await response.json();
      const bindings = data?.result?.bindings || data?.bindings;
      return Array.isArray(bindings) ? bindings : [];
    } finally {
      clearTimeout(timer);
    }
  }

  async fetchSubjectDetails(subjects = []) {
    const safeSubjects = [...new Set(subjects.filter(isSafeIri))].slice(0, 80);
    if (!safeSubjects.length) return [];
    const valuesS = safeSubjects.map((s) => `<${s}>`).join(' ');
    const valuesP = MULTI_PREDICATES.map((p) => `<${NS}${p}>`).join(' ');
    const sparql = `SELECT ?s ?p ?o WHERE { GRAPH ?g { VALUES ?s { ${valuesS} } VALUES ?p { ${valuesP} } ?s ?p ?o . } }`;
    return this.sparqlQuery(sparql).catch(() => []);
  }

  scalarSelectClause() {
    return `SELECT DISTINCT ?g ?s ?eventType ?claimId ?claimRevision ?claimState ?claimLevel ?scamType ?confidence ?observedAction ?inferredFinding ?evidenceSourceType ?verificationMethod ?curatorIssuer ?communityToken ?created ?expiresAt ?correctsClaimId ?revisionReason ?targetEventId ?publicActorHash ?publicTargetHash ?banContextCategory ?banContextSeverity ?banContextConfidence ?banContextMessageCount ?banContextPriorBans ?banContextCausalLink ?testMode`;
  }

  scalarOptionalClauses() {
    return [
      `OPTIONAL { ?s <${NS}eventType> ?eventType . }`,
      `OPTIONAL { ?s <${NS}claimId> ?claimId . }`,
      `OPTIONAL { ?s <${NS}claimRevision> ?claimRevision . }`,
      `OPTIONAL { ?s <${NS}claimState> ?claimState . }`,
      `OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }`,
      `OPTIONAL { ?s <${NS}scamType> ?scamType . }`,
      `OPTIONAL { ?s <${NS}confidence> ?confidence . }`,
      `OPTIONAL { ?s <${NS}observedAction> ?observedAction . }`,
      `OPTIONAL { ?s <${NS}inferredFinding> ?inferredFinding . }`,
      `OPTIONAL { ?s <${NS}evidenceSourceType> ?evidenceSourceType . }`,
      `OPTIONAL { ?s <${NS}verificationMethod> ?verificationMethod . }`,
      `OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }`,
      `OPTIONAL { ?s <${NS}communityToken> ?communityToken . }`,
      `OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }`,
      `OPTIONAL { ?s <${NS}expiresAt> ?expiresAt . }`,
      `OPTIONAL { ?s <${NS}correctsClaimId> ?correctsClaimId . }`,
      `OPTIONAL { ?s <${NS}revisionReason> ?revisionReason . }`,
      `OPTIONAL { ?s <${NS}targetEventId> ?targetEventId . }`,
      `OPTIONAL { ?s <${NS}publicActorHash> ?publicActorHash . }`,
      `OPTIONAL { ?s <${NS}publicTargetHash> ?publicTargetHash . }`,
      `OPTIONAL { ?s <${NS}banContextCategory> ?banContextCategory . }`,
      `OPTIONAL { ?s <${NS}banContextSeverity> ?banContextSeverity . }`,
      `OPTIONAL { ?s <${NS}banContextConfidence> ?banContextConfidence . }`,
      `OPTIONAL { ?s <${NS}banContextMessageCount> ?banContextMessageCount . }`,
      `OPTIONAL { ?s <${NS}banContextPriorBans> ?banContextPriorBans . }`,
      `OPTIONAL { ?s <${NS}banContextCausalLink> ?banContextCausalLink . }`,
      `OPTIONAL { ?s <${NS}testMode> ?testMode . }`
    ].join('\n');
  }

  async checkTelegramUser({ userId = '', username = '', aliases = [], limit = 50 } = {}) {
    const bound = clampLimit(limit, 50, 100);
    const userHash = publicTelegramUserHash(userId);
    const rawAliases = [username, ...(Array.isArray(aliases) ? aliases : [])].filter(Boolean);
    const aliasHashes = [...new Set(rawAliases.map((a) => publicTelegramAliasHash(a)).filter(Boolean))].slice(0, 8);
    if (!userHash && !aliasHashes.length) {
      throw new Error('Provide a valid numeric telegram_user_id or non-empty username/aliases');
    }

    const matchBranches = [];
    if (userHash) {
      matchBranches.push(`{ ?s <${NS}publicTargetHash> ${sparqlLiteral(userHash)} . }`);
      matchBranches.push(`{ ?s <${NS}publicActorHash> ${sparqlLiteral(userHash)} . }`);
    }
    for (const ah of aliasHashes) {
      matchBranches.push(`{ ?s <${NS}publicAliasHash> ${sparqlLiteral(ah)} . }`);
    }

    const sparql = `${this.scalarSelectClause()} WHERE { GRAPH ?g {
      ${matchBranches.join(' UNION ')}
      ${this.scalarOptionalClauses()}
    } } LIMIT ${bound}`;

    const scalarRows = await this.sparqlQuery(sparql);
    const subjects = scalarRows.filter((r) => !isSyntheticTestRow(r)).map((r) => cleanRdfValue(r.s)).filter(Boolean);
    const detailRows = await this.fetchSubjectDetails(subjects);
    const allRecords = resolveRecordsFromRows(scalarRows, detailRows, { curatorIssuer: this.curatorIssuer });

    const exactMatches = userHash
      ? allRecords.filter((r) => r.publicTargetHash === userHash || r.publicActorHash === userHash)
      : [];
    const aliasSet = new Set(aliasHashes);
    const aliasMatches = exactMatches.length
      ? []
      : allRecords.filter((r) => r.publicAliasHashes.some((h) => aliasSet.has(h)) || allRecords.length > 0 && !userHash);

    const matchedRecords = exactMatches.length ? exactMatches : aliasMatches;
    const matchType = exactMatches.length
      ? 'exact_user'
      : matchedRecords.length
        ? 'alias_only'
        : 'none';

    const activeRecords = matchedRecords.filter((r) => !r.retracted);
    const retractions = matchedRecords.filter((r) => r.retracted);
    const communities = new Set(activeRecords.map((r) => r.communityToken).filter(Boolean));
    const timestamps = matchedRecords.map((r) => r.createdAt).filter(Boolean).sort();
    const { indicators, evidenceClasses, reasons, banContexts } = aggregateIndicators(activeRecords);
    const { riskTier, recommendedPosture } = classifyPosture({
      activeRecords,
      retractedRecords: retractions,
      matchType,
      distinctCommunities: communities.size
    });

    return {
      contextGraphId: this.connection.contextGraphId,
      memoryLayer: 'shared-working-memory',
      verifiableMemoryEnabled: false,
      query: { userHash, aliasHashes },
      matchType,
      riskTier,
      recommendedPosture,
      summary: {
        totalRecords: matchedRecords.length,
        activeRecords: activeRecords.length,
        retractedRecords: retractions.length,
        activeBans: activeRecords.filter((r) => r.observedAction === 'ban' || r.eventType === 'ban_executed').length,
        confirmedScams: activeRecords.filter((r) => r.claimLevel === 'confirmed_scam').length,
        highConfidenceFlags: activeRecords.filter((r) => r.claimLevel === 'high_confidence_flag').length,
        reports: activeRecords.filter((r) => r.eventType === 'report_submitted' || r.sourceType === 'group_reply_report' || r.sourceType === 'forwarded_private_report').length,
        distinctCommunities: communities.size,
        curatorAttributedRecords: activeRecords.filter((r) => r.curatorAttributed).length,
        latestActivityAt: timestamps[timestamps.length - 1] || '',
        oldestActivityAt: timestamps[0] || ''
      },
      indicators,
      banContexts,
      reasons,
      evidenceClasses,
      records: activeRecords,
      retractions,
      caveats: [...DEFAULT_CAVEATS],
      publicHashSpec: PUBLIC_HASH_SPEC
    };
  }

  async checkIndicators({ text = '', domain = '', wallet = '', pattern = '', limit = 50 } = {}) {
    const bound = clampLimit(limit, 50, 100);
    const normalizedDomains = [...new Set([
      ...(domain ? [normalizePublicDomain(domain)] : []),
      ...(text ? extractDomains(text).map((d) => normalizePublicDomain(d)) : [])
    ].filter(Boolean))].slice(0, 8);
    const normalizedWallets = [...new Set([
      ...(wallet ? [normalizePublicWallet(wallet)] : []),
      ...(text ? extractWallets(text).map((w) => normalizePublicWallet(w)) : [])
    ].filter(Boolean))].slice(0, 8);
    const normalizedPatterns = [...new Set([
      ...(pattern ? [String(pattern).trim().toLowerCase()] : []),
      ...(text ? extractPatterns(text).map((p) => String(p).trim().toLowerCase()) : [])
    ].filter(Boolean))].slice(0, 8);

    if (!normalizedDomains.length && !normalizedWallets.length && !normalizedPatterns.length) {
      throw new Error('Provide a valid domain, wallet, pattern, or text containing scam indicators');
    }

    const matchBranches = [];
    for (const d of normalizedDomains) {
      matchBranches.push(`{ ?s <${NS}scamDomain> ${sparqlLiteral(d)} . }`);
      matchBranches.push(`{ ?s <${NS}exactHostname> ${sparqlLiteral(d)} . }`);
      matchBranches.push(`{ ?s <${NS}banContextDomain> ${sparqlLiteral(d)} . }`);
    }
    for (const w of normalizedWallets) {
      matchBranches.push(`{ ?s <${NS}wallet> ${sparqlLiteral(w)} . }`);
      matchBranches.push(`{ ?s <${NS}banContextWallet> ${sparqlLiteral(w)} . }`);
    }
    for (const p of normalizedPatterns) {
      matchBranches.push(`{ ?s <${NS}scamPattern> ${sparqlLiteral(p)} . }`);
      matchBranches.push(`{ ?s <${NS}banContextPattern> ${sparqlLiteral(p)} . }`);
    }

    const sparql = `${this.scalarSelectClause()} WHERE { GRAPH ?g {
      ${matchBranches.join(' UNION ')}
      ${this.scalarOptionalClauses()}
    } } LIMIT ${bound}`;

    const scalarRows = await this.sparqlQuery(sparql);
    const subjects = scalarRows.filter((r) => !isSyntheticTestRow(r)).map((r) => cleanRdfValue(r.s)).filter(Boolean);
    const detailRows = await this.fetchSubjectDetails(subjects);
    const records = resolveRecordsFromRows(scalarRows, detailRows, { curatorIssuer: this.curatorIssuer });
    const activeRecords = records.filter((r) => !r.retracted);
    const retractions = records.filter((r) => r.retracted);
    const campaigns = activeRecords.filter((r) => r.eventType === 'fraud_campaign' || r.observedAction === 'campaign_detected');
    const communities = new Set(activeRecords.map((r) => r.communityToken).filter(Boolean));
    const { indicators, evidenceClasses, reasons, banContexts } = aggregateIndicators(activeRecords);

    let riskTier = 'no_record';
    let recommendedPosture = 'unknown_not_safe';
    if (activeRecords.length === 0 && retractions.length > 0) {
      riskTier = 'retracted';
      recommendedPosture = 'clear_retracted';
    } else if (activeRecords.length > 0) {
      const hasCampaignOrConfirmed = campaigns.length > 0
        || activeRecords.some((r) => r.claimLevel === 'confirmed_scam' || r.claimLevel === 'high_confidence_flag' || r.confidence >= 80);
      if (hasCampaignOrConfirmed || communities.size >= 2) {
        riskTier = 'high_confidence_scam';
        recommendedPosture = 'block_or_escalate';
      } else {
        riskTier = 'reported_or_contextual';
        recommendedPosture = 'warn_and_review';
      }
    }

    return {
      contextGraphId: this.connection.contextGraphId,
      memoryLayer: 'shared-working-memory',
      verifiableMemoryEnabled: false,
      query: { domains: normalizedDomains, wallets: normalizedWallets, patterns: normalizedPatterns },
      matched: activeRecords.length > 0,
      riskTier,
      recommendedPosture,
      summary: {
        totalRecords: records.length,
        activeRecords: activeRecords.length,
        retractedRecords: retractions.length,
        campaignsCount: campaigns.length,
        distinctCommunities: communities.size,
        curatorAttributedRecords: activeRecords.filter((r) => r.curatorAttributed).length
      },
      indicators,
      campaigns,
      banContexts,
      reasons,
      evidenceClasses,
      records: activeRecords,
      retractions,
      caveats: [...DEFAULT_CAVEATS]
    };
  }

  async listRecentBans({ days = 30, limit = 25 } = {}) {
    const bound = clampLimit(limit, 25, 100);
    const windowDays = Math.max(1, Math.min(365, Number(days) || 30));
    const cutoffMs = Date.now() - windowDays * 24 * 60 * 60 * 1000;
    const sparql = `${this.scalarSelectClause()} WHERE { GRAPH ?g {
      { ?s <${NS}eventType> "ban_executed" . }
      UNION
      { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "ban" . }
      ${this.scalarOptionalClauses()}
    } } ORDER BY DESC(?created) LIMIT ${Math.min(200, bound * 3)}`;

    const scalarRows = await this.sparqlQuery(sparql);
    const subjects = scalarRows.filter((r) => !isSyntheticTestRow(r)).map((r) => cleanRdfValue(r.s)).filter(Boolean);
    const detailRows = await this.fetchSubjectDetails(subjects);
    const resolved = resolveRecordsFromRows(scalarRows, detailRows, { curatorIssuer: this.curatorIssuer })
      .filter((r) => !r.retracted)
      .filter((r) => {
        const ms = parseIsoMs(r.createdAt);
        return !ms || ms >= cutoffMs;
      })
      .slice(0, bound);

    const distinctCommunities = new Set(resolved.map((r) => r.communityToken).filter(Boolean)).size;
    return {
      contextGraphId: this.connection.contextGraphId,
      memoryLayer: 'shared-working-memory',
      verifiableMemoryEnabled: false,
      days: windowDays,
      count: resolved.length,
      distinctCommunities,
      records: resolved,
      caveats: [...DEFAULT_CAVEATS]
    };
  }

  async listCampaigns({ limit = 20 } = {}) {
    const bound = clampLimit(limit, 20, 100);
    const sparql = `SELECT DISTINCT ?g ?s ?eventType ?claimId ?claimRevision ?claimState ?claimLevel ?scamType ?confidence ?observedAction ?inferredFinding ?curatorIssuer ?communityToken ?created ?expiresAt ?campaignStatus ?campaignEventCount ?campaignCommunityCount ?campaignActorCount ?testMode WHERE { GRAPH ?g {
      { ?s <${NS}eventType> "fraud_campaign" . }
      UNION
      { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "campaign_detected" . }
      ${this.scalarOptionalClauses()}
      OPTIONAL { ?s <${NS}campaignStatus> ?campaignStatus . }
      OPTIONAL { ?s <${NS}campaignEventCount> ?campaignEventCount . }
      OPTIONAL { ?s <${NS}campaignCommunityCount> ?campaignCommunityCount . }
      OPTIONAL { ?s <${NS}campaignActorCount> ?campaignActorCount . }
    } } ORDER BY DESC(?created) LIMIT ${bound}`;

    const scalarRows = await this.sparqlQuery(sparql);
    const subjects = scalarRows.filter((r) => !isSyntheticTestRow(r)).map((r) => cleanRdfValue(r.s)).filter(Boolean);
    const detailRows = await this.fetchSubjectDetails(subjects);
    const extraMeta = new Map();
    for (const row of scalarRows) {
      const s = cleanRdfValue(row.s);
      if (!s) continue;
      extraMeta.set(s, {
        campaignStatus: cleanRdfValue(row.campaignStatus),
        campaignEventCount: numVal(row.campaignEventCount),
        campaignCommunityCount: numVal(row.campaignCommunityCount),
        campaignActorCount: numVal(row.campaignActorCount)
      });
    }
    const records = resolveRecordsFromRows(scalarRows, detailRows, { curatorIssuer: this.curatorIssuer })
      .filter((r) => !r.retracted)
      .slice(0, bound)
      .map((r) => ({
        ...r,
        ...(extraMeta.get(r.subject) || {})
      }));

    return {
      contextGraphId: this.connection.contextGraphId,
      memoryLayer: 'shared-working-memory',
      verifiableMemoryEnabled: false,
      count: records.length,
      campaigns: records,
      caveats: [...DEFAULT_CAVEATS]
    };
  }

  async graphStats() {
    const qTotal = `SELECT (COUNT(DISTINCT ?s) AS ?totalEvents) WHERE { GRAPH ?g {
      ?s <${NS}eventType> ?et .
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
      FILTER NOT EXISTS { ?s <${NS}claimId> ${sparqlLiteral(SYNTHETIC_FIXTURE_CLAIM)} . }
    } }`;
    const qCommunityEvidence = `SELECT (COUNT(DISTINCT ?s) AS ?communityEvidenceRecords) WHERE { GRAPH ?g {
      ?s <${NS}eventType> "community_evidence" .
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
      FILTER NOT EXISTS { ?s <${NS}claimId> ${sparqlLiteral(SYNTHETIC_FIXTURE_CLAIM)} . }
    } }`;
    const qBans = `SELECT (COUNT(DISTINCT ?s) AS ?banRecords) WHERE { GRAPH ?g {
      { ?s <${NS}eventType> "ban_executed" . }
      UNION
      { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "ban" . }
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
      FILTER NOT EXISTS { ?s <${NS}claimId> ${sparqlLiteral(SYNTHETIC_FIXTURE_CLAIM)} . }
    } }`;
    const qCampaigns = `SELECT (COUNT(DISTINCT ?s) AS ?campaigns) WHERE { GRAPH ?g {
      { ?s <${NS}eventType> "fraud_campaign" . }
      UNION
      { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "campaign_detected" . }
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
      FILTER NOT EXISTS { ?s <${NS}claimId> ${sparqlLiteral(SYNTHETIC_FIXTURE_CLAIM)} . }
    } }`;
    const qCommunities = `SELECT (COUNT(DISTINCT ?comm) AS ?distinctCommunities) WHERE { GRAPH ?g {
      ?s <${NS}communityToken> ?comm .
      FILTER(?comm != "")
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
    } }`;
    const qDomains = `SELECT (COUNT(DISTINCT ?dom) AS ?distinctDomains) WHERE { GRAPH ?g {
      { ?s <${NS}scamDomain> ?dom . } UNION { ?s <${NS}exactHostname> ?dom . } UNION { ?s <${NS}banContextDomain> ?dom . }
      FILTER(?dom != "")
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
    } }`;
    const qWallets = `SELECT (COUNT(DISTINCT ?wal) AS ?distinctWallets) WHERE { GRAPH ?g {
      { ?s <${NS}wallet> ?wal . } UNION { ?s <${NS}banContextWallet> ?wal . }
      FILTER(?wal != "")
      FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
    } }`;

    const [rTotal, rCe, rBans, rCampaigns, rCommunities, rDomains, rWallets] = await Promise.all([
      this.sparqlQuery(qTotal),
      this.sparqlQuery(qCommunityEvidence),
      this.sparqlQuery(qBans),
      this.sparqlQuery(qCampaigns),
      this.sparqlQuery(qCommunities),
      this.sparqlQuery(qDomains),
      this.sparqlQuery(qWallets)
    ]);
    return {
      contextGraphId: this.connection.contextGraphId,
      memoryLayer: 'shared-working-memory',
      verifiableMemoryEnabled: false,
      curatorIssuer: this.connection.curatorIssuer,
      totalEvents: numVal(rTotal[0]?.totalEvents),
      banRecords: numVal(rBans[0]?.banRecords),
      communityEvidenceRecords: numVal(rCe[0]?.communityEvidenceRecords),
      campaigns: numVal(rCampaigns[0]?.campaigns),
      distinctCommunities: numVal(rCommunities[0]?.distinctCommunities),
      distinctDomains: numVal(rDomains[0]?.distinctDomains),
      distinctWallets: numVal(rWallets[0]?.distinctWallets)
    };
  }
}
