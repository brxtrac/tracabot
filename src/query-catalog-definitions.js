import { createHash } from 'node:crypto';
import {
  DEFAULT_PUBLIC_CONTEXT_GRAPH,
  PUBLIC_HASH_SPEC
} from './public-identifiers.js';

const NS = 'https://tracabot.org/ontology#';
const DCTERMS_CREATED = 'http://purl.org/dc/terms/created';
const PROFILE_NS = 'http://dkg.io/ontology/profile/';
const SCHEMA_NS = 'http://schema.org/';
const RDF_TYPE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';
const XSD_INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';

export const TRACABOT_QUERY_CATALOG_SLUG = 'tracabot-scam-intel';
export const TRACABOT_QUERY_CATALOG_NAME = 'TRACaBot Telegram Scam Intelligence';
export const TRACABOT_QUERY_CATALOG_DESCRIPTION = 'Parameterized SPARQL queries for looking up Telegram scammer context, bans, domains, wallets, and active campaigns in TRACaBot Shared Working Memory.';

export const TRACABOT_CATALOG_QUERIES = Object.freeze([
  Object.freeze({
    rank: 1,
    name: 'Lookup Telegram user by public hash',
    description: `Look up TRACaBot Shared Working Memory records for an exact Telegram user via keyless SHA-256 hash (${PUBLIC_HASH_SPEC.user.formula}).`,
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'userHash',
        type: 'string',
        label: 'Public Telegram user hash',
        description: 'Keyless deterministic hash formatted as tg_uid_sha256:v1:<64-hex>.',
        required: true
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimRevision ?claimState ?claimLevel ?observedAction ?inferredFinding ?verificationMethod ?curatorIssuer ?communityToken ?created ?banContextCategory ?domain ?wallet ?pattern ?reason WHERE { GRAPH ?g {
  { ?s <${NS}publicTargetHash> {{userHash}} . } UNION { ?s <${NS}publicActorHash> {{userHash}} . }
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimRevision> ?claimRevision . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
  OPTIONAL { ?s <${NS}inferredFinding> ?inferredFinding . }
  OPTIONAL { ?s <${NS}verificationMethod> ?verificationMethod . }
  OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
  OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  OPTIONAL { ?s <${NS}banContextCategory> ?banContextCategory . }
  OPTIONAL { { ?s <${NS}scamDomain> ?domain . } UNION { ?s <${NS}exactHostname> ?domain . } UNION { ?s <${NS}banContextDomain> ?domain . } }
  OPTIONAL { { ?s <${NS}wallet> ?wallet . } UNION { ?s <${NS}banContextWallet> ?wallet . } }
  OPTIONAL { { ?s <${NS}scamPattern> ?pattern . } UNION { ?s <${NS}banContextPattern> ?pattern . } }
  OPTIONAL { ?s <${NS}evidenceReason> ?reason . }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
} } ORDER BY DESC(?created) LIMIT 50`
  }),
  Object.freeze({
    rank: 2,
    name: 'Lookup Telegram alias by public hash',
    description: `Look up TRACaBot Shared Working Memory context matching a Telegram @username or display alias hash (${PUBLIC_HASH_SPEC.alias.formula}). Alias matches are non-unique context only.`,
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'aliasHash',
        type: 'string',
        label: 'Public Telegram alias hash',
        description: 'Keyless deterministic alias hash formatted as tg_alias_sha256:v1:<64-hex>.',
        required: true
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimState ?claimLevel ?observedAction ?publicTargetHash ?curatorIssuer ?communityToken ?created ?banContextCategory ?domain ?wallet ?pattern WHERE { GRAPH ?g {
  ?s <${NS}publicAliasHash> {{aliasHash}} .
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
  OPTIONAL { ?s <${NS}publicTargetHash> ?publicTargetHash . }
  OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
  OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  OPTIONAL { ?s <${NS}banContextCategory> ?banContextCategory . }
  OPTIONAL { { ?s <${NS}scamDomain> ?domain . } UNION { ?s <${NS}exactHostname> ?domain . } UNION { ?s <${NS}banContextDomain> ?domain . } }
  OPTIONAL { { ?s <${NS}wallet> ?wallet . } UNION { ?s <${NS}banContextWallet> ?wallet . } }
  OPTIONAL { { ?s <${NS}scamPattern> ?pattern . } UNION { ?s <${NS}banContextPattern> ?pattern . } }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
} } ORDER BY DESC(?created) LIMIT 50`
  }),
  Object.freeze({
    rank: 3,
    name: 'Lookup scam domain context',
    description: 'Look up all bans, findings, and campaigns associated with a normalized hostname or phishing domain.',
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'domain',
        type: 'string',
        label: 'Normalized hostname',
        description: 'Lowercase domain without scheme or leading www., e.g. drainer.example',
        required: true
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimState ?claimLevel ?observedAction ?inferredFinding ?curatorIssuer ?communityToken ?created ?publicTargetHash ?wallet ?pattern ?reason WHERE { GRAPH ?g {
  { ?s <${NS}scamDomain> {{domain}} . }
  UNION { ?s <${NS}exactHostname> {{domain}} . }
  UNION { ?s <${NS}banContextDomain> {{domain}} . }
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
  OPTIONAL { ?s <${NS}inferredFinding> ?inferredFinding . }
  OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
  OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  OPTIONAL { ?s <${NS}publicTargetHash> ?publicTargetHash . }
  OPTIONAL { { ?s <${NS}wallet> ?wallet . } UNION { ?s <${NS}banContextWallet> ?wallet . } }
  OPTIONAL { { ?s <${NS}scamPattern> ?pattern . } UNION { ?s <${NS}banContextPattern> ?pattern . } }
  OPTIONAL { ?s <${NS}evidenceReason> ?reason . }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
} } ORDER BY DESC(?created) LIMIT 50`
  }),
  Object.freeze({
    rank: 4,
    name: 'Lookup scam wallet context',
    description: 'Look up all TRACaBot bans, findings, and campaigns linked to a wallet address.',
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'wallet',
        type: 'string',
        label: 'Wallet address',
        description: 'Lowercase EVM 0x address or exact BTC/TRON/Solana wallet address.',
        required: true
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimState ?claimLevel ?observedAction ?inferredFinding ?curatorIssuer ?communityToken ?created ?publicTargetHash ?domain ?pattern ?reason WHERE { GRAPH ?g {
  { ?s <${NS}wallet> {{wallet}} . }
  UNION { ?s <${NS}banContextWallet> {{wallet}} . }
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
  OPTIONAL { ?s <${NS}inferredFinding> ?inferredFinding . }
  OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
  OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  OPTIONAL { ?s <${NS}publicTargetHash> ?publicTargetHash . }
  OPTIONAL { { ?s <${NS}scamDomain> ?domain . } UNION { ?s <${NS}exactHostname> ?domain . } UNION { ?s <${NS}banContextDomain> ?domain . } }
  OPTIONAL { { ?s <${NS}scamPattern> ?pattern . } UNION { ?s <${NS}banContextPattern> ?pattern . } }
  OPTIONAL { ?s <${NS}evidenceReason> ?reason . }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
} } ORDER BY DESC(?created) LIMIT 50`
  }),
  Object.freeze({
    rank: 5,
    name: 'Recent Telegram bans and scammer records',
    description: 'List the most recent non-test Telegram ban and enforcement context records in Shared Working Memory.',
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'limit',
        type: 'integer',
        label: 'Maximum rows',
        description: 'Number of ban records to return.',
        defaultValue: 25
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimState ?claimLevel ?observedAction ?publicTargetHash ?curatorIssuer ?communityToken ?created ?banContextCategory WHERE { GRAPH ?g {
  { ?s <${NS}eventType> "ban_executed" . }
  UNION { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "ban" . }
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}observedAction> ?observedAction . }
  OPTIONAL { ?s <${NS}publicTargetHash> ?publicTargetHash . }
  OPTIONAL { ?s <${NS}curatorIssuer> ?curatorIssuer . }
  OPTIONAL { ?s <${NS}communityToken> ?communityToken . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  OPTIONAL { ?s <${NS}banContextCategory> ?banContextCategory . }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
  FILTER NOT EXISTS { ?s <${NS}claimId> "claim_a14f3aba74600cd03d8f28b9" . }
} } ORDER BY DESC(?created) LIMIT {{limit}}`
  }),
  Object.freeze({
    rank: 6,
    name: 'Active Telegram scam campaigns',
    description: 'List coordinated Telegram scam campaigns detected across communities with exact hostnames and indicators.',
    subGraph: '__context_graph',
    view: 'shared-working-memory',
    parameters: [
      {
        name: 'limit',
        type: 'integer',
        label: 'Maximum campaigns',
        description: 'Number of campaign records to return.',
        defaultValue: 20
      }
    ],
    sparql: `SELECT DISTINCT ?s ?eventType ?claimId ?claimState ?claimLevel ?campaignStatus ?campaignEventCount ?campaignCommunityCount ?exactHostname ?created WHERE { GRAPH ?g {
  { ?s <${NS}eventType> "fraud_campaign" . }
  UNION { ?s <${NS}eventType> "community_evidence" ; <${NS}observedAction> "campaign_detected" . }
  OPTIONAL { ?s <${NS}eventType> ?eventType . }
  OPTIONAL { ?s <${NS}claimId> ?claimId . }
  OPTIONAL { ?s <${NS}claimState> ?claimState . }
  OPTIONAL { ?s <${NS}claimLevel> ?claimLevel . }
  OPTIONAL { ?s <${NS}campaignStatus> ?campaignStatus . }
  OPTIONAL { ?s <${NS}campaignEventCount> ?campaignEventCount . }
  OPTIONAL { ?s <${NS}campaignCommunityCount> ?campaignCommunityCount . }
  OPTIONAL { ?s <${NS}exactHostname> ?exactHostname . }
  OPTIONAL { ?s <${DCTERMS_CREATED}> ?created . }
  FILTER NOT EXISTS { ?s <${NS}testMode> "true" . }
} } ORDER BY DESC(?created) LIMIT {{limit}}`
  })
]);

function queryCatalogSlug(value = '') {
  const slug = String(value || '')
    .trim()
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug || 'saved-query';
}

function sha256Hex(value = '') {
  return createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function normalizeParameters(parameters = []) {
  return (Array.isArray(parameters) ? parameters : []).map((param) => {
    const out = { name: param.name, type: param.type };
    if (param.label) out.label = param.label;
    if (param.description) out.description = param.description;
    if (param.defaultValue !== undefined) out.defaultValue = param.defaultValue;
    return out;
  });
}

function literal(value) {
  return JSON.stringify(String(value));
}

function intLiteral(value) {
  return `"${Number(value)}"^^<${XSD_INTEGER}>`;
}

/**
 * Local zero-dependency builder matching @origintrail-official/dkg-core/query-catalog's
 * RDF triple format for Context Graph profile query catalogs.
 */
export function buildCatalogQuads(contextGraphId = DEFAULT_PUBLIC_CONTEXT_GRAPH, queryDef = {}) {
  const subGraph = queryDef.subGraph || '__context_graph';
  const catalogSlug = TRACABOT_QUERY_CATALOG_SLUG;
  const catalogName = TRACABOT_QUERY_CATALOG_NAME;
  const catalogDescription = TRACABOT_QUERY_CATALOG_DESCRIPTION;
  const catalogRank = 10;
  const parameters = normalizeParameters(queryDef.parameters);
  const identity = JSON.stringify({
    subGraph,
    catalogSlug,
    name: queryDef.name,
    description: queryDef.description,
    sparql: queryDef.sparql,
    resultColumn: queryDef.resultColumn,
    rank: queryDef.rank,
    parameters,
    view: queryDef.view
  });
  const slug = `${queryCatalogSlug(queryDef.name)}-${sha256Hex(identity)}`;
  const catalogUri = `urn:dkg:profile:${encodeURIComponent(contextGraphId)}:catalog:${encodeURIComponent(catalogSlug)}`;
  const queryUri = `urn:dkg:profile:${encodeURIComponent(contextGraphId)}:query:${encodeURIComponent(slug)}`;
  const scopeGraph = subGraph === '__context_graph'
    ? `did:dkg:context-graph:${contextGraphId}`
    : `did:dkg:context-graph:${contextGraphId}/${subGraph}`;

  const quads = [
    { subject: catalogUri, predicate: RDF_TYPE, object: `${PROFILE_NS}QueryCatalog`, graph: '' },
    { subject: catalogUri, predicate: `${PROFILE_NS}scopeGraph`, object: scopeGraph, graph: '' },
    { subject: catalogUri, predicate: `${PROFILE_NS}forSubGraph`, object: literal(subGraph), graph: '' },
    { subject: catalogUri, predicate: `${PROFILE_NS}displayName`, object: literal(catalogName), graph: '' },
    { subject: catalogUri, predicate: `${PROFILE_NS}rank`, object: intLiteral(catalogRank), graph: '' },
    { subject: catalogUri, predicate: `${SCHEMA_NS}description`, object: literal(catalogDescription), graph: '' },
    { subject: queryUri, predicate: RDF_TYPE, object: `${PROFILE_NS}SavedQuery`, graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}scopeGraph`, object: scopeGraph, graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}forSubGraph`, object: literal(subGraph), graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}inCatalog`, object: catalogUri, graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}displayName`, object: literal(queryDef.name), graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}sparqlQuery`, object: literal(queryDef.sparql), graph: '' },
    { subject: queryUri, predicate: `${PROFILE_NS}rank`, object: intLiteral(queryDef.rank), graph: '' }
  ];
  if (queryDef.description) {
    quads.push({ subject: queryUri, predicate: `${SCHEMA_NS}description`, object: literal(queryDef.description), graph: '' });
  }
  if (queryDef.resultColumn) {
    quads.push({ subject: queryUri, predicate: `${PROFILE_NS}resultColumn`, object: literal(queryDef.resultColumn), graph: '' });
  }
  if (parameters.length > 0) {
    quads.push({
      subject: queryUri,
      predicate: `${PROFILE_NS}queryParameters`,
      object: literal(JSON.stringify(parameters)),
      graph: ''
    });
  }
  if (queryDef.view) {
    quads.push({
      subject: queryUri,
      predicate: `${PROFILE_NS}executionView`,
      object: literal(queryDef.view),
      graph: ''
    });
  }
  return {
    slug,
    catalogUri,
    queryUri,
    scopeGraph,
    parameters,
    quads
  };
}
