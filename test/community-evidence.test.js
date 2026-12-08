import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventStore } from '../src/store.js';
import {
  COMMUNITY_EVIDENCE_SCHEMA,
  banEvidenceRecord,
  banWithdrawalRecord,
  botBanEvidenceRecord,
  botBanWithdrawalRecord,
  campaignEvidenceRecord,
  enqueueCommunityEvidence,
  formatCommunityCheck,
  projectCommunityEvidence,
  reconcileCommunityEvidence,
  reportEvidenceRecord,
  REPORT_PUBLICATION_POLICY_VERSION,
  sharingConsentFor,
  validateGraphProjection
} from '../src/community-evidence.js';
import { publicTelegramAliasHash, publicTelegramUserHash } from '../src/public-identifiers.js';
import { curateForwardedReports } from '../src/forwarded-curator.js';
import { DkgClient } from '../src/dkg-client.js';

const CONFIG = {
  agentDid: 'did:dkg:agent:test',
  instanceId: 'instance-test',
  policyId: 'default',
  artifactOptOutChats: [],
  shareConsentChats: ['-1001'],
  hostedGroupAllowlist: ['-1002'],
  graphProjection: true,
  dkgWrites: true,
  graphProjectionBatch: 5,
  graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
  graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
  graphProjectionAuthToken: 't'.repeat(32)
};

function makeStore() {
  return new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-community-evidence-')), 'events.sqlite'));
}

function report(overrides = {}) {
  return {
    report_id: 'fwd_abc1234567890abc',
    target_user_id: '777',
    origin_type: 'group_reply_user',
    content_fingerprint: 'a'.repeat(64),
    content_text: 'Official support asks you to verify wallet 0x1111111111111111111111111111111111111111 now',
    content_truncated: false,
    status: 'pending',
    created_at: '2026-11-15T10:00:00.000Z',
    metadata_expires_at: '2027-05-14T10:00:00.000Z',
    source_chat_id: '-1001',
    assessment: {
      score: 72,
      contentScore: 72,
      indicators: ['impersonation', 'wallet-request'],
      attribution: { attributable: true, limitation: 'origin only; intent not proven' },
      priorEvidence: { lookup: 'available' },
      corroboration: { count: 0 }
    },
    curation: { status: 'assessed', category: 'possible_scam_attempt', reasons: ['content indicators: impersonation, wallet-request'] },
    ...overrides
  };
}

function banEvent(overrides = {}) {
  return {
    id: 'event-ban-1',
    event_type: 'ban_executed',
    timestamp: '2026-11-15T10:05:00.000Z',
    chat: { id: '-1001' },
    user: { id: '777' },
    payload: {
      target: { id: '777' },
      occurred_at: '2026-11-15T10:05:00.000Z',
      reason_provided: false,
      ban_context: { category: 'suspected_scam', observed_message_count: 2, partial: false, causal_link: 'unverified', indicators: { domains: ['evil.example'] } }
    },
    ...overrides
  };
}

test('report record is data-minimized and passes the final projection validator', () => {
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(record.schema_version, COMMUNITY_EVIDENCE_SCHEMA);
  assert.equal(record.subject.type, 'telegram_user');
  assert.equal(record.subject.exact, '777');
  assert.equal(record.subject.identity_certainty, 'exact_stable_id');
  assert.equal(record.evidence.observed_action, 'report_submitted');
  assert.equal(record.evidence.inferred_finding, 'none');
  assert.equal(record.authority.authority_class, 'curator_promotion');
  assert.equal(record.authority.admin_verified, false);
  assert.equal(record.authority.human_verified, false);
  assert.equal(record.evidence.safe_excerpt, '');
  assert.equal(validateGraphProjection(record).ok, true);
  const serialized = JSON.stringify(record);
  assert.equal(serialized.includes('Official support asks'), false);
  assert.equal(serialized.includes('reporter'), false);
});

test('validator rejects forged authority, unknown fields, unsupported audience, private fields and unsafe excerpts', () => {
  const base = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(validateGraphProjection({ ...base, authority: { ...base.authority, admin_verified: true } }).ok, false);
  assert.equal(validateGraphProjection({ ...base, authority: { ...base.authority, authority_class: 'admin_verified' } }).ok, false);
  assert.equal(validateGraphProjection({ ...base, authority: { ...base.authority, issuer: 'did:dkg:agent:forged' } }, { expectedIssuer: CONFIG.agentDid }).ok, false);
  assert.equal(validateGraphProjection({ ...base, scope: { ...base.scope, audience: 'public' } }).ok, false);
  assert.equal(validateGraphProjection({ ...base, reporter_id: '42' }).ok, false);
  assert.equal(validateGraphProjection({ ...base, forged_admin: true }).ok, false);
  assert.equal(validateGraphProjection({ ...base, evidence: { ...base.evidence, excerpt_permitted: true, safe_excerpt: 'email a@b.com' } }).ok, false);
  assert.equal(validateGraphProjection({ ...base, scope: { ...base.scope, consent: 'none' } }).ok, false);
});

test('optional excerpt is sanitized before it can be projected', () => {
  const record = reportEvidenceRecord(report({
    content_text: 'Contact a@b.com or +1 555 123 4567 and see https://claim.example/path?token=secret @suspect now'
  }), { config: CONFIG, excerptPermitted: true });
  assert.equal(record.evidence.excerpt_permitted, true);
  assert.equal(/a@b\.com|555|token=secret|@suspect|https?:\/\//.test(record.evidence.safe_excerpt), false);
  assert.equal(validateGraphProjection(record).ok, true);
});

test('native ban keeps the reason unknown, observed action separate, and never asserts admin verification', () => {
  const record = banEvidenceRecord(banEvent(), { config: CONFIG });
  assert.equal(record.subject.exact, '777');
  assert.equal(record.evidence.observed_action, 'ban');
  assert.equal(record.evidence.inferred_finding, 'none');
  assert.equal(record.authority.admin_verified, false);
  assert.equal(record.authority.verification, 'telegram_chat_member_actor');
  assert.match(record.evidence.reasons.join(' '), /reason was not provided/);
  assert.match(record.evidence.reasons.join(' '), /not the cause/);
  assert.equal(validateGraphProjection(record).ok, true);
});

test('unban appends a withdrawal revision instead of deleting history', () => {
  const ban = banEvidenceRecord(banEvent(), { config: CONFIG });
  const withdrawal = banWithdrawalRecord({ banEvent: banEvent(), unbanEvent: { payload: { occurred_at: '2026-11-15T11:00:00.000Z' } }, config: CONFIG });
  assert.equal(withdrawal.revision, 2);
  assert.equal(withdrawal.state, 'withdrawn');
  assert.equal(withdrawal.correction.corrects_claim_id, ban.claim_id);
  assert.equal(validateGraphProjection(withdrawal).ok, true);
});

test('human report review and reversal use later revisions rather than rewriting history', () => {
  const reviewed = reportEvidenceRecord(report({ status: 'substantiated' }), { config: CONFIG });
  assert.equal(reviewed.revision, 2);
  assert.equal(reviewed.state, 'active');
  assert.equal(reviewed.authority.human_verified, true);
  assert.equal(reviewed.authority.verification, 'local_human_review');
  assert.equal(reviewed.correction.supersedes_revision, 1);
  assert.equal(validateGraphProjection(reviewed).ok, true);
  const reversed = reportEvidenceRecord(report({ status: 'reversed' }), { config: CONFIG });
  assert.equal(reversed.revision, 3);
  assert.equal(reversed.state, 'withdrawn');
  assert.equal(reversed.correction.supersedes_revision, 2);
  assert.equal(validateGraphProjection(reversed).ok, true);
});

test('explicit consent is required; opt-out and local revocation win', () => {
  const store = makeStore();
  assert.equal(sharingConsentFor('-1001', { config: { ...CONFIG, shareConsentChats: [] }, store }), false);
  assert.equal(sharingConsentFor('-1001', { config: CONFIG, store }), true);
  assert.equal(sharingConsentFor('-1001', { config: { ...CONFIG, artifactOptOutChats: ['-1001'] }, store }), false);
  assert.equal(sharingConsentFor('-1002', { config: CONFIG, store }), false);
  store.setCommunityShareConsent({ chatId: '-1002', consent: true, updatedBy: '1' });
  assert.equal(sharingConsentFor('-1002', { config: CONFIG, store }), true);
  store.setCommunityShareConsent({ chatId: '-1001', consent: false, updatedBy: '1' });
  assert.equal(sharingConsentFor('-1001', { config: CONFIG, store }), false);
});

test('projection is disabled by default and still blocks missing consent when enabled', () => {
  const store = makeStore();
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record, config: { ...CONFIG, graphProjection: false } }).enqueued, false);
  assert.equal(enqueueCommunityEvidence({ store, record, config: { ...CONFIG, shareConsentChats: [] } }).enqueued, false);
  assert.equal(store.communityEvidenceStats().pending || 0, 0);
});

test('enabled outbox writes a sanitized event, is idempotent, and reports a durable state', async () => {
  const store = makeStore();
  const writes = [];
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent(event, options = {}) { writes.push(event); return { eventId: event.id, graph: `did:dkg:context-graph:${options.graph || CONFIG.graphProjectionGraph}/_shared_memory` }; }
  };
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).enqueued, true);
  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).duplicate, true);
  const result = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(result.processed, 1);
  assert.equal(writes.length, 1);
  const payload = writes[0].payload;
  assert.equal(payload.consent_to_share, true);
  assert.equal(payload.subject_exact, '');
  assert.equal(Object.hasOwn(payload, 'content_text'), false);
  assert.equal(Object.hasOwn(payload, 'target_user_id'), false);
  assert.equal(Object.hasOwn(payload, 'reporter_id'), false);
  assert.equal(JSON.stringify(payload).includes('Official support asks'), false);
  assert.equal(store.communityEvidenceStats().sent, 1);
});

test('a crash between outbox claim and delivery is reclaimed after the sending lease', () => {
  const store = makeStore();
  const now = Date.now();
  const outboxId = `claim_${'a'.repeat(24)}:r1`;
  store.enqueueCommunityEvidence({
    outboxId,
    record: { claim_id: `claim_${'a'.repeat(24)}`, revision: 1, state: 'active' },
    now
  });
  assert.equal(store.claimCommunityEvidence({ outboxId, now }), true);
  assert.equal(store.claimCommunityEvidence({ outboxId, now: now + 9 * 60 * 1000 }), false);
  const due = store.listCommunityEvidenceDue({ now: now + 11 * 60 * 1000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].status, 'sending');
  assert.equal(store.claimCommunityEvidence({ outboxId, now: now + 11 * 60 * 1000 }), true);
});

test('the DKG serializer filters private predicates and raw report content', async () => {
  const store = makeStore();
  let quads = [];
  const adapter = {
    async createContextGraph() { return { ok: true }; },
    async createKnowledgeAsset(contextGraph, name, options) {
      quads = options.quads;
      return { graph: `did:dkg:context-graph:${contextGraph}/_shared_memory`, triplesWritten: quads.length };
    },
    async getAgentIdentity() {
      return { ok: true, identity: { agentDid: CONFIG.graphProjectionIssuer } };
    },
    async listContextGraphs() {
      return { contextGraphs: [{ id: CONFIG.graphProjectionGraph, accessPolicy: 'public', subscribed: true, curator: CONFIG.graphProjectionIssuer }] };
    }
  };
  const dkgConfig = {
    contextGraph: 'tracabot',
    dkgPseudonymKey: 'p'.repeat(32),
    dkgWrites: true,
    dkgPublishVerified: false,
    agentDid: 'did:dkg:agent:test',
    graphProjectionGraph: CONFIG.graphProjectionGraph,
    graphProjectionIssuer: CONFIG.graphProjectionIssuer,
    graphProjectionAuthToken: CONFIG.graphProjectionAuthToken,
    telegramTimeoutMs: 30000
  };
  const dkg = new DkgClient(dkgConfig, { adapterClient: adapter, projectionAdapterClient: adapter });
  const record = reportEvidenceRecord(report({
    content_text: 'reach me at reporter@example.com or @reporter; target is 777',
    target_user_id: '777'
  }), { config: CONFIG, excerptPermitted: true });
  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).enqueued, true);
  const result = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(result.results[0].status, 'sent');
  const predicates = quads.map((quad) => String(quad.predicate));
  const values = quads.map((quad) => String(quad.object));
  for (const privatePredicate of ['telegramUserId', 'telegramChatId', 'messageText', 'sourceMessageTextExcerpt', 'targetUsername', 'reporterTelegramUserId']) {
    assert.equal(predicates.some((predicate) => predicate.endsWith(privatePredicate)), false, privatePredicate);
  }
  assert.equal(values.some((value) => value.includes('reporter@example.com') || value.includes('@reporter')), false);
  assert.equal(values.some((value) => value.includes('"777"')), false);
  assert.equal(predicates.some((predicate) => predicate.endsWith('claimId')), true);
  assert.equal(predicates.some((predicate) => predicate.endsWith('authorityClass')), true);
  assert.equal(predicates.some((predicate) => predicate.endsWith('curatorIssuer')), true);
  assert.equal(predicates.some((predicate) => predicate.endsWith('evidenceTier')), true);
});

test('delivery rechecks consent and withholds without calling the graph', async () => {
  const store = makeStore();
  let writes = 0;
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent() { writes += 1; return {}; }
  };
  const record = reportEvidenceRecord(report({ source_chat_id: '-1002' }), { config: CONFIG });
  store.setCommunityShareConsent({ chatId: '-1002', consent: true, updatedBy: '1' });
  assert.equal(enqueueCommunityEvidence({ store, record, config: { ...CONFIG, hostedGroupAllowlist: ['-1002'] } }).enqueued, true);
  store.setCommunityShareConsent({ chatId: '-1002', consent: false, updatedBy: '1' });
  const result = await projectCommunityEvidence({ store, dkg, config: { ...CONFIG, hostedGroupAllowlist: ['-1002'] }, now: Date.now() + 1000 });
  assert.equal(result.results[0].status, 'withheld');
  assert.equal(writes, 0);
  assert.equal(store.communityEvidenceStats().withheld, 1);
});

test('graph outage keeps local data and schedules a bounded retry', async () => {
  const store = makeStore();
  let calls = 0;
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent() { calls += 1; throw new Error('graph timeout'); }
  };
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  enqueueCommunityEvidence({ store, record, config: CONFIG });
  const first = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(first.results[0].status, 'error');
  assert.equal(store.communityEvidenceStats().error, 1);
  assert.equal(store.getForwardedReport('fwd_abc1234567890abc').found, false);
  assert.equal(calls, 1);
});

test('a marked group report projects without source consent; pre-policy reports stay local', async () => {
  const store = makeStore();
  const now = Date.now();
  const base = {
    reportId: 'fwd_group_aaaaaaaaaa',
    fingerprint: 'b'.repeat(64),
    submitterId: '5001',
    targetUserId: '777',
    originType: 'group_reply_user',
    originRef: 'msg_group',
    originDate: 1700000000,
    contentFingerprint: 'c'.repeat(64),
    contentText: 'official support verify wallet 0x1111111111111111111111111111111111111111',
    contentTruncated: false,
    sourceChatId: '-1001',
    assessment: { score: 60, contentScore: 60, indicators: ['impersonation'], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
  };
  assert.equal(store.admitForwardedReport({ report: base, limits: {}, now }).accepted, true);
  const dkg = { async queryProtectionEvidence() { return { ok: true, evidence: [] }; } };
  await curateForwardedReports({ store, dkg, config: { ...CONFIG, graphProjection: true }, now: now + 1000 });
  assert.equal(store.listCommunityEvidenceDue({ now: now + 2000 }).length, 0);

  const markedStore = makeStore();
  assert.equal(markedStore.admitForwardedReport({
    report: {
      ...base,
      reportId: 'fwd_group_marked0001',
      fingerprint: '1'.repeat(64),
      publicationPolicy: REPORT_PUBLICATION_POLICY_VERSION
    },
    limits: {},
    now
  }).accepted, true);
  await curateForwardedReports({ store: markedStore, dkg, config: { ...CONFIG, graphProjection: true }, now: now + 1000 });
  assert.equal(markedStore.listCommunityEvidenceDue({ now: now + 2000 }).length, 1);

  const privateStore = makeStore();
  assert.equal(privateStore.admitForwardedReport({
    report: { ...base, reportId: 'fwd_private_aaaaaaaa', fingerprint: 'd'.repeat(64), sourceChatId: '', originType: 'user' },
    limits: {},
    now
  }).accepted, true);
  await curateForwardedReports({ store: privateStore, dkg, config: { ...CONFIG, graphProjection: true }, now: now + 1000 });
  assert.equal(privateStore.communityEvidenceStats().pending || 0, 0);

  const weakStore = makeStore();
  assert.equal(weakStore.admitForwardedReport({
    report: { ...base, reportId: 'fwd_weak_aaaaaaaaaa', fingerprint: 'e'.repeat(64), contentText: 'hello there', contentFingerprint: 'f'.repeat(64), assessment: { score: 0, contentScore: 0, indicators: [], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } } },
    limits: {},
    now
  }).accepted, true);
  await curateForwardedReports({ store: weakStore, dkg, config: { ...CONFIG, graphProjection: true }, now: now + 1000 });
  assert.equal(weakStore.communityEvidenceStats().pending || 0, 0);
});

test('reconciliation requires exact identity and never turns unauthenticated graph context into high assurance', () => {
  const local = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '777' },
    reports: [report({ report_id: 'fwd_a', submitter_id: '1' }), report({ report_id: 'fwd_b', submitter_id: '2', target_user_id: '777' })],
    bans: [banEvent()],
    graphEvidence: [{ eventId: 'graph-1', exactActorMatch: true, claimLevel: 'confirmed_scam', publisherApprovalVerified: false, curatorAttributed: true }],
    history: []
  });
  assert.equal(local.tier, 'supported_suspicion');
  assert.equal(local.action, 'private_admin_review');
  assert.equal(local.graphStatus, 'curator_attributed_context');
  assert.equal(local.curatorAttributedGraphItems, 1);
  assert.equal(local.humanVerified, 0);
  assert.equal(formatCommunityCheck(local).includes('not confirmed'), true);
  assert.equal(formatCommunityCheck(local).includes('not curator-only'), true);

  const username = reconcileCommunityEvidence({ subject: { type: 'username', exact: '@x' } });
  assert.equal(username.tier, 'unknown');
  assert.equal(username.authenticatedGraphItems || 0, 0);

  const outage = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '888' },
    graphError: 'unavailable'
  });
  assert.equal(outage.graphStatus, 'unavailable');
  assert.equal(outage.tier, 'unknown');
  assert.match(outage.reasons.join(' '), /not assumed/);
});

test('repeated reports from one submitter are collected context, not independent local signals', () => {
  const sameReporter = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '777' },
    reports: [
      report({ report_id: 'fwd_same00000000001', submitter_id: '1' }),
      report({ report_id: 'fwd_same00000000002', submitter_id: '1', content_fingerprint: 'b'.repeat(64) })
    ],
    bans: [],
    history: []
  });
  assert.equal(sameReporter.localReports, 2);
  assert.equal(sameReporter.distinctReporters, 1);
  assert.equal(sameReporter.distinctLocalContributions, 1);
  assert.equal(sameReporter.tier, 'collected');
  assert.equal(sameReporter.action, 'collect');
  assert.match(formatCommunityCheck(sameReporter), /1 distinct reporter\(s\), 1 distinct local contribution\(s\)/);
  assert.doesNotMatch(formatCommunityCheck(sameReporter), /independent root/);

  const unknownReporters = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '777' },
    reports: [
      report({ report_id: 'fwd_unknown00000001', submitter_id: '' }),
      report({ report_id: 'fwd_unknown00000002', submitter_id: '', content_fingerprint: 'b'.repeat(64) })
    ],
    bans: [],
    history: []
  });
  assert.equal(unknownReporters.localReports, 2);
  assert.equal(unknownReporters.distinctReporters, 0);
  assert.equal(unknownReporters.distinctLocalContributions, 1);
  assert.equal(unknownReporters.tier, 'collected');
});

test('a local human review is the only high-assurance local tier; two bans alone stay review-only', () => {
  const reviewed = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '777' },
    reports: [report({ report_id: 'fwd_a', submitter_id: '1', status: 'substantiated' })],
    bans: [],
    history: []
  });
  assert.equal(reviewed.tier, 'high_assurance_local');
  assert.equal(reviewed.action, 'review_and_consider_local_action');
  assert.equal(reviewed.humanVerified, 1);

  const bansOnly = reconcileCommunityEvidence({
    subject: { type: 'telegram_user', exact: '777' },
    reports: [],
    bans: [banEvent(), banEvent({ id: 'event-ban-2', chat: { id: '-2002' } })],
    history: []
  });
  assert.equal(bansOnly.tier, 'supported_suspicion');
  assert.equal(bansOnly.humanVerified, 0);
  assert.equal(bansOnly.action, 'private_admin_review');
});

test('projection stays blocked without a configured public graph and never falls back', async () => {
  const store = makeStore();
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record, config: { ...CONFIG, graphProjectionGraph: '' } }).reason, 'projection_graph_not_configured');
  const writes = [];
  const dkg = {
    async verifyProjectionGraph() { return { ok: false, error: 'projection_graph_not_public' }; },
    async writeEvent() { writes.push('unexpected'); return {}; }
  };
  const result = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(result.disabled, true);
  assert.equal(result.reason, 'projection_graph_unverified');
  assert.equal(result.error, 'projection_graph_not_public');
  assert.equal(writes.length, 0);
});

test('projection delivery passes the configured public graph and never the legacy context graph', async () => {
  const store = makeStore();
  const writes = [];
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent(event, options) { writes.push({ event, options }); return { eventId: event.id, graph: `did:dkg:context-graph:${options.graph}/_shared_memory` }; }
  };
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).enqueued, true);
  const result = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(result.results[0].status, 'sent');
  assert.equal(writes[0].options.graph, CONFIG.graphProjectionGraph);
  assert.equal(writes[0].event.agentDid, CONFIG.graphProjectionIssuer);
  assert.equal(writes[0].event.payload.authority_class, 'curator_promotion');
  assert.equal(writes[0].event.payload.curator_issuer, CONFIG.graphProjectionIssuer);
});

test('a degraded working-memory fallback is never reported as shared synced', async () => {
  const store = makeStore();
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent(event) { return { eventId: event.id, swmDegraded: true, graph: `did:dkg:context-graph:${CONFIG.graphProjectionGraph}/_working_memory` }; }
  };
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  enqueueCommunityEvidence({ store, record, config: CONFIG });
  const result = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(result.results[0].status, 'error');
  assert.equal(store.communityEvidenceStats().sent || 0, 0);
  assert.equal(store.communityEvidenceStats().error, 1);
});

test('test-scoped projections are marked for final-selector exclusion', async () => {
  const store = makeStore();
  const writes = [];
  const dkg = {
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent(event) { writes.push(event); return { eventId: event.id }; }
  };
  const record = reportEvidenceRecord(report(), { config: CONFIG });
  enqueueCommunityEvidence({ store, record, config: CONFIG });
  await projectCommunityEvidence({ store, dkg, config: { ...CONFIG, testMode: true }, now: Date.now() + 1000 });
  assert.equal(writes[0].payload.test_mode, true);
});

test('campaignEvidenceRecord validates exact_stable_id domain/wallet projections and rejects invalid formats', () => {
  const validCampaign = campaignEvidenceRecord({
    campaignKey: 'domain:www.drop-scam.example',
    indicatorType: 'domain',
    indicatorValue: 'www.drop-scam.example',
    status: 'confirmed_campaign',
    confidence: 92,
    scamType: 'coordinated_campaign',
    exactHostnames: ['www.drop-scam.example'],
    wallets: ['T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb'],
    patterns: ['coordinated-scam-campaign'],
    independentRootCount: 2,
    adminVerifiedCount: 1,
    evidenceRootIds: ['root-1', 'root-2'],
    affectedCommunityIds: ['-1001'],
    reasons: ['2 distinct accounts promoted www.drop-scam.example'],
    firstSeenAt: '2026-12-01T10:00:00.000Z'
  }, { config: CONFIG });
  assert.ok(validCampaign);
  assert.equal(validCampaign.subject.type, 'domain');
  assert.equal(validCampaign.subject.exact, 'www.drop-scam.example');
  assert.equal(validCampaign.subject.identity_certainty, 'exact_stable_id');
  assert.deepEqual(validateGraphProjection(validCampaign, { expectedIssuer: CONFIG.graphProjectionIssuer }), { ok: true, errors: [] });

  const validWalletProjection = {
    ...validCampaign,
    claim_id: 'claim_111122223333444455556666',
    subject: {
      type: 'wallet',
      exact: 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
      attributable: true,
      identity_certainty: 'exact_stable_id'
    }
  };
  assert.deepEqual(validateGraphProjection(validWalletProjection, { expectedIssuer: CONFIG.graphProjectionIssuer }), { ok: true, errors: [] });

  const invalidWallet = {
    ...validWalletProjection,
    subject: { ...validWalletProjection.subject, exact: 'not-a-wallet' }
  };
  assert.equal(validateGraphProjection(invalidWallet, { expectedIssuer: CONFIG.graphProjectionIssuer }).ok, false);

  const invalidDomain = {
    ...validCampaign,
    subject: { ...validCampaign.subject, exact: 'https://bad-host.example/path' }
  };
  assert.equal(validateGraphProjection(invalidDomain, { expectedIssuer: CONFIG.graphProjectionIssuer }).ok, false);
});

test('banEvidenceRecord and botBanEvidenceRecord preserve indicators and emit keyless hashes without leaking raw IDs or usernames', async () => {
  const store = makeStore();
  let quads = [];
  const adapter = {
    async createContextGraph() { return { ok: true }; },
    async createKnowledgeAsset(contextGraph, name, options) {
      quads = options.quads;
      return { graph: `did:dkg:context-graph:${contextGraph}/_shared_memory`, triplesWritten: quads.length };
    },
    async getAgentIdentity() {
      return { ok: true, identity: { agentDid: CONFIG.graphProjectionIssuer } };
    },
    async listContextGraphs() {
      return { contextGraphs: [{ id: CONFIG.graphProjectionGraph, accessPolicy: 'public', subscribed: true, curator: CONFIG.graphProjectionIssuer }] };
    }
  };
  const dkg = new DkgClient({
    contextGraph: 'tracabot',
    dkgPseudonymKey: 'p'.repeat(32),
    dkgWrites: true,
    dkgPublishVerified: false,
    agentDid: 'did:dkg:agent:test',
    graphProjectionGraph: CONFIG.graphProjectionGraph,
    graphProjectionIssuer: CONFIG.graphProjectionIssuer,
    graphProjectionAuthToken: CONFIG.graphProjectionAuthToken,
    telegramTimeoutMs: 30000
  }, { adapterClient: adapter, projectionAdapterClient: adapter });

  const ban = banEvent({
    user: { id: '777', username: 'scammer_handle' },
    payload: {
      target: { id: '777', username: 'scammer_handle' },
      occurred_at: '2026-12-06T10:00:00.000Z',
      reason_provided: false,
      domains: ['drainer.example'],
      wallets: ['0x1111111111111111111111111111111111111111'],
      patterns: ['wallet-drain'],
      ban_context: {
        category: 'suspected_scam',
        severity: 'high',
        confidence: 88,
        observed_message_count: 3,
        text_message_count: 3,
        chats_observed: 1,
        partial: false,
        causal_link: 'unverified',
        indicators: {
          domains: ['drainer.example'],
          wallets: ['0x1111111111111111111111111111111111111111'],
          patterns: ['wallet-drain']
        }
      }
    }
  });
  const record = banEvidenceRecord(ban, { config: CONFIG });
  assert.deepEqual(record.evidence.indicators.domains, ['drainer.example']);
  assert.deepEqual(record.evidence.indicators.wallets, ['0x1111111111111111111111111111111111111111']);
  assert.equal(record.evidence.ban_context.category, 'suspected_scam');
  assert.deepEqual(record.subject.alias_hashes, [publicTelegramAliasHash('scammer_handle')]);
  assert.deepEqual(validateGraphProjection(record, { expectedIssuer: CONFIG.graphProjectionIssuer }), { ok: true, errors: [] });

  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).enqueued, true);
  const proj = await projectCommunityEvidence({ store, dkg, config: CONFIG, now: Date.now() + 1000 });
  assert.equal(proj.results[0].status, 'sent');

  const predObj = quads.map((q) => `${q.predicate}=${q.object}`);
  const allObjects = quads.map((q) => String(q.object)).join(' ');
  assert.equal(allObjects.includes('"777"'), false);
  assert.equal(allObjects.includes('scammer_handle'), false);
  assert.ok(predObj.some((entry) => entry.endsWith(`scamDomain="drainer.example"`)));
  assert.ok(predObj.some((entry) => entry.endsWith(`wallet="0x1111111111111111111111111111111111111111"`)));
  assert.ok(predObj.some((entry) => entry.endsWith(`banContextCategory="suspected_scam"`)));
  assert.ok(predObj.some((entry) => entry.endsWith(`publicTargetHash="${publicTelegramUserHash('777')}"`)));
  assert.ok(predObj.some((entry) => entry.endsWith(`publicAliasHash="${publicTelegramAliasHash('scammer_handle')}"`)));
  assert.ok(predObj.some((entry) => entry.includes('#evidenceReason=')));

  const botBan = botBanEvidenceRecord({
    id: 'event-bot-ban-1',
    event_type: 'ban_executed',
    timestamp: '2026-12-06T11:00:00.000Z',
    chat: { id: '-1001' },
    user: { id: '777', username: 'scammer_handle' },
    payload: {
      target: { id: '777', username: 'scammer_handle' },
      source: 'confirmed_campaign_auto_ban',
      admin_verified: false,
      confidence: 100,
      domains: ['drainer.example'],
      evidence_root_ids: ['root-1', 'root-2']
    }
  }, { config: CONFIG });
  assert.equal(botBan.origin.source_type, 'bot_moderation_action');
  assert.equal(botBan.evidence.inferred_finding, 'corroborated_scam');
  assert.deepEqual(validateGraphProjection(botBan, { expectedIssuer: CONFIG.graphProjectionIssuer }), { ok: true, errors: [] });

  const botWithdrawn = botBanWithdrawalRecord({
    banEvent: {
      id: 'event-bot-ban-1',
      event_type: 'ban_executed',
      timestamp: '2026-12-06T11:00:00.000Z',
      chat: { id: '-1001' },
      user: { id: '777' },
      payload: { target: { id: '777' }, source: 'confirmed_campaign_auto_ban', confidence: 100 }
    },
    unbanEvent: { event_type: 'review_overturned', timestamp: '2026-12-06T12:00:00.000Z' },
    config: CONFIG
  });
  assert.equal(botWithdrawn.state, 'withdrawn');
  assert.equal(botWithdrawn.revision, 2);
  assert.deepEqual(validateGraphProjection(botWithdrawn, { expectedIssuer: CONFIG.graphProjectionIssuer }), { ok: true, errors: [] });
});
