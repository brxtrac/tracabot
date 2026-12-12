import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventStore } from '../src/store.js';
import {
  REPORT_PUBLICATION_POLICY_VERSION,
  enqueueCommunityEvidence,
  projectCommunityEvidence,
  reportEvidenceRecord,
  validateGraphProjection
} from '../src/community-evidence.js';
import { curateForwardedReports } from '../src/forwarded-curator.js';

const CONFIG = {
  agentDid: 'did:dkg:agent:test',
  instanceId: 'instance-test',
  policyId: 'default',
  artifactOptOutChats: [],
  shareConsentChats: [],
  hostedGroupAllowlist: [],
  graphProjection: true,
  dkgWrites: true,
  graphProjectionBatch: 5,
  graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
  graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
  graphProjectionAuthToken: 't'.repeat(32)
};

const MALICIOUS = 'URGENT official support admin says verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now';

function makeStore() {
  return new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-report-policy-')), 'events.sqlite'));
}

function baseReport(overrides = {}) {
  return {
    reportId: 'fwd_policy000000001',
    fingerprint: 'a'.repeat(64),
    submitterId: '5001',
    targetUserId: '777',
    originType: 'group_reply_user',
    originRef: 'msg_group',
    originDate: 1699999000,
    contentFingerprint: 'b'.repeat(64),
    contentText: MALICIOUS,
    contentTruncated: false,
    sourceChatId: '-100999',
    publicationPolicy: REPORT_PUBLICATION_POLICY_VERSION,
    assessment: {
      score: 72,
      contentScore: 72,
      indicators: ['impersonation', 'wallet-request'],
      attribution: { attributable: true, limitation: 'origin only' },
      priorEvidence: { lookup: 'available' },
      corroboration: { count: 0 }
    },
    ...overrides
  };
}

function admit(store, overrides = {}, now = Date.now()) {
  return store.admitForwardedReport({ report: baseReport(overrides), limits: {}, now });
}

function fakeDkg(writes = []) {
  return {
    async queryProtectionEvidence() { return { ok: true, evidence: [] }; },
    async verifyProjectionGraph() { return { ok: true }; },
    async writeEvent(event, options = {}) {
      writes.push({ event, options });
      return { eventId: event.id, graph: `did:dkg:context-graph:${options.graph || CONFIG.graphProjectionGraph}/_shared_memory` };
    }
  };
}

test('non-allowlisted group report is curated and projected under report-scoped policy, not source consent', async () => {
  const store = makeStore();
  const now = Date.now();
  assert.equal(admit(store, {}, now).accepted, true);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  const due = store.listCommunityEvidenceDue({ now: now + 2000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].publication_basis, 'report_specific');
  assert.equal(due[0].source_report_id, 'fwd_policy000000001');
  assert.match(due[0].record.scope.community_id, /^report:[a-f0-9]{24}$/);
  assert.notEqual(due[0].record.scope.community_id, '-100999');
  assert.equal(due[0].record.scope.consent, 'report_specific');
  assert.equal(due[0].record.evidence.excerpt_permitted, false);
  assert.equal(JSON.stringify(due[0].record).includes('5001'), false);

  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 3000 });
  assert.equal(result.results[0].status, 'sent');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].event.payload.consent_basis, 'report_submission_policy');
  assert.equal(writes[0].event.payload.community_id, due[0].record.scope.community_id);
  const serialized = JSON.stringify(writes[0].event);
  assert.equal(serialized.includes(MALICIOUS), false);
  assert.equal(serialized.includes('5001'), false);
  assert.equal(JSON.stringify(writes[0].event.payload).includes('"777"'), false);
});

test('weak external report stays out of the outbox; category is not derived from source consent', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, {
    reportId: 'fwd_policy000000002',
    fingerprint: 'c'.repeat(64),
    contentFingerprint: 'd'.repeat(64),
    contentText: 'hello there',
    assessment: { score: 0, contentScore: 0, indicators: [], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
  }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(store.communityEvidenceStats().pending || 0, 0);
});

test('a failed curation write never queues a public revision', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, { reportId: 'fwd_savefail000001', fingerprint: 'a'.repeat(64) }, now);
  store.saveForwardedCuration = () => ({ saved: false, error: 'synthetic storage failure' });
  const result = await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(result.results[0].status, 'error');
  assert.equal(store.communityEvidenceStats().pending || 0, 0);
});

test('explicit source opt-out vetoes report-scoped projection but not local intake', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, { reportId: 'fwd_policy000000003', fingerprint: 'e'.repeat(64) }, now);
  await curateForwardedReports({
    store,
    dkg: fakeDkg(),
    config: { ...CONFIG, artifactOptOutChats: ['-100999'] },
    now: now + 1000
  });
  assert.equal(store.communityEvidenceStats().pending || 0, 0);
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 1 }).length, 1);

  const local = makeStore();
  admit(local, { reportId: 'fwd_policy000000004', fingerprint: 'f'.repeat(64) }, now);
  local.setCommunityShareConsent({ chatId: '-100999', consent: false, updatedBy: '1' });
  await curateForwardedReports({ store: local, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(local.communityEvidenceStats().pending || 0, 0);
});

test('pending report-scoped delivery is withheld after an explicit opt-out or reversal', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, { reportId: 'fwd_policy000000005', fingerprint: '1'.repeat(64) }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(store.communityEvidenceStats().pending, 1);
  const writes = [];
  store.setCommunityShareConsent({ chatId: '-100999', consent: false, updatedBy: '1' });
  const withheld = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 2000 });
  assert.equal(withheld.results[0].status, 'withheld');
  assert.equal(writes.length, 0);

  const reversed = makeStore();
  admit(reversed, { reportId: 'fwd_policy000000006', fingerprint: '2'.repeat(64) }, now);
  await curateForwardedReports({ store: reversed, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  reversed.decideForwardedReport({ reportId: 'fwd_policy000000006', decision: 'false', reviewerId: '1', reason: 'test reversal', now: now + 1500 });
  const writes2 = [];
  const suppressed = await projectCommunityEvidence({ store: reversed, dkg: fakeDkg(writes2), config: CONFIG, now: now + 2000 });
  assert.equal(suppressed.results[0].status, 'withheld');
  assert.equal(writes2.length, 0);
});

test('legacy reports never become report-scoped eligible, including old private and non-consented group rows', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, {
    reportId: 'fwd_legacy00000001',
    fingerprint: '3'.repeat(64),
    publicationPolicy: ''
  }, now);
  admit(store, {
    reportId: 'fwd_legacy00000002',
    fingerprint: '4'.repeat(64),
    sourceChatId: '',
    originType: 'user',
    publicationPolicy: ''
  }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(store.communityEvidenceStats().pending || 0, 0);
});

test('hidden private report projects only a content subject and safe indicators', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, {
    reportId: 'fwd_hidden00000001',
    fingerprint: '5'.repeat(64),
    targetUserId: '',
    originType: 'hidden_user',
    sourceChatId: '',
    assessment: {
      score: 72,
      contentScore: 72,
      indicators: ['wallet-request'],
      attribution: { attributable: false, limitation: 'hidden sender' },
      priorEvidence: { lookup: 'not_checked' },
      corroboration: { count: 0 }
    }
  }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  const due = store.listCommunityEvidenceDue({ now: now + 2000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].record.subject.type, 'content');
  assert.equal(due[0].record.subject.attributable, false);
  assert.equal(JSON.stringify(due[0].record).includes('FX Mentor'), false);
  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 3000 });
  assert.equal(result.results[0].status, 'sent');
  assert.equal(JSON.stringify(writes[0].event).includes(MALICIOUS), false);
});

test('a forged report-scoped record alone cannot enqueue without the stored report row', () => {
  const store = makeStore();
  const record = reportEvidenceRecord({
    report_id: 'fwd_forged00000001',
    target_user_id: '777',
    origin_type: 'group_reply_user',
    content_fingerprint: '6'.repeat(64),
    content_text: MALICIOUS,
    source_chat_id: '-100999',
    publication_policy: REPORT_PUBLICATION_POLICY_VERSION,
    assessment: { score: 72, contentScore: 72, indicators: ['impersonation'], attribution: { attributable: true } },
    curation: { category: 'possible_scam_attempt' }
  }, { config: CONFIG });
  assert.equal(validateGraphProjection(record).ok, true);
  assert.equal(enqueueCommunityEvidence({ store, record, config: CONFIG }).reason, 'stored_report_required');
  assert.equal(enqueueCommunityEvidence({ store, record, report: { report_id: 'fwd_other000000001' }, config: CONFIG }).reason, 'report_reference_mismatch');

  const admitted = admit(store, { reportId: 'fwd_forged00000001', fingerprint: '6'.repeat(64) });
  assert.equal(admitted.accepted, true);
  const stored = store.getForwardedReport('fwd_forged00000001').report;
  const noCuration = reportEvidenceRecord({ ...stored, curation: { category: 'possible_scam_attempt' } }, { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record: noCuration, report: stored, config: CONFIG }).reason, 'curation_required');
  const mismatched = reportEvidenceRecord({ ...stored, curation: { category: 'possible_scam_attempt' } }, { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({
    store,
    record: mismatched,
    report: { ...stored, curation: { category: 'possible_impersonation' } },
    config: CONFIG
  }).reason, 'curation_mismatch');
  const wrongSubject = {
    ...reportEvidenceRecord({ ...stored, curation: { category: 'possible_scam_attempt' } }, { config: CONFIG }),
    subject: { type: 'telegram_user', exact: '888', attributable: true, identity_certainty: 'exact_stable_id' }
  };
  assert.equal(enqueueCommunityEvidence({
    store,
    record: wrongSubject,
    report: { ...stored, curation: { category: 'possible_scam_attempt' } },
    config: CONFIG
  }).reason, 'report_subject_mismatch');
});

test('an automated category change appends a superseding revision instead of rewriting history', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, {
    reportId: 'fwd_revision0000001',
    fingerprint: '9'.repeat(64),
    contentFingerprint: 'a'.repeat(64),
    contentText: 'verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now',
    assessment: { score: 55, contentScore: 55, indicators: ['wallet-request'], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
  }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg: fakeDkg(), config: CONFIG, now: now + 2000 });
  assert.equal(store.getForwardedCuration('fwd_revision0000001').category, 'possible_scam_attempt');

  store.db.prepare('UPDATE forwarded_reports SET content_text=?, content_fingerprint=? WHERE report_id=?')
    .run('URGENT official support admin asks you to send your password now', 'b'.repeat(64), 'fwd_revision0000001');
  store.db.prepare('UPDATE forwarded_report_curations SET next_at=? WHERE report_id=?')
    .run(new Date(now + 2500).toISOString(), 'fwd_revision0000001');
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 3000 });
  const due = store.listCommunityEvidenceDue({ now: now + 4000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].revision, 2);
  assert.equal(due[0].record.correction.supersedes_revision, 1);
  assert.equal(due[0].record.scope.consent, 'report_specific');
});

test('a pending category change creates a new revision and the old label is withheld', async () => {
  const store = makeStore();
  const now = Date.now();
  const reportId = 'fwd_pendingrev0001';
  admit(store, {
    reportId,
    fingerprint: 'b'.repeat(64),
    contentFingerprint: 'c'.repeat(64),
    contentText: 'verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now',
    assessment: { score: 55, contentScore: 55, indicators: ['wallet-request'], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
  }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  assert.equal(store.listCommunityEvidenceDue({ now: now + 1500 }).length, 1);

  store.db.prepare('UPDATE forwarded_reports SET content_text=?, content_fingerprint=? WHERE report_id=?')
    .run('URGENT official support admin asks you to send your password now', 'd'.repeat(64), reportId);
  store.db.prepare('UPDATE forwarded_report_curations SET next_at=? WHERE report_id=?')
    .run(new Date(now + 2000).toISOString(), reportId);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 2500 });

  const due = store.listCommunityEvidenceDue({ now: now + 3000 });
  assert.equal(due.length, 2);
  assert.equal(due[1].revision, 2);
  assert.equal(due[1].record.evidence.classes.includes('possible_impersonation'), true);

  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 4000 });
  const outcomes = Object.fromEntries(result.results.map((item) => [item.outboxId, item.status]));
  assert.equal(outcomes[due[0].outbox_id], 'withheld');
  assert.equal(outcomes[due[1].outbox_id], 'sent');
  assert.equal(result.results.find((item) => item.outboxId === due[0].outbox_id).reason, 'category_superseded');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].event.payload.claim_revision, 2);
});

test('category, human, and withdrawal revisions all advance and remain orderable', async () => {
  const store = makeStore();
  const now = Date.now();
  const reportId = 'fwd_humanrev0000001';
  admit(store, {
    reportId,
    fingerprint: 'e'.repeat(64),
    contentFingerprint: 'f'.repeat(64),
    contentText: 'verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now',
    assessment: { score: 55, contentScore: 55, indicators: ['wallet-request'], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
  }, now);
  const writes = [];
  const dkg = fakeDkg(writes);
  await curateForwardedReports({ store, dkg, config: CONFIG, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg, config: CONFIG, now: now + 2000 });
  assert.equal(writes.at(-1).event.payload.claim_revision, 1);

  store.db.prepare('UPDATE forwarded_reports SET content_text=?, content_fingerprint=? WHERE report_id=?')
    .run('URGENT official support admin asks you to send your password now', 'a'.repeat(64), reportId);
  store.db.prepare('UPDATE forwarded_report_curations SET next_at=? WHERE report_id=?')
    .run(new Date(now + 2500).toISOString(), reportId);
  await curateForwardedReports({ store, dkg, config: CONFIG, now: now + 3000 });
  await projectCommunityEvidence({ store, dkg, config: CONFIG, now: now + 4000 });
  assert.equal(writes.at(-1).event.payload.claim_revision, 2);

  store.decideForwardedReport({ reportId, decision: 'substantiated', reviewerId: '1', now: now + 5000 });
  let report = store.getForwardedReport(reportId).report;
  const humanRecord = reportEvidenceRecord(report, { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record: humanRecord, report, config: CONFIG, now: now + 5500 }).enqueued, true);
  await projectCommunityEvidence({ store, dkg, config: CONFIG, now: now + 6000 });
  assert.equal(writes.at(-1).event.payload.claim_revision, 3);
  assert.equal(writes.at(-1).event.payload.evidence_tier, 'local_human_review');

  store.reverseForwardedReport({ reportId, reviewerId: '1', reason: 'test correction', now: now + 7000 });
  report = store.getForwardedReport(reportId).report;
  const withdrawal = reportEvidenceRecord({ ...report, status: 'reversed' }, { config: CONFIG });
  const queued = enqueueCommunityEvidence({ store, record: withdrawal, report: { ...report, status: 'reversed' }, config: CONFIG, now: now + 7500 });
  assert.equal(queued.enqueued, true);
  await projectCommunityEvidence({ store, dkg, config: CONFIG, now: now + 8000 });
  assert.equal(writes.at(-1).event.payload.claim_revision, 4);
  assert.equal(writes.at(-1).event.payload.claim_state, 'withdrawn');
  assert.equal(writes.at(-1).event.payload.revision_reason, 'local report correction or reversal');
});

test('a pending automated revision is withheld after a human review revision is queued', async () => {
  const store = makeStore();
  const now = Date.now();
  const reportId = 'fwd_reviewrace00001';
  admit(store, { reportId, fingerprint: '7'.repeat(64) }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  store.decideForwardedReport({ reportId, decision: 'substantiated', reviewerId: '1', now: now + 1500 });
  const report = store.getForwardedReport(reportId).report;
  const human = reportEvidenceRecord(report, { config: CONFIG });
  assert.equal(enqueueCommunityEvidence({ store, record: human, report, config: CONFIG, now: now + 1800 }).enqueued, true);

  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 2000 });
  assert.equal(result.results.length, 2);
  assert.equal(result.results[0].status, 'withheld');
  assert.equal(result.results[0].reason, 'report_review_superseded');
  assert.equal(result.results[1].status, 'sent');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].event.payload.claim_revision, 2);
  assert.equal(writes[0].event.payload.evidence_tier, 'local_human_review');
});

test('a stale pre-decision withdrawal is withheld at delivery', async () => {
  const store = makeStore();
  const now = Date.now();
  const reportId = 'fwd_stalewithdraw001';
  admit(store, { reportId, fingerprint: 'a'.repeat(64) }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg: fakeDkg(), config: CONFIG, now: now + 2000 });
  const before = store.getForwardedReport(reportId).report;
  store.decideForwardedReport({ reportId, decision: 'false', reviewerId: '1', now: now + 3000 });
  const stale = reportEvidenceRecord({ ...before, status: 'false_report' }, { config: CONFIG });
  assert.equal(stale.evidence.classes.some((item) => item.startsWith('possible_')), true);
  const queued = enqueueCommunityEvidence({ store, record: stale, report: { ...before, status: 'false_report' }, config: CONFIG });
  assert.equal(queued.enqueued, true);

  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 4000 });
  assert.equal(result.results[0].status, 'withheld');
  assert.equal(result.results[0].reason, 'withdrawal_category_mismatch');
  assert.equal(writes.length, 0);
});

test('a pre-policy report stays local even when its source has explicit sharing consent', () => {
  const store = makeStore();
  const now = Date.now();
  const admitted = admit(store, {
    reportId: 'fwd_legacy00000009',
    fingerprint: '9'.repeat(64),
    publicationPolicy: ''
  }, now);
  assert.equal(admitted.accepted, true);
  const report = store.getForwardedReport('fwd_legacy00000009').report;
  assert.equal(report.publication_policy, '');
  const record = reportEvidenceRecord(report, { config: CONFIG });
  assert.equal(record.scope.consent, 'explicit');
  const result = enqueueCommunityEvidence({
    store,
    record,
    report,
    config: { ...CONFIG, shareConsentChats: ['-100999'] }
  });
  assert.equal(result.enqueued, false);
  assert.equal(result.reason, 'legacy_report_policy');
});

test('report volume and duplicate/sybil copies do not increase public confidence or independent roots', async () => {
  const store = makeStore();
  const now = Date.now();
  for (let index = 0; index < 3; index += 1) {
    admit(store, {
      reportId: `fwd_volume0000000${index}`,
      fingerprint: `${index + 1}`.repeat(64),
      contentFingerprint: `${index + 4}`.repeat(64),
      targetUserId: '777',
      contentText: `${MALICIOUS} copy ${index}`
    }, now + index);
  }
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  const due = store.listCommunityEvidenceDue({ now: now + 2000 });
  assert.equal(due.length, 3);
  for (const row of due) {
    assert.equal(row.record.confidence.independence, 0);
    assert.equal(row.record.evidence.root_ids.length, 1);
    assert.equal(row.record.evidence.root_ids[0], row.record.claim_id);
  }
});

test('a sent report-scoped projection gets a revisioned withdrawal and never a withdrawal without a sent root', async () => {
  const store = makeStore();
  const now = Date.now();
  admit(store, { reportId: 'fwd_withdraw0000001', fingerprint: '7'.repeat(64) }, now);
  await curateForwardedReports({ store, dkg: fakeDkg(), config: CONFIG, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg: fakeDkg(), config: CONFIG, now: now + 2000 });
  const sent = store.getForwardedReport('fwd_withdraw0000001').report;
  store.decideForwardedReport({ reportId: sent.report_id, decision: 'false', reviewerId: '1', reason: 'test withdrawal', now: now + 3000 });
  const withdrawn = store.getForwardedReport('fwd_withdraw0000001').report;
  const record = reportEvidenceRecord(withdrawn, { config: CONFIG });
  assert.equal(record.evidence.classes.includes('possible_scam_attempt'), false);
  assert.equal(enqueueCommunityEvidence({ store, record, report: withdrawn, config: CONFIG }).enqueued, true);
  const writes = [];
  const result = await projectCommunityEvidence({ store, dkg: fakeDkg(writes), config: CONFIG, now: now + 4000 });
  assert.equal(result.results[0].status, 'sent');
  assert.equal(writes[0].event.payload.claim_state, 'withdrawn');
  assert.equal(writes[0].event.payload.claim_revision, 3);

  const fresh = makeStore();
  admit(fresh, { reportId: 'fwd_withdraw0000002', fingerprint: '8'.repeat(64) }, now);
  fresh.decideForwardedReport({ reportId: 'fwd_withdraw0000002', decision: 'false', reviewerId: '1', now: now + 500 });
  const freshReport = fresh.getForwardedReport('fwd_withdraw0000002').report;
  assert.equal(enqueueCommunityEvidence({
    store: fresh,
    record: reportEvidenceRecord(freshReport, { config: CONFIG }),
    report: freshReport,
    config: CONFIG
  }).reason, 'no_sent_projection');
});
