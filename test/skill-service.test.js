import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { TracabotSkillService } from '../src/skill-service.js';
import { TelegramShieldBot } from '../src/telegram.js';
import { EventStore } from '../src/store.js';
import { evaluateEvidence, eventTargetKey } from '../src/evidence-policy.js';

const execFileAsync = promisify(execFile);

function makeService() {
  const dkgWrites = [];
  const service = new TracabotSkillService({
    config: { adminIds: new Set(['admin']), actionThreshold: 85, agentDid: 'did:dkg:agent:test', skillWriteToken: 'test-write-token' },
    analyzer: ({ text }) => ({ is_scam: /support|wallet/i.test(text), confidence: /support|wallet/i.test(text) ? 75 : 0, scam_type: /support|wallet/i.test(text) ? 'impersonation' : 'other', evidence: /support|wallet/i.test(text) ? ['support wallet lure'] : [], recommended_action: 'warn' }),
    dkg: {
      async queryRiskIndicators() { return { riskScore: 20, reportsAcrossCommunities: 1, wallets: [], domains: [], patterns: ['impersonation'], evidence: [{ eventId: 'prior', ual: 'did:dkg:context-graph:tracabot/_shared_memory' }] }; },
      async writeEvent(event) { dkgWrites.push(event); return { ual: 'did:dkg:context-graph:tracabot/_shared_memory', eventId: event.id }; }
    },
    store: new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-skill-')), 'events.jsonl'))
  });
  return { service, dkgWrites };
}

test('skill service scans targets with local and DKG evidence', async () => {
  const { service } = makeService();
  const result = await service.scanTarget({ telegramUserId: '8388593201', text: 'DM support to verify wallet' });
  assert.equal(result.tool, 'scan_target');
  assert.equal(result.target.id, '8388593201');
  assert.equal(result.risk.confidence, 75);
  assert.match(result.risk.evidence.join('\n'), /support wallet lure/);
  assert.equal(result.writesDkg, false);
});

test('skill service exposes context oracle verdicts without DKG writes', async () => {
  const { service } = makeService();
  service.dkg.queryContextOracle = async () => ({
    verdict: 'verified_risk',
    trustLayer: 'verifiable_memory',
    confidence: 96,
    evidence: [{ eventId: 'vm-ban', eventType: 'ban_executed', trustLayer: 'verifiable_memory' }]
  });
  const result = await service.queryContextOracle({ telegramUserId: '8388593201', username: 'fake_support', text: 'verify wallet now' });
  assert.equal(result.tool, 'query_context_oracle');
  assert.equal(result.verdict, 'verified_risk');
  assert.equal(result.trustLayer, 'verifiable_memory');
  assert.equal(result.confidence, 96);
  assert.equal(result.writesDkg, false);
  assert.equal(result.evidence[0].eventId, 'vm-ban');
});

test('skill service watchlist and digest stay local', () => {
  const { service } = makeService();
  service.store.append({ id: 'watch-a', event_type: 'watch_started', timestamp: new Date().toISOString(), user: { id: '1' }, payload: { watch_target_key: 'id:1', target: { id: '1' }, reason: 'admin watch' }, local_only: true });
  const watchlist = service.getWatchlist();
  const digest = service.getDigest();
  assert.equal(watchlist.watches.length, 1);
  assert.equal(digest.totalEvents, 1);
});

test('skill service keeps appeals local and writes review decisions to DKG', async () => {
  const { service, dkgWrites } = makeService();
  service.store.append({
    id: 'evt-1',
    event_type: 'risk_review_needed',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '4242' },
    payload: { target: { id: '4242' }, target_key: 'id:4242', target_chat_id: '-100', confidence: 90, recommended_action: 'admin_review' }
  });
  await assert.rejects(() => service.submitAppeal({ eventId: 'evt-1', reason: 'false positive', actorUsername: 'admin' }), /authorized write token/);
  const appeal = await service.submitAppeal({ eventId: 'evt-1', reason: 'false positive', actorUsername: 'admin', writeToken: 'test-write-token' });
  await assert.rejects(() => service.reviewEvent({ eventId: 'evt-1', decision: 'overturn', reason: 'appeal accepted', actorUsername: 'admin' }), /authorized write token/);
  const review = await service.reviewEvent({ eventId: 'evt-1', decision: 'overturn', reason: 'appeal accepted', actorUsername: 'admin', writeToken: 'test-write-token' });
  assert.equal(appeal.tool, 'submit_appeal');
  assert.match(appeal.receiptId, /^appeal-/);
  assert.equal(appeal.writesDkg, false);
  assert.equal(review.decision, 'overturned');
  assert.equal(dkgWrites.some((event) => event.event_type === 'appeal_submitted'), false);
  const storedAppeal = service.store.all().find((event) => event.id === appeal.eventId);
  assert.equal(storedAppeal.local_only, true);
  assert.equal(storedAppeal.payload.consent_to_share, false);
  assert.ok(dkgWrites.some((event) => event.event_type === 'review_overturned'));
  assert.equal(dkgWrites.find((event) => event.event_type === 'review_overturned').payload.admin_verified, true);
  assert.equal(dkgWrites.find((event) => event.event_type === 'review_overturned').payload.reviewed_target.id, '4242');
});

test('skill review cannot launder an explicit privacy denial from its source finding', async () => {
  const { service, dkgWrites } = makeService();
  service.store.append({
    id: 'private-source-finding',
    event_type: 'risk_review_needed',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '4242' },
    payload: {
      target: { id: '4242' },
      target_key: 'id:4242',
      target_chat_id: '-100',
      confidence: 90,
      consent_to_share: false,
      evidence: ['private source evidence']
    }
  });
  const review = await service.reviewEvent({
    eventId: 'private-source-finding',
    decision: 'overturn',
    reason: 'private correction',
    actorId: '1',
    chatId: '-100',
    writeToken: 'test-write-token'
  });
  assert.equal(review.writesDkg, false);
  assert.equal(review.dkg, null);
  assert.equal(dkgWrites.some((event) => event.event_type === 'review_overturned'), false);
  const stored = service.store.all().find((event) => event.id === review.eventId);
  assert.equal(stored.local_only, true);
  assert.equal(stored.payload.consent_to_share, false);
  assert.equal(stored.payload.privacy_opt_out, true);
});

test('skill review inherits denial from an intermediate wrapper or root across the resolved lineage', async () => {
  const { service, dkgWrites } = makeService();
  const finding = (id, consent) => ({
    id,
    event_type: 'risk_review_needed',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '4242' },
    payload: {
      target: { id: '4242' },
      target_key: 'id:4242',
      target_chat_id: '-100',
      confidence: 90,
      consent_to_share: consent,
      evidence: ['lineage evidence']
    }
  });
  const wrapper = (id, targetId) => ({
    id,
    event_type: 'review_upheld',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '1', username: 'moderator' },
    payload: {
      target_event_id: targetId,
      reviewed_target: { id: '4242' },
      reviewed_target_key: 'id:4242',
      target_chat_id: '-100',
      review_decision: 'upheld',
      admin_verified: true,
      evidence: ['lineage wrapper']
    }
  });
  service.store.append(finding('lineage-root-denied', false));
  service.store.append(wrapper('lineage-wrapper-denied', 'lineage-root-denied'));

  const viaWrapper = await service.reviewEvent({
    eventId: 'lineage-wrapper-denied', decision: 'upheld', actorId: '1', chatId: '-100', writeToken: 'test-write-token'
  });
  const viaRoot = await service.reviewEvent({
    eventId: 'lineage-root-denied', decision: 'upheld', actorId: '1', chatId: '-100', writeToken: 'test-write-token'
  });
  assert.equal(viaWrapper.writesDkg, false);
  assert.equal(viaRoot.writesDkg, false);
  assert.equal(dkgWrites.length, 0);
  for (const review of [viaWrapper, viaRoot]) {
    const stored = service.store.all().find((event) => event.id === review.eventId);
    assert.equal(stored.local_only, true);
    assert.equal(stored.payload.consent_to_share, false);
    assert.equal(stored.payload.privacy_opt_out, true);
  }

  service.store.append(finding('lineage-root-open', true));
  service.store.append(wrapper('lineage-wrapper-open', 'lineage-root-open'));
  const allowed = await service.reviewEvent({
    eventId: 'lineage-wrapper-open', decision: 'upheld', actorId: '1', chatId: '-100', writeToken: 'test-write-token'
  });
  assert.equal(allowed.writesDkg, true);
  assert.equal(dkgWrites.length, 1);
  assert.equal(dkgWrites[0].event_type, 'review_upheld');
});

test('skill review resolves the referenced subject and cannot approve an unrelated or missing finding', async () => {
  const { service } = makeService();
  service.store.append({
    id: 'skill-finding-4242',
    event_type: 'risk_review_needed',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '4242', username: 'subject' },
    payload: { target: { id: '4242', username: 'subject' }, target_key: 'id:4242', target_chat_id: '-100' }
  });
  await assert.rejects(
    () => service.reviewEvent({ eventId: 'missing-finding', decision: 'upheld', actorId: '2222', writeToken: 'test-write-token' }),
    /missing referenced finding/
  );
  const review = await service.reviewEvent({
    eventId: 'skill-finding-4242',
    decision: 'upheld',
    actorId: '2222',
    actorUsername: 'moderator',
    chatId: '-100',
    writeToken: 'test-write-token'
  });
  const stored = service.store.all().find((event) => event.id === review.eventId);
  assert.equal(stored.user.id, '2222');
  assert.equal(stored.payload.reviewed_target.id, '4242');
  assert.equal(stored.payload.reviewed_target_key, 'id:4242');
  assert.equal(stored.payload.target_chat_id, '-100');
  assert.equal(stored.payload.local_approval, true);
  assert.equal(stored.payload.approval_source, 'authorized_skill_review');

  const bot = new TelegramShieldBot({
    config: { adminIds: new Set(), botOwnerIds: new Set(), joinEvidenceMaxAgeDays: 180, joinMinConfirmedRoots: 1, joinTrustedLayers: ['local'] },
    analyzer: () => ({ is_scam: false, confidence: 0, evidence: [], recommended_action: 'ignore' }),
    dkg: { async writeEvent(event) { return { eventId: event.id }; } },
    store: service.store
  });
  assert.equal(bot.localProtectionEvidence({ id: '2222' }, '-100').evidence.length, 0);
  const subjectEvidence = bot.localProtectionEvidence({ id: '4242' }, '-100').evidence;
  assert.equal(subjectEvidence.length, 1);
  assert.equal(subjectEvidence[0].localApproval, true);
  assert.equal(subjectEvidence[0].targetEventId, 'skill-finding-4242');
});

test('legacy subjectless review resolves the underlying finding, never the reviewer', async () => {
  const { service } = makeService();
  service.store.append({
    id: 'legacy-finding-4242',
    event_type: 'risk_review_needed',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '4242', username: 'subject' },
    payload: { target: { id: '4242', username: 'subject' }, target_key: 'id:4242', target_chat_id: '-100' }
  });
  service.store.append({
    id: 'legacy-review-2222',
    event_type: 'review_upheld',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '2222', username: 'moderator' },
    payload: { target_event_id: 'legacy-finding-4242', review_decision: 'confirm' }
  });
  const review = await service.reviewEvent({
    eventId: 'legacy-review-2222',
    decision: 'upheld',
    actorId: '2222',
    actorUsername: 'moderator',
    chatId: '-100',
    writeToken: 'test-write-token'
  });
  const stored = service.store.all().find((event) => event.id === review.eventId);
  assert.equal(stored.payload.reviewed_target.id, '4242');
  assert.notEqual(stored.payload.reviewed_target.id, '2222');
  assert.equal(stored.payload.reviewed_target_key, 'id:4242');
  assert.equal(eventTargetKey(stored), 'id:4242');
  const evidence = evaluateEvidence(stored, { history: service.store.all() });
  assert.equal(evidence.confirmedScam, true);
  assert.equal(evidence.promotion.reasons.includes('missing_reviewed_target'), false);

  const bot = new TelegramShieldBot({
    config: { adminIds: new Set(), botOwnerIds: new Set(), joinEvidenceMaxAgeDays: 180, joinMinConfirmedRoots: 1, joinTrustedLayers: ['local'] },
    analyzer: () => ({ is_scam: false, confidence: 0, evidence: [], recommended_action: 'ignore' }),
    dkg: { async writeEvent(event) { return { eventId: event.id }; } },
    store: service.store
  });
  assert.equal(bot.localProtectionEvidence({ id: '2222' }, '-100').evidence.length, 0);
  assert.equal(bot.localProtectionEvidence({ id: '4242' }, '-100').evidence.length, 1);

  service.store.append({
    id: 'subjectless-review-3333',
    event_type: 'review_upheld',
    timestamp: new Date().toISOString(),
    chat: { id: -100, title: 'demo', type: 'supergroup' },
    user: { id: '3333', username: 'moderator' },
    payload: { review_decision: 'confirm' }
  });
  await assert.rejects(
    () => service.reviewEvent({ eventId: 'subjectless-review-3333', decision: 'upheld', actorId: '3333', writeToken: 'test-write-token' }),
    /subjectless review wrapper/
  );
});

test('skill service monitors unsafe chat events through DKG working memory', async () => {
  const { service, dkgWrites } = makeService();
  const result = await service.monitorChatEvent({ telegramUserId: '8388593201', username: 'fake_support', text: 'official support says verify wallet now', adminVerified: false, writeToken: 'test-write-token' });
  assert.equal(result.tool, 'monitor_chat_event');
  assert.equal(result.monitored, true);
  assert.equal(result.writesDkg, true);
  assert.equal(dkgWrites[0].event_type, 'unsafe_chat_event');
  assert.equal(dkgWrites[0].payload.publication_status, 'shared_memory');
});

test('skill service blocks unsafe chat DKG writes without write token', async () => {
  const { service, dkgWrites } = makeService();
  const result = await service.monitorChatEvent({ telegramUserId: '8388593201', username: 'fake_support', text: 'official support says verify wallet now' });
  assert.equal(result.monitored, true);
  assert.equal(result.writesDkg, false);
  assert.equal(result.writeBlocked, true);
  assert.equal(dkgWrites.length, 0);
});

test('skill service ignores untrusted adminVerified flags without write token', async () => {
  const { service, dkgWrites } = makeService();
  const result = await service.monitorChatEvent({ telegramUserId: '8388593201', username: 'fake_support', text: 'official support says verify wallet now', adminVerified: true });
  assert.equal(result.writesDkg, false);
  assert.equal(result.writeBlocked, true);
  assert.equal(dkgWrites.length, 0);
});

test('skill service sorts high-quality conversation artifacts into DKG memory', async () => {
  const { service, dkgWrites } = makeService();
  const result = await service.sortConversationArtifact({ telegramUserId: '8388593201', username: 'fake_support', text: 'fake support DM says verify wallet now token=supersecret 0x0000000000000000000000000000000000000001', artifactKind: 'tactic_candidate' });
  assert.equal(result.tool, 'sort_conversation_artifact');
  assert.equal(result.writesDkg, true);
  assert.equal(dkgWrites[0].event_type, 'conversation_artifact');
  assert.equal(dkgWrites[0].payload.artifact_kind, 'tactic_candidate');
  assert.equal(dkgWrites[0].payload.publication_status, 'shared_memory');
  assert.doesNotMatch(dkgWrites[0].payload.message_text, /supersecret|0x0000000000000000000000000000000000000001/);
  assert.match(dkgWrites[0].payload.message_text, /token=\[redacted\]|0x000000\.\.\.000001/);
  assert.match(dkgWrites[0].payload.commit_receipt_id, /^commit:/);
  assert.equal(dkgWrites[0].payload.commit_policy, 'artifact_quality_threshold');
});

test('skill service keeps low-quality conversation artifacts as draft only', async () => {
  const { service, dkgWrites } = makeService();
  const result = await service.sortConversationArtifact({ telegramUserId: '8388593201', username: 'member', text: 'normal governance chat about memory flow', artifactKind: 'benign_conversation_flow' });
  assert.equal(result.tool, 'sort_conversation_artifact');
  assert.equal(result.writesDkg, false);
  assert.equal(dkgWrites.length, 0);
  const event = service.store.all().find((item) => item.event_type === 'conversation_artifact');
  assert.equal(event.payload.publication_status, 'working_memory');
  assert.equal(event.payload.lifecycle_stage, 'working_memory_draft');
  assert.equal(event.payload.commit_policy, 'draft_only');
});

test('skill service query_campaigns returns campaign roots and indicators', () => {
  const { service } = makeService();
  service.store.append({
    id: 'campaign-1',
    event_type: 'fraud_campaign',
    timestamp: new Date().toISOString(),
    payload: {
      campaign_key: 'domain:fake.example',
      related_event_ids: ['evt-a', 'evt-b'],
      evidence_root_ids: ['evt-a', 'evt-b'],
      affected_community_ids: ['-1001', '-1002'],
      campaign_event_count: 2,
      campaign_community_count: 2,
      domains: ['fake.example'],
      wallets: ['0x0000000000000000000000000000000000000001'],
      patterns: ['wallet-drain'],
      evidence: ['Campaign repeated across two communities']
    }
  });
  const result = service.queryCampaigns();
  assert.equal(result.campaigns[0].eventId, 'campaign-1');
  assert.deepEqual(result.campaigns[0].evidenceRootIds, ['evt-a', 'evt-b']);
  assert.deepEqual(result.campaigns[0].affectedCommunityIds, ['-1001', '-1002']);
  assert.equal(result.campaigns[0].eventCount, 2);
  assert.deepEqual(result.campaigns[0].domains, ['fake.example']);
  assert.deepEqual(result.campaigns[0].patterns, ['wallet-drain']);
});

test('skill surface excludes provisional forwarded reports', async () => {
  const { service } = makeService();
  service.store.append({
    id: 'fwd-event',
    event_type: 'forwarded_report_submitted',
    timestamp: new Date().toISOString(),
    chat: { id: 1, type: 'private' },
    user: { id: '5001' },
    local_only: true,
    payload: { report_id: 'fwd_test', provisional: true, local_only: true, privacy_opt_out: true, evidence: ['private forwarded report'] }
  });
  assert.equal(service.explainEvent({ eventId: 'fwd-event' }).found, false);
  assert.equal(service.getDigest().totalEvents, 0);
  await assert.rejects(
    () => service.reviewEvent({ eventId: 'fwd-event', decision: 'uphold', actorUsername: 'admin', writeToken: 'test-write-token' }),
    /not a genuine fraud finding/
  );
});

test('tracabot-skill CLI returns JSON and rejects unknown tools', async () => {
  const env = {
    ...process.env,
    TELEGRAM_BOT_TOKEN: 'test',
    TRACABOT_STORE_PATH: join(mkdtempSync(join(tmpdir(), 'tracabot-cli-')), 'events.jsonl'),
    TRACABOT_DKG_MODE: 'openclaw-adapter',
    TRACABOT_DKG_WRITES: 'false',
    DKG_NODE_URL: 'http://127.0.0.1:9200'
  };
  const ok = await execFileAsync('node', ['./bin/tracabot-skill.js', 'get_digest', '{}'], { cwd: process.cwd(), env });
  const parsed = JSON.parse(ok.stdout);
  assert.equal(parsed.ok, true);
  await assert.rejects(() => execFileAsync('node', ['./bin/tracabot-skill.js', 'missing_tool', '{}'], { cwd: process.cwd(), env }), /Command failed/);
});

test('skill service requires strong pseudonym key when DKG writes are enabled', () => {
  assert.throws(
    () => TracabotSkillService.fromEnv({ TRACABOT_DKG_WRITES: 'true', TRACABOT_DKG_PSEUDONYM_KEY: 'short' }),
    /TRACABOT_DKG_PSEUDONYM_KEY must be at least 32 bytes/
  );
  assert.doesNotThrow(() => TracabotSkillService.fromEnv({ TRACABOT_DKG_WRITES: 'false' }));
});

test('skill write token is checked with a constant-time digest compare', async () => {
  const service = new TracabotSkillService({ config: { skillWriteToken: 'correct-token-value' }, dkg: {}, store: {} });
  await assert.rejects(
    () => service.reviewEvent({ eventId: 'e', decision: 'upheld', writeToken: 'correct-token-valuX' }),
    /requires authorized write token/,
  );
  assert.rejects(
    () => service.reviewEvent({ eventId: 'e', decision: 'upheld', writeToken: 'short' }),
    /requires authorized write token/,
  );
});

test('skill service query_campaigns returns live detected wave clusters and Suite 1 advisories without duplication', async () => {
  const { service } = makeService();
  service.store.append({
    id: 'stored-camp-1',
    event_type: 'fraud_campaign',
    timestamp: new Date().toISOString(),
    chat: { id: '-1001', title: 'Group 1' },
    user: { id: '1' },
    payload: {
      campaign_key: 'domain:stored-scam.example',
      related_event_ids: ['e1', 'e2'],
      evidence_root_ids: ['e1', 'e2'],
      affected_community_ids: ['-1001', '-1002'],
      campaign_event_count: 2,
      campaign_community_count: 2,
      domains: ['stored-scam.example'],
      wallets: [],
      patterns: ['wallet-drain'],
      evidence: ['Repeated across two communities']
    }
  });
  const nowSec = Math.floor(Date.now() / 1000);
  service.store.rememberMessage('-1001', '2001', 10, {
    text: 'Claim urgent airdrop reward now at https://live-wave.example',
    date: nowSec
  });
  service.store.rememberMessage('-1001', '2002', 11, {
    text: 'Hurry claim airdrop bonus at https://live-wave.example',
    date: nowSec
  });

  const result = service.queryCampaigns();
  assert.equal(result.tool, 'query_campaigns');
  const stored = result.campaigns.find((item) => item.eventId === 'stored-camp-1');
  assert.ok(stored);
  assert.equal(stored.status, 'confirmed_campaign');
  assert.deepEqual(stored.exactHostnames, ['stored-scam.example']);
  assert.equal(stored.suite1Advisory?.schemaVersion, 'tracabot-suite1-campaign-advisory-v1');

  const wave = result.campaigns.find((item) => item.campaignKey === 'domain:live-wave.example');
  assert.ok(wave);
  assert.equal(wave.status, 'confirmed_campaign');
  assert.equal(wave.distinctActorCount, 2);
  assert.equal(wave.suite1Advisory?.schemaVersion, 'tracabot-suite1-campaign-advisory-v1');
  assert.equal(result.campaigns.filter((item) => item.campaignKey === 'domain:live-wave.example').length, 1);
});
