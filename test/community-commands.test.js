import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TelegramShieldBot } from '../src/telegram.js';
import { EventStore } from '../src/store.js';
import { evidenceClaimId } from '../src/community-evidence.js';

function makeBot({ configOverrides = {}, dkgEvidence = { ok: true, evidence: [] } } = {}) {
  const calls = [];
  const dkgWrites = [];
  const dkg = {
    async queryProtectionEvidence() { return dkgEvidence; },
    async writeEvent(event, options = {}) { dkgWrites.push(event); return { eventId: event.id, graph: `did:dkg:context-graph:${options.graph || 'tracabot'}/_shared_memory` }; }
  };
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-community-commands-')), 'events.sqlite'));
  const bot = new TelegramShieldBot({
    config: {
      telegramToken: 'test',
      botUsername: 'tracethembot',
      adminIds: new Set(),
      botOwnerIds: new Set(['1']),
      autoDelete: true,
      autoRestrict: false,
      autoBan: false,
      knownCampaignAutoBan: false,
      warnThreshold: 60,
      restrictThreshold: 75,
      banThreshold: 85,
      actionThreshold: 85,
      proactiveScanMinutes: 30,
      contextGraph: 'tracabot',
      agentDid: 'did:dkg:agent:test',
      autoDeleteBotMessages: true,
      botMessageTtlSeconds: 60,
      joinChallenge: false,
      joinAutoRemove: false,
      joinTrustedLayers: ['local'],
      submitSharedEvidence: false,
      channelMemory: false,
      wmArtifacts: false,
      dkgWrites: true,
      autoPromoteEvidence: false,
      artifactOptOutChats: [],
      shareConsentChats: [],
      hostedGroupAllowlist: [],
      graphProjection: false,
      policyId: 'default',
      communityId: 'test-community',
      instanceId: '',
      evidenceHighConfidenceThreshold: 85,
      evidenceLocalConfidenceThreshold: 60,
      evidenceMinIndependentSignals: 2,
      evidenceMinIndependentCommunities: 2,
      evidencePromotionThreshold: 85,
      ...configOverrides
    },
    analyzer: () => ({ is_scam: false, confidence: 0, scam_type: 'unknown', evidence: [], recommended_action: 'review' }),
    dkg,
    store
  });
  bot.call = async (method, payload) => {
    calls.push({ method, payload });
    if (method === 'getMe') return { id: 999, username: 'tracethembot' };
    if (method === 'sendMessage') return { message_id: calls.length, ...payload };
    if (method === 'getChatMember') return { status: 'administrator' };
    if (method === 'getChatAdministrators') return [{ user: { id: 42 }, status: 'administrator' }];
    return { ok: true };
  };
  return { bot, calls, dkgWrites, store };
}

function adminMessage(overrides = {}) {
  return {
    message_id: 10,
    date: 1700000000,
    chat: { id: -1001, type: 'supergroup', title: 'Test' },
    from: { id: 42, is_bot: false, username: 'admin' },
    text: '/check 777',
    ...overrides
  };
}

function sentTexts(calls = []) {
  return calls.filter((call) => call.method === 'sendMessage').map((call) => call.payload.text || '');
}

test('/check sends exact-subject details privately and does not post them in the group', async () => {
  const { bot, calls } = makeBot();
  await bot.handleCheckCommand(adminMessage());
  const texts = sentTexts(calls);
  const privateText = texts.find((text) => text.includes('Check: Telegram user 777'));
  assert.ok(privateText);
  assert.match(privateText, /no exact active evidence|collected context/);
  assert.match(privateText, /no automatic sanction/);
  assert.equal(calls.some((call) => call.method === 'sendMessage' && call.payload.chat_id === -1001 && String(call.payload.text).includes('Check: Telegram user 777')), false);
});

test('/check rejects usernames and non-admin group callers', async () => {
  const { bot, calls } = makeBot();
  await bot.handleCheckCommand(adminMessage({ text: '/check @suspect' }));
  assert.match(sentTexts(calls).join('\n'), /username is not a stable identity/);
  await bot.handleCheckCommand(adminMessage({ text: '/check evil.example' }));
  assert.match(sentTexts(calls).join('\n'), /not queried for this subject type/);
  const nonAdmin = makeBot();
  nonAdmin.bot.call = async (method, payload) => {
    nonAdmin.calls.push({ method, payload });
    if (method === 'getChatMember') return { status: 'member' };
    if (method === 'sendMessage') return { message_id: 1, ...payload };
    return { ok: true };
  };
  await nonAdmin.bot.handleCheckCommand(adminMessage({ from: { id: 99, is_bot: false, username: 'member' } }));
  assert.match(sentTexts(nonAdmin.calls).join('\n'), /Only a current admin/);
});

test('/check resolves a forwarded reply to the original user and refuses an unattributable forward', () => {
  const { bot } = makeBot();
  const attributed = bot.exactCheckSubject({
    reply_to_message: {
      from: { id: 999 },
      forward_origin: { type: 'user', date: 1700000000, sender_user: { id: 888, username: 'original' } }
    }
  });
  assert.equal(attributed.type, 'telegram_user');
  assert.equal(attributed.exact, '888');

  const hidden = bot.exactCheckSubject({
    reply_to_message: {
      from: { id: 999 },
      forward_origin: { type: 'hidden_user', date: 1700000000, sender_user_name: 'Hidden' }
    }
  });
  assert.equal(hidden.type, 'forwarded_unattributable');

  const explicit = bot.exactCheckSubject({
    reply_to_message: {
      from: { id: 999 },
      forward_origin: { type: 'hidden_user', date: 1700000000, sender_user_name: 'Hidden' }
    },
    text: '/check 777'
  });
  assert.equal(explicit.exact, '777');
});

test('/supplement accepts the original reporter, stays local, and rejects another user', async () => {
  const { bot, calls, store, dkgWrites } = makeBot();
  const now = Date.now();
  const report = store.admitForwardedReport({
    report: {
      reportId: 'fwd_aaaaaaaaaaaaaaaa',
      fingerprint: 'f'.repeat(64),
      submitterId: '5001',
      targetUserId: '777',
      originType: 'group_reply_user',
      originRef: 'msg_abc',
      originDate: 1700000000,
      contentFingerprint: 'a'.repeat(64),
      contentText: 'suspicious text',
      contentTruncated: false,
      sourceChatId: '-1001',
      assessment: { score: 50, indicators: [] }
    },
    limits: {},
    now
  });
  assert.equal(report.accepted, true);
  store.saveForwardedCuration({
    reportId: 'fwd_aaaaaaaaaaaaaaaa',
    status: 'assessed',
    category: 'possible_scam_attempt',
    rulesetVersion: 'test',
    reasons: ['synthetic'],
    evidenceRefs: { report_id: 'fwd_aaaaaaaaaaaaaaaa' },
    attempts: 2,
    nextAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
    assessedAt: new Date().toISOString()
  });
  const reporter = { message_id: 20, chat: { id: 5001, type: 'private' }, from: { id: 5001, username: 'reporter' }, text: '/supplement fwd_aaaaaaaaaaaaaaaa saw the same pitch twice' };
  // A receipt in the same window must not consume the note throttle.
  bot.forwardedNoticeAt.set('5001', Date.now());
  bot.kickForwardedCuration = () => null;
  await bot.handleSupplementCommand(reporter);
  const events = store.all().filter((event) => event.event_type === 'forwarded_report_supplement');
  assert.equal(events.length, 1);
  assert.equal(events[0].payload.note, 'saw the same pitch twice');
  assert.equal(events[0].local_only, true);
  assert.equal(dkgWrites.length, 0);
  assert.ok(Date.parse(store.getForwardedCuration('fwd_aaaaaaaaaaaaaaaa').next_at) <= Date.now() + 1000);

  await bot.handleSupplementCommand({ ...reporter, text: '/supplement fwd_aaaaaaaa note' });
  assert.match(sentTexts(calls).at(-1), /full report ID/);
  assert.equal(store.all().filter((event) => event.event_type === 'forwarded_report_supplement').length, 1);

  const stranger = { ...reporter, from: { id: 9001, username: 'stranger' } };
  await bot.handleSupplementCommand(stranger);
  assert.equal(store.all().filter((event) => event.event_type === 'forwarded_report_supplement').length, 1);
});

test('/supplement reports the actual reassessment scheduling state', async () => {
  const { bot, calls, store } = makeBot();
  bot.kickForwardedCuration = () => null;
  const now = Date.now();
  const admit = (reportId, submitterId) => store.admitForwardedReport({
    report: {
      reportId,
      fingerprint: `${reportId}-fingerprint`.slice(0, 64).padEnd(64, 'x'),
      submitterId,
      targetUserId: '',
      originType: 'hidden_user',
      contentFingerprint: `${reportId}-content`.slice(0, 64).padEnd(64, 'y'),
      contentText: 'suspicious text',
      assessment: { score: 20, indicators: [] }
    },
    limits: {},
    now
  });

  const deferred = admit('fwd_1000000000000001', '6101');
  assert.equal(deferred.accepted, true);
  store.saveForwardedCuration({
    reportId: 'fwd_1000000000000001',
    status: 'deferred',
    category: 'insufficient_evidence',
    rulesetVersion: 'test',
    reasons: ['retries exhausted'],
    evidenceRefs: { report_id: 'fwd_1000000000000001' },
    attempts: 3,
    nextAt: '',
    assessedAt: new Date().toISOString()
  });
  await bot.handleSupplementCommand({
    message_id: 30,
    chat: { id: 6101, type: 'private' },
    from: { id: 6101, username: 'deferred-reporter' },
    text: '/supplement fwd_1000000000000001 deferred context'
  });
  assert.match(sentTexts(calls).at(-1), /not currently scheduled for automated reassessment/);
  assert.doesNotMatch(sentTexts(calls).at(-1), /queued for reassessment/);
  assert.equal(store.getForwardedCuration('fwd_1000000000000001').next_at, '');

  assert.equal(admit('fwd_2000000000000002', '6102').accepted, true);
  store.saveForwardedCuration({
    reportId: 'fwd_2000000000000002',
    status: 'assessed',
    category: 'possible_scam_attempt',
    rulesetVersion: 'test',
    reasons: ['synthetic'],
    evidenceRefs: { report_id: 'fwd_2000000000000002' },
    attempts: 1,
    nextAt: new Date(now + 7 * 24 * 60 * 60 * 1000).toISOString(),
    assessedAt: new Date().toISOString()
  });
  await bot.handleSupplementCommand({
    message_id: 31,
    chat: { id: 6102, type: 'private' },
    from: { id: 6102, username: 'scheduled-reporter' },
    text: '/supplement fwd_2000000000000002 new context'
  });
  assert.match(sentTexts(calls).at(-1), /scheduled for reassessment/);
  assert.ok(Date.parse(store.getForwardedCuration('fwd_2000000000000002').next_at) <= Date.now() + 1000);

  assert.equal(admit('fwd_3000000000000003', '6103').accepted, true);
  store.saveForwardedCuration({
    reportId: 'fwd_3000000000000003',
    status: 'assessed',
    category: 'possible_scam_attempt',
    rulesetVersion: 'test',
    reasons: ['synthetic'],
    evidenceRefs: { report_id: 'fwd_3000000000000003' },
    attempts: 1,
    nextAt: new Date(now + 7 * 24 * 60 * 60 * 1000).toISOString(),
    assessedAt: new Date().toISOString()
  });
  const originalMark = store.markForwardedReportForReassessment;
  store.markForwardedReportForReassessment = () => { throw new Error('synthetic scheduling failure'); };
  try {
    await bot.handleSupplementCommand({
      message_id: 32,
      chat: { id: 6103, type: 'private' },
      from: { id: 6103, username: 'failed-reporter' },
      text: '/supplement fwd_3000000000000003 failed context'
    });
  } finally {
    store.markForwardedReportForReassessment = originalMark;
  }
  assert.match(sentTexts(calls).at(-1), /could not be scheduled/);
  assert.doesNotMatch(sentTexts(calls).at(-1), /queued for reassessment|scheduled for reassessment/);
  assert.equal(store.all().filter((event) => event.event_type === 'forwarded_report_supplement').length, 3);
});

test('false and reverse replies describe the actual withdrawal outcome', async () => {
  const queueConfig = {
    graphProjection: true,
    dkgWrites: true,
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32)
  };
  const seed = (store, reportId, policy = '') => store.admitForwardedReport({
    report: {
      reportId,
      fingerprint: `${reportId}-f`.padEnd(64, 'a').slice(0, 64),
      submitterId: '5001',
      targetUserId: '777',
      originType: 'user',
      originRef: 'origin',
      originDate: 1699999000,
      contentFingerprint: `${reportId}-c`.padEnd(64, 'b').slice(0, 64),
      contentText: 'official support verify wallet 0x1111111111111111111111111111111111111111',
      contentTruncated: false,
      sourceChatId: '-100999',
      publicationPolicy: policy,
      assessment: { score: 60, contentScore: 60, indicators: ['impersonation'], attribution: { attributable: true }, priorEvidence: { lookup: 'available' } }
    },
    limits: {},
    now: Date.now()
  });
  const command = (bot, reportId, action) => bot.handleForwardedCommand({
    message_id: 50,
    chat: { id: 6201, type: 'private' },
    from: { id: 1, is_bot: false },
    text: `/forwarded ${reportId} ${action} test`
  });
  const markLegacySent = (store, reportId) => {
    const now = Date.now();
    const claimId = evidenceClaimId('telegram_report', reportId);
    const outboxId = `${claimId}:r1`;
    store.enqueueCommunityEvidence({ outboxId, record: { claim_id: claimId, revision: 1, state: 'active' }, publicationBasis: 'explicit', now });
    store.claimCommunityEvidence({ outboxId, now });
    store.completeCommunityEvidence({ outboxId, reference: 'legacy-sent', now });
  };

  const noSent = makeBot({ configOverrides: queueConfig });
  noSent.bot.kickCommunityEvidenceProjection = () => null;
  assert.equal(seed(noSent.store, 'fwd_4000000000000001', 'tracabot-report-publication-v1').accepted, true);
  await command(noSent.bot, 'fwd_4000000000000001', 'false');
  assert.match(sentTexts(noSent.calls).at(-1), /No sent sanitized report-scoped revision exists/);

  const noSentReverse = makeBot({ configOverrides: queueConfig });
  noSentReverse.bot.kickCommunityEvidenceProjection = () => null;
  assert.equal(seed(noSentReverse.store, 'fwd_4000000000000002', 'tracabot-report-publication-v1').accepted, true);
  noSentReverse.store.decideForwardedReport({ reportId: 'fwd_4000000000000002', decision: 'substantiated', reviewerId: '1', now: Date.now() });
  await command(noSentReverse.bot, 'fwd_4000000000000002', 'reverse');
  assert.match(sentTexts(noSentReverse.calls).at(-1), /No sent sanitized report-scoped revision exists/);

  const legacy = makeBot({ configOverrides: queueConfig });
  legacy.bot.kickCommunityEvidenceProjection = () => null;
  assert.equal(seed(legacy.store, 'fwd_4000000000000003').accepted, true);
  markLegacySent(legacy.store, 'fwd_4000000000000003');
  await command(legacy.bot, 'fwd_4000000000000003', 'false');
  assert.match(sentTexts(legacy.calls).at(-1), /predates the report-scoped publication policy/);
  assert.equal(legacy.store.listCommunityEvidenceDue({ now: Date.now() + 60 * 1000 }).length, 0);

  const legacyReverse = makeBot({ configOverrides: queueConfig });
  legacyReverse.bot.kickCommunityEvidenceProjection = () => null;
  assert.equal(seed(legacyReverse.store, 'fwd_4000000000000004').accepted, true);
  markLegacySent(legacyReverse.store, 'fwd_4000000000000004');
  legacyReverse.store.decideForwardedReport({ reportId: 'fwd_4000000000000004', decision: 'substantiated', reviewerId: '1', now: Date.now() });
  await command(legacyReverse.bot, 'fwd_4000000000000004', 'reverse');
  assert.match(sentTexts(legacyReverse.calls).at(-1), /predates the report-scoped publication policy/);
  assert.equal(legacyReverse.store.listCommunityEvidenceDue({ now: Date.now() + 60 * 1000 }).length, 0);

  const disabled = makeBot();
  assert.equal(seed(disabled.store, 'fwd_4000000000000005', 'tracabot-report-publication-v1').accepted, true);
  await command(disabled.bot, 'fwd_4000000000000005', 'false');
  assert.match(sentTexts(disabled.calls).at(-1), /disabled or not configured, so no withdrawal was queued/);

  const disabledReverse = makeBot();
  assert.equal(seed(disabledReverse.store, 'fwd_4000000000000006', 'tracabot-report-publication-v1').accepted, true);
  disabledReverse.store.decideForwardedReport({ reportId: 'fwd_4000000000000006', decision: 'substantiated', reviewerId: '1', now: Date.now() });
  await command(disabledReverse.bot, 'fwd_4000000000000006', 'reverse');
  assert.match(sentTexts(disabledReverse.calls).at(-1), /disabled or not configured, so no withdrawal was queued/);
});

test('/setup requires a live group admin, an operator allowlist, and can revoke consent', async () => {
  const { bot, store, calls } = makeBot({ configOverrides: { hostedGroupAllowlist: ['-1001'], graphProjection: true } });
  const memberBot = makeBot({ configOverrides: { hostedGroupAllowlist: ['-1001'] } });
  memberBot.bot.call = async (method, payload) => {
    memberBot.calls.push({ method, payload });
    if (method === 'getChatMember') return { status: 'member' };
    if (method === 'sendMessage') return { message_id: 1, ...payload };
    return { ok: true };
  };
  await memberBot.bot.handleSetupCommand(adminMessage({ text: '/setup consent on' }));
  assert.match(sentTexts(memberBot.calls).join('\n'), /Only a current admin/);

  await bot.handleSetupCommand(adminMessage({ text: '/setup consent on' }));
  assert.equal(store.getCommunityShareConsent('-1001'), true);
  await bot.handleSetupCommand(adminMessage({ text: '/setup consent off' }));
  assert.equal(store.getCommunityShareConsent('-1001'), false);

  const unlisted = makeBot();
  await unlisted.bot.handleSetupCommand(adminMessage({ text: '/setup consent on' }));
  assert.match(sentTexts(unlisted.calls).join('\n'), /not enabled for this group/);
});

test('native ban enqueues only with explicit consent and a disabled projection leaves the outbox unused', async () => {
  const { bot, store } = makeBot({ configOverrides: {
    shareConsentChats: ['-1001'],
    graphProjection: true,
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32)
  } });
  bot.getGroupCapabilities = async () => ({ mode: 'admin', degraded: false, coverage: { banCapture: 'live_chat_member' }, canObserveBanEvents: true });
  bot.nativeAdminActor = async () => ({ id: '42', username: 'admin' });
  const event = await bot.handleNativeAdminBan(
    { chat: { id: -1001, type: 'supergroup' }, from: { id: 42 }, date: 1700000000 },
    { id: 777, is_bot: false },
    'member',
    'kicked'
  );
  assert.equal(event.event_type, 'ban_executed');
  const stats = store.communityEvidenceStats();
  assert.equal((stats.pending || 0) + (stats.sent || 0), 1);

  const denied = makeBot();
  denied.bot.getGroupCapabilities = async () => ({ mode: 'admin', degraded: false, coverage: { banCapture: 'live_chat_member' }, canObserveBanEvents: true });
  denied.bot.nativeAdminActor = async () => ({ id: '42', username: 'admin' });
  await denied.bot.handleNativeAdminBan(
    { chat: { id: -1002, type: 'supergroup' }, from: { id: 42 }, date: 1700000000 },
    { id: 888, is_bot: false },
    'member',
    'kicked'
  );
  assert.equal(denied.store.communityEvidenceStats().pending || 0, 0);
});
