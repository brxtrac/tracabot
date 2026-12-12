import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TelegramShieldBot } from '../src/telegram.js';
import { EventStore } from '../src/store.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { curateForwardedReports, curationDecision, FORWARDED_CURATION_LIMITS } from '../src/forwarded-curator.js';
import { projectCommunityEvidence, REPORT_PUBLICATION_POLICY_VERSION } from '../src/community-evidence.js';

const MALICIOUS = 'URGENT official support admin says verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now';
const FOREX_PITCH = 'Hi, hope you’re doing well. I have an EA I’d like you to see for yourself. It’s designed to automate forex trading. I’m willing to share the investor password so you can check the account history. If you’re interested, just reply “YES” and I’ll send you the details.';

function makeBot({ botOwnerIds = [], configOverrides = {} } = {}) {
  const calls = [];
  const dkgWrites = [];
  const dkg = {
    async queryProtectionEvidence() { return { ok: true, evidence: [] }; },
    async queryRiskIndicators() { return { riskScore: 0, reportsAcrossCommunities: 0, wallets: [], domains: [], patterns: [], evidence: [], artifactEvidence: [] }; },
    async queryAdminHistoryForActor() { return { hasPriorAdminAction: false, events: [] }; },
    async queryCampaignModerationRoots() { return { events: [] }; },
    async writeEvent(event) { dkgWrites.push(event); return { output: 'written', eventId: event.id }; },
    async ensureContextGraph() { return { ok: true }; },
    async verifyProjectionGraph() { return { ok: true }; },
    async runtimeStatus() { return { ok: true }; }
  };
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-collection-')), 'events.sqlite');
  const store = new EventStore(path);
  const bot = new TelegramShieldBot({
    config: {
      telegramToken: 'test', botUsername: 'tracethembot', adminIds: new Set(), botOwnerIds: new Set(botOwnerIds.map(String)),
      autoDelete: true, autoRestrict: false, autoBan: false, knownCampaignAutoBan: false,
      warnThreshold: 60, restrictThreshold: 75, banThreshold: 85, actionThreshold: 85,
      proactiveScanMinutes: 30, contextGraph: 'tracabot', agentDid: 'did:dkg:agent:test',
      autoDeleteBotMessages: true, botMessageTtlSeconds: 60, joinChallenge: false, joinAutoRemove: false,
      joinTrustedLayers: ['verified-memory', 'local'], submitSharedEvidence: false, channelMemory: false,
      wmArtifacts: false, dkgWrites: false, autoPromoteEvidence: false, artifactOptOutChats: [],
      policyId: 'default', communityId: 'test-community', instanceId: '',
      evidenceHighConfidenceThreshold: 85, evidenceLocalConfidenceThreshold: 60,
      evidenceMinIndependentSignals: 2, evidenceMinIndependentCommunities: 2, evidencePromotionThreshold: 85,
      ...configOverrides
    },
    analyzer: analyzeMessage, dkg, store
  });
  bot.call = async (method, payload) => {
    calls.push({ method, payload });
    if (method === 'getMe') return { id: 999, username: 'tracethembot' };
    if (method === 'sendMessage') return { message_id: calls.length, ...payload };
    if (method === 'getChatAdministrators') return [];
    if (method === 'getChatMember') return { status: 'member' };
    return { ok: true };
  };
  return { bot, calls, dkgWrites, store };
}

function sentTexts(calls = []) {
  return calls.filter((call) => call.method === 'sendMessage').map((call) => call.payload.text || '');
}

function mention(overrides = {}) {
  return {
    message_id: 10,
    date: 1700000000,
    chat: { id: -100555, type: 'supergroup', title: 'demo' },
    from: { id: 5001, is_bot: false, username: 'reporter' },
    text: '@tracethembot',
    entities: [{ type: 'mention', offset: 0, length: 13 }],
    ...overrides
  };
}

function replyTo(text, overrides = {}) {
  return {
    chat: { id: -100555, type: 'supergroup', title: 'demo' },
    message_id: 9,
    date: 1699999000,
    from: { id: 777, is_bot: false, username: 'suspect' },
    text,
    ...overrides
  };
}

test('group mention replying to a user message is saved through the same intake, with a short privacy-safe receipt', async () => {
  const { bot, calls, store, dkgWrites } = makeBot();
  await bot.handleMessage(mention({ reply_to_message: replyTo(MALICIOUS) }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].submitter_id, '5001');
  assert.equal(reports[0].target_user_id, '777');
  assert.equal(reports[0].origin_type, 'group_reply_user');
  assert.equal(reports[0].assessment.confirmed, false);
  const receipts = sentTexts(calls);
  assert.ok(receipts.includes('Thanks for flagging this—report saved for automated assessment. Raw content stays private; only a sanitized finding may be shared if evidence is sufficient.'));
  assert.doesNotMatch(receipts.join('\n'), /0x1111|URGENT|USDT|support admin|user 777/i);
  assert.equal(dkgWrites.length, 0);
});

test('a non-allowlisted group reply is admitted, curated and report-scoped projected without group share consent', async () => {
  const graph = '0x1111111111111111111111111111111111111111/tracabot';
  const { bot, store, dkgWrites } = makeBot({
    configOverrides: {
      graphProjection: true,
      dkgWrites: true,
      shareConsentChats: [],
      hostedGroupAllowlist: [],
      artifactOptOutChats: [],
      graphProjectionGraph: graph,
      graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
      graphProjectionAuthToken: 't'.repeat(32),
      graphProjectionBatch: 5
    }
  });
  await bot.handleMessage(mention({ reply_to_message: replyTo(`${MALICIOUS} UNLISTED_SOURCE_MARKER`), message_id: 101 }));
  const saved = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  assert.equal(saved.publication_policy, REPORT_PUBLICATION_POLICY_VERSION);
  assert.equal(saved.source_chat_id, '-100555');
  const now = Date.now();
  await curateForwardedReports({ store, dkg: bot.dkg, config: bot.config, now: now + 1000 });
  assert.match(store.getForwardedReport(saved.report_id).report.curation.category, /^possible_(?:scam_attempt|impersonation)$/);
  const result = await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 2000 });
  assert.equal(result.results[0].status, 'sent');
  assert.equal(dkgWrites.length, 1);
  assert.equal(dkgWrites[0].payload.consent_basis, 'report_submission_policy');
  assert.equal(JSON.stringify(dkgWrites[0]).includes('UNLISTED_SOURCE_MARKER'), false);
  assert.equal(JSON.stringify(dkgWrites[0].payload).includes('-100555'), false);
});

test('a caption-only replied message is supported without downloading media', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage(mention({
    reply_to_message: replyTo('', { text: undefined, caption: FOREX_PITCH, photo: [{ file_id: 'photo-1' }] })
  }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.match(reports[0].content_text, /investor password/);
  assert.equal(reports[0].target_user_id, '777');
});

test('a bare mention prompts for a reply instead of collecting group history', async () => {
  const { bot, calls, store } = makeBot();
  await bot.handleMessage(mention());
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 0);
  assert.ok(sentTexts(calls).some((text) => /Reply to the message and tag me to report it/.test(text)));
});

test('spoofed mentions, substrings, commands and bot loops do not create reports', async () => {
  const { bot, calls, store } = makeBot();
  await bot.handleMessage(mention({ text: '@tracethembot_extra', entities: [{ type: 'mention', offset: 0, length: 19 }], reply_to_message: replyTo(MALICIOUS) }));
  await bot.handleMessage(mention({ text: 'contact me at hello@tracethembot.com', entities: [], reply_to_message: replyTo(MALICIOUS) }));
  await bot.handleMessage(mention({ from: { id: 888, is_bot: true, username: 'otherbot' }, reply_to_message: replyTo(MALICIOUS) }));
  await bot.handleMessage(mention({ from: { id: 999, is_bot: true, username: 'tracethembot' }, reply_to_message: replyTo(MALICIOUS) }));
  await bot.handleMessage(mention({ reply_to_message: replyTo('/ban 5001') }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  assert.equal(store.all().some((event) => event.event_type === 'ban_executed'), false);
  assert.equal(calls.some((call) => call.method === 'banChatMember'), false);
});

test('two reporters replying to the same message dedupe to one report root', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage(mention({ message_id: 20, reply_to_message: replyTo(MALICIOUS) }));
  await bot.handleMessage(mention({ message_id: 21, from: { id: 5002, is_bot: false, username: 'second' }, reply_to_message: replyTo(MALICIOUS) }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].submitter_id, '5001');
});

test('anonymous admin and channel replies never invent a user target', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage(mention({
    message_id: 22,
    reply_to_message: replyTo('', { text: MALICIOUS, sender_chat: { id: -100999, type: 'supergroup' } })
  }));
  await bot.handleMessage(mention({
    message_id: 23,
    reply_to_message: replyTo('', { text: `${MALICIOUS} channel`, forward_origin: { type: 'channel', date: 1699999000, chat: { id: -100123, type: 'channel' }, message_id: 4 } })
  }));
  await bot.handleMessage(mention({
    message_id: 24,
    reply_to_message: { chat: { id: -100555, type: 'supergroup' }, message_id: 8, date: 1699999000, from: undefined, sender_chat: { id: -100555, type: 'supergroup' }, text: `${MALICIOUS} anon` }
  }));
  await bot.handleMessage(mention({
    message_id: 25,
    reply_to_message: { chat: { id: -100555, type: 'supergroup' }, message_id: 7, date: 1699999000, from: { id: 999, is_bot: true, username: 'tracethembot' }, text: 'bot alert' }
  }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 3);
  assert.ok(reports.every((report) => report.target_user_id === ''));
});

test('automated curation runs without an owner, records suspected categories, and retains hidden cases', async () => {
  const { bot, store } = makeBot({ botOwnerIds: [] });
  await bot.handleMessage({
    message_id: 30,
    chat: { id: 9001, type: 'private' },
    from: { id: 5001, is_bot: false },
    forward_origin: { type: 'hidden_user', date: 1699999000, sender_user_name: 'FX Mentor' },
    text: `${FOREX_PITCH} UNIQUE_RAW_MARKER_1`
  });
  const report = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  const first = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now() });
  assert.equal(first.processed, 1);
  assert.equal(Number(store.db.prepare("SELECT value FROM metrics WHERE name='forwarded_curation_cycles'").get()?.value || 0), 1);
  const saved = store.getForwardedReport(report.report_id).report;
  assert.equal(saved.status, 'pending');
  assert.equal(saved.target_user_id, '');
  assert.equal(saved.curation.status, 'assessed');
  assert.equal(saved.curation.category, 'possible_scam_attempt');
  assert.equal(saved.curation.human_verified, false);
  assert.equal(saved.curation.provenance, 'automated_local');
  assert.match(saved.curation.reasons.join(' '), /not a confirmed fraud finding/);
  assert.doesNotMatch(JSON.stringify(saved.curation), /UNIQUE_RAW_MARKER_1|FX Mentor/);
  const second = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now() });
  assert.equal(second.processed, 0);
  assert.equal(store.reviewedOutcomesForSubmitter('5001').substantiated, 0);
});

test('impersonation needs an authority claim plus a concrete ask, not display-name similarity alone', () => {
  const claim = curationDecision({
    assessment: { contentScore: 55, indicators: ['impersonation', 'wallet-request'], attribution: { attributable: true } },
    content: 'I am official Telegram support admin. Verify your wallet and send me your seed phrase now.'
  });
  assert.equal(claim.category, 'possible_impersonation');
  assert.match(claim.reasons.join(' '), /not verified impersonation/);
  const nameOnly = curationDecision({
    assessment: { contentScore: 25, indicators: ['impersonation'], attribution: { attributable: true } },
    content: 'I am admin here.'
  });
  assert.equal(nameOnly.category, 'insufficient_evidence');
  const warning = curationDecision({
    assessment: { contentScore: 20, indicators: ['wallet-request'], contentContext: { active: true }, attribution: { attributable: true } },
    content: 'Warning: never send your seed phrase to fake support admins.'
  });
  assert.equal(warning.category, 'insufficient_evidence');
  assert.match(warning.reasons.join(' '), /Warning or quotation context/);
});

test('curation bounds batches, backs off errors, and invalidates on reversal or expiry', async () => {
  const { bot, store } = makeBot();
  for (let index = 0; index < 3; index += 1) {
    await bot.handleMessage({
      message_id: 40 + index,
      chat: { id: 9001, type: 'private' },
      from: { id: 5100 + index, is_bot: false },
      forward_origin: { type: 'user', date: 1699999000 + index, sender_user: { id: 700 + index } },
      text: `${MALICIOUS} variant ${index}`
    });
  }
  const first = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now(), batchSize: 2 });
  assert.equal(first.processed, 2);
  const second = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now(), batchSize: 2 });
  assert.equal(second.processed, 1);

  const target = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  const original = store.reviewedOutcomesForSubmitter;
  store.reviewedOutcomesForSubmitter = () => { throw new Error('synthetic failure'); };
  await store.db.prepare("UPDATE forwarded_report_curations SET next_at=? WHERE report_id=?").run(new Date(Date.now() - 1000).toISOString(), target.report_id);
  const failed = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now(), batchSize: 1 });
  assert.equal(failed.results[0]?.status, 'error');
  store.reviewedOutcomesForSubmitter = original;
  const errored = store.getForwardedReport(target.report_id).report.curation;
  assert.equal(errored.status, 'error');
  assert.ok(errored.next_at);
  assert.ok(errored.attempts >= 2);

  const reversed = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  store.decideForwardedReport({ reportId: reversed.report_id, decision: 'substantiated', reviewerId: '1', reason: 'test' });
  store.reverseForwardedReport({ reportId: reversed.report_id, reviewerId: '1', reason: 'test correction' });
  const invalidated = store.getForwardedReport(reversed.report_id).report.curation;
  assert.equal(invalidated.status, 'invalidated');
  assert.equal(invalidated.category, 'contradicted_or_withdrawn');

  const expiring = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now(), batchSize: 1 });
  store.db.prepare('UPDATE forwarded_reports SET content_expires_at=? WHERE report_id=?').run(new Date(Date.now() - 1000).toISOString(), expiring.report_id);
  store.pruneForwardedReports();
  assert.equal(store.getForwardedReport(expiring.report_id).report.curation.status, 'invalidated');
});

test('curation retries stop at the attempt cap and never create human verification or global writes', async () => {
  const { bot, store, dkgWrites } = makeBot();
  await bot.handleMessage({
    message_id: 50,
    chat: { id: 9001, type: 'private' },
    from: { id: 5200, is_bot: false },
    forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 720 } },
    text: MALICIOUS
  });
  const report = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  store.saveForwardedCuration({
    reportId: report.report_id,
    status: 'error',
    category: 'insufficient_evidence',
    rulesetVersion: 'test',
    reasons: ['synthetic'],
    evidenceRefs: { report_id: report.report_id },
    attempts: FORWARDED_CURATION_LIMITS.maxAttempts - 1,
    nextAt: new Date(Date.now() - 1000).toISOString(),
    assessedAt: new Date().toISOString()
  });
  const original = store.reviewedOutcomesForSubmitter;
  store.reviewedOutcomesForSubmitter = () => { throw new Error('synthetic failure'); };
  const result = await curateForwardedReports({ store, dkg: bot.dkg, now: Date.now(), batchSize: 1 });
  store.reviewedOutcomesForSubmitter = original;
  assert.equal(result.results[0]?.status, 'deferred');
  const saved = store.getForwardedReport(report.report_id).report;
  assert.equal(saved.curation.status, 'deferred');
  assert.equal(saved.curation.human_verified, false);
  assert.equal(saved.status, 'pending');
  assert.equal(dkgWrites.length, 0);
});

test('an explicit content-only report never infers an accused from a named username', async () => {
  const { bot, calls, store } = makeBot();
  const text = '@tracethembot report: @fake_support asked me to verify my wallet';
  await bot.handleMessage(mention({ message_id: 60, text, entities: [{ type: 'mention', offset: 0, length: 13 }] }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].target_user_id, '');
  assert.equal(reports[0].origin_type, 'group_mention_text');
  assert.match(reports[0].content_text, /verify my wallet/);
  assert.ok(sentTexts(calls).includes('Thanks for flagging this—report saved for automated assessment. Raw content stays private; only a sanitized finding may be shared if evidence is sufficient.'));
});

test('a report statement is collected while a safety question keeps the existing scan behavior', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage(mention({ message_id: 70, text: '@tracethembot this is a scam', reply_to_message: replyTo(MALICIOUS) }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  await bot.handleMessage(mention({ message_id: 71, text: '@tracethembot is this a scam?', reply_to_message: replyTo(MALICIOUS) }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
});

test('a chat sharing opt-out still permits local intake but never shares or echoes content', async () => {
  const { bot, calls, store, dkgWrites } = makeBot({ configOverrides: { artifactOptOutChats: ['-100555'] } });
  await bot.handleMessage(mention({ message_id: 80, reply_to_message: replyTo(`${MALICIOUS} PRIVATE_MARKER_80`) }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  assert.equal(dkgWrites.length, 0);
  assert.doesNotMatch(sentTexts(calls).join('\n'), /PRIVATE_MARKER_80|0x1111|USDT/);
});

test('private and group routes share the same submitter burst budget', async () => {
  const { bot, calls, store } = makeBot();
  for (let index = 0; index < 3; index += 1) {
    await bot.handleMessage({
      message_id: 90 + index,
      chat: { id: 9001, type: 'private' },
      from: { id: 5300, is_bot: false },
      forward_origin: { type: 'user', date: 1699999000 + index, sender_user: { id: 730 + index } },
      text: `${MALICIOUS} shared-budget ${index}`
    });
  }
  await bot.handleMessage(mention({
    message_id: 94,
    from: { id: 5300, is_bot: false, username: 'same_reporter' },
    reply_to_message: replyTo(`${MALICIOUS} shared-budget group`)
  }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 3);
  assert.ok(sentTexts(calls).some((text) => /Too many forwards/.test(text)));
});
