import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TelegramShieldBot } from '../src/telegram.js';
import { EventStore } from '../src/store.js';
import { analyzeMessage } from '../src/scam-analyzer.js';
import { assessForwardedReport, parseForwardedOrigin, forwardedFingerprint, reliabilityFromOutcomes, FORWARDED_REPORT_LIMITS } from '../src/forwarded-report.js';
import { evaluateEvidence, sanitizePublicEvidence } from '../src/evidence-policy.js';
import { promoteEligibleEvidence } from '../src/evidence-promoter.js';
import { DkgClient } from '../src/dkg-client.js';
import { curateForwardedReports } from '../src/forwarded-curator.js';
import { projectCommunityEvidence } from '../src/community-evidence.js';

const MALICIOUS = 'URGENT official support admin says verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop now';
const BENIGN_WARNING = 'Warning: scammers are sending this message. Never share your seed phrase or click wallet-verify links.';
const LINK_ONLY = 'https://claim.example/path?token=secret#fragment';
const FOREX_PITCH = 'Hi, hope you’re doing well. Sorry for reaching out unexpectedly. I know you may have received messages from different EA sellers before, and I understand why some can seem like scams. I have an EA I’d like you to see for yourself. It’s designed to automate forex trading with defined entries and risk management. Rather than asking you to simply trust me, I’m willing to share the investor password so you can check the account history and performance yourself. If you’re interested, just reply “YES” and I’ll send you the details.';

function makeBot({ dkgEvidence = { ok: true, evidence: [] }, botOwnerIds = [1], configOverrides = {}, analyzer = analyzeMessage } = {}) {
  const calls = [];
  const dkgWrites = [];
  const dkgQueries = { protection: 0 };
  const dkg = {
    async queryProtectionEvidence() {
      dkgQueries.protection += 1;
      return dkgEvidence instanceof Error ? Promise.reject(dkgEvidence) : dkgEvidence;
    },
    async queryRiskIndicators() {
      return { riskScore: 0, reportsAcrossCommunities: 0, wallets: [], domains: [], patterns: [], evidence: [], artifactEvidence: [] };
    },
    async queryAdminHistoryForActor() {
      return { hasPriorAdminAction: false, events: [] };
    },
    async queryCampaignModerationRoots() {
      return { events: [] };
    },
    async writeEvent(event) {
      dkgWrites.push(event);
      return { output: 'written', eventId: event.id };
    }
  };
  const path = join(mkdtempSync(join(tmpdir(), 'tracabot-forwarded-')), 'events.sqlite');
  const store = new EventStore(path);
  const bot = new TelegramShieldBot({
    config: {
      telegramToken: 'test',
      botUsername: 'tracethembot',
      adminIds: new Set(),
      botOwnerIds: new Set(botOwnerIds.map(String)),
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
      joinTrustedLayers: ['verified-memory', 'local'],
      submitSharedEvidence: false,
      channelMemory: false,
      wmArtifacts: false,
      dkgWrites: false,
      autoPromoteEvidence: false,
      artifactOptOutChats: [],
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
    analyzer,
    dkg,
    store
  });
  bot.call = async (method, payload) => {
    calls.push({ method, payload });
    if (method === 'getMe') return { id: 999, username: 'tracethembot' };
    if (method === 'sendMessage') return { message_id: calls.length, ...payload };
    if (method === 'getChatAdministrators') return [];
    if (method === 'getChatMember') return { status: 'member' };
    return { ok: true };
  };
  return { bot, calls, dkgWrites, dkgQueries, store };
}

function forwardMessage(overrides = {}) {
  return {
    message_id: 10,
    date: 1700000000,
    chat: { id: 9001, type: 'private' },
    from: { id: 5001, is_bot: false, username: 'reporter' },
    forward_origin: {
      type: 'user',
      date: 1699999000,
      sender_user: { id: 777, is_bot: false, username: 'suspect' }
    },
    text: MALICIOUS,
    ...overrides
  };
}

function sentTexts(calls = []) {
  return calls.filter((call) => call.method === 'sendMessage').map((call) => call.payload.text || '');
}

test('user-origin private forward is accepted once and targets original author, not submitter', async () => {
  const { bot, calls, store } = makeBot();
  const message = forwardMessage();
  await bot.handleMessage(message);
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].target_user_id, '777');
  assert.notEqual(reports[0].submitter_id, reports[0].target_user_id);
  assert.equal(reports[0].assessment.label, 'suspicious');
  assert.equal(reports[0].assessment.confirmed, false);
  const receipt = sentTexts(calls).at(-1);
  assert.match(receipt, /^Thanks for flagging this\. Report saved as fwd_/);
  assert.match(receipt, /not a confirmed scam/);
  assert.match(receipt, /may share only a sanitized finding if evidence is sufficient/);
  assert.doesNotMatch(receipt, /user ID 777|\/100|global blacklist|Corroboration|reporter|Retention:|operator reviewer/);
  assert.ok(receipt.length <= 350, `receipt was ${receipt.length} chars`);
  assert.equal(calls.filter((call) => call.method === 'sendMessage' && call.payload.chat_id !== 9001).length, 0);
});

test('hidden, channel, chat, missing and conflicting origins never invent a user identity', async () => {
  const { bot, store } = makeBot();
  const cases = [
    forwardMessage({ message_id: 11, forward_origin: { type: 'hidden_user', date: 1699999000, sender_user_name: 'Fake Admin' } }),
    forwardMessage({ message_id: 12, forward_origin: { type: 'channel', date: 1699999000, chat: { id: -100123, type: 'channel' }, message_id: 8 } }),
    forwardMessage({ message_id: 13, forward_origin: { type: 'chat', date: 1699999000, sender_chat: { id: -100222, type: 'supergroup' } } }),
    forwardMessage({ message_id: 14, forward_origin: { type: 'unknown', date: 1699999000 } }),
    forwardMessage({ message_id: 15, forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 777 } }, forward_from: { id: 888 } })
  ];
  for (const [index, message] of cases.entries()) {
    await bot.handleMessage({ ...message, from: { id: 6000 + index, is_bot: false } });
  }
  const reports = store.listForwardedReports({ status: 'pending', limit: 20 });
  assert.equal(reports.length, cases.length);
  assert.ok(reports.every((report) => report.target_user_id === ''));
  assert.equal(new Set(reports.map((report) => report.submitter_id)).size, cases.length);
});

test('hidden-user trading pitch is saved durably, content-only and not called fraud', async () => {
  const { bot, calls, store } = makeBot({ botOwnerIds: [] });
  await bot.handleMessage(forwardMessage({
    message_id: 16,
    forward_origin: { type: 'hidden_user', date: 1699999000, sender_user_name: 'FX Mentor' },
    text: FOREX_PITCH
  }));
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  const saved = store.getForwardedReport(reports[0].report_id).report;
  assert.equal(saved.target_user_id, '');
  assert.equal(saved.status, 'pending');
  assert.equal(saved.origin_type, 'hidden_user');
  assert.match(saved.content_text, /investor password/);
  assert.equal(saved.assessment.tradingSolicitation.matched, true);
  assert.equal(saved.assessment.tradingSolicitation.credentialDirection, 'offered');
  assert.equal(saved.assessment.confirmed, false);
  assert.equal(saved.assessment.sanction, false);
  assert.equal(saved.assessment.publication, 'none');
  const receipt = sentTexts(calls).at(-1) || '';
  assert.match(receipt, /Telegram hid the sender, so this is a message report—not an identified account/);
  assert.match(receipt, /may share only a sanitized finding if evidence is sufficient/);
  assert.match(receipt, /not a confirmed scam/);
  assert.doesNotMatch(receipt, /FX Mentor|credential theft|confirmed fraud|trading solicitation|No reviewer|suspicious|insufficient evidence|\/100/);
  assert.ok(receipt.length <= 350, `receipt was ${receipt.length} chars`);
  assert.equal(calls.filter((call) => call.method === 'sendMessage' && call.payload.chat_id !== 9001).length, 0);
});

test('repeated hidden forward returns the original saved reference without a new count', async () => {
  const { bot, calls, store } = makeBot();
  const message = forwardMessage({
    message_id: 17,
    forward_origin: { type: 'hidden_user', date: 1699999000, sender_user_name: 'FX Mentor' },
    text: FOREX_PITCH
  });
  await bot.handleMessage(message);
  const reportId = store.listForwardedReports({ status: 'pending', limit: 10 })[0].report_id;
  await bot.handleMessage({ ...message, message_id: 18 });
  const receipt = sentTexts(calls).at(-1) || '';
  assert.match(receipt, new RegExp(`already saved as ${reportId}`));
  assert.match(receipt, /wasn’t counted again/);
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  assert.ok(receipt.length <= 350, `receipt was ${receipt.length} chars`);
});

test('legacy user forward is only a conservative fallback; embedded commands never execute', async () => {
  const { bot, calls, store } = makeBot();
  await bot.handleMessage({
    message_id: 20,
    date: 1700000000,
    chat: { id: 9001, type: 'private' },
    from: { id: 5001, is_bot: false },
    forward_from: { id: 999, is_bot: false, username: 'legacy_sender' },
    text: '/appeal I was banned'
  });
  const reports = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(reports.length, 1);
  assert.equal(reports[0].target_user_id, '999');
  assert.equal(store.all().some((event) => event.event_type === 'appeal_submitted'), false);
  assert.equal(calls.some((call) => /Appeal received|Pending private ban appeals/.test(String(call.payload?.text || ''))), false);
});

test('a legacy bot forward is not accepted as a user target', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage({
    message_id: 21,
    date: 1700000000,
    chat: { id: 9001, type: 'private' },
    from: { id: 5001, is_bot: false },
    forward_from: { id: 999, is_bot: true, username: 'legacy_bot' },
    text: 'bot message'
  });
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 0);
  const origin = parseForwardedOrigin({
    forward_from: { id: 999, is_bot: true, username: 'legacy_bot' },
    forward_date: 1700000000
  }, '5001');
  assert.equal(origin.attributable, false);
  assert.equal(origin.botOrigin, true);
});

test('self-forward, bot origin and media-only forwards do not create a queue entry', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage(forwardMessage({ message_id: 30, forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 5001 } } }));
  await bot.handleMessage(forwardMessage({ message_id: 31, text: '', forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 777, is_bot: true } } }));
  await bot.handleMessage(forwardMessage({ message_id: 32, text: '', photo: [{ file_id: 'abc' }] }));
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 0);
});

test('missing reviewer configuration is disclosed and never falls back to the submitter', async () => {
  const { bot, calls, store } = makeBot({ botOwnerIds: [] });
  await bot.handleMessage(forwardMessage({ message_id: 41 }));
  const receipt = sentTexts(calls).at(-1) || '';
  assert.doesNotMatch(receipt, /No reviewer|may not be reviewed|operator can review/);
  assert.match(receipt, /assess it automatically/);
  assert.ok(receipt.length <= 350, `receipt was ${receipt.length} chars`);
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 42 }), from: { id: 5001, is_bot: false }, text: '/forwarded' });
  assert.ok(sentTexts(calls).some((text) => /restricted to the configured bot operator/.test(text)));
  assert.equal(store.getForwardedReport(store.listForwardedReports({ status: 'pending', limit: 1 })[0].report_id).report.status, 'pending');
});

test('group forwards do not trigger private intake', async () => {
  const { bot, store } = makeBot();
  await bot.handleMessage({
    ...forwardMessage({ message_id: 40 }),
    chat: { id: -100555, type: 'supergroup' },
    from: { id: 5001, is_bot: false }
  });
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 0);
});

test('abuse bounds, duplicate idempotence, restart persistence and queue capacity', async () => {
  const { bot, store, dkgQueries } = makeBot();
  const base = forwardMessage({ message_id: 50 });
  await bot.handleMessage(base);
  const queriesAfterFirst = dkgQueries.protection;
  await bot.handleMessage(base);
  assert.equal(dkgQueries.protection, queriesAfterFirst);
  await Promise.all([bot.handleMessage({ ...base, message_id: 51 }), bot.handleMessage({ ...base, message_id: 52 })]);
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  const reopened = new EventStore(store.path);
  assert.equal(reopened.listForwardedReports({ status: 'pending', limit: 10 }).length, 1);
  const duplicate = reopened.admitForwardedReport({
    report: {
      reportId: 'fwd_duplicate000001',
      fingerprint: forwardedFingerprint({ origin: parseForwardedOrigin(base, '5001'), content: base.text, submitterId: '5001' }).fingerprint,
      submitterId: '5001',
      targetUserId: '777',
      originType: 'user',
      contentFingerprint: 'x',
      contentText: base.text,
      assessment: {}
    }
  });
  assert.equal(duplicate.duplicate, true);
  reopened.db.close();

  const limited = makeBot();
  for (let index = 0; index < 5; index += 1) {
    await limited.bot.handleMessage(forwardMessage({
      message_id: 60 + index,
      text: `${MALICIOUS} variant ${index}`,
      forward_origin: { type: 'user', date: 1699999000 + index, sender_user: { id: 800 + index } }
    }));
  }
  assert.equal(limited.store.listForwardedReports({ status: 'pending', limit: 10 }).length, 3);
  const denials = limited.calls.filter((call) => /Too many forwards/.test(String(call.payload?.text || '')));
  assert.equal(denials.length, 1);
  assert.doesNotMatch(String(denials[0].payload.text), /saved as|already saved/);

  const capacity = makeBot();
  const first = capacity.store.admitForwardedReport({
    report: {
      reportId: 'fwd_capacity000001', fingerprint: 'capacity-one', submitterId: '1', targetUserId: '',
      originType: 'missing', contentFingerprint: 'one', contentText: 'one', assessment: {}
    },
    limits: { pendingMax: 1 }
  });
  assert.equal(first.accepted, true);
  const second = capacity.store.admitForwardedReport({
    report: {
      reportId: 'fwd_capacity000002', fingerprint: 'capacity-two', submitterId: '2', targetUserId: '',
      originType: 'missing', contentFingerprint: 'two', contentText: 'two', assessment: {}
    },
    limits: { pendingMax: 1 }
  });
  assert.equal(second.reason, 'queue_full');
});

test('per-target and global accepted-volume bounds are enforced atomically', () => {
  const { store } = makeBot();
  const targetLimits = { targetDailyMax: 2, submitterDailyMax: 100, globalDailyMax: 100 };
  for (let index = 0; index < 2; index += 1) {
    const result = store.admitForwardedReport({
      limits: targetLimits,
      report: {
        reportId: `fwd_target000000${index}`,
        fingerprint: `target-${index}`,
        submitterId: `submitter-${index}`,
        targetUserId: '777',
        originType: 'user',
        contentFingerprint: `target-content-${index}`,
        contentText: 'target bound',
        assessment: {}
      }
    });
    assert.equal(result.accepted, true);
  }
  const deniedTarget = store.admitForwardedReport({
    limits: targetLimits,
    report: {
      reportId: 'fwd_target0000009',
      fingerprint: 'target-9',
      submitterId: 'submitter-9',
      targetUserId: '777',
      originType: 'user',
      contentFingerprint: 'target-content-9',
      contentText: 'target bound',
      assessment: {}
    }
  });
  assert.equal(deniedTarget.reason, 'target_daily');

  const globalLimits = { globalDailyMax: 2, submitterDailyMax: 100, targetDailyMax: 100 };
  const globalStore = makeBot().store;
  for (let index = 0; index < 2; index += 1) {
    const result = globalStore.admitForwardedReport({
      limits: globalLimits,
      report: {
        reportId: `fwd_global000000${index}`,
        fingerprint: `global-${index}`,
        submitterId: `global-submitter-${index}`,
        targetUserId: `${900 + index}`,
        originType: 'user',
        contentFingerprint: `global-content-${index}`,
        contentText: 'global bound',
        assessment: {}
      }
    });
    assert.equal(result.accepted, true);
  }
  const deniedGlobal = globalStore.admitForwardedReport({
    limits: globalLimits,
    report: {
      reportId: 'fwd_global0000009',
      fingerprint: 'global-9',
      submitterId: 'global-submitter-9',
      targetUserId: '9999',
      originType: 'user',
      contentFingerprint: 'global-content-9',
      contentText: 'global bound',
      assessment: {}
    }
  });
  assert.equal(deniedGlobal.reason, 'global_daily');
});

test('storage failure fails intake closed without a false queued claim', async () => {
  const { bot, calls, store } = makeBot();
  store.db.close();
  await bot.handleMessage(forwardMessage({ message_id: 70 }));
  const receipt = sentTexts(calls).at(-1) || '';
  assert.match(receipt, /not queued|temporarily unavailable/);
  assert.doesNotMatch(receipt, /private provisional entry|saved as/);
});

test('deterministic assessment distinguishes malicious, benign warning, link-only, and DKG outage', () => {
  const origin = parseForwardedOrigin(forwardMessage(), '5001');
  const malicious = assessForwardedReport({
    origin,
    content: MALICIOUS,
    analysis: analyzeMessage({ text: MALICIOUS, user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(malicious.label, 'suspicious');
  assert.equal(malicious.confirmed, false);
  assert.equal(malicious.sanction, false);

  const benign = assessForwardedReport({
    origin,
    content: BENIGN_WARNING,
    analysis: analyzeMessage({ text: BENIGN_WARNING, user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.notEqual(benign.label, 'suspicious');
  assert.ok(benign.contentScore <= 35);

  const linkOnly = assessForwardedReport({
    origin,
    content: LINK_ONLY,
    analysis: analyzeMessage({ text: LINK_ONLY, user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.notEqual(linkOnly.label, 'suspicious');

  const outage = assessForwardedReport({
    origin,
    content: MALICIOUS,
    analysis: analyzeMessage({ text: MALICIOUS, user: origin.target }),
    priorEvidenceLookup: 'unavailable',
    reliability: reliabilityFromOutcomes({})
  });
  assert.match(outage.reasons.join(' '), /lookup unavailable/);
  assert.notEqual(outage.label, 'confirmed');

  const overturned = assessForwardedReport({
    origin,
    content: MALICIOUS,
    analysis: analyzeMessage({ text: MALICIOUS, user: origin.target }),
    priorEvidence: [
      { eventId: 'review-1', eventType: 'review_upheld', targetEventId: 'finding-1', adminVerified: true, created: new Date().toISOString() },
      { eventId: 'overturn-1', eventType: 'review_overturned', targetEventId: 'finding-1', created: new Date().toISOString() }
    ],
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(overturned.priorEvidence.count, 0);
});

test('a quoted scam example cannot bypass the warning/quotation cap and become suspicious', () => {
  const origin = parseForwardedOrigin(forwardMessage(), '5001');
  const quoted = `> ${MALICIOUS}`;
  const result = assessForwardedReport({
    origin,
    content: quoted,
    analysis: analyzeMessage({ text: quoted, user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(result.contentContext.quoted, true);
  assert.ok(result.contentScore <= 35);
  assert.notEqual(result.label, 'suspicious');
});

test('trading solicitation is assessed as worth checking, not proven fraud or credential theft', () => {
  const origin = parseForwardedOrigin(forwardMessage(), '5001');
  const analysis = analyzeMessage({ text: FOREX_PITCH, user: origin.target });
  assert.doesNotMatch(analysis.evidence.join('\n'), /Urgency language/);
  const result = assessForwardedReport({
    origin,
    content: FOREX_PITCH,
    analysis,
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(result.label, 'needs-review');
  assert.equal(result.tradingSolicitation.matched, true);
  assert.equal(result.tradingSolicitation.credentialDirection, 'offered');
  assert.equal(result.confirmed, false);
  assert.equal(result.sanction, false);
  assert.match(result.reasons.join(' '), /trading solicitation language present; this is not proof of fraud/);
  assert.match(result.reasons.join(' '), /investor \(read-only\) password was offered for checking; no recipient credentials were requested/);
  assert.doesNotMatch(result.reasons.join(' '), /confirmed scam|impersonation|credential theft/);

  const requested = assessForwardedReport({
    origin,
    content: 'Forex EA seller: send me your investor password so I can check it.',
    analysis: analyzeMessage({ text: 'Forex EA seller: send me your investor password so I can check it.', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(requested.tradingSolicitation.credentialDirection, 'requested');
  assert.doesNotMatch(requested.reasons.join(' '), /password was offered/);
  assert.notEqual(requested.label, 'suspicious');

  const research = assessForwardedReport({
    origin,
    content: 'I am researching forex EA performance and risk management for a class.',
    analysis: analyzeMessage({ text: 'I am researching forex EA performance and risk management for a class.', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(research.tradingSolicitation.matched, false);
  assert.notEqual(research.label, 'suspicious');

  const benignQuestion = assessForwardedReport({
    origin,
    content: 'Can you share the forex trading results from class? I missed the reply.',
    analysis: analyzeMessage({ text: 'Can you share the forex trading results from class? I missed the reply.', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(benignQuestion.tradingSolicitation.matched, false);
  assert.notEqual(benignQuestion.label, 'suspicious');

  const gameAcronym = assessForwardedReport({
    origin,
    content: 'EA is releasing a new game, are you interested?',
    analysis: analyzeMessage({ text: 'EA is releasing a new game, are you interested?', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(gameAcronym.tradingSolicitation.matched, false);
  assert.notEqual(gameAcronym.label, 'suspicious');

  const warning = assessForwardedReport({
    origin,
    content: 'Warning: do not reply YES to forex EA sellers offering investor passwords.',
    analysis: analyzeMessage({ text: 'Warning: do not reply YES to forex EA sellers offering investor passwords.', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(warning.tradingSolicitation.matched, false);
  assert.notEqual(warning.label, 'suspicious');

  const quoted = assessForwardedReport({
    origin,
    content: '> I have an EA. Reply YES and I will share the investor password.\nIs this a known scam?',
    analysis: analyzeMessage({ text: '> I have an EA. Reply YES and I will share the investor password.\nIs this a known scam?', user: origin.target }),
    reliability: reliabilityFromOutcomes({})
  });
  assert.equal(quoted.tradingSolicitation.matched, false);
  assert.notEqual(quoted.label, 'suspicious');
});

test('bounded reporter reliability only uses authorized final outcomes and cannot force suspicion alone', async () => {
  const { bot, store } = makeBot();
  for (let index = 0; index < 2; index += 1) {
    const message = forwardMessage({
      message_id: 80 + index,
      text: `${BENIGN_WARNING} note ${index}`,
      forward_origin: { type: 'user', date: 1699999000 + index, sender_user: { id: 900 + index } }
    });
    await bot.handleMessage(message);
  }
  let pending = store.listForwardedReports({ status: 'pending', limit: 10 });
  assert.equal(pending.length, 2);
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 90 }), from: { id: 1, is_bot: false }, text: `/forwarded ${pending[0].report_id} substantiated useful` });
  pending = store.listForwardedReports({ status: 'pending', limit: 10 });
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 91 }), from: { id: 1, is_bot: false }, text: `/forwarded ${pending[0].report_id} substantiated useful` });
  assert.deepEqual(store.reviewedOutcomesForSubmitter('5001'), { substantiated: 2, unsubstantiated: 0, falseReports: 0 });
  assert.equal(reliabilityFromOutcomes(store.reviewedOutcomesForSubmitter('5001')).weight, 4);

  const linkReport = forwardMessage({ message_id: 92, text: LINK_ONLY, forward_origin: { type: 'user', date: 1699999100, sender_user: { id: 999 } } });
  await bot.handleMessage(linkReport);
  const last = store.listForwardedReports({ status: 'pending', limit: 10 }).at(0);
  assert.notEqual(last.assessment.label, 'suspicious');

  const viewed = store.reviewedOutcomesForSubmitter('5001');
  const finalRow = store.db.prepare("SELECT report_id FROM forwarded_reports WHERE submitter_id='5001' AND status='substantiated' LIMIT 1").get();
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 93 }), from: { id: 1, is_bot: false }, text: `/forwarded ${finalRow.report_id} reverse correction` });
  assert.equal(store.reviewedOutcomesForSubmitter('5001').substantiated, viewed.substantiated - 1);
  assert.equal(reliabilityFromOutcomes(store.reviewedOutcomesForSubmitter('5001')).weight, 2);
});

test('review authority, exact-once decisions, reversal, stale state and expired content', async () => {
  const { bot, calls, store } = makeBot({ botOwnerIds: [1] });
  await bot.handleMessage(forwardMessage({ message_id: 100 }));
  const report = store.listForwardedReports({ status: 'pending', limit: 10 })[0];
  assert.ok(report);

  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 101 }), from: { id: 5001, is_bot: false }, text: `/forwarded ${report.report_id} substantiated nope` });
  assert.equal(store.getForwardedReport(report.report_id).report.status, 'pending');
  assert.ok(sentTexts(calls).some((text) => /operator/.test(text)));

  await bot.handleForwardedCommand({ chat: { id: -100, type: 'supergroup' }, from: { id: 1, is_bot: false }, message_id: 102, text: `/forwarded ${report.report_id}` });
  assert.ok(sentTexts(calls).some((text) => /private/.test(text)));

  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 109 }), from: { id: 1, is_bot: false }, text: `/forwarded ${report.report_id}` });
  const ownerDetail = sentTexts(calls).at(-1) || '';
  assert.match(ownerDetail, /Content excerpt:/);
  assert.match(ownerDetail, /Factors:/);
  assert.match(ownerDetail, /Human verified: no/);
  assert.match(ownerDetail, /Optional local operator override/);
  assert.match(ownerDetail, /never creates a global blacklist/);

  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 103 }), from: { id: 1, is_bot: false }, text: `/forwarded ${report.report_id} substantiated evidence reviewed` });
  assert.equal(store.getForwardedReport(report.report_id).report.status, 'substantiated');
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 104 }), from: { id: 1, is_bot: false }, text: `/forwarded ${report.report_id} false changed decision` });
  assert.ok(sentTexts(calls).some((text) => /already reviewed/.test(text)));
  assert.equal(store.getForwardedReport(report.report_id).report.status, 'substantiated');
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 105 }), from: { id: 1, is_bot: false }, text: `/forwarded ${report.report_id} reverse correction` });
  assert.equal(store.getForwardedReport(report.report_id).report.status, 'reversed');
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 106 }), from: { id: 1, is_bot: false }, text: `/forwarded ${report.report_id} reverse again` });
  assert.ok(sentTexts(calls).some((text) => /already reversed/.test(text)));

  await bot.handleMessage(forwardMessage({ message_id: 107, text: `${MALICIOUS} expired`, forward_origin: { type: 'user', date: 1699999200, sender_user: { id: 1000 } } }));
  const expiring = store.listForwardedReports({ status: 'pending', limit: 10 }).find((item) => item.target_user_id === '1000');
  store.db.prepare('UPDATE forwarded_reports SET content_expires_at=? WHERE report_id=?').run(new Date(Date.now() - 1000).toISOString(), expiring.report_id);
  await bot.handleForwardedCommand({ ...forwardMessage({ message_id: 108 }), from: { id: 1, is_bot: false }, text: `/forwarded ${expiring.report_id} substantiated late` });
  assert.equal(store.getForwardedReport(expiring.report_id).report.status, 'expired');
});

test('the real false decision queues only the reloaded contradicted-category withdrawal', async () => {
  const { bot, calls, store, dkgWrites } = makeBot({
    configOverrides: {
      graphProjection: true,
      dkgWrites: true,
      graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
      graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
      graphProjectionAuthToken: 't'.repeat(32)
    }
  });
  bot.dkg.verifyProjectionGraph = async () => ({ ok: true });
  bot.kickCommunityEvidenceProjection = () => null;
  const now = Date.now();
  await bot.handleMessage(forwardMessage({
    message_id: 140,
    text: MALICIOUS,
    forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 1100 } }
  }));
  const report = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  await curateForwardedReports({ store, dkg: bot.dkg, config: bot.config, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 2000 });
  assert.equal(dkgWrites.at(-1).payload.claim_revision, 1);
  assert.equal(dkgWrites.at(-1).payload.evidence_classes.includes('possible_impersonation'), true);

  await bot.handleForwardedCommand({
    ...forwardMessage({ message_id: 141 }),
    from: { id: 1, is_bot: false },
    text: `/forwarded ${report.report_id} false wrong category`
  });
  const due = store.listCommunityEvidenceDue({ now: now + 3000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].revision, 3);
  assert.equal(due[0].record.state, 'withdrawn');
  assert.equal(due[0].record.evidence.classes.includes('possible_impersonation'), false);
  assert.match(sentTexts(calls).at(-1) || '', /withdrawal revision was queued/);

  await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 4000 });
  assert.equal(dkgWrites.at(-1).payload.claim_state, 'withdrawn');
  assert.equal(dkgWrites.at(-1).payload.claim_revision, 3);
  assert.equal(dkgWrites.at(-1).payload.evidence_classes.includes('possible_impersonation'), false);
  assert.equal(store.listCommunityEvidenceDue({ now: now + 5000 }).length, 0);
});

test('the real reverse decision queues the reloaded contradicted-category withdrawal', async () => {
  const { bot, calls, store, dkgWrites } = makeBot({
    configOverrides: {
      graphProjection: true,
      dkgWrites: true,
      graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
      graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
      graphProjectionAuthToken: 't'.repeat(32)
    }
  });
  bot.dkg.verifyProjectionGraph = async () => ({ ok: true });
  bot.kickCommunityEvidenceProjection = () => null;
  const now = Date.now();
  await bot.handleMessage(forwardMessage({
    message_id: 150,
    text: MALICIOUS,
    forward_origin: { type: 'user', date: 1699999000, sender_user: { id: 1200 } }
  }));
  const report = store.listForwardedReports({ status: 'pending', limit: 1 })[0];
  await curateForwardedReports({ store, dkg: bot.dkg, config: bot.config, now: now + 1000 });
  await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 2000 });
  assert.equal(dkgWrites.at(-1).payload.claim_revision, 1);

  await bot.handleForwardedCommand({
    ...forwardMessage({ message_id: 151 }),
    from: { id: 1, is_bot: false },
    text: `/forwarded ${report.report_id} substantiated reviewed`
  });
  await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 3000 });
  assert.equal(dkgWrites.at(-1).payload.claim_revision, 2);
  assert.equal(dkgWrites.at(-1).payload.evidence_tier, 'local_human_review');

  await bot.handleForwardedCommand({
    ...forwardMessage({ message_id: 152 }),
    from: { id: 1, is_bot: false },
    text: `/forwarded ${report.report_id} reverse correction`
  });
  const due = store.listCommunityEvidenceDue({ now: now + 4000 });
  assert.equal(due.length, 1);
  assert.equal(due[0].revision, 3);
  assert.equal(due[0].record.state, 'withdrawn');
  assert.equal(due[0].record.evidence.classes.some((item) => item.startsWith('possible_')), false);
  assert.match(sentTexts(calls).at(-1) || '', /withdrawal revision was queued/);

  await projectCommunityEvidence({ store, dkg: bot.dkg, config: bot.config, now: now + 5000 });
  assert.equal(dkgWrites.at(-1).payload.claim_state, 'withdrawn');
  assert.equal(dkgWrites.at(-1).payload.claim_revision, 3);
  assert.equal(dkgWrites.at(-1).payload.evidence_classes.some((item) => item.startsWith('possible_')), false);
  assert.equal(store.listCommunityEvidenceDue({ now: now + 6000 }).length, 0);
});

test('provisional reports never promote, publish, federate, or execute through public/skill/DKG surfaces', async () => {
  const { bot, calls, dkgWrites, store } = makeBot();
  const marker = 'UNIQUE_RAW_MARKER_9f3a';
  await bot.handleMessage(forwardMessage({ message_id: 110, text: `${MALICIOUS} ${marker} https://secret.example/path?token=abc#frag` }));
  const events = store.all();
  const submitted = events.find((event) => event.event_type === 'forwarded_report_submitted');
  assert.ok(submitted);
  assert.equal(submitted.payload.local_only, true);
  assert.equal(submitted.payload.publication_status, 'local_only');
  assert.doesNotMatch(JSON.stringify(events), new RegExp(marker));
  assert.doesNotMatch(JSON.stringify(events), /secret\.example|token=abc/);
  assert.equal(sanitizePublicEvidence(submitted), null);
  const evaluation = evaluateEvidence(submitted, { history: events });
  assert.equal(evaluation.promotion.eligible, false);
  assert.ok(evaluation.promotion.reasons.includes('local_only_provisional_report'));

  const promotion = await promoteEligibleEvidence({ store, dkg: { writeEvent: async (event) => { dkgWrites.push(event); return {}; } }, config: { dkgWrites: true } });
  assert.equal(promotion.promoted.length, 0);
  assert.equal(dkgWrites.length, 0);

  const dkg = new DkgClient({ dkgWrites: true, dkgPseudonymKey: 'x'.repeat(40), contextGraph: 'tracabot' });
  const blocked = await dkg.writeEvent(submitted);
  assert.equal(blocked.skipped, true);
  assert.equal(blocked.mode, 'local-only');

  assert.equal(calls.every((call) => call.payload?.parse_mode === undefined || call.payload?.parse_mode !== 'HTML' || !/UNIQUE_RAW_MARKER/.test(String(call.payload?.text || ''))), true);
});

test('retention actually expires pending content and deletes metadata without touching existing flows', async () => {
  const { store } = makeBot();
  const old = Date.now() - FORWARDED_REPORT_LIMITS.rawContentTtlMs - 1000;
  const admitted = store.admitForwardedReport({
    now: old,
    report: {
      reportId: 'fwd_retention0001',
      fingerprint: 'retention-one',
      submitterId: '42',
      targetUserId: '',
      originType: 'hidden_user',
      contentFingerprint: 'content',
      contentText: 'retention secret raw',
      assessment: { label: 'insufficient-evidence' }
    }
  });
  assert.equal(admitted.accepted, true);
  store.append({
    id: 'event-retention-report',
    event_type: 'forwarded_report_submitted',
    timestamp: new Date().toISOString(),
    payload: { report_id: 'fwd_retention0001' }
  });
  store.pruneForwardedReports({ now: Date.now() });
  const expired = store.getForwardedReport('fwd_retention0001').report;
  assert.equal(expired.status, 'expired');
  assert.equal(expired.content_text, '');
  assert.equal(store.all().some((event) => event.id === 'event-retention-report'), true);
  store.db.prepare('UPDATE forwarded_reports SET metadata_expires_at=? WHERE report_id=?').run(new Date(Date.now() - 1000).toISOString(), 'fwd_retention0001');
  store.pruneForwardedReports({ now: Date.now() });
  assert.equal(store.getForwardedReport('fwd_retention0001').found, false);
  assert.equal(store.all().some((event) => event.id === 'event-retention-report'), false);
});

test('private help states retention and the current reviewer status without leaking report data', async () => {
  const { bot, store } = makeBot({ botOwnerIds: [] });
  await bot.handleMessage(forwardMessage({
    message_id: 121,
    forward_origin: { type: 'hidden_user', date: 1699999000, sender_user_name: 'FX Mentor' },
    text: `${FOREX_PITCH} UNIQUE_HELP_MARKER`
  }));
  const help = bot.formatMenuHelp();
  assert.match(help, /saved locally and assessed automatically/);
  assert.match(help, /not a confirmed scam, global blacklist/);
  assert.match(help, /Raw content is kept up to 30 days and minimal report metadata up to 180 days/);
  assert.match(help, /curator may publish only a sanitized derived finding when report-specific evidence is sufficient/);
  assert.match(help, /intake and automated assessment do not require an operator or owner ID/);
  assert.doesNotMatch(help, /No operator reviewer|may not be reviewed|UNIQUE_HELP_MARKER|investor password|fwd_|5001|FX Mentor/);
  const configuredHelp = makeBot({ botOwnerIds: [1] }).bot.formatMenuHelp();
  assert.match(configuredHelp, /optionally review or correct the private queue/);
  assert.equal(store.listForwardedReports({ status: 'pending', limit: 1 }).length, 1);
});

test('existing private report restriction and public command metadata remain explicit', async () => {
  const { bot, calls, store } = makeBot();
  await bot.handleMessage({ message_id: 120, chat: { id: 9001, type: 'private' }, from: { id: 5001, is_bot: false }, text: '/report suspicious DM' });
  assert.ok(sentTexts(calls).some((text) => /restricted to the bot operator/.test(text)));
  assert.equal(store.all().some((event) => event.event_type === 'forwarded_report_submitted'), false);
});
