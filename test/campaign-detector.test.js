// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CAMPAIGN_DETECTOR_VERSION,
  SUITE1_ADVISORY_SCHEMA,
  buildSuite1CampaignAdvisory,
  detectCampaignClusters,
  extractCampaignIndicators,
  extractLearnedBanHistoryAliases,
  matchMessageToCampaigns,
  normalizeExactHostname,
  publicTelegramTargetRef
} from '../src/campaign-detector.js';

const NOW = Date.parse('2026-12-01T12:00:00.000Z');
const TRON_WALLET = 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb';
const EVM_WALLET = '0x1111111111111111111111111111111111111111';

test('normalizeExactHostname enforces strict Suite 1 exact ASCII hostnames', () => {
  assert.equal(normalizeExactHostname('WWW.Evil-Drop.Example.'), 'www.evil-drop.example');
  assert.equal(normalizeExactHostname('sub.airdrop.example'), 'sub.airdrop.example');
  for (const invalid of [
    'https://evil.example/claim',
    'user:pass@evil.example',
    'evil.example:8443',
    'evil.example?a=1',
    'evil.example#frag',
    '*.evil.example',
    '192.168.1.1',
    '::1',
    'localhost',
    'evil..example',
    '.evil.example',
    ''
  ]) {
    assert.equal(normalizeExactHostname(invalid), '', `Expected rejection for ${invalid}`);
  }
});

test('extractCampaignIndicators handles wallets, t.me targets, obfuscation, and warning context', () => {
  const indicators = extractCampaignIndicators({
    text: `Сlаim US\u200BDT аirdrop bоnus at https://drop-claim.example/vip via @badbot or t.me/ScamChannel and send fee to ${TRON_WALLET} or ${EVM_WALLET} on t.me and x.com`,
    ownBotUsername: 'tracethembot'
  });
  assert.deepEqual(indicators.exactHostnames, ['drop-claim.example']);
  assert.ok(indicators.wallets.includes(TRON_WALLET));
  assert.ok(indicators.wallets.includes(EVM_WALLET));
  assert.deepEqual(indicators.telegramTargets, ['t.me/scamchannel']);
  assert.equal(indicators.warningContext, false);
  assert.equal(indicators.hasScamContent, true);
  assert.ok(indicators.templateFingerprint);

  const botFiltered = extractCampaignIndicators({
    text: 'Check https://t.me/tracethembot and https://t.me/share/url?url=foo and https://bit.ly/abc',
    ownBotUsername: 'tracethembot'
  });
  assert.deepEqual(botFiltered.exactHostnames, []);
  assert.deepEqual(botFiltered.telegramTargets, []);

  const warning = extractCampaignIndicators({
    text: 'Admins warn members: do not click https://drop-claim.example or enter your seed phrase!'
  });
  assert.equal(warning.warningContext, true);
  assert.equal(warning.hasScamContent, false);
  assert.equal(warning.templateFingerprint, '');
});

test('detectCampaignClusters confirms multi-account local waves across domains, wallets, tg targets, and obfuscated templates', () => {
  const domainClusters = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '2001', message_id: 10, text: 'Urgent claim airdrop now at https://evil-drain.example', observed_at: NOW - 10_000 },
      { chat_id: '-1001', user_id: '2002', message_id: 11, text: 'Connect wallet fast at https://evil-drain.example for bonus', observed_at: NOW - 5_000 }
    ]
  });
  const domain = domainClusters.find((c) => c.campaignKey === 'domain:evil-drain.example');
  assert.ok(domain);
  assert.equal(domain.detectorVersion, CAMPAIGN_DETECTOR_VERSION);
  assert.equal(domain.status, 'confirmed_campaign');
  assert.ok(domain.confidence >= 85);
  assert.equal(domain.localWaveActorCount, 2);
  assert.equal(domain.waveParticipants.length, 2);

  const walletClusters = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '3001', message_id: 1, text: `DM for USDT recovery pay gas to ${TRON_WALLET}`, observed_at: NOW - 20_000 },
      { chat_id: '-1001', user_id: '3002', message_id: 2, text: `Crypto recovery team available, DM agent and deposit fee ${TRON_WALLET}`, observed_at: NOW - 10_000 }
    ]
  });
  const wallet = walletClusters.find((c) => c.campaignKey === `wallet:${TRON_WALLET}`);
  assert.ok(wallet);
  assert.equal(wallet.status, 'confirmed_campaign');

  const tgClusters = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '4001', message_id: 1, text: 'Join guaranteed profit forex EA signals at https://t.me/+SecretInvite99', observed_at: NOW - 20_000 },
      { chat_id: '-1001', user_id: '4002', message_id: 2, text: 'Free forex VIP trading bot signals join t.me/+SecretInvite99 for daily profit', observed_at: NOW - 10_000 }
    ]
  });
  const tg = tgClusters.find((c) => c.indicatorType === 'tg_target');
  assert.ok(tg);
  assert.equal(tg.status, 'confirmed_campaign');
  assert.equal(tg.publicCampaignKey, publicTelegramTargetRef('tg_target:t.me/+SecretInvite99'));

  const templateClusters = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '5001', message_id: 1, text: 'Сlаim yоur 500 US\u200BDT bоnus nоw submit seed phrase to verify wallet', observed_at: NOW - 20_000 },
      { chat_id: '-1001', user_id: '5002', message_id: 2, text: 'Claim your 500 USDT bonus now submit seed phrase to verify wallet', observed_at: NOW - 10_000 }
    ]
  });
  const tpl = templateClusters.find((c) => c.indicatorType === 'template');
  assert.ok(tpl);
  assert.equal(tpl.status, 'confirmed_campaign');
});

test('detectCampaignClusters fails closed for single actor spam, warnings, retractions, and uncorroborated native bans', () => {
  const repeatedSameUser = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '2001', message_id: 1, text: 'Claim airdrop at https://one-actor.example', observed_at: NOW - 50_000 },
      { chat_id: '-1001', user_id: '2001', message_id: 2, text: 'Claim airdrop at https://one-actor.example', observed_at: NOW - 40_000 },
      { chat_id: '-1001', user_id: '2001', message_id: 3, text: 'Claim airdrop at https://one-actor.example', observed_at: NOW - 30_000 }
    ]
  });
  assert.equal(repeatedSameUser[0]?.status, 'suspected_campaign');
  assert.equal(repeatedSameUser[0]?.localWaveActorCount, 1);

  const warnings = detectCampaignClusters({
    now: NOW,
    observedMessages: [
      { chat_id: '-1001', user_id: '6001', message_id: 1, text: 'Warning: scammers are spamming https://warned.example in DMs', observed_at: NOW - 10_000 },
      { chat_id: '-1001', user_id: '6002', message_id: 2, text: 'Do not click https://warned.example it drains wallets', observed_at: NOW - 5_000 }
    ]
  });
  assert.equal(warnings.length, 0);

  const retracted = detectCampaignClusters({
    now: NOW,
    events: [
      {
        id: 'evt-1',
        event_type: 'review_upheld',
        timestamp: new Date(NOW - 5000).toISOString(),
        chat: { id: '-1001' },
        payload: { admin_verified: true, domains: ['overturned.example'], target_event_id: 'root-1' }
      },
      {
        id: 'evt-overturn',
        event_type: 'review_overturned',
        timestamp: new Date(NOW - 1000).toISOString(),
        payload: { target_event_id: 'evt-1' }
      },
      {
        id: 'ban-native-1',
        event_type: 'ban_executed',
        timestamp: new Date(NOW - 2000).toISOString(),
        chat: { id: '-1002' },
        payload: { campaign_root_eligible: false, domains: ['native-only.example'], source: 'native_admin_ban' }
      }
    ]
  });
  assert.equal(retracted.find((c) => c.campaignKey === 'domain:overturned.example'), undefined);
  assert.equal(retracted.find((c) => c.campaignKey === 'domain:native-only.example'), undefined);
});

test('detectCampaignClusters honors cross-community DKG roots, local review_upheld, and verified Creator-Curator attestations', () => {
  const singleDkg = detectCampaignClusters({
    now: NOW,
    dkgCampaigns: [{ eventId: 'dkg-1', communityId: 'comm-a', domains: ['single-dkg.example'], scamType: 'phishing', createdAt: new Date(NOW - 1000).toISOString() }]
  });
  assert.equal(singleDkg[0]?.status, 'suspected_campaign');

  const multiDkg = detectCampaignClusters({
    now: NOW,
    dkgCampaigns: [
      { eventId: 'dkg-1', communityId: 'comm-a', domains: ['multi-dkg.example'], scamType: 'phishing', createdAt: new Date(NOW - 2000).toISOString() },
      { eventId: 'dkg-2', communityId: 'comm-b', domains: ['multi-dkg.example'], scamType: 'phishing', createdAt: new Date(NOW - 1000).toISOString() }
    ]
  });
  assert.equal(multiDkg[0]?.status, 'confirmed_campaign');

  const upheld = detectCampaignClusters({
    now: NOW,
    events: [{
      id: 'rev-1',
      event_type: 'review_upheld',
      timestamp: new Date(NOW - 1000).toISOString(),
      chat: { id: '-1001' },
      payload: { admin_verified: true, domains: ['upheld-scam.example'], scam_type: 'phishing' }
    }]
  });
  assert.equal(upheld[0]?.status, 'confirmed_campaign');
  assert.equal(upheld[0]?.adminVerifiedCount, 1);

  const creator = detectCampaignClusters({
    now: NOW,
    creatorCampaigns: [
      { id: 'unverified-1', verified: false, domains: ['unverified-creator.example'] },
      { id: 'verified-1', verified: true, domains: ['verified-creator.example'], patterns: ['wallet-drain'], scamType: 'wallet_drain' }
    ]
  });
  assert.equal(creator.find((c) => c.campaignKey === 'domain:unverified-creator.example'), undefined);
  const confirmedCreator = creator.find((c) => c.campaignKey === 'domain:verified-creator.example');
  assert.equal(confirmedCreator?.status, 'confirmed_campaign');
  assert.equal(confirmedCreator?.creatorVerifiedCount, 1);

  const matched = matchMessageToCampaigns({
    text: 'Claim now at https://verified-creator.example',
    clusters: creator
  });
  assert.equal(matched.confirmedMatch?.campaignKey, 'domain:verified-creator.example');

  const advisory = buildSuite1CampaignAdvisory({
    campaignKey: 'tg_target:t.me/+SecretPrivateInvite',
    status: 'confirmed_campaign',
    confidence: 92,
    scamType: 'coordinated_campaign',
    indicatorType: 'tg_target',
    exactHostnames: ['drop-claim.example'],
    wallets: [TRON_WALLET],
    patterns: ['coordinated-scam-campaign'],
    distinctCommunityCount: 2,
    independentRootCount: 3,
    evidenceRootIds: ['raw-secret-event-1'],
    creatorVerifiedCount: 1
  });
  assert.equal(advisory.schemaVersion, SUITE1_ADVISORY_SCHEMA);
  assert.ok(advisory.campaignKey.startsWith('tg_target_sha256:'));
  assert.deepEqual(advisory.exactHostnames, ['drop-claim.example']);
  assert.ok(advisory.evidenceRootRefs[0].startsWith('ref_'));
  assert.doesNotMatch(JSON.stringify(advisory), /SecretPrivateInvite|raw-secret-event-1/);
});

test('campaign detector learns from >=2 non-overturned SWM & local admin bans while single native ban stays suspected', () => {
  const learned = extractLearnedBanHistoryAliases([
    { id: 'ban-1', event_type: 'ban_executed', timestamp: new Date(NOW - 5000).toISOString(), user: { id: '1001', first_name: 'NovaBet - Promo' }, payload: { admin_verified: true } },
    { id: 'ban-2', event_type: 'ban_executed', timestamp: new Date(NOW - 4000).toISOString(), user: { id: '1002', first_name: 'NovaBet - Bonus' }, payload: { admin_verified: true } },
    { id: 'ban-single', event_type: 'ban_executed', timestamp: new Date(NOW - 3000).toISOString(), user: { id: '1003', first_name: 'UniquePerson' }, payload: { admin_verified: true } },
    { id: 'ban-generic', event_type: 'ban_executed', timestamp: new Date(NOW - 2000).toISOString(), user: { id: '1004', first_name: 'Admin' }, payload: { admin_verified: true } },
    { id: 'ban-generic-2', event_type: 'ban_executed', timestamp: new Date(NOW - 1000).toISOString(), user: { id: '1005', first_name: 'Admin' }, payload: { admin_verified: true } }
  ], { now: NOW, minActors: 2 });
  assert.ok(learned.some((item) => item.alias === 'novabet' && item.distinctActorCount === 2));
  assert.equal(learned.some((item) => item.alias === 'uniqueperson'), false);
  assert.equal(learned.some((item) => item.alias === 'admin'), false);

  const singleNative = detectCampaignClusters({
    now: NOW,
    events: [{
      id: 'native-1',
      event_type: 'ban_executed',
      timestamp: new Date(NOW - 10_000).toISOString(),
      chat: { id: '-1001' },
      user: { id: '2001', first_name: 'SpinHub VIP' },
      payload: {
        campaign_root_eligible: false,
        admin_verified: true,
        ban_context: { category: 'spam', indicators: { domains: ['spinhub-drop.example'], templates: ['tpl_sha256:' + 'a'.repeat(24)] } }
      }
    }]
  });
  assert.equal(singleNative.find((c) => c.campaignKey === 'domain:spinhub-drop.example')?.status, 'suspected_campaign');
  assert.equal(singleNative.find((c) => c.campaignKey === 'ban_history_alias:spinhubvip')?.status, 'suspected_campaign');

  const swmTwoBans = detectCampaignClusters({
    now: NOW,
    events: [{
      id: 'overturned-local',
      event_type: 'review_overturned',
      timestamp: new Date(NOW - 1000).toISOString(),
      payload: { target_event_id: 'swm-ban-retracted' }
    }],
    dkgCampaigns: [
      { eventId: 'swm-ban-1', eventType: 'ban_executed', claimLevel: 'admin_enforcement', actorId: 'hmac:v1:' + '1'.repeat(64), matchedAliases: ['spinhubvip'], templates: ['tpl_sha256:' + 'b'.repeat(24)], telegramTargetRefs: ['tg_target_sha256:' + 'c'.repeat(24)], created: new Date(NOW - 40 * 86400_000).toISOString() },
      { eventId: 'swm-ban-2', eventType: 'ban_executed', claimLevel: 'admin_enforcement', actorId: 'hmac:v1:' + '2'.repeat(64), matchedAliases: ['spinhubvip'], templates: ['tpl_sha256:' + 'b'.repeat(24)], telegramTargetRefs: ['tg_target_sha256:' + 'c'.repeat(24)], created: new Date(NOW - 20 * 86400_000).toISOString() },
      { eventId: 'swm-ban-retracted', eventType: 'ban_executed', claimLevel: 'admin_enforcement', actorId: 'hmac:v1:' + '3'.repeat(64), matchedAliases: ['retractedwave'], created: new Date(NOW - 5000).toISOString() },
      { eventId: 'swm-ban-retracted-2', eventType: 'ban_executed', claimLevel: 'admin_enforcement', actorId: 'hmac:v1:' + '4'.repeat(64), matchedAliases: ['retractedwave'], created: new Date(NOW - 4000).toISOString() }
    ]
  });
  assert.equal(swmTwoBans.find((c) => c.campaignKey === 'template:tpl_sha256:' + 'b'.repeat(24))?.status, 'confirmed_campaign');
  assert.equal(swmTwoBans.find((c) => c.campaignKey === 'tg_target_ref:tg_target_sha256:' + 'c'.repeat(24))?.status, 'confirmed_campaign');
  const confirmedAlias = swmTwoBans.find((c) => c.campaignKey === 'ban_history_alias:spinhubvip');
  assert.equal(confirmedAlias?.status, 'confirmed_campaign');
  assert.equal(confirmedAlias?.banHistoryActorCount, 2);
  assert.equal(swmTwoBans.find((c) => c.campaignKey === 'ban_history_alias:retractedwave')?.status, 'suspected_campaign');
  const aliasAdvisory = buildSuite1CampaignAdvisory(confirmedAlias);
  assert.ok(aliasAdvisory.campaignKey.startsWith('alias_sha256:'));
  assert.doesNotMatch(JSON.stringify(aliasAdvisory), /spinhubvip/i);
});
