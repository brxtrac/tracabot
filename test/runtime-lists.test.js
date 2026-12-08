// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CAMPAIGN_PATTERN_EVENT_TYPES,
  SAFE_DOMAIN_EVENT_TYPES,
  computeEffectiveCampaignPatterns,
  computeEffectiveSafeDomains,
  validateAndApplyCampaignPatternAction,
  validateAndApplySafeDomainAction,
  validateCampaignPattern,
  validateSafeDomain,
} from '../src/runtime-lists.js';

test('validateSafeDomain normalizes bare URLs and rejects invalid hostnames', () => {
  assert.deepEqual(validateSafeDomain('OriginTrail.io'), { ok: true, domain: 'origintrail.io' });
  assert.deepEqual(validateSafeDomain('https://dkg.origintrail.io/'), { ok: true, domain: 'dkg.origintrail.io' });
  assert.equal(validateSafeDomain('https://origintrail.io/path').ok, false);
  assert.equal(validateSafeDomain('*.origintrail.io').ok, false);
  assert.equal(validateSafeDomain('127.0.0.1').ok, false);
  assert.equal(validateSafeDomain('localhost').ok, false);
  assert.equal(validateSafeDomain('process.env').ok, false);
});

test('computeEffectiveSafeDomains handles global seeds, chat isolation, and per-chat suppression', () => {
  const events = [
    { event_type: 'safe_domain_added', chat: { id: '-1001' }, payload: { domain: 'alpha.org', normalized: 'alpha.org', scope: 'chat', target_chat_id: '-1001' } },
    { event_type: 'safe_domain_removed', chat: { id: '-1001' }, payload: { domain: 'seed.org', normalized: 'seed.org', scope: 'chat', target_chat_id: '-1001' } },
  ];
  const chat1 = computeEffectiveSafeDomains(events, { chatId: '-1001', configSafeDomains: ['seed.org'] });
  assert.deepEqual(chat1.hostnames, ['alpha.org']);
  assert.deepEqual(chat1.suppressedGlobal, ['seed.org']);

  const chat2 = computeEffectiveSafeDomains(events, { chatId: '-1002', configSafeDomains: ['seed.org'] });
  assert.deepEqual(chat2.hostnames, ['seed.org']);
  assert.equal(SAFE_DOMAIN_EVENT_TYPES.length, 3);
});

test('validateAndApplySafeDomainAction enforces admin, live-chat-admin, and global-admin permissions', async () => {
  const denied = await validateAndApplySafeDomainAction({
    operation: 'add',
    domains: ['origintrail.io'],
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: false,
  });
  assert.equal(denied.denied, true);

  const nonGlobal = await validateAndApplySafeDomainAction({
    operation: 'add',
    domains: ['origintrail.io'],
    scope: 'global',
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: true,
    isLiveChatAdmin: true,
    isGlobalAdmin: false,
  });
  assert.equal(nonGlobal.reason, 'global_admin_required');

  const applied = [];
  const ok = await validateAndApplySafeDomainAction({
    operation: 'add',
    domains: ['origintrail.io', '*.bad'],
    scope: 'chat',
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: true,
    isLiveChatAdmin: true,
    applyEvent: async (ev) => applied.push(ev),
  });
  assert.equal(ok.added.length, 1);
  assert.equal(ok.rejected.length, 1);
  assert.equal(applied[0].eventType, 'safe_domain_added');
});

test('validateCampaignPattern, computeEffectiveCampaignPatterns, and action permissions', async () => {
  assert.equal(CAMPAIGN_PATTERN_EVENT_TYPES.length, 3);
  assert.deepEqual(validateCampaignPattern('Fake Admin Support'), {
    ok: true,
    pattern: 'Fake Admin Support',
    normalized: 'fakeadminsupport',
  });
  assert.equal(validateCampaignPattern('ab').ok, false);
  assert.equal(validateCampaignPattern('api_key').ok, false);

  const events = [
    { event_type: 'campaign_pattern_added', chat: { id: '-100' }, payload: { pattern: 'Airdrop Bot', normalized: 'airdropbot', scope: 'chat', target_chat_id: '-100' } },
  ];
  const rules = computeEffectiveCampaignPatterns(events, { chatId: '-100', configPatterns: ['Claim Portal'] });
  assert.deepEqual(rules.patterns, ['airdropbot', 'claimportal']);

  const nonLive = await validateAndApplyCampaignPatternAction({
    operation: 'add',
    patterns: ['Fake Support'],
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: true,
    isLiveChatAdmin: false,
  });
  assert.equal(nonLive.reason, 'live_chat_admin_required');
});
