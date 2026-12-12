// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createFallbackLlmRateLimiter,
  mergeLlmFallbackVerdict,
  parseLlmScamVerdict,
  reasonScamWithFallbackLlm,
  scrubTextForLlm,
  shouldInvokeFallbackLlmReasoner,
} from '../src/scam-reasoner.js';
import { evaluateAutonomousEnforcement } from '../src/auto-ban-policy.js';

const mockLlm = (response = null, status = { enabled: true }) => {
  const calls = [];
  return {
    calls,
    status: () => status,
    complete: async (options) => {
      calls.push(options);
      return typeof response === 'function' ? response(options) : response;
    },
  };
};

const responseWith = (overrides = {}) => ({
  ok: true,
  model: 'stub',
  provider: 'stub',
  text: JSON.stringify({
    is_scam: true,
    confidence: 90,
    scam_type: 'phishing',
    english_summary: 'Suspicious promotion with external contact path.',
    matches_swm_pattern: true,
    reasoning: 'Promo cue with external target.',
    ...overrides,
  }),
});

const expectSkip = async (input, reason) => {
  const llm = mockLlm();
  const gate = shouldInvokeFallbackLlmReasoner(input);
  assert.equal(gate.invoke, false);
  assert.equal(gate.reason, reason);
  const result = await reasonScamWithFallbackLlm({ ...input, llm });
  assert.equal(result.ok, false);
  assert.equal(result.skipped, true);
  assert.equal(result.reason, reason);
  assert.equal(llm.calls.length, 0);
};

test('fallback LLM reasoning is disabled unless enabled', async () => {
  const suspicious = {
    text: 'USDT bonus 500% at https://promo.example.com',
    indicators: { domains: ['promo.example.com'] },
  };
  await expectSkip(suspicious, 'disabled');
  await expectSkip({ ...suspicious, config: { llmScamReasoning: false } }, 'disabled');
});

test('benign and decisive contexts skip the fallback LLM', async () => {
  const base = { config: { llmScamReasoning: true }, llmStatus: { enabled: true } };
  for (const text of [
    'How do I connect my wallet to OriginTrail DKG?',
    'Как подключить кошелек к OriginTrail DKG?',
    '请问如何把钱包连接到 OriginTrail DKG？',
  ]) await expectSkip({ ...base, text }, 'benign_no_trigger');

  await expectSkip(
    {
      ...base,
      text: 'USDT bonus at https://promo.example.com',
      indicators: { domains: ['promo.example.com'] },
      risk: { warning_context: true },
    },
    'warning_context',
  );

  await expectSkip(
    {
      ...base,
      text: 'USDT bonus at https://promo.example.com',
      indicators: { domains: ['promo.example.com'] },
      risk: { is_scam: true, confidence: 90, concrete_signal_count: 3 },
    },
    'already_decisive_scam',
  );
});

test('foreign promo invokes the LLM with scrubbed PII and sanitized SWM context', async () => {
  const text = [
    'СРОЧНО! USDT bonus 500%!',
    'Пишите @promo_master, email victim@example.com,',
    'API key sk-1234567890abcdef, phone +7 999 123-45-67.',
    'Переходите на https://evil-promo.example.com или t.me/scam_channel',
  ].join(' ');
  const localEvents = [
    {
      event_type: 'ban_executed',
      actor_id: '123456789012',
      actor_username: '@raw_actor_one',
      payload: {
        scam_type: 'investment_scam',
        patterns: ['usdt bonus', 'fake wallet'],
        target_user_id: '987654321098',
      },
    },
    {
      event_type: 'fraud_campaign',
      payload: {
        scam_type: 'phishing',
        patterns: ['wallet drainer'],
        username: '@raw_actor_two',
      },
    },
  ];
  const llm = mockLlm(responseWith({ confidence: 88 }));
  const outcome = await reasonScamWithFallbackLlm({
    llm,
    text,
    localEvents,
    config: { llmScamReasoning: true },
    indicators: {
      domains: ['evil-promo.example.com'],
      telegramTargets: ['t.me/scam_channel'],
    },
  });
  assert.equal(outcome.ok, true);
  assert.ok(outcome.structural.concreteCorroborators.includes('external_domain'));
  assert.ok(outcome.structural.concreteCorroborators.includes('telegram_target'));
  assert.equal(llm.calls.length, 1);
  const [call] = llm.calls;
  assert.equal(call.reasoningEffort, 'low');
  const scrubbed = scrubTextForLlm(text);
  assert.ok(call.user.includes(scrubbed));
  for (const raw of [
    'victim@example.com',
    'sk-1234567890abcdef',
    '+7 999 123-45-67',
    '@promo_master',
  ]) {
    assert.equal(scrubbed.includes(raw), false);
    assert.equal(call.user.includes(raw), false);
  }
  for (const tag of [
    '[redacted-email]',
    '[redacted-token]',
    '[redacted-phone]',
    '[redacted-user]',
  ]) assert.ok(call.user.includes(tag));

  const label = 'CONTEXT_JSON:';
  const start = call.user.indexOf(label);
  assert.notEqual(start, -1);
  const contextJson = call.user.slice(start + label.length).trim();
  const context = JSON.parse(contextJson);
  for (const expected of [
    'investment_scam',
    'usdt bonus',
    'fake wallet',
    'phishing',
    'wallet drainer',
  ]) assert.ok(context.topPatterns.includes(expected));
  for (const raw of [
    'raw_actor_one',
    'raw_actor_two',
    '123456789012',
    '987654321098',
  ]) assert.equal(contextJson.includes(raw), false);
});

test('uncorroborated fallback verdict is capped and only flags', async () => {
  const llm = mockLlm(
    responseWith({
      confidence: 96,
      scam_type: 'other',
      english_summary: 'Mention only.',
      matches_swm_pattern: false,
    }),
  );
  const baseRisk = { confidence: 10, evidence: [] };
  const outcome = await reasonScamWithFallbackLlm({
    llm,
    text: 'Привет! Напишите @scam_helper для подробностей.',
    risk: baseRisk,
    config: { llmScamReasoning: true },
  });
  assert.equal(outcome.ok, true);
  assert.deepEqual(outcome.structural.concreteCorroborators, []);
  const merged = mergeLlmFallbackVerdict({
    risk: baseRisk,
    llmOutcome: outcome,
    config: {},
  });
  assert.equal(merged.llm_is_scam, true);
  assert.equal(merged.llm_corroborated, false);
  assert.equal(merged.confidence, 84);
  const decision = evaluateAutonomousEnforcement({
    target: { id: '123456789' },
    risk: merged,
    policy: { enabled: true, findingProvenance: 'target_authored' },
    chatId: '-1001234567890',
  });
  assert.equal(decision.action, 'flag');
  assert.equal(decision.reason, 'uncorroborated_llm_fallback_not_allowed');
  assert.notEqual(decision.action, 'ban');
});

test('corroborated fallback verdict auto-bans', () => {
  const merged = mergeLlmFallbackVerdict({
    risk: { confidence: 50, evidence: [], domains: ['evil.example.com'] },
    llmOutcome: {
      ok: true,
      structural: {
        concreteCorroborators: [
          'external_domain',
          'telegram_target',
          'swm_or_campaign_match',
        ],
      },
      verdict: {
        is_scam: true,
        confidence: 92,
        scam_type: 'phishing',
        english_summary: 'Corroborated scam.',
        matches_swm_pattern: true,
        reasoning: 'Three concrete signals.',
      },
    },
    config: {},
  });
  assert.equal(merged.llm_corroborated, true);
  assert.ok(merged.concrete_signal_count >= 1);
  assert.equal(merged.is_scam, true);
  assert.equal(merged.confidence, 92);
  const decision = evaluateAutonomousEnforcement({
    target: { id: '123456789' },
    risk: merged,
    policy: {
      enabled: true,
      canBan: true,
      allowActiveScamAutoBan: true,
      findingProvenance: 'target_authored',
    },
    chatId: '-1001234567890',
  });
  assert.equal(decision.action, 'ban');
  assert.equal(decision.source, 'corroborated_scam_auto_ban');
  assert.equal(decision.reason, 'corroborated_active_scam');
});

test('malformed output and limiter failures fail closed', async () => {
  const malformed = [
    undefined,
    '',
    'not json',
    '[]',
    '{"is_scam":"yes","confidence":90}',
    '{"confidence":90}',
    '{"is_scam":true,"confidence":"high"}',
    '{"is_scam":true,"confidence":90',
  ];
  for (const raw of malformed) assert.doesNotThrow(() => assert.equal(parseLlmScamVerdict(raw), null));
  assert.doesNotThrow(() => createFallbackLlmRateLimiter({ maxPerMinute: 'not-a-number' }));
  const limiter = createFallbackLlmRateLimiter({ maxPerMinute: 1 });
  assert.equal(limiter.allow(1000), true);
  assert.equal(limiter.allow(1001), false);
  assert.doesNotThrow(() => limiter.allow('not-a-number'));
  assert.equal(limiter.allow('not-a-number'), false);
  const clamped = createFallbackLlmRateLimiter({ maxPerMinute: -5 });
  assert.equal(clamped.allow(2000), true);
  assert.equal(clamped.allow(2001), false);
  const llm = mockLlm();
  const outcome = await reasonScamWithFallbackLlm({
    llm,
    text: 'USDT bonus at https://promo.example.com',
    indicators: { domains: ['promo.example.com'] },
    config: { llmScamReasoning: true },
    rateLimiter: {
      allow: () => {
        throw new Error('limiter unavailable');
      },
    },
  });
  assert.equal(outcome.ok, false);
  assert.equal(outcome.skipped, true);
  assert.equal(outcome.reason, 'rate_limited');
  assert.equal(llm.calls.length, 0);
});
