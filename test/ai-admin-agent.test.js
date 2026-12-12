// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CO_ADMIN_ACTIONS,
  buildCoAdminPlannerPrompt,
  buildGroundedSynthesisPrompt,
  createPendingFollowupStore,
  parseAgentJson,
  runCoAdminTurn,
  sanitizeCoAdminReply,
} from '../src/ai-admin-agent.js';

const baseChat = { id: 'chat-1', type: 'supergroup' };

function plannerReturning(plan, thenText = null) {
  let calls = 0;
  return {
    complete: async () => {
      calls += 1;
      if (calls === 1) return JSON.stringify(plan);
      return thenText;
    },
  };
}

function settingsHandler(summaryText = 'Settings updated.') {
  const calls = [];
  return {
    calls,
    handlers: {
      applySettings: async (changes) => {
        calls.push(changes);
        return { summaryText, applied: changes };
      },
    },
  };
}

test('action set excludes ban and includes co-admin actions', () => {
  assert.equal(CO_ADMIN_ACTIONS.has('ban'), false);
  for (const action of ['answer_direct', 'query_history', 'change_settings', 'ask_clarification', 'scan_target', 'report', 'review', 'appeal', 'help', 'ignore']) {
    assert.equal(CO_ADMIN_ACTIONS.has(action), true);
  }
});

test('pending store expires entries and evicts oldest', () => {
  const expired = createPendingFollowupStore({ ttlMs: -1 });
  expired.set('chat', { kind: 'clarify_setting' });
  assert.equal(expired.hasActive('chat'), false);
  assert.equal(expired.get('chat'), null);
  assert.equal(expired.size(), 0);

  const store = createPendingFollowupStore({ ttlMs: 60000, maxEntries: 2 });
  store.set('a', { kind: 'a' });
  store.set('b', { kind: 'b' });
  store.set('c', { kind: 'c' });
  assert.equal(store.size(), 2);
  assert.equal(store.get('a'), null);
  assert.equal(store.get('b').kind, 'b');
  assert.equal(store.get('c').kind, 'c');
});

test('sanitize preserves structure and blocks secret patterns', () => {
  assert.equal(sanitizeCoAdminReply('One.\n\n\nTwo?'), 'One.\n\nTwo?');
  assert.equal(sanitizeCoAdminReply('  spaced    out  '), 'spaced out');
  assert.equal(sanitizeCoAdminReply('abcdefghij', { maxChars: 4 }), 'abcd');
  assert.equal(sanitizeCoAdminReply('', { fallback: 'fallback' }), 'fallback');
  assert.equal(sanitizeCoAdminReply('The api_key is abc', { fallback: 'blocked' }), 'blocked');
  assert.equal(sanitizeCoAdminReply('token=abc123', { fallback: 'blocked' }), 'blocked');
  assert.equal(sanitizeCoAdminReply('Bearer testtoken-abcdef123456', { fallback: 'blocked' }), 'blocked');
  assert.equal(sanitizeCoAdminReply('send your seed phrase now', { fallback: 'blocked' }), 'blocked');
  assert.equal(sanitizeCoAdminReply('Never share your seed phrase or private key.'), 'Never share your seed phrase or private key.');
});

test('planner and synthesis prompts expose the required contract', () => {
  const planner = buildCoAdminPlannerPrompt({ messageText: 'make it stricter', isAdmin: true, chatTitle: 'Scam Watch' });
  assert.match(planner.system, /OriginTrail DKG v10 Shared Memory/);
  assert.match(planner.system, /change_settings/);
  assert.match(planner.system, /NEVER emit action "ban"/);
  assert.match(planner.system, /clarify_setting/);
  assert.match(planner.user, /make it stricter/);
  assert.deepEqual(parseAgentJson('```json\n{"action":"help"}\n```'), { action: 'help' });
  assert.deepEqual(parseAgentJson('prefix {"action":"help","parameters":{}} suffix'), { action: 'help', parameters: {} });
  assert.equal(parseAgentJson('not json'), null);
  const synth = buildGroundedSynthesisPrompt({ userQuestion: 'recent bans', queryResult: { items: [] }, maxChars: 400 });
  assert.match(synth.system, /STRICTLY/);
  assert.match(synth.system, /zero matching items/);
  assert.match(synth.user, /recent bans/);
});

test('LLM multi-setting plan applies changes and clears pending', async () => {
  const { calls, handlers } = settingsHandler('Applied both settings.');
  const store = createPendingFollowupStore();
  store.set('chat-1', { kind: 'clarify_query' });
  const llm = plannerReturning({
    action: 'change_settings',
    parameters: {
      changes: [
        { setting: 'join_challenge', value: true },
        { setting: 'policy_profile', value: 'strict' },
      ],
    },
    reply: null,
    clarification_question: null,
    pending: null,
    reasoning: 'Two settings requested.',
  });
  const result = await runCoAdminTurn({
    messageText: 'turn on join challenge and use strict profile',
    chatId: 'chat-1',
    chatTitle: 'Scam Watch',
    isAdmin: true,
    chat: baseChat,
    llm,
    handlers,
    pendingStore: store,
  });
  assert.equal(result.handled, true);
  assert.equal(result.action, 'change_settings');
  assert.equal(result.reply, 'Applied both settings.');
  assert.equal(result.clearPending, true);
  assert.equal(result.nextPending, null);
  assert.deepEqual(calls[0], [
    { setting: 'join_challenge', value: true },
    { setting: 'policy_profile', value: 'strict' },
  ]);
  assert.equal(store.hasActive('chat-1'), false);
});

test('multi-turn clarification resolves profile and confirm/cancel', async () => {
  const first = await runCoAdminTurn({ messageText: 'make it stricter', chatId: 'chat-1', chatTitle: 'Scam Watch', isAdmin: true, chat: baseChat, llm: null, handlers: {} });
  assert.equal(first.action, 'ask_clarification');
  assert.equal(first.clearPending, false);
  assert.equal(first.nextPending.kind, 'clarify_setting');
  assert.equal(first.nextPending.setting, 'policy_profile');

  const { calls, handlers } = settingsHandler('Profile set to strict.');
  const second = await runCoAdminTurn({ messageText: 'strict', chatId: 'chat-1', isAdmin: true, chat: baseChat, pendingFollowup: first.nextPending, handlers });
  assert.equal(second.action, 'change_settings');
  assert.equal(second.reply, 'Profile set to strict.');
  assert.deepEqual(calls[0], [{ setting: 'policy_profile', value: 'strict' }]);

  const confirmPending = { kind: 'confirm_setting', proposedChanges: [{ setting: 'join_challenge', value: true }] };
  const yes = await runCoAdminTurn({ messageText: 'yes', isAdmin: true, chat: baseChat, pendingFollowup: confirmPending, handlers });
  assert.equal(yes.action, 'change_settings');
  assert.equal(calls.length, 2);

  const cancel = await runCoAdminTurn({ messageText: 'cancel', pendingFollowup: confirmPending, handlers });
  assert.deepEqual(cancel, {
    handled: true,
    action: 'answer_direct',
    reply: 'Cancelled — no settings were changed.',
    clearPending: true,
    nextPending: null,
  });
});

test('query history calls handler, grounds synthesis, and denies non-admins', async () => {
  const queryCalls = [];
  const handlers = {
    queryHistory: async (params) => {
      queryCalls.push(params);
      return { topic: 'bans', days: 7, filter: 'all', totalMatched: 1, items: [{ targetLabel: '@scammer', reason: 'phishing' }], truncated: false };
    },
  };
  const plan = { action: 'query_history', parameters: { topic: 'bans', days: 7, target: '', filter: 'all' }, reply: null, clarification_question: null, pending: null, reasoning: 'History.' };
  const llm = plannerReturning(plan, 'One ban matched: @scammer for phishing.');
  const result = await runCoAdminTurn({ messageText: 'show recent bans', chatId: 'chat-1', chatTitle: 'Scam Watch', isAdmin: true, chat: baseChat, llm, handlers });
  assert.equal(result.action, 'query_history');
  assert.equal(result.reply, 'One ban matched: @scammer for phishing.');
  assert.equal(queryCalls.length, 1);
  assert.equal(queryCalls[0].topic, 'bans');

  const leaking = plannerReturning(plan, 'The api_key is abc123.');
  const fallback = await runCoAdminTurn({ messageText: 'show recent bans', chatId: 'chat-1', isAdmin: true, chat: baseChat, llm: leaking, handlers });
  assert.match(fallback.reply, /Ban history/);
  assert.match(fallback.reply, /matched in this chat/);

  let deniedCalls = 0;
  const deniedHandlers = { queryHistory: async () => { deniedCalls += 1; return {}; } };
  const denied = await runCoAdminTurn({ messageText: 'show recent mutes', isAdmin: false, llm: null, handlers: deniedHandlers });
  assert.equal(denied.action, 'query_history');
  assert.equal(denied.reply, 'Ban, mute, and individual moderation history details are restricted to chat admins.');
  assert.equal(deniedCalls, 0);

  const userDenied = await runCoAdminTurn({ messageText: 'what did @alice do', isAdmin: false, llm: null, handlers: deniedHandlers });
  assert.equal(userDenied.reply, denied.reply);
  assert.equal(deniedCalls, 0);
});

test('LLM ban action is hard-blocked with safe guidance', async () => {
  const llm = plannerReturning({ action: 'ban', parameters: { target: '@bad' }, reply: 'Banning now.', clarification_question: null, pending: null, reasoning: 'Requested ban.' });
  const result = await runCoAdminTurn({ messageText: 'ban @bad', isAdmin: true, chat: baseChat, llm, pendingFollowup: { kind: 'clarify_query' } });
  assert.equal(result.handled, true);
  assert.equal(result.action, 'answer_direct');
  assert.notEqual(result.action, 'ban');
  assert.match(result.reply, /\/ban/);
  assert.match(result.reply, /native/i);
  assert.match(result.reply, /hard evidence/i);
  assert.equal(result.clearPending, true);
  assert.equal(result.nextPending, null);
});

test('deterministic fallbacks work without a working LLM', async () => {
  const { calls, handlers } = settingsHandler('Applied deterministic settings.');
  const settingsResult = await runCoAdminTurn({
    messageText: 'turn on join challenge and set protection profile to strict',
    isAdmin: true,
    chat: baseChat,
    handlers,
  });
  assert.equal(settingsResult.action, 'change_settings');
  assert.equal(settingsResult.reply, 'Applied deterministic settings.');
  assert.equal(calls[0].length, 2);

  const historyCalls = [];
  const throwingLlm = { complete: async () => { throw new Error('llm offline'); } };
  const historyResult = await runCoAdminTurn({
    messageText: 'show recent bans',
    isAdmin: true,
    chat: baseChat,
    llm: throwingLlm,
    handlers: {
      queryHistory: async (params) => {
        historyCalls.push(params);
        return { topic: 'bans', days: 7, filter: 'all', totalMatched: 0, items: [], truncated: false };
      },
    },
  });
  assert.equal(historyResult.action, 'query_history');
  assert.equal(historyCalls.length, 1);
  assert.match(historyResult.reply, /No matching bans found/i);
});

test('legacy actions delegate without being handled', async () => {
  for (const action of ['scan_target', 'report', 'review', 'appeal']) {
    const llm = plannerReturning({ action, parameters: { target: '@x' }, reply: null, clarification_question: 'Which target?', pending: null, reasoning: 'Legacy action.' });
    const result = await runCoAdminTurn({ messageText: 'do the legacy thing', isAdmin: true, chat: baseChat, llm });
    assert.equal(result.handled, false);
    assert.equal(result.delegateAction, action);
    assert.equal(result.parameters.target, '@x');
    assert.equal(result.clearPending, false);
  }
});

test('handles LlmClient { ok, text } response objects and pendingKey isolation', async () => {
  const capturedPrompts = [];
  const objectLlm = {
    complete: async (prompt) => {
      capturedPrompts.push(prompt);
      if (capturedPrompts.length === 1) {
        return {
          ok: true,
          text: JSON.stringify({
            action: 'query_history',
            parameters: { topic: 'mutes', days: 7, filter: 'active' },
          }),
        };
      }
      return { ok: true, text: 'Currently 1 active mute: @spammer.' };
    },
  };
  const store = createPendingFollowupStore({ ttlMs: 60000 });
  store.set('chat-1:userA', { kind: 'clarify_setting', setting: 'join_challenge' }, 1000);
  const result = await runCoAdminTurn({
    messageText: 'who is muted right now?',
    replyText: 'earlier context',
    sender: { id: 99, username: 'admin99' },
    history: 'user: hi\nassistant: hello',
    chatId: 'chat-1',
    pendingKey: 'chat-1:userB',
    pendingStore: store,
    isAdmin: true,
    chat: baseChat,
    llm: objectLlm,
    handlers: {
      queryHistory: async () => ({ topic: 'mutes', counts: { total: 1, active: 1, expired: 0 }, items: [{ targetLabel: '@spammer', active: true }] }),
    },
    now: 2000,
  });
  assert.equal(result.action, 'query_history');
  assert.equal(result.reply, 'Currently 1 active mute: @spammer.');
  assert.match(capturedPrompts[0].user, /earlier context/);
  assert.match(capturedPrompts[0].user, /assistant: hello/);
  assert.equal(store.hasActive('chat-1:userA', 2000), true);
});

test('restart_bot enforces owner gate, confirms cleanly, and handles cancel', async () => {
  const denied = await runCoAdminTurn({
    messageText: 'restart yourself',
    isAdmin: true,
    isLiveChatAdmin: true,
    isBotOwner: false,
    chat: baseChat,
    llm: plannerReturning({ action: 'restart_bot', parameters: { reason: 'admin asked' } }),
  });
  assert.equal(denied.handled, true);
  assert.match(denied.reply, /restricted to configured bot owners/i);

  let restarts = 0;
  const store = createPendingFollowupStore();
  const prompt = await runCoAdminTurn({
    messageText: 'reboot yourself please',
    chatId: 'chat-1',
    pendingKey: 'chat-1:owner',
    pendingStore: store,
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    llm: plannerReturning({ action: 'restart_bot', parameters: { reason: 'owner reboot' } }),
    handlers: {
      restartBot: async () => { restarts += 1; return { ok: true, summaryText: 'Restarting now.' }; },
    },
  });
  assert.equal(prompt.action, 'ask_clarification');
  assert.equal(prompt.nextPending.kind, 'confirm_restart');
  assert.equal(restarts, 0);

  const cancelled = await runCoAdminTurn({
    messageText: 'cancel',
    chatId: 'chat-1',
    pendingKey: 'chat-1:owner',
    pendingStore: store,
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
  });
  assert.equal(cancelled.reply, 'Cancelled — TRACaBot will keep running.');
  assert.equal(restarts, 0);

  const confirmed = await runCoAdminTurn({
    messageText: 'yes',
    pendingFollowup: prompt.nextPending,
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    handlers: {
      restartBot: async () => { restarts += 1; return { ok: true, summaryText: 'Restarting now.' }; },
    },
  });
  assert.equal(confirmed.action, 'restart_bot');
  assert.equal(confirmed.reply, 'Restarting now.');
  assert.equal(restarts, 1);
});

test('multi_step executes compound directives, hard-blocks nested ban, and pauses on confirm_restart', async () => {
  const events = [];
  const llm = plannerReturning({
    action: 'multi_step',
    parameters: {
      steps: [
        { action: 'manage_safe_domains', parameters: { operation: 'add', domains: ['origintrail.io'], scope: 'chat' } },
        { action: 'ban', parameters: { target: '@someone' } },
        { action: 'run_maintenance', parameters: { task: 'prune_storage' } },
        { action: 'restart_bot', parameters: { reason: 'apply changes' } },
        { action: 'post_safe_tip', parameters: {} },
      ],
    },
  });
  const store = createPendingFollowupStore();
  const res = await runCoAdminTurn({
    messageText: 'whitelist origintrail.io, prune logs, and restart',
    chatId: 'chat-1',
    pendingKey: 'chat-1:owner',
    pendingStore: store,
    isAdmin: true,
    isLiveChatAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    llm,
    handlers: {
      manageSafeDomains: async ({ domains }) => { events.push(`domains:${domains.join(',')}`); return { ok: true, summaryText: 'Added origintrail.io.' }; },
      runMaintenance: async ({ task }) => { events.push(`maint:${task}`); return { ok: true, summaryText: 'Pruned storage.' }; },
      postSafeTip: async () => { events.push('tip'); return { ok: true, summaryText: 'Tip posted.' }; },
    },
  });
  assert.equal(res.action, 'multi_step');
  assert.deepEqual(events, ['domains:origintrail.io', 'maint:prune_storage']);
  assert.match(res.reply, /Added origintrail\.io/);
  assert.match(res.reply, /I can't run a ban through the co-admin assistant/);
  assert.match(res.reply, /Pruned storage/);
  assert.match(res.reply, /Confirm graceful restart/);
  assert.equal(res.nextPending?.kind, 'confirm_restart');
});

test('planner confirmed flag never bypasses admin confirmation gates', async () => {
  let restarts = 0;
  const restartStore = createPendingFollowupStore();
  const restartPrompt = await runCoAdminTurn({
    messageText: 'restart yourself',
    chatId: 'chat-1',
    pendingKey: 'chat-1:owner',
    pendingStore: restartStore,
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    llm: plannerReturning({ action: 'restart_bot', parameters: { reason: 'planner confirmed', confirmed: true } }),
    handlers: {
      restartBot: async () => { restarts += 1; return { ok: true, summaryText: 'Restarting now.' }; },
    },
  });
  assert.equal(restartPrompt.handled, true);
  assert.equal(restartPrompt.action, 'ask_clarification');
  assert.equal(restartPrompt.nextPending.kind, 'confirm_restart');
  assert.equal(restartPrompt.nextPending.reason, 'planner confirmed');
  assert.equal(restarts, 0);
  assert.equal(restartStore.get('chat-1:owner')?.kind, 'confirm_restart');

  const bannedCalls = [];
  const bannedPrompt = await runCoAdminTurn({
    messageText: 'please run the requested cleanup',
    isAdmin: true,
    chat: baseChat,
    llm: plannerReturning({ action: 'manage_banned_words', parameters: { operation: 'clear', scope: 'chat', confirmed: true } }),
    handlers: {
      manageBannedWords: async (args) => { bannedCalls.push(args); return { ok: true, summaryText: 'Cleared.' }; },
    },
  });
  assert.equal(bannedPrompt.action, 'ask_clarification');
  assert.equal(bannedPrompt.nextPending.kind, 'confirm_banned_words');
  assert.equal(bannedPrompt.nextPending.operation, 'clear');
  assert.equal(bannedPrompt.clearPending, false);
  assert.equal(bannedCalls.length, 0);

  const domainCalls = [];
  const domainsPrompt = await runCoAdminTurn({
    messageText: 'please run the requested reset',
    isAdmin: true,
    chat: baseChat,
    llm: plannerReturning({ action: 'manage_safe_domains', parameters: { operation: 'clear', scope: 'global', confirmed: true } }),
    handlers: {
      manageSafeDomains: async (args) => { domainCalls.push(args); return { ok: true, summaryText: 'Cleared.' }; },
    },
  });
  assert.equal(domainsPrompt.action, 'ask_clarification');
  assert.equal(domainsPrompt.nextPending.kind, 'confirm_safe_domains');
  assert.equal(domainsPrompt.nextPending.scope, 'global');
  assert.equal(domainsPrompt.clearPending, false);
  assert.equal(domainCalls.length, 0);

  const patternCalls = [];
  const patternsPrompt = await runCoAdminTurn({
    messageText: 'please run the requested change',
    isAdmin: true,
    chat: baseChat,
    llm: plannerReturning({ action: 'manage_campaign_patterns', parameters: { operation: 'clear', scope: 'chat', confirmed: true } }),
    handlers: {
      manageCampaignPatterns: async (args) => { patternCalls.push(args); return { ok: true, summaryText: 'Cleared.' }; },
    },
  });
  assert.equal(patternsPrompt.action, 'ask_clarification');
  assert.equal(patternsPrompt.nextPending.kind, 'confirm_campaign_patterns');
  assert.equal(patternsPrompt.nextPending.operation, 'clear');
  assert.equal(patternsPrompt.clearPending, false);
  assert.equal(patternCalls.length, 0);

  const stepEvents = [];
  const multiStore = createPendingFollowupStore();
  const multi = await runCoAdminTurn({
    messageText: 'please run the requested compound cleanup',
    chatId: 'chat-1',
    pendingKey: 'chat-1:owner',
    pendingStore: multiStore,
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    llm: plannerReturning({
      action: 'multi_step',
      parameters: {
        steps: [
          { action: 'manage_safe_domains', parameters: { operation: 'clear', scope: 'chat', confirmed: true } },
          { action: 'restart_bot', parameters: { reason: 'after clear', confirmed: true } },
        ],
      },
    }),
    handlers: {
      manageSafeDomains: async () => { stepEvents.push('safe-clear'); return { ok: true, summaryText: 'Cleared.' }; },
      restartBot: async () => { stepEvents.push('restart'); return { ok: true, summaryText: 'Restarting now.' }; },
    },
  });
  assert.equal(multi.action, 'multi_step');
  assert.deepEqual(stepEvents, []);
  assert.equal(multi.nextPending.kind, 'confirm_safe_domains');
  assert.match(multi.reply, /Confirm clearing/);
  assert.equal(multiStore.get('chat-1:owner')?.kind, 'confirm_safe_domains');

  const restartStep = await runCoAdminTurn({
    messageText: 'please run the requested reboot task',
    isAdmin: true,
    isBotOwner: true,
    chat: baseChat,
    llm: plannerReturning({
      action: 'multi_step',
      parameters: {
        steps: [
          { action: 'restart_bot', parameters: { reason: 'nested', confirmed: true } },
        ],
      },
    }),
    handlers: {
      restartBot: async () => { stepEvents.push('restart'); return { ok: true, summaryText: 'Restarting now.' }; },
    },
  });
  assert.equal(restartStep.action, 'multi_step');
  assert.equal(restartStep.nextPending.kind, 'confirm_restart');
  assert.match(restartStep.reply, /Confirm graceful restart/);
  assert.deepEqual(stepEvents, []);
});
