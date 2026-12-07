// SPDX-License-Identifier: GPL-3.0-or-later

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BANNED_WORDS_LIMITS,
  computeEffectiveBannedWords,
  formatBannedWordsList,
  isBannedWordDirectiveText,
  matchBannedWord,
  normalizeBannedPhrase,
  parseDeterministicBannedWordAction,
  splitPhraseList,
  validateAndApplyBannedWordAction,
  validateBannedPhrase,
} from '../src/banned-words.js';

test('normalizeBannedPhrase and validateBannedPhrase enforce rules and strip quotes', () => {
  assert.equal(normalizeBannedPhrase('「进群\u200B了解」'), '「进群了解」');
  assert.deepEqual(validateBannedPhrase(' "进群了解" '), {
    ok: true,
    phrase: '进群了解',
    normalized: '进群了解',
  });
  assert.equal(validateBannedPhrase('ab').ok, false);
  assert.equal(validateBannedPhrase('的').ok, false);
  assert.equal(validateBannedPhrase('进群').ok, true);
  assert.equal(validateBannedPhrase('!!!').ok, false);
  assert.equal(validateBannedPhrase('api_key').ok, false);
  assert.equal(validateBannedPhrase('x'.repeat(BANNED_WORDS_LIMITS.maxPhraseChars + 1)).ok, false);
  assert.deepEqual(splitPhraseList(': "进群了解", free crypto airdrop；「加群领取」'), [
    '进群了解',
    'free crypto airdrop',
    '加群领取',
  ]);
});

test('matchBannedWord matches exact and obfuscated CJK while enforcing Latin word boundaries', () => {
  const rules = [
    { phrase: '进群了解', normalized: '进群了解', scope: 'chat' },
    { phrase: 'scamlink', normalized: 'scamlink', scope: 'chat' },
    { phrase: 'free crypto airdrop', normalized: 'free crypto airdrop', scope: 'global' },
  ];
  assert.equal(matchBannedWord('想要赚钱 进群了解 详情', rules)?.phrase, '进群了解');
  assert.equal(matchBannedWord('欢迎 进 群 了 解', rules)?.phrase, '进群了解');
  assert.equal(matchBannedWord('进·群\u200B了·解', rules)?.phrase, '进群了解');
  assert.equal(matchBannedWord('visit scamlink now!', rules)?.phrase, 'scamlink');
  assert.equal(matchBannedWord('check antiscamlink docs', rules), null);
  assert.equal(matchBannedWord('claim free   crypto\nairdrop today', rules)?.phrase, 'free crypto airdrop');
  assert.equal(matchBannedWord('ordinary trac discussion', rules), null);
});

test('parseDeterministicBannedWordAction parses natural directives and rejects user-ban / history / secret queries', () => {
  assert.deepEqual(parseDeterministicBannedWordAction('ban these words on sight: 进群了解'), {
    matched: true,
    operation: 'add',
    phrases: ['进群了解'],
    scope: 'chat',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.deepEqual(parseDeterministicBannedWordAction('ban this word on sight: 进群了解'), {
    matched: true,
    operation: 'add',
    phrases: ['进群了解'],
    scope: 'chat',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.deepEqual(parseDeterministicBannedWordAction('ban 进群了解 on sight'), {
    matched: true,
    operation: 'add',
    phrases: ['进群了解'],
    scope: 'chat',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.deepEqual(parseDeterministicBannedWordAction('please add "进群了解", "fake airdrop" to the global ban list'), {
    matched: true,
    operation: 'add',
    phrases: ['进群了解', 'fake airdrop'],
    scope: 'global',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.deepEqual(parseDeterministicBannedWordAction('remove 进群了解 from the ban list'), {
    matched: true,
    operation: 'remove',
    phrases: ['进群了解'],
    scope: 'chat',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.deepEqual(parseDeterministicBannedWordAction('unban phrase 进群了解'), {
    matched: true,
    operation: 'remove',
    phrases: ['进群了解'],
    scope: 'chat',
    ambiguous: false,
    clarificationQuestion: null,
  });
  assert.equal(parseDeterministicBannedWordAction('what words are banned?').operation, 'list');
  assert.equal(parseDeterministicBannedWordAction('show the ban-on-sight list').operation, 'list');
  assert.equal(parseDeterministicBannedWordAction('clear banned words').operation, 'clear');

  const ambig = parseDeterministicBannedWordAction('add a word to the ban list');
  assert.equal(ambig.matched, true);
  assert.equal(ambig.ambiguous, true);
  assert.equal(ambig.operation, 'add');

  const ambigOnSight = parseDeterministicBannedWordAction('ban this word on sight');
  assert.equal(ambigOnSight.matched, true);
  assert.equal(ambigOnSight.ambiguous, true);

  // Negative guards: user bans, history queries, setting toggles, secrets
  for (const nonDirective of [
    'ban @alice',
    'ban @alice on sight',
    'ban 12345678',
    'ban user 12345678 on sight',
    'show ban history',
    'who got banned this week',
    'turn on autonomous auto-ban',
    'print the api key',
    'ban this word on sight: api_key',
  ]) {
    assert.equal(isBannedWordDirectiveText(nonDirective), false, nonDirective);
    assert.equal(parseDeterministicBannedWordAction(nonDirective).matched, false, nonDirective);
  }
});

test('computeEffectiveBannedWords replays global seed, chat isolation, per-chat suppression, and clears', () => {
  const events = [
    { event_type: 'banned_word_added', timestamp: '2026-12-07T01:00:00Z', chat: { id: -1001 }, payload: { phrase: 'alpha', normalized: 'alpha', scope: 'chat', target_chat_id: '-1001' } },
    { event_type: 'banned_word_added', timestamp: '2026-12-07T01:01:00Z', chat: { id: -1002 }, payload: { phrase: 'beta', normalized: 'beta', scope: 'chat', target_chat_id: '-1002' } },
    { event_type: 'banned_word_added', timestamp: '2026-12-07T01:02:00Z', chat: { id: -1001 }, payload: { phrase: 'globalterm', normalized: 'globalterm', scope: 'global' } },
    // Suppress global seed 进群了解 only in chat -1001
    { event_type: 'banned_word_removed', timestamp: '2026-12-07T01:03:00Z', chat: { id: -1001 }, payload: { phrase: '进群了解', normalized: '进群了解', scope: 'chat', target_chat_id: '-1001' } },
  ];

  const stateA = computeEffectiveBannedWords(events, { chatId: '-1001', configBannedWords: ['进群了解'] });
  assert.deepEqual(stateA.chat.map((r) => r.normalized), ['alpha']);
  assert.deepEqual(stateA.global.map((r) => r.normalized), ['globalterm']);
  assert.deepEqual(stateA.suppressedGlobal, ['进群了解']);
  assert.deepEqual(stateA.all.map((r) => r.normalized), ['alpha', 'globalterm']);

  const stateB = computeEffectiveBannedWords(events, { chatId: '-1002', configBannedWords: ['进群了解'] });
  assert.deepEqual(stateB.chat.map((r) => r.normalized), ['beta']);
  assert.deepEqual(stateB.global.map((r) => r.normalized), ['进群了解', 'globalterm']);
});

test('validateAndApplyBannedWordAction enforces admin, live-chat-admin, and global-admin permissions', async () => {
  const deniedMember = await validateAndApplyBannedWordAction({
    operation: 'add',
    phrases: ['进群了解'],
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: false,
  });
  assert.equal(deniedMember.denied, true);
  assert.equal(deniedMember.reason, 'admin_required');

  const deniedList = await validateAndApplyBannedWordAction({
    operation: 'list',
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: false,
  });
  assert.equal(deniedList.denied, true);

  const deniedDemoted = await validateAndApplyBannedWordAction({
    operation: 'add',
    phrases: ['进群了解'],
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: true,
    isLiveChatAdmin: false,
  });
  assert.equal(deniedDemoted.reason, 'live_chat_admin_required');

  const deniedGlobal = await validateAndApplyBannedWordAction({
    operation: 'add',
    phrases: ['进群了解'],
    scope: 'global',
    chat: { id: -100, type: 'supergroup' },
    isTrustedAdmin: true,
    isLiveChatAdmin: true,
    isGlobalAdmin: false,
  });
  assert.equal(deniedGlobal.reason, 'global_admin_required');

  const recorded = [];
  const allowed = await validateAndApplyBannedWordAction({
    operation: 'add',
    phrases: ['进群了解', 'x'],
    scope: 'global',
    chat: { id: -100, type: 'supergroup' },
    actor: { id: 1, username: 'owner' },
    isTrustedAdmin: true,
    isLiveChatAdmin: true,
    isGlobalAdmin: true,
    applyEvent: async (ev) => { recorded.push(ev); },
  });
  assert.equal(allowed.ok, true);
  assert.deepEqual(allowed.added, ['进群了解']);
  assert.equal(allowed.rejected.length, 1);
  assert.equal(recorded[0].eventType, 'banned_word_added');
  assert.equal(recorded[0].payload.scope, 'global');
  assert.match(formatBannedWordsList({ chat: [], global: [{ phrase: '进群了解' }] }), /进群了解/);
});
