import { randomBytes, randomUUID } from 'node:crypto';
import { evaluateJoinProtection, PROTECTION_POLICY_VERSION, protectionSummary } from './protection-policy.js';
import { fetchCreatorAttestation } from './creator-attestation.js';
import { resolveReviewTarget } from './review-target.js';
import { GROUP_MODE_ADMIN } from './group-capabilities.js';
import { formatJoinCardText, reshuffleJoinCard } from './join-challenge-cards.js';

const PROTECTION_EVENT_TYPES = [
  'appeal_resolved',
  'review_overturned',
  'review_upheld',
  'auto_ban_override',
  'ban_executed',
  'restrict_executed',
  'fraud_finding',
  'risk_review_needed',
  'risk_action_suppressed',
  'report_review_needed',
  'ban_requested_no_reply',
  'ban_requested_no_rights',
  'proactive_cross_group_warning',
  'unsafe_chat_event',
  'channel_observation',
  'report_submitted',
  'dm_scam_report',
  'fraud_campaign'
];

export function attachJoinGuardMethods(TelegramShieldBot, deps = {}) {
  const {
    callbackData,
    inlineKeyboard,
    button,
    urlButton,
    targetKey,
    verifyStartPayload,
    parseVerifyStartPayload,
    escapeHtml,
    normalizeChallengeAnswer,
    challengeAliasSignals,
    userMention,
    eventChatKey,
    sameChat,
    SOLVED_JOIN_CHALLENGE_TTL_MS,
    DKG_UAL_RE,
    MEMBERSHIP_EPISODE_DEDUPE_MS,
    eventsByTypes
  } = deps;

  class TelegramJoinGuardMethods {
  challengeKey(chatId, userId) {
    return `${chatId}:${userId}`;
  }

  markJoinChallengeSolved(chatId, userId) {
    const key = this.challengeKey(chatId, userId);
    this.solvedJoinChallenges.set(key, Date.now() + SOLVED_JOIN_CHALLENGE_TTL_MS);
    return key;
  }

  wasJoinChallengeRecentlySolved(chatId, userId) {
    const key = this.challengeKey(chatId, userId);
    const expiresAt = this.solvedJoinChallenges.get(key) || 0;
    if (expiresAt <= Date.now()) {
      this.solvedJoinChallenges.delete(key);
      return false;
    }
    return true;
  }

  async challengeText(chatId, member, challenge = null) {
    const ttl = typeof this.chatJoinChallengeTtlSeconds === 'function' ? this.chatJoinChallengeTtlSeconds(chatId) : (this.config.joinChallengeTtlSeconds || 60);
    const username = await this.botUsername().catch(() => 'tracethembot');
    const dmLink = `https://t.me/${username}?start=${verifyStartPayload(chatId, member.id)}`;
    const memoryCard = challenge?.memoryCard || this.selectMemoryCardChallenge(chatId, member);
    if (memoryCard) {
      return [
        '🛡️ TRACaBot Memory Check',
        '',
        `${userMention(member)}, quick anti-bot check before posting.`,
        '',
        'TRACaBot uses shared agent memory to remember scam signals across communities.',
        '',
        'Open DM and answer one memory question to unlock.',
        `Time limit: ${ttl}s.`
      ].join('\n');
    }
    const qa = this.selectJoinChallengeQa(chatId, member);
    if (qa) {
      return [
        '🛡️ TRACaBot',
        '',
        `${userMention(member)}, quick check before posting:`,
        '',
        `1. Open this Knowledge Asset: ${qa.assetUrl}`,
        `2. Answer: ${escapeHtml(qa.question)}`,
        `3. DM the answer to me: ${dmLink}`,
        '',
        'A Knowledge Asset is a verifiable data item on the Decentralized Knowledge Graph. This one explains TRACaBot in plain language.',
        '',
        `You are restricted here until verified. Time limit: ${ttl}s.`
      ].join('\n');
    }
    return [
      '🛡️ TRACaBot',
      '',
      `${userMention(member)}, quick check before posting:`,
      '',
      '1. Go to https://dkg.origintrail.io/',
      '2. Copy any Knowledge Asset address shown there. It starts with did:dkg:',
      `3. Send that address to me in DM: ${dmLink}`,
      '',
      `You are restricted here until verified. Time limit: ${ttl}s.`
    ].join('\n');
  }

  joinChallengeKeyboard(chatId, member, challenge) {
    if (challenge?.mode !== 'memory-card') return null;
    const username = this.botUsernameCache || 'tracethembot';
    return inlineKeyboard([
      [urlButton('🧠 Answer in DM', `https://t.me/${username}?start=${verifyStartPayload(chatId, member.id)}`)],
      [button('❔ What is memory?', callbackData('join-info', String(member.id)))]
    ]);
  }

  memoryCardText(card) {
    return formatJoinCardText(card);
  }

  memoryCardKeyboard(chatId, userId, card, challenge = null) {
    const rev = challenge?.revision ?? 0;
    return inlineKeyboard(card.options.map((option, index) => {
      if (challenge?.token) {
        const legacyRaw = ['tc', 'v1', 'join-answer', chatId, userId, card.id, index, rev]
          .map((part) => encodeURIComponent(part === null || part === undefined ? '' : String(part)))
          .join(':');
        if (Buffer.byteLength(legacyRaw, 'utf8') <= 64) {
          return [button(option, callbackData('join-answer', chatId, userId, card.id, index, rev))];
        }
        return [button(option, callbackData('ja', challenge.token, rev, index))];
      }
      return [button(option, callbackData('join-answer', chatId, userId, card.id, index))];
    }));
  }

  ualChallengeEducationText() {
    return [
      'You shared a did:dkg: address, which points to verifiable knowledge AI agents can use, remember, and trust.',
      '',
      'TRACaBot agent uses this shared knowledge to help agents verify information together and catch scammers across communities.',
      '',
      'Shared memory that agents can verify and reuse is the future of trusted, decentralized AI.',
      '',
      'For more information: https://x.com/BranaRakic/status/2040159452431560995'
    ].join('\n');
  }

  async startJoinChallenge(message, member) {
    const chatId = message.chat.id;
    if (!await this.hasRestrictRights(chatId)) {
      await this.record('join_challenge_skipped_no_admin', { ...message, from: member }, {
        target: member,
        target_key: targetKey(member),
        evidence: ['join challenge skipped because TRACaBot is not a Telegram group admin with restriction rights']
      }, { writeDkg: false });
      return false;
    }
    const ttlSeconds = typeof this.chatJoinChallengeTtlSeconds === 'function' ? this.chatJoinChallengeTtlSeconds(chatId) : (this.config.joinChallengeTtlSeconds ?? 60);
    const modeSetting = typeof this.chatJoinChallengeMode === 'function' ? this.chatJoinChallengeMode(chatId) : this.config.joinChallengeMode;
    const expiresAt = Date.now() + ttlSeconds * 1000;
    const key = this.challengeKey(chatId, member.id);
    if (modeSetting === 'memory-card') {
      await this.liveJoinCards.refresh().catch(() => null);
    }
    const memoryCard = this.selectMemoryCardChallenge(chatId, member);
    const qa = memoryCard ? null : this.selectJoinChallengeQa(chatId, member);
    const token = randomBytes(6).toString('base64url');
    const challenge = { chat: message.chat, user: member, startedAt: Date.now(), expiresAt, messageId: '', attempts: 0, mode: memoryCard ? 'memory-card' : (qa ? 'qa' : 'ual'), qa, memoryCard, restricted: false, token, revision: 0, resolving: false };
    this.clearJoinChallengeEntry(key);
    this.joinChallenges.set(key, challenge);
    this.joinChallengeTokens.set(token, key);
    this.scheduleJoinChallengeExpiry(key, challenge);
    let restricted = false;
    try {
      await this.restrict(chatId, member.id, Math.floor(Math.max(expiresAt, Date.now() + 45_000) / 1000));
      restricted = true;
      challenge.restricted = true;
      const username = await this.botUsername().catch(() => 'tracethembot');
      this.botUsernameCache = username;
      if (!await this.challengeGroupSendAllowed(chatId)) throw new Error('capability_lost_before_prompt');
      const sent = await this.send(chatId, await this.challengeText(chatId, member, challenge), { parse_mode: 'HTML', disable_web_page_preview: true, reply_markup: this.joinChallengeKeyboard(chatId, member, challenge) });
      challenge.messageId = sent?.message_id || '';
    } catch (error) {
      this.clearJoinChallengeEntry(key);
      if (restricted) await this.restoreMemberPermissions(chatId, member.id).catch(() => null);
      await this.record('join_challenge_start_failed', { ...message, from: member }, {
        target: member,
        target_key: targetKey(member),
        error: error instanceof Error ? error.message : String(error),
        restricted_text_only: restricted,
        evidence: ['join challenge could not be started safely; restrictions were not left without an active challenge']
      }, { writeDkg: false });
      return false;
    }
    await this.record('join_challenge_started', { ...message, from: member }, {
      target: member,
      target_key: targetKey(member),
      alias_keys: challengeAliasSignals(member),
      challenge_type: challenge.mode === 'memory-card' ? 'memory_card' : (qa ? 'dkg_asset_qa' : 'dkg_ual'),
      challenge_id: memoryCard?.id || qa?.id || '',
      ttl_seconds: ttlSeconds || 60,
      restricted_text_only: restricted,
      evidence: [challenge.mode === 'memory-card' ? 'new user asked to answer a TRACaBot memory-card challenge' : (qa ? 'new user asked to answer a DKG Knowledge Asset question' : 'new user asked to verify with a DKG Knowledge Asset UAL')]
    }, { writeDkg: false });
  }

  clearJoinChallengeTimer(key) {
    const timer = this.joinChallengeTimers.get(key);
    if (timer) clearTimeout(timer);
    this.joinChallengeTimers.delete(key);
  }

  clearJoinChallengeEntry(key) {
    const existing = this.joinChallenges.get(key);
    if (existing?.token) this.joinChallengeTokens.delete(existing.token);
    this.clearJoinChallengeTimer(key);
    this.joinChallenges.delete(key);
  }

  scheduleJoinChallengeExpiry(key, challenge) {
    this.clearJoinChallengeTimer(key);
    const delay = Math.max(0, challenge.expiresAt - Date.now());
    const graceMs = Math.min(250, Math.max(10, delay * 0.1));
    const timer = setTimeout(() => {
      this.expireJoinChallenges().catch((error) => console.error(error instanceof Error ? error.message : String(error)));
    }, delay + graceMs);
    timer.unref?.();
    this.joinChallengeTimers.set(key, timer);
  }

  async challengeGroupSendAllowed(chatId = '') {
    const key = String(chatId || '');
    if (!key || Number(key) > 0) return false;
    const capabilities = await this.getGroupCapabilities(key, { force: true }).catch(() => null);
    return Boolean(capabilities
      && capabilities.botOperationsEnabled
      && capabilities.mode === GROUP_MODE_ADMIN
      && capabilities.canRunJoinChallenge
      && capabilities.canPostMessages);
  }

  async deactivateJoinChallenge(challenge, { dm = false, replyChatId = '' } = {}) {
    if (!challenge?.chat?.id || !challenge?.user?.id) return false;
    const key = this.challengeKey(challenge.chat.id, challenge.user.id);
    this.clearJoinChallengeEntry(key);
    this.solvedJoinChallenges.delete(key);
    if (dm && replyChatId) {
      await this.send(replyChatId, 'Verification is paused because TRACaBot no longer has admin restriction rights in that group. A current group admin can restart verification.', { private: true }).catch(() => null);
    }
    return true;
  }

  async deleteJoinChallengePrompt(challenge) {
    if (!challenge?.messageId || !challenge.chat?.id) return false;
    if (!await this.hasDeleteRights(challenge.chat.id)) return false;
    await this.deleteMessage(challenge.chat.id, challenge.messageId).catch(() => null);
    return true;
  }

  selectJoinChallengeQa(chatId, member = {}) {
    const modeSetting = typeof this.chatJoinChallengeMode === 'function' ? this.chatJoinChallengeMode(chatId) : this.config.joinChallengeMode;
    if (modeSetting !== 'qa') return null;
    if (!this.config.joinChallengeAssetUrl || !Array.isArray(this.config.joinChallengeQaBank) || this.config.joinChallengeQaBank.length === 0) return null;
    const ttlSeconds = typeof this.chatJoinChallengeTtlSeconds === 'function' ? this.chatJoinChallengeTtlSeconds(chatId) : (this.config.joinChallengeTtlSeconds || 60);
    const bucket = Math.floor(Date.now() / Math.max(1, ttlSeconds * 1000));
    const seed = `${chatId}:${member.id}:${bucket}`;
    let hash = 0;
    for (const char of seed) hash = ((hash * 31) + char.charCodeAt(0)) >>> 0;
    const entry = this.config.joinChallengeQaBank[hash % this.config.joinChallengeQaBank.length];
    return { ...entry, assetUrl: this.config.joinChallengeAssetUrl };
  }

  selectMemoryCardChallenge(chatId = '', _member = {}) {
    const modeSetting = typeof this.chatJoinChallengeMode === 'function' ? this.chatJoinChallengeMode(chatId) : this.config.joinChallengeMode;
    if (modeSetting !== 'memory-card') return null;
    return this.liveJoinCards.selectCard({ allowLive: this.config.dkgReads !== false });
  }

  pendingChallengeFor(message) {
    if (!message.from?.id || !message.chat?.id) return null;
    return this.joinChallenges.get(this.challengeKey(message.chat.id, message.from.id));
  }

  pendingDmChallengeFor(userId) {
    for (const [key, challenge] of this.joinChallenges.entries()) {
      if (String(challenge.user?.id) === String(userId)) return { key, challenge };
    }
    return null;
  }

  async sendJoinChallengeDmIntro(message) {
    const payload = parseVerifyStartPayload(this.commandText(message, 'start'));
    if (!payload || String(payload.userId) !== String(message.from?.id)) {
      await this.send(message.chat.id, 'I could not match this verification link to your Telegram account. Please use the link TRACaBot posted for you in the group.');
      return true;
    }
    const challenge = this.joinChallenges.get(this.challengeKey(payload.chatId, payload.userId));
    if (!challenge) {
      await this.send(message.chat.id, 'I do not see an active DKG join challenge for you. If you just joined, ask an admin to restart the challenge or try rejoining.');
      return true;
    }
    if (challenge.mode === 'memory-card') {
      await this.send(message.chat.id, this.memoryCardText(challenge.memoryCard), { private: true, reply_markup: this.memoryCardKeyboard(payload.chatId, payload.userId, challenge.memoryCard, challenge) });
    } else if (challenge.mode === 'qa') {
      await this.send(message.chat.id, `Open the Knowledge Asset from the group challenge, then answer this question here:\n\n${challenge.qa?.question || 'What does the asset ask?'}`);
    } else {
      await this.send(message.chat.id, 'Paste the Knowledge Asset address here. It should start with did:dkg:. I will verify it and unlock your group access.');
    }
    return true;
  }

  async handleJoinChallengeDm(message) {
    if (message.chat?.type !== 'private') return false;
    const pending = this.pendingDmChallengeFor(message.from?.id);
    if (!pending) return false;
    await this.handleJoinChallengeMessage({ ...message, chat: pending.challenge.chat }, pending.challenge, { sourceChatId: message.chat.id, dm: true });
    return true;
  }

  async applyJoinChallengeFailureAction(challenge, reason = 'max_attempts') {
    const action = typeof this.chatJoinChallengeAction === 'function' ? this.chatJoinChallengeAction(challenge.chat.id) : (this.config.joinChallengeAction || 'kick');
    if (!await this.hasRestrictRights(challenge.chat.id)) return false;
    if (action === 'ban') {
      await this.ban(challenge.chat.id, challenge.user.id).catch(() => null);
      return true;
    }
    if (action === 'kick') {
      await this.ban(challenge.chat.id, challenge.user.id)
        .then(() => this.unbanMember(challenge.chat.id, challenge.user.id, { onlyIfBanned: true }))
        .catch(() => null);
      return true;
    }
    if (action === 'mute') {
      const restrictedUntil = Math.floor(Date.now() / 1000) + 24 * 60 * 60;
      await this.allowTextOnly(challenge.chat.id, challenge.user.id, restrictedUntil).catch(() => null);
      return true;
    }
    return Boolean(reason);
  }

  async maybeFailJoinChallenge(message, challenge, options = {}) {
    const capabilities = await this.getGroupCapabilities(challenge.chat.id, { force: true }).catch(() => null);
    if (!capabilities?.canRunJoinChallenge) {
      return this.deactivateJoinChallenge(challenge, { dm: options.dm === true, replyChatId: options.sourceChatId || '' });
    }
    const maxAttempts = typeof this.chatJoinChallengeMaxAttempts === 'function' ? this.chatJoinChallengeMaxAttempts(challenge.chat.id) : (this.config.joinChallengeMaxAttempts || 3);
    // Wrong memory-card answers must fail before every option could have been
    // tried, or clicking the buttons in turn always passes.
    const optionCount = challenge.memoryCard?.options?.length || 0;
    const cardLimit = optionCount > 1 ? Math.min(maxAttempts, optionCount - 1) : maxAttempts;
    if (challenge.attempts < maxAttempts && (challenge.cardAttempts || 0) < cardLimit) return false;
    const chatId = challenge.chat.id;
    const key = this.challengeKey(chatId, challenge.user.id);
    this.clearJoinChallengeEntry(key);
    const failureAction = typeof this.chatJoinChallengeAction === 'function' ? this.chatJoinChallengeAction(chatId) : (this.config.joinChallengeAction || 'kick');
    const actionApplied = await this.applyJoinChallengeFailureAction(challenge, 'max_attempts');
    const event = await this.record('join_challenge_failed_max_attempts', { ...message, chat: challenge.chat, from: challenge.user }, {
      target: challenge.user,
      target_key: targetKey(challenge.user),
      alias_keys: challengeAliasSignals(challenge.user),
      action: failureAction,
      action_applied: actionApplied,
      attempts: challenge.attempts,
      max_attempts: maxAttempts,
      verification_channel: options.dm ? 'dm' : 'group',
      evidence: [`new user failed DKG join challenge after ${challenge.attempts} attempts`]
    }, { writeDkg: false });
    await this.maybeRecordJoinChallengeRepeatFailure({ ...message, chat: challenge.chat, from: challenge.user }, event);
    await this.deleteJoinChallengePrompt(challenge);
    if (options.dm && options.sourceChatId) await this.send(options.sourceChatId, 'Verification failed too many times. Ask a group admin to reset your access.', { private: true }).catch(() => null);
    if (await this.challengeGroupSendAllowed(chatId)) {
      await this.sendEphemeral(chatId, `${userMention(challenge.user)} did not complete DKG verification after ${challenge.attempts} attempts.`, { parse_mode: 'HTML', autoDelete: true }, this.config.successMessageTtlSeconds || 45).catch(() => null);
    }
    return true;
  }

  async handleJoinChallengeMessage(message, challenge, options = {}) {
    const text = String(message.text || '').trim();
    const chatId = message.chat.id;
    const replyChatId = options.sourceChatId || chatId;
    const capabilities = await this.getGroupCapabilities(chatId, { force: true }).catch(() => null);
    if (!capabilities?.canRunJoinChallenge) {
      return this.deactivateJoinChallenge(challenge, { dm: options.dm === true, replyChatId: options.dm ? replyChatId : '' });
    }
    const key = this.challengeKey(chatId, message.from.id);
    const shouldRemindInGroup = !options.dm && !challenge.groupReminderSent;
    if (!options.dm) {
      challenge.attempts += 1;
      if (this.config.joinChallengeDeleteBadAttempts !== false && await this.hasDeleteRights(chatId)) {
        await this.deleteMessage(chatId, message.message_id).catch(() => null);
      }
      await this.record('join_challenge_bad_attempt', message, {
        target: message.from,
        target_key: targetKey(message.from),
        alias_keys: challengeAliasSignals(message.from),
        attempts: challenge.attempts,
        challenge_type: challenge.mode === 'memory-card' ? 'memory_card' : (challenge.mode === 'qa' ? 'dkg_asset_qa' : 'dkg_ual'),
        challenge_id: challenge.memoryCard?.id || challenge.qa?.id || '',
        verification_channel: 'group',
        evidence: ['pending join challenge user tried to answer in group instead of DM verification link']
      }, { writeDkg: false });
      if (await this.maybeFailJoinChallenge(message, challenge, options)) return true;
      if (shouldRemindInGroup) {
        challenge.groupReminderSent = true;
        const username = await this.botUsername().catch(() => 'tracethembot');
        const dmLink = `https://t.me/${username}?start=${verifyStartPayload(chatId, message.from.id)}`;
        if (await this.challengeGroupSendAllowed(chatId)) {
          await this.sendEphemeral(replyChatId, `${userMention(message.from)}, verification only works in DM. Use your verification link: ${dmLink}`, { reply_to_message_id: challenge.messageId || message.message_id, parse_mode: 'HTML', disable_web_page_preview: true, autoDelete: true }, this.config.challengeMessageTtlSeconds || 120);
        }
      }
      return true;
    }
    if (challenge.mode === 'memory-card') {
      const selected = this.resolveMemoryCardAnswer(challenge.memoryCard, text);
      return this.handleMemoryCardAnswer({ id: '', from: message.from, message: { chat: { id: replyChatId, type: 'private' }, message_id: message.message_id } }, challenge, selected, options);
    }
    if (challenge.mode === 'qa') {
      const normalized = normalizeChallengeAnswer(text);
      const accepted = (challenge.qa?.answers || []).map(normalizeChallengeAnswer).filter(Boolean);
      if (!accepted.includes(normalized)) {
        challenge.attempts += 1;
        if (this.config.joinChallengeDeleteBadAttempts !== false && !options.dm && await this.hasDeleteRights(chatId)) {
          await this.deleteMessage(chatId, message.message_id).catch(() => null);
        }
        await this.record('join_challenge_bad_attempt', message, {
          target: message.from,
          target_key: targetKey(message.from),
          alias_keys: challengeAliasSignals(message.from),
          attempts: challenge.attempts,
          challenge_type: 'dkg_asset_qa',
          challenge_id: challenge.qa?.id || '',
          verification_channel: options.dm ? 'dm' : 'group',
          evidence: ['pending join challenge user sent an incorrect DKG asset answer']
        }, { writeDkg: false });
        if (await this.maybeFailJoinChallenge(message, challenge, options)) return true;
        const invalidText = `${options.dm ? '' : `${userMention(message.from)}, `}that answer did not match this DKG challenge. Open the Knowledge Asset again and answer: ${escapeHtml(challenge.qa?.question || 'the posted question')}`;
        if (options.dm) await this.send(replyChatId, invalidText, { disable_web_page_preview: true, private: true, parse_mode: 'HTML' });
        else if (shouldRemindInGroup && await this.challengeGroupSendAllowed(chatId)) {
          challenge.groupReminderSent = true;
          await this.sendEphemeral(replyChatId, invalidText, { reply_to_message_id: challenge.messageId || message.message_id, parse_mode: 'HTML', disable_web_page_preview: true, autoDelete: true }, this.config.challengeMessageTtlSeconds || 120);
        }
        return true;
      }
      return this.completeJoinChallenge(message, challenge, options, { answer: normalized, validationReason: 'qa_answer_match' });
    }
    if (!DKG_UAL_RE.test(text)) {
      challenge.attempts += 1;
      if (this.config.joinChallengeDeleteBadAttempts !== false && await this.hasDeleteRights(chatId)) {
        await this.deleteMessage(chatId, message.message_id).catch(() => null);
      }
      await this.record('join_challenge_bad_attempt', message, {
        target: message.from,
        target_key: targetKey(message.from),
        alias_keys: challengeAliasSignals(message.from),
        attempts: challenge.attempts,
        verification_channel: options.dm ? 'dm' : 'group',
        evidence: ['pending join challenge user sent an invalid Knowledge Asset address first message']
      }, { writeDkg: false });
      if (await this.maybeFailJoinChallenge(message, challenge, options)) return true;
      const reminderText = `${options.dm ? '' : `${userMention(message.from)}, `}paste a Knowledge Asset address that starts with did:dkg: to complete verification.`;
      if (options.dm) await this.send(replyChatId, reminderText, { private: true });
      else if (shouldRemindInGroup && await this.challengeGroupSendAllowed(chatId)) {
        challenge.groupReminderSent = true;
        await this.sendEphemeral(replyChatId, reminderText, { reply_to_message_id: challenge.messageId || message.message_id, parse_mode: 'HTML', autoDelete: true }, this.config.challengeMessageTtlSeconds || 120);
      }
      return true;
    }
    const validation = this.config.joinChallengeDkgValidate === false ? { ok: true, reason: 'format_only' } : await this.dkg.validateUal(text);
    if (!validation.ok) {
      challenge.attempts += 1;
      if (this.config.joinChallengeDeleteBadAttempts !== false && await this.hasDeleteRights(chatId)) {
        await this.deleteMessage(chatId, message.message_id).catch(() => null);
      }
      await this.record('join_challenge_bad_attempt', message, {
        target: message.from,
        target_key: targetKey(message.from),
        alias_keys: challengeAliasSignals(message.from),
        attempts: challenge.attempts,
        ual: text.slice(0, 240),
        validation_reason: validation.reason,
        verification_channel: options.dm ? 'dm' : 'group',
        evidence: ['pending join challenge user sent a Knowledge Asset address that did not validate on DKG']
      }, { writeDkg: false });
      if (await this.maybeFailJoinChallenge(message, challenge, options)) return true;
      const invalidText = `${options.dm ? '' : `${userMention(message.from)}, `}I could not validate that Knowledge Asset address. Try another one from https://dkg.origintrail.io/.`;
      if (options.dm) await this.send(replyChatId, invalidText, { disable_web_page_preview: true, private: true });
      else if (shouldRemindInGroup && await this.challengeGroupSendAllowed(chatId)) {
        challenge.groupReminderSent = true;
        await this.sendEphemeral(replyChatId, invalidText, { reply_to_message_id: message.message_id, parse_mode: 'HTML', disable_web_page_preview: true, autoDelete: true }, this.config.challengeMessageTtlSeconds || 120);
      }
      return true;
    }
    return this.completeJoinChallenge(message, challenge, options, { ual: text.slice(0, 240), validationReason: validation.reason });
  }

  resolveMemoryCardAnswer(card, text = '') {
    const value = String(text || '').trim();
    const letter = value.match(/^[abc]$/i)?.[0]?.toLowerCase();
    if (letter) return letter.charCodeAt(0) - 97;
    const normalized = normalizeChallengeAnswer(value);
    return (card?.options || []).findIndex((option) => normalizeChallengeAnswer(option) === normalized);
  }

  async handleMemoryCardAnswer(query, challenge, selectedIndex, options = {}) {
    if (challenge.resolving) return true;
    challenge.resolving = true;
    const key = this.challengeKey(challenge.chat?.id, challenge.user?.id);
    try {
      const card = challenge.memoryCard || {};
      const sourceChatId = options.sourceChatId || query.message?.chat?.id || query.from?.id;
      const message = { chat: challenge.chat, from: challenge.user, message_id: query.message?.message_id, text: card.options?.[selectedIndex] || '' };
      if (selectedIndex === card.answerIndex) {
        if (query.id) await this.answerCallback(query.id, 'Correct. Unlocking...').catch(() => null);
        if (query.message?.chat?.id && query.message?.message_id) await this.editInteractiveMessage(query.message.chat.id, query.message.message_id, `✅ Correct.\n\n${card.explanation || 'That is the reusable memory detail TRACaBot can carry across communities.'}`, [], { disable_web_page_preview: true }).catch(() => null);
        return await this.completeJoinChallenge(message, challenge, { ...options, dm: true, sourceChatId }, { answer: card.options[selectedIndex], validationReason: 'memory_card_answer_match' });
      }

      challenge.attempts += 1;
      challenge.cardAttempts = (challenge.cardAttempts || 0) + 1;
      await this.record('join_challenge_bad_attempt', message, {
        target: challenge.user,
        target_key: targetKey(challenge.user),
        alias_keys: challengeAliasSignals(challenge.user),
        attempts: challenge.attempts,
        challenge_type: 'memory_card',
        challenge_id: card.id || '',
        selected_answer: card.options?.[selectedIndex] || '',
        verification_channel: 'dm',
        evidence: ['pending join challenge user selected an incorrect TRACaBot memory-card answer']
      }, { writeDkg: false });
      if (await this.maybeFailJoinChallenge(message, challenge, { ...options, dm: true, sourceChatId })) return true;
      // New button order for the retry, so positions learned from a wrong click are useless.
      challenge.memoryCard = reshuffleJoinCard(card);
      challenge.revision = (challenge.revision || 0) + 1;
      const reply = `Not quite. Look for the answer that matches the memory card.\n\n${this.memoryCardText(challenge.memoryCard)}`;
      if (query.id) await this.answerCallback(query.id, 'Not quite. Try again.').catch(() => null);
      if (query.message?.chat?.id && query.message?.message_id) await this.editInteractiveMessage(query.message.chat.id, query.message.message_id, reply, this.memoryCardKeyboard(challenge.chat.id, challenge.user.id, challenge.memoryCard, challenge), { disable_web_page_preview: true }).catch(() => null);
      else if (sourceChatId) await this.send(sourceChatId, reply, { private: true, reply_markup: this.memoryCardKeyboard(challenge.chat.id, challenge.user.id, challenge.memoryCard, challenge) }).catch(() => null);
      return true;
    } finally {
      if (this.joinChallenges.get(key) === challenge) challenge.resolving = false;
    }
  }

  async completeJoinChallenge(message, challenge, options = {}, result = {}) {
    const chatId = message.chat.id;
    const replyChatId = options.sourceChatId || chatId;
    const capabilities = await this.getGroupCapabilities(chatId, { force: true }).catch(() => null);
    if (!capabilities?.canRunJoinChallenge) {
      return this.deactivateJoinChallenge(challenge, { dm: options.dm === true, replyChatId: options.dm ? replyChatId : '' });
    }
    const key = this.challengeKey(chatId, message.from.id);
    this.clearJoinChallengeEntry(key);
    this.markJoinChallengeSolved(chatId, message.from.id);
    if (await this.hasRestrictRights(chatId)) await this.restoreMemberPermissions(chatId, message.from.id).catch(() => null);
    if (this.config.joinChallengeDeleteOnPass !== false && await this.hasDeleteRights(chatId)) {
      if (!options.dm) await this.deleteMessage(chatId, message.message_id).catch(() => null);
      if (challenge.messageId) await this.deleteMessage(chatId, challenge.messageId).catch(() => null);
    }
    await this.record('join_challenge_solved', message, {
      target: message.from,
      target_key: targetKey(message.from),
      alias_keys: challengeAliasSignals(message.from),
      ual: result.ual || '',
      answer: result.answer || '',
      validation_reason: result.validationReason || '',
      challenge_type: challenge.mode === 'memory-card' ? 'memory_card' : (challenge.mode === 'qa' ? 'dkg_asset_qa' : 'dkg_ual'),
      challenge_id: challenge.memoryCard?.id || challenge.qa?.id || '',
      verification_channel: options.dm ? 'dm' : 'group',
      evidence: [challenge.mode === 'memory-card' ? 'new user answered the TRACaBot memory-card challenge' : (challenge.mode === 'qa' ? 'new user answered the DKG Knowledge Asset challenge' : 'new user completed DKG Knowledge Asset UAL verification')]
    }, { writeDkg: false });
    if (options.dm) {
      const accessLink = await this.groupAccessLink(challenge.chat);
      const accessText = accessLink ? `\n\nReturn to the community: ${accessLink}` : '';
      const ualEducation = challenge.mode === 'ual' ? `\n\n${this.ualChallengeEducationText()}` : '';
      const memoryEducation = challenge.mode === 'memory-card' ? '\n\nTRACaBot memory helps communities and agents reuse safety signals instead of starting from zero each time.' : '';
      await this.send(replyChatId, `✅ You’re in.${memoryEducation}${ualEducation}${accessText}`, { disable_web_page_preview: true });
    }
    const successText = `✅ Memory-verified: ${userMention(message.from)}\n\nYou are now protected by TRACaBot shared memory against repeat scams and impersonators.`;
    if (await this.challengeGroupSendAllowed(chatId)) {
      if (options.dm) await this.sendEphemeral(chatId, successText, { parse_mode: 'HTML' }, this.config.successMessageTtlSeconds || 45);
      else await this.sendEphemeral(chatId, successText, { reply_to_message_id: message.message_id, parse_mode: 'HTML' }, this.config.successMessageTtlSeconds || 45);
    }
    return true;
  }

  membershipEpisodeKey(chatId = '', userId = '') {
    return `${chatId}:${userId}`;
  }

  membershipNotification({ messageId = '', eventDate = '', updateId = '' } = {}) {
    const eventMs = Number(eventDate);
    const update = Number(updateId);
    return {
      message_id: messageId ? String(messageId) : '',
      event_ms: Number.isFinite(eventMs) && eventMs > 0 ? eventMs * 1000 : 0,
      update_id: Number.isFinite(update) && update > 0 ? update : 0
    };
  }

  membershipBoundary(open, seen, notification = {}) {
    const boundaries = [open, ...seen, notification].filter(Boolean).map((item) => item.payload || item);
    return {
      event_ms: Math.max(0, ...boundaries.map((item) => Number(item.last_event_ms || item.event_ms || 0))),
      update_id: Math.max(0, ...boundaries.map((item) => Number(item.last_update_id || item.update_id || 0))),
      message_id: String(boundaries.map((item) => item.last_message_id || item.message_id || '').filter(Boolean).sort().at(-1) || '')
    };
  }

  isReplayJoin(closed = null, notification = {}) {
    if (!closed) return false;
    const boundaryEventMs = Number(closed.payload?.boundary_event_ms || 0);
    const notificationEventMs = Number(notification.event_ms || 0);
    // Closure boundaries are strict. Same-second notifications remain ambiguous
    // even if they carry a newer update/message identity; missing comparable
    // event time also fails closed.
    if (!boundaryEventMs || !notificationEventMs) return true;
    return notificationEventMs <= boundaryEventMs;
  }

  openMembershipEpisode(chatId = '', userId = '', notification = {}) {
    const key = this.membershipEpisodeKey(chatId, userId);
    const notice = this.membershipNotification(notification);
    let open = null;
    let closed = null;
    const seen = [];
    const history = eventsByTypes(this.store, ['membership_episode_opened', 'membership_episode_closed', 'membership_episode_seen'])
      .filter((event) => ['membership_episode_opened', 'membership_episode_closed', 'membership_episode_seen'].includes(event.event_type)
        && event.payload?.membership_key === key)
      .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''));
    for (const event of history) {
      if (event.event_type === 'membership_episode_opened') {
        open = event;
        closed = null;
      } else if (event.event_type === 'membership_episode_closed') {
        if (open && event.payload?.episode_id === open.payload?.episode_id) {
          closed = event;
          open = null;
        }
      } else if (open && event.payload?.episode_id === open.payload?.episode_id) {
        seen.push(event);
      }
    }
    if (open && Date.now() - Date.parse(open.timestamp || '') <= MEMBERSHIP_EPISODE_DEDUPE_MS) {
      if (notice.event_ms || notice.update_id || notice.message_id) {
        this.store.append({
          id: `membership-seen:${open.payload.episode_id}:${notice.event_ms || 0}:${notice.update_id || 0}:${notice.message_id || ''}`,
          event_type: 'membership_episode_seen',
          timestamp: new Date().toISOString(),
          local_only: true,
          chat: { id: chatId },
          user: { id: userId },
          payload: { membership_key: key, episode_id: open.payload.episode_id, ...notice }
        });
      }
      return { episodeId: open.payload.episode_id, replay: false };
    }
    if (open) {
      this.closeMembershipEpisode(chatId, userId);
      closed = eventsByTypes(this.store, ['membership_episode_closed']).filter((event) => event.event_type === 'membership_episode_closed'
        && event.payload?.membership_key === key).at(-1) || null;
    }
    if (this.isReplayJoin(closed, notice)) {
      return { episodeId: closed?.payload?.episode_id || '', replay: true };
    }
    const episodeId = `episode-${randomUUID()}`;
    this.store.append({
      id: `membership-open:${episodeId}`,
      event_type: 'membership_episode_opened',
      timestamp: new Date().toISOString(),
      local_only: true,
      chat: { id: chatId },
      user: { id: userId },
      payload: {
        membership_key: key,
        episode_id: episodeId,
        last_event_ms: notice.event_ms,
        last_update_id: notice.update_id,
        last_message_id: notice.message_id,
        evidence: ['Membership episode opened for a genuine join; service-message and chat_member notifications share this episode.']
      }
    });
    return { episodeId, replay: false };
  }

  closeMembershipEpisode(chatId = '', userId = '', notification = {}) {
    const key = this.membershipEpisodeKey(chatId, userId);
    const notice = this.membershipNotification(notification);
    let open = null;
    const seen = [];
    const history = eventsByTypes(this.store, ['membership_episode_opened', 'membership_episode_closed', 'membership_episode_seen'])
      .filter((event) => ['membership_episode_opened', 'membership_episode_closed', 'membership_episode_seen'].includes(event.event_type)
        && event.payload?.membership_key === key)
      .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''));
    for (const event of history) {
      if (event.event_type === 'membership_episode_opened') {
        open = event;
      } else if (event.event_type === 'membership_episode_closed') {
        if (open && event.payload?.episode_id === open.payload?.episode_id) open = null;
      } else if (open && event.payload?.episode_id === open.payload?.episode_id) {
        seen.push(event);
      }
    }
    if (!open) return null;
    const episodeId = open.payload.episode_id;
    const boundary = this.membershipBoundary(open, seen, notice);
    this.store.append({
      id: `membership-close:${episodeId}`,
      event_type: 'membership_episode_closed',
      timestamp: new Date().toISOString(),
      local_only: true,
      chat: { id: chatId },
      user: { id: userId },
      payload: {
        membership_key: key,
        episode_id: episodeId,
        boundary_event_ms: boundary.event_ms,
        boundary_update_id: boundary.update_id,
        boundary_message_id: boundary.message_id,
        evidence: ['Membership episode closed on departure; a later genuine join gets a new episode. Older notifications are replayed, not reopened.']
      }
    });
    return episodeId;
  }

  localProtectionLineage(event = {}, all = eventsByTypes(this.store, PROTECTION_EVENT_TYPES)) {
    const roots = new Set();
    const seen = new Set();
    const visit = (item, depth = 0) => {
      if (!item || depth > 6) return;
      const itemId = String(item.id || '');
      if (itemId && seen.has(itemId)) return;
      if (itemId) seen.add(itemId);
      const resolved = itemId ? resolveReviewTarget(all, itemId) : { ok: false };
      const finding = resolved.ok ? resolved.finding : item;
      const candidates = new Set([String(finding.id || '')]);
      for (const payload of [item.payload || {}, finding.payload || {}]) {
        for (const value of [payload.target_event_id, payload.source_event_id]) {
          if (value) candidates.add(String(value));
        }
        for (const value of [...(payload.evidence_root_ids || []), ...(payload.related_event_ids || [])]) {
          if (value) candidates.add(String(value));
        }
      }
      for (const candidate of candidates) {
        if (!candidate) continue;
        roots.add(candidate);
        if (candidate !== itemId && candidate !== String(finding.id || '')) {
          const next = all.find((entry) => String(entry.id || '') === candidate);
          if (next) visit(next, depth + 1);
        }
      }
    };
    visit(event);
    return [...roots].slice(0, 50);
  }

  localProtectionEvidence(target = {}, chatId = '') {
    const targetId = String(target.id || '');
    if (!targetId) return { evidence: [], complete: true };
    const all = eventsByTypes(this.store, PROTECTION_EVENT_TYPES);
    const exact = (event = {}) => {
      const subject = event.payload?.reviewed_target || event.payload?.target || {};
      const key = String(event.payload?.reviewed_target_key || event.payload?.target_key || '');
      return String(subject.id || '') === targetId || key === `id:${targetId}`;
    };
    const referenced = (event = {}) => {
      const id = String(event.payload?.target_event_id || '');
      return id ? all.find((item) => item.id === id) || null : null;
    };
    const created = (event = {}) => String(event.payload?.occurred_at || event.timestamp || '');
    const rows = all
      .filter((event) => exact(event))
      .filter((event) => !chatId || sameChat(eventChatKey(event), chatId))
      .filter((event) => ['review_upheld', 'review_overturned'].includes(event.event_type));
    return {
      complete: rows.length < 200,
      evidence: rows.slice(-200).map((event) => {
        const parent = referenced(event);
        const resolvedParent = parent ? resolveReviewTarget(all, parent.id) : { ok: false };
        const reviewedKey = String(event.payload?.reviewed_target_key || '');
        const targetChat = String(event.payload?.target_chat_id || '');
        const targetChatMatches = Boolean(targetChat) && resolvedParent.ok && sameChat(targetChat, resolvedParent.targetChatId);
        const approved = event.event_type === 'review_upheld'
          && event.payload?.local_approval === true
          && resolvedParent.ok
          && resolvedParent.subjectKey === reviewedKey
          && targetChatMatches
          && ['telegram_admin_review', 'authorized_skill_review'].includes(String(event.payload?.approval_source || ''));
        const lineageRoots = this.localProtectionLineage(event, all);
        const underlyingId = resolvedParent.ok ? String(resolvedParent.finding.id || '') : String(event.payload?.target_event_id || '');
        return {
          eventId: event.id,
          eventType: event.event_type,
          claimLevel: event.event_type === 'review_overturned' ? 'retracted' : 'confirmed_scam',
          confidence: Number(event.payload?.confidence || 0),
          created: created(event),
          adminVerified: event.event_type === 'review_upheld',
          exactActorMatch: true,
          trustLayer: 'local',
          source: 'local_admin_review',
          communityId: String(event.payload?.community_id || event.chat?.id || ''),
          targetEventId: underlyingId,
          sourceEventId: underlyingId,
          evidenceRootIds: lineageRoots,
          publisherApprovalVerified: false,
          localApproval: approved,
          approvalSource: String(event.payload?.approval_source || ''),
          retracted: event.event_type === 'review_overturned'
        };
      })
    };
  }

  localProtectionDecision(target = {}, chatId = '') {
    const local = this.localProtectionEvidence(target, chatId);
    return evaluateJoinProtection({
      target,
      evidence: local.evidence,
      chatId,
      policy: {
        autoRemove: true,
        allowedChatIds: [],
        maxAgeDays: this.config.joinEvidenceMaxAgeDays || 180,
        minRoots: this.config.joinMinConfirmedRoots || 1,
        trustedLayers: ['local'],
        trustedSources: [],
        evidenceComplete: local.complete
      }
    });
  }

  localProtectionOverride(target = {}, chatId = '') {
    const targetId = String(target.id || '');
    if (!targetId || !chatId) return null;
    const all = eventsByTypes(this.store, PROTECTION_EVENT_TYPES);
    const exact = (event = {}) => {
      const subject = event.payload?.reviewed_target || event.payload?.target || event.user || {};
      return String(subject.id || '') === targetId || event.payload?.reviewed_target_key === `id:${targetId}`;
    };
    const rows = all
      .filter((event) => exact(event) && sameChat(eventChatKey(event), chatId))
      // Both private appeal overturn and native admin unban are group-scoped
      // local corrections. They never revoke a creator global attestation.
      .filter((event) => event.event_type === 'appeal_resolved'
        || (event.event_type === 'review_overturned' && ['telegram_private_appeal_overturn', 'native_chat_member_unban', 'telegram_admin_auto_ban_override'].includes(String(event.payload?.correction_source || '')))
        || event.event_type === 'review_upheld')
      .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''));
    const overturns = rows.filter((event) => event.event_type === 'review_overturned'
      || (event.event_type === 'appeal_resolved' && event.payload?.decision === 'overturn'));
    const overturn = overturns.at(-1);
    if (!overturn) return null;
    const correction = rows.filter((event) => event.event_type === 'review_overturned').at(-1);
    const bannedEvent = all.find((event) => event.id === overturn.payload?.ban_event_id);
    const lineageSource = correction || bannedEvent || overturn;
    const overturnRoots = new Set(this.localProtectionLineage(lineageSource, all));
    const overturnTime = Date.parse(overturn.timestamp || '');
    if (!Number.isFinite(overturnTime)) return overturn;
    const local = this.localProtectionEvidence(target, chatId);
    const approvedIds = new Set(local.evidence
      .filter((item) => item.eventType === 'review_upheld' && item.localApproval === true)
      .map((item) => item.eventId));
    // Reuse the production evidence decision for freshness, retraction, expiry,
    // and root counting instead of a divergent ad hoc filter.
    const localDecision = this.localProtectionDecision(target, chatId);
    const activeIds = new Set(localDecision.action === 'remove' ? (localDecision.roots || []) : []);
    const independent = rows.some((event) => {
      if (event.event_type !== 'review_upheld' || !approvedIds.has(event.id) || !activeIds.has(event.id)) return false;
      const created = Date.parse(event.timestamp || '');
      if (!Number.isFinite(created) || created <= overturnTime) return false;
      const roots = this.localProtectionLineage(event, all);
      // Unknown or overlapping lineage cannot clear a local correction.
      if (!roots.length || !overturnRoots.size) return false;
      return !roots.some((root) => overturnRoots.has(root));
    });
    return independent ? null : overturn;
  }

  async checkJoinProtection(chat = {}, member = {}, episodeKey = '') {
    if (!member?.id || member.is_bot === true || String(member.id) === String(await this.getBotId().catch(() => ''))) {
      return { action: 'allow', reason: 'protected_bot' };
    }
    let targetIsAdmin = false;
    let adminLookupOk = true;
    try {
      targetIsAdmin = await this.isTelegramChatAdmin(chat.id, member.id, { throwOnFailure: true });
    } catch {
      adminLookupOk = false;
    }
    const targetIsOwner = this.config.botOwnerIds?.has?.(String(member.id)) === true;
    const episode = String(episodeKey || `${chat.id}:${member.id}:${this.currentUpdateId || Date.now()}`);
    const autoRemoveEnabled = typeof this.chatJoinAutoRemoveEnabled === 'function'
      ? this.chatJoinAutoRemoveEnabled(chat.id)
      : (this.config.joinAutoRemove === true);
    const localOverride = this.localProtectionOverride(member, chat.id);
    if (localOverride) {
      const decision = {
        policyVersion: PROTECTION_POLICY_VERSION,
        action: 'allow',
        reason: 'local_overturn',
        autoRemove: autoRemoveEnabled,
        exactIdentity: true,
        evidenceCount: 0,
        confirmedEvidenceCount: 0,
        activeConfirmedEvidenceCount: 0,
        evidenceRef: `appeal:${localOverride.id}`
      };
      await this.record('join_protection_check', { chat, from: member }, {
        target: member,
        target_key: targetKey(member),
        decision: decision.action,
        reason: decision.reason,
        summary: 'A local admin overturned this ban for this chat; automatic removal is suppressed.',
        protection_policy_version: decision.policyVersion,
        graph_ok: true,
        admin_lookup_ok: adminLookupOk,
        evidence_complete: true,
        membership_episode: episode,
        auto_remove: autoRemoveEnabled,
        appeal_overturn_event_id: localOverride.id,
        evidence: [`Local admin override ${localOverride.id}; creator global record is unchanged.`]
      }, { writeDkg: false, idempotencyKey: `join-protection:${chat.id}:${member.id}:${episode}:local-overturn:${localOverride.id}` });
      return decision;
    }
    const local = this.localProtectionEvidence(member, chat.id);
    const remote = typeof this.dkg?.queryProtectionEvidence === 'function'
      ? await this.dkg.queryProtectionEvidence({ userId: member.id })
      : { ok: false, error: 'protection_query_unavailable', evidence: [], complete: false };
    let creator = { ok: true, configured: false, status: 'disabled', evidence: [], complete: true, error: '' };
    if (this.config.creatorCuratorUrl) {
      creator = await fetchCreatorAttestation({
        baseUrl: this.config.creatorCuratorUrl,
        userId: member.id,
        publicKey: this.config.creatorCuratorPublicKey,
        token: this.config.creatorCuratorReadToken || this.config.creatorCuratorToken,
        issuer: this.config.creatorCuratorIssuer,
        minConfidence: this.config.creatorCuratorMinConfidence,
        minRoots: this.config.creatorCuratorMinRoots,
        maxAgeDays: this.config.creatorCuratorMaxAgeDays,
        timeoutMs: this.config.creatorCuratorTimeoutMs,
        fetchImpl: this.creatorCuratorFetch || globalThis.fetch
      });
    }
    const evidence = [...local.evidence, ...(remote.evidence || []), ...(creator.evidence || [])];
    const evidenceComplete = local.complete !== false && remote.complete !== false && creator.complete !== false;
    const decision = evaluateJoinProtection({
      target: member,
      evidence,
      chatId: chat.id,
      policy: {
        autoRemove: autoRemoveEnabled,
        allowedChatIds: this.config.joinAutoRemoveChats || [],
        maxAgeDays: this.config.joinEvidenceMaxAgeDays || 180,
        minRoots: this.config.joinMinConfirmedRoots || 1,
        creatorMinConfidence: this.config.creatorCuratorMinConfidence || 90,
        trustedLayers: this.config.joinTrustedLayers || ['local'],
        trustedSources: this.config.joinTrustedSources || [],
        evidenceComplete,
        targetIsAdmin,
        targetIsOwner
      }
    });
    const graphOk = Boolean(remote.ok) && adminLookupOk && creator.ok !== false;
    const eventType = graphOk ? 'join_protection_check' : 'join_protection_degraded';
    const protectionReady = graphOk && evidenceComplete && decision.action === 'remove' && adminLookupOk && !targetIsAdmin && !targetIsOwner;
    const pausedBeforeRecord = protectionReady && this.joinAutoRemovalPaused(chat.id);
    const auditDecision = pausedBeforeRecord
      ? { ...decision, action: 'flag', reason: 'join_auto_removal_paused' }
      : decision;
    await this.record(eventType, { chat, from: member }, {
      target: member,
      target_key: targetKey(member),
      decision: auditDecision.action,
      reason: auditDecision.reason,
      summary: protectionSummary(auditDecision),
      protection_policy_version: auditDecision.policyVersion,
      graph_ok: Boolean(remote.ok),
      creator_ok: creator.ok !== false,
      creator_status: creator.status || 'disabled',
      creator_configured: creator.configured === true,
      admin_lookup_ok: adminLookupOk,
      evidence_complete: evidenceComplete,
      membership_episode: episode,
      graph_error: remote.error ? String(remote.error).slice(0, 200) : '',
      creator_error: creator.error ? String(creator.error).slice(0, 200) : '',
      auto_remove: autoRemoveEnabled,
      trusted_layers: auditDecision.trustedLayers,
      evidence_ref: auditDecision.evidenceRef,
      evidence_roots: (auditDecision.roots || []).slice(0, 5),
      evidence_count: auditDecision.evidenceCount,
      confirmed_evidence_count: auditDecision.confirmedEvidenceCount,
      active_confirmed_evidence_count: auditDecision.activeConfirmedEvidenceCount || 0,
      evidence: [protectionSummary(auditDecision)]
    }, { writeDkg: false, idempotencyKey: `join-protection:${chat.id}:${member.id}:${episode}:${auditDecision.evidenceRef || auditDecision.reason}` });

    if (!protectionReady) {
      return decision;
    }
    if (pausedBeforeRecord) {
      return auditDecision;
    }
    if (this.joinAutoRemovalPaused(chat.id)) {
      await this.record('join_protection_suppressed', { chat, from: member }, {
        target: member,
        target_key: targetKey(member),
        reason: 'join_auto_removal_paused',
        membership_episode: episode,
        evidence_ref: decision.evidenceRef,
        evidence: ['A group admin paused future automatic join removals; evidence capture and sharing continue, but no destructive action ran.']
      }, { writeDkg: false, idempotencyKey: `join-protection-paused:${chat.id}:${member.id}:${episode}:${decision.evidenceRef}` });
      return { ...auditDecision, action: 'flag', reason: 'join_auto_removal_paused' };
    }

    let result;
    try {
      result = await this.enforceConfirmedScam(chat.id, member, [], `join-protection:${chat.id}:${member.id}:${episode}:${decision.evidenceRef}`, { joinProtection: true });
    } catch (error) {
      result = { banned: false, reason: error instanceof Error ? error.message : String(error) };
    }
    if (result?.banned) {
      await this.record('ban_executed', { chat, from: member }, {
        target: member,
        target_key: targetKey(member),
        confidence: 100,
        local_confidence: 100,
        admin_verified: false,
        source: 'silent_join_protection',
        enforcement_action: 'ban',
        enforcement_observed_from: 'tracabot_join_protection',
        consent_to_share: false,
        reason_provided: false,
        membership_episode: episode,
        evidence_root_ids: decision.roots || [],
        evidence: [
          protectionSummary(decision),
          'Removed silently under explicit join auto-removal policy from exact stable-identity confirmed evidence'
        ]
      }, { writeDkg: false, idempotencyKey: `join-protection-ban:${chat.id}:${member.id}:${episode}:${decision.evidenceRef}` });
      return { ...decision, enforced: true };
    }
    await this.record('join_protection_suppressed', { chat, from: member }, {
      target: member,
      target_key: targetKey(member),
      reason: String(result?.reason || 'ban_not_carried_out').slice(0, 200),
      membership_episode: episode,
      evidence_ref: decision.evidenceRef,
      evidence: ['Join protection matched confirmed exact-identity evidence but no removal was carried out; protection failed closed.']
    }, { writeDkg: false, idempotencyKey: `join-protection-suppressed:${chat.id}:${member.id}:${episode}:${decision.evidenceRef}` });
    return { ...decision, action: 'flag', reason: result?.reason === 'join_auto_removal_paused' ? 'join_auto_removal_paused' : 'removal_not_carried_out' };
  }

  async handleNewMembers(message) {
    const policy = this.chatPolicy(message.chat?.id);
    for (const member of message.new_chat_members) {
      const botId = await this.getBotId().catch(() => null);
      if (member.is_bot === true || (botId && String(member.id) === String(botId))) continue;
      const joinMessage = { ...message, from: member, text: `new member joined @${member.username || member.id}` };
      this.rememberUser(message.chat, member);
      const membership = this.openMembershipEpisode(message.chat.id, member.id, {
        messageId: message.message_id,
        eventDate: message.date,
        updateId: this.currentUpdateId
      });
      if (membership.replay) continue;
      const membershipEpisode = membership.episodeId;
      const protection = await this.checkJoinProtection(message.chat, member, membershipEpisode);
      if (protection.action === 'remove' && protection.enforced) continue;
      if (protection.reason === 'local_overturn') continue;
      const risk = await this.assess(joinMessage, member, joinMessage.text);
      if (risk.confidence >= policy.restrictThreshold) {
        await this.applyRiskAction(joinMessage, risk, { findingProvenance: 'target_authored' });
      } else if (this.chatJoinChallengeEnabled(message.chat.id)) {
        await this.startJoinChallenge(message, member);
      } else {
        await this.applyRiskAction(joinMessage, risk, { findingProvenance: 'target_authored' });
      }
    }
  }

  async expireJoinChallenges() {
    const now = Date.now();
    for (const [key, challenge] of [...this.joinChallenges.entries()]) {
      if (now < challenge.expiresAt) continue;
      if (challenge.resolving) continue;
      challenge.resolving = true;
      this.clearJoinChallengeEntry(key);
      const verifyKind = challenge.mode === 'memory-card' ? 'memory verification' : 'DKG verification';
      const message = { chat: challenge.chat, from: challenge.user, text: 'join challenge expired' };
      const failureAction = typeof this.chatJoinChallengeAction === 'function' ? this.chatJoinChallengeAction(challenge.chat.id) : (this.config.joinChallengeAction || 'kick');
      if (await this.hasRestrictRights(challenge.chat.id)) {
        if (failureAction === 'ban') await this.ban(challenge.chat.id, challenge.user.id).catch(() => null);
        else if (failureAction === 'kick') await this.ban(challenge.chat.id, challenge.user.id).then(() => this.unbanMember(challenge.chat.id, challenge.user.id, { onlyIfBanned: true })).catch(() => null);
        else if (failureAction === 'mute') await this.allowTextOnly(challenge.chat.id, challenge.user.id, Math.floor(Date.now() / 1000) + 24 * 60 * 60).catch(() => null);
      }
      const event = await this.record('join_challenge_expired', message, {
        target: challenge.user,
        target_key: targetKey(challenge.user),
        alias_keys: challengeAliasSignals(challenge.user),
        action: failureAction,
        attempts: challenge.attempts,
        evidence: [`new user did not complete ${verifyKind} before timeout`]
      }, { writeDkg: false });
      await this.maybeRecordJoinChallengeRepeatFailure(message, event);
      await this.deleteJoinChallengePrompt(challenge);
      if (await this.challengeGroupSendAllowed(challenge.chat.id)) {
        await this.sendEphemeral(challenge.chat.id, `${userMention(challenge.user)} did not complete ${verifyKind} in time.`, { parse_mode: 'HTML', autoDelete: true }, this.config.successMessageTtlSeconds || 45).catch(() => null);
      }
    }
  }
  }

  for (const key of Object.getOwnPropertyNames(TelegramJoinGuardMethods.prototype)) {
    if (key === 'constructor') continue;
    Object.defineProperty(
      TelegramShieldBot.prototype,
      key,
      Object.getOwnPropertyDescriptor(TelegramJoinGuardMethods.prototype, key)
    );
  }
}
