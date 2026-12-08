import { createHash } from 'node:crypto';
import { isDestructiveTelegramMethod, resolveGroupCapabilities } from './group-capabilities.js';

export function attachTransportMethods(TelegramShieldBot, deps = {}) {
  const {
    canonicalJson,
    normalizeBotUsername,
    inlineKeyboard,
    eventChatKey,
    sameChat,
    telegram,
    targetKey,
    adminIdentityValues,
    ADMIN_CACHE_TTL_MS,
    POLLING_RESPONSE_MARGIN_MS,
    TelegramOutcomeUnknownError,
    eventsByTypes
  } = deps;

  class TelegramTransportMethods {
  async call(method, payload, { signal, timeoutMs } = {}) {
    const started = Date.now();
    try {
      const longPollTimeoutMs = method === 'getUpdates'
        ? Math.max(0, Number(payload?.timeout) || 0) * 1000 + POLLING_RESPONSE_MARGIN_MS
        : 0;
      const configuredTimeoutMs = Number(timeoutMs ?? this.config.telegramTimeoutMs) || 30000;
      const requestTimeoutMs = Math.max(configuredTimeoutMs, longPollTimeoutMs);
      const result = await telegram(this.config.telegramToken, method, payload, requestTimeoutMs, signal);
      this.store.incrementMetric?.('telegram_api_calls');
      this.store.incrementMetric?.('telegram_api_latency_ms_total', Date.now() - started);
      return result;
    } catch (error) {
      if (!signal?.aborted) this.store.incrementMetric?.('telegram_api_errors');
      throw error;
    }
  }

  async callEffect(method, payload, effectKey = '') {
    if (isDestructiveTelegramMethod(method)) {
      await this.assertGroupOperationAllowed(payload?.chat_id, method);
    }
    if ((this.currentUpdateId === null && !effectKey) || !this.store.beginEffect) return this.call(method, payload);
    const stablePayload = canonicalJson(payload);
    const semanticKey = effectKey || `${this.currentUpdateId}:${method}:${createHash('sha256').update(stablePayload).digest('hex')}`;
    const key = `telegram:${this.botKey}:${semanticKey}`;
    const canonicalPayload = JSON.parse(stablePayload);
    const existing = this.store.beginEffect(key, method, canonicalPayload, { staleAction: 'uncertain' });
    if (existing.completed) return existing.response;
    if (existing.uncertain) throw new TelegramOutcomeUnknownError(`Telegram effect outcome remains unknown; refusing replay: ${method}`);
    if (existing.inProgress) throw new Error(`Telegram effect already in progress: ${method}`);
    let result;
    try {
      result = await this.call(method, payload);
    } catch (error) {
      if (method === 'editMessageText' && /message is not modified/i.test(error instanceof Error ? error.message : String(error))) {
        result = { message_id: payload.message_id, chat: { id: payload.chat_id }, not_modified: true };
      } else {
        if (error?.telegramOutcomeUnknown) {
          this.store.markEffectUncertain?.(key, error.message);
          this.store.incrementMetric?.('telegram_effects_uncertain');
        }
        else this.store.failEffect(key, error instanceof Error ? error.message : String(error));
        throw error;
      }
    }
    try {
      if (!this.store.completeEffect(key, result)) {
        throw new Error('ledger transition failed');
      }
    } catch (error) {
      try {
        this.store.markEffectUncertain?.(key, `Telegram ${method} succeeded but ledger transition failed: ${error instanceof Error ? error.message : String(error)}`);
        this.store.incrementMetric?.('telegram_effects_uncertain');
      } catch {
        // Preserve original ledger failure; replay remains blocked by running state if uncertainty cannot persist.
      }
      throw new Error(`Telegram effect completed but ledger commit failed for ${method}; refusing replay`, { cause: error });
    }
    return result;
  }

  async send(chatId, text, extra = {}) {
    try {
      const sent = await this.callEffect('sendMessage', { chat_id: chatId, text, ...extra });
      this.rememberBotReply(chatId, sent, text, extra);
      return sent;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (extra.reply_to_message_id && /message to be replied not found/i.test(message)) {
        const { reply_to_message_id, ...fallbackExtra } = extra;
        const sent = await this.callEffect('sendMessage', { chat_id: chatId, text, ...fallbackExtra });
        this.rememberBotReply(chatId, sent, text, fallbackExtra);
        return sent;
      }
      throw error;
    }
  }

  rememberBotReply(chatId, sent = {}, text = '', extra = {}) {
    if (!sent?.message_id) return;
    const key = `${chatId}:${extra.reply_to_message_id || '*'}`;
    this.lastBotReplyByThread.set(key, { chatId, messageId: sent.message_id, text: String(text || '').slice(0, 500), timestamp: Date.now() });
    this.lastBotReplyByThread.set(`${chatId}:*`, { chatId, messageId: sent.message_id, text: String(text || '').slice(0, 500), timestamp: Date.now() });
  }

  async sendTyping(chatId) {
    // Fire and forget — don't block on this
    this.call('sendChatAction', { chat_id: chatId, action: 'typing' }).catch(() => {});
  }

  scheduleDelete(chatId, messageId, ttlSeconds = (typeof this.chatBotMessageTtlSeconds === 'function' ? this.chatBotMessageTtlSeconds(chatId) : (this.config.botMessageTtlSeconds || 60))) {
    const autoDeleteBot = typeof this.chatAutoDeleteBotMessagesEnabled === 'function'
      ? this.chatAutoDeleteBotMessagesEnabled(chatId)
      : Boolean(this.config.autoDeleteBotMessages);
    if (!autoDeleteBot || !messageId || Number(ttlSeconds) <= 0) return;
    setTimeout(() => {
      this.deleteMessage(chatId, messageId).catch(() => null);
    }, Number(ttlSeconds) * 1000).unref?.();
  }

  async sendEphemeral(chatId, text, extra = {}, ttlSeconds = (typeof this.chatBotMessageTtlSeconds === 'function' ? this.chatBotMessageTtlSeconds(chatId) : (this.config.botMessageTtlSeconds || 60))) {
    const sent = await this.send(chatId, text, extra);
    const isPrivate = extra.private === true || Number(chatId) > 0;
    // Only auto-delete bot messages for /help and challenge flows during testing.
    // Normal conversations and most commands should not auto-delete.
    const shouldAutoDelete = extra.autoDelete === true;
    if (!isPrivate && shouldAutoDelete) {
      this.scheduleDelete(chatId, sent?.message_id, ttlSeconds);
    }
    return sent;
  }

  async sendCommandReply(chatId, text, extra = {}, ttlSeconds = this.config.botMessageTtlSeconds || 60) {
    return this.sendEphemeral(chatId, text, extra, ttlSeconds);
  }

  async sendInteractiveReply(chatId, text, rows = [], extra = {}) {
    return this.sendCommandReply(chatId, text, { ...extra, reply_markup: inlineKeyboard(rows) });
  }

  async cleanupMenuTrigger(message = {}) {
    if (message.chat?.type === 'private' || !message.chat?.id || !message.message_id) return;
    await this.deleteMessage(message.chat.id, message.message_id).catch(() => null);
  }

  commandResponseOptions(message = {}, extra = {}) {
    const isPrivateChat = message.chat?.type === 'private' || Number(message.chat?.id || 0) > 0;
    return { ...(isPrivateChat && message.message_id ? { reply_to_message_id: message.message_id } : {}), ...extra };
  }

  async sendCleanCommandReply(message = {}, text = '', extra = {}) {
    const sent = await this.sendCommandReply(message.chat.id, text, this.commandResponseOptions(message, extra));
    await this.cleanupMenuTrigger(message);
    return sent;
  }

  async sendCleanInteractiveCommandReply(message = {}, text = '', rows = [], extra = {}) {
    const sent = await this.sendInteractiveReply(message.chat.id, text, rows, this.commandResponseOptions(message, extra));
    await this.cleanupMenuTrigger(message);
    return sent;
  }

  async menuIntro(message = {}) {
    if (this.llm && this.chatConversationalEnabled(message?.chat?.id)) {
      const reply = await this.generalConversationReply({ ...message, text: message.text || 'Open the Tracabot protection menu.' }).catch(() => '');
      if (reply && reply.length > 5) return reply;
    }
    return 'I’m here to help protect the group. Add TRACaBot as a group admin and keep it running: bans made with normal Telegram admin controls are logged automatically. Without admin rights I stay in quiet observer mode with partial coverage. Use /scan or /report for checks, and /ban or /mute only when you need the bot to act.';
  }

  async sendMenu(message = {}, extra = {}) {
    const chatId = message.chat?.id;
    const requester = message.from?.id || message.from?.username || '';
    const text = await this.menuIntro(message);
    const isPrivateChat = message.chat?.type === 'private' || Number(chatId) > 0;
    const replyContext = isPrivateChat ? { reply_to_message_id: message.message_id } : {};
    const sent = await this.sendInteractiveReply(chatId, text, this.dashboardKeyboard(requester), { ...replyContext, ...extra });
    await this.cleanupMenuTrigger(message);
    return sent;
  }

  async editInteractiveMessage(chatId, messageId, text, rows = [], extra = {}) {
    return this.callEffect('editMessageText', {
      chat_id: chatId,
      message_id: messageId,
      text,
      ...extra,
      reply_markup: inlineKeyboard(rows)
    });
  }

  async answerCallback(callbackId, text = '', showAlert = false) {
    if (!callbackId) return null;
    return this.call('answerCallbackQuery', { callback_query_id: callbackId, text, show_alert: showAlert }).catch(() => null);
  }

  async sendPersistentCommandReply(chatId, text, extra = {}) {
    return this.send(chatId, text, extra);
  }

  async ban(chatId, userId) {
    return this.callEffect('banChatMember', { chat_id: chatId, user_id: userId });
  }

  async restrict(chatId, userId, untilDate = Math.floor(Date.now() / 1000) + 24 * 60 * 60) {
    return this.callEffect('restrictChatMember', {
      chat_id: chatId,
      user_id: userId,
      until_date: untilDate,
      permissions: {
        can_send_messages: false,
        can_send_audios: false,
        can_send_documents: false,
        can_send_photos: false,
        can_send_videos: false,
        can_send_video_notes: false,
        can_send_voice_notes: false,
        can_send_polls: false,
        can_send_other_messages: false,
        can_add_web_page_previews: false,
        can_change_info: false,
        can_invite_users: false,
        can_pin_messages: false,
        can_manage_topics: false
      }
    });
  }

  async allowTextOnly(chatId, userId, untilDate = Math.floor(Date.now() / 1000) + 24 * 60 * 60) {
    return this.callEffect('restrictChatMember', {
      chat_id: chatId,
      user_id: userId,
      until_date: untilDate,
      permissions: {
        can_send_messages: true,
        can_send_audios: false,
        can_send_documents: false,
        can_send_photos: false,
        can_send_videos: false,
        can_send_video_notes: false,
        can_send_voice_notes: false,
        can_send_polls: false,
        can_send_other_messages: false,
        can_add_web_page_previews: false,
        can_change_info: false,
        can_invite_users: false,
        can_pin_messages: false,
        can_manage_topics: false
      }
    });
  }

  async muteMember(chatId, userId, untilDate = Math.floor(Date.now() / 1000) + 24 * 60 * 60) {
    return this.callEffect('restrictChatMember', {
      chat_id: chatId,
      user_id: userId,
      until_date: untilDate,
      use_independent_chat_permissions: true,
      permissions: {
        can_send_messages: false,
        can_send_audios: false,
        can_send_documents: false,
        can_send_photos: false,
        can_send_videos: false,
        can_send_video_notes: false,
        can_send_voice_notes: false,
        can_send_polls: false,
        can_send_other_messages: false,
        can_add_web_page_previews: false,
        can_change_info: false,
        can_invite_users: false,
        can_pin_messages: false,
        can_manage_topics: false
      }
    });
  }

  async restoreMemberPermissions(chatId, userId) {
    return this.callEffect('restrictChatMember', {
      chat_id: chatId,
      user_id: userId,
      until_date: 0,
      use_independent_chat_permissions: true,
      permissions: {
        can_send_messages: true,
        can_send_audios: true,
        can_send_documents: true,
        can_send_photos: true,
        can_send_videos: true,
        can_send_video_notes: true,
        can_send_voice_notes: true,
        can_send_polls: true,
        can_send_other_messages: true,
        can_add_web_page_previews: true,
        can_change_info: false,
        can_invite_users: true,
        can_pin_messages: false,
        can_manage_topics: false
      }
    });
  }

  async maybeRestoreFalselyRestrictedMember(chatId, target = {}, admin = {}) {
    const targetId = String(target?.id || '');
    if (!chatId || !/^\d{4,24}$/.test(targetId)) return false;
    const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
    let latestRestrictMs = 0;
    let latestRestoreMs = 0;
    for (const event of eventsByTypes(this.store, ['restrict_executed', 'restrict_restored'])) {
      if (!sameChat(eventChatKey(event), chatId)) continue;
      const subjectId = String(event.payload?.target?.id || event.user?.id || '');
      if (subjectId !== targetId) continue;
      const ts = Date.parse(event.timestamp || '') || 0;
      if (!ts) continue;
      if (event.event_type === 'restrict_executed' && event.payload?.source === 'tracabot_campaign_protection' && ts >= dayAgo) {
        if (ts > latestRestrictMs) latestRestrictMs = ts;
      } else if (event.event_type === 'restrict_restored' && ts > latestRestoreMs) {
        latestRestoreMs = ts;
      }
    }
    if (!latestRestrictMs || latestRestoreMs >= latestRestrictMs) return false;
    const caps = await this.getGroupCapabilities(chatId).catch(() => null);
    if (!caps?.canRestrictMembers) return false;
    const ok = await this.restoreMemberPermissions(chatId, Number(targetId) || targetId).then(() => true).catch(() => false);
    if (!ok) return false;
    await this.record('restrict_restored', { chat: { id: chatId }, from: target }, {
      target,
      target_key: targetKey(target),
      restored_by: admin,
      reason: 'admin_rejected_false_positive_flag',
      local_only: true
    }, { writeDkg: false });
    return true;
  }

  async groupAccessLink(chat = {}) {
    if (chat.username) return `https://t.me/${String(chat.username).replace(/^@/, '')}`;
    if (chat.invite_link) return chat.invite_link;
    return '';
  }

  async getBotProfile({ force = false } = {}) {
    if (this.botProfile && !force) return this.botProfile;
    const me = await this.call('getMe', {});
    if (!me?.id) throw new Error('Telegram getMe returned no bot id');
    this.botId = me.id;
    const actualUsername = normalizeBotUsername(me.username || 'tracethembot');
    this.botUsernameCache = normalizeBotUsername(this.config.botUsername || '') || actualUsername;
    this.botProfile = {
      id: me.id,
      username: actualUsername,
      can_read_all_group_messages: typeof me.can_read_all_group_messages === 'boolean'
        ? me.can_read_all_group_messages
        : undefined,
      can_join_groups: typeof me.can_join_groups === 'boolean' ? me.can_join_groups : undefined
    };
    return this.botProfile;
  }

  async botUsername() {
    if (this.botUsernameCache) return this.botUsernameCache;
    const profile = await this.getBotProfile();
    return profile.username;
  }

  ownBotUsername() {
    return this.botUsernameCache || normalizeBotUsername(this.config.botUsername || '');
  }

  /**
   * Single source of truth for per-group effective mode and rights. Uses the
   * existing Telegram getChatMember/getMe calls; it is not a second admin list
   * cache. Unknown or failed lookups resolve to degraded observer.
   */
  invalidateGroupCapabilityReads(chatId = '') {
    const key = String(chatId || '');
    if (!key) return 0;
    const next = (this.groupCapabilityGeneration.get(key) || 0) + 1;
    this.groupCapabilityGeneration.set(key, next);
    this.groupCapabilityInflight.delete(key);
    return next;
  }

  async getGroupCapabilities(chatId, { force = false } = {}) {
    const key = String(chatId || '');
    if (!key) {
      return resolveGroupCapabilities({ chatId: key, error: 'missing_chat', source: 'none' });
    }
    const cached = this.groupCapabilities.get(key);
    const generation = this.groupCapabilityGeneration.get(key) || 0;
    if (!force && cached && Date.now() - cached.checkedAt < ADMIN_CACHE_TTL_MS) return cached;
    const inflight = this.groupCapabilityInflight.get(key);
    if (inflight && inflight.generation === generation) return inflight.promise;
    const readSeq = (this.groupCapabilityReadSeq.get(key) || 0) + 1;
    this.groupCapabilityReadSeq.set(key, readSeq);
    const entry = { generation, readSeq };
    entry.promise = (async () => {
      try {
        let profile = null;
        let member = null;
        let error = '';
        try {
          profile = await this.getBotProfile();
        } catch (lookupError) {
          error = lookupError instanceof Error ? lookupError.message : String(lookupError);
        }
        if (!error) {
          try {
            member = await this.call('getChatMember', { chat_id: chatId, user_id: profile.id });
          } catch (lookupError) {
            error = lookupError instanceof Error ? lookupError.message : String(lookupError);
          }
        }
        const currentGeneration = this.groupCapabilityGeneration.get(key) || 0;
        if (currentGeneration !== generation) {
          // A my_chat_member update superseded this read. Return the event's
          // current state; never overwrite it with the older lookup.
          const current = this.groupCapabilities.get(key);
          if (current) return current;
          return resolveGroupCapabilities({ chatId: key, error: 'capability_read_superseded', source: 'stale' });
        }
        if ((this.groupCapabilityReadSeq.get(key) || 0) !== readSeq) {
          // A newer live read started. Its result must win; do not authorize a
          // destructive caller from this older completion.
          return resolveGroupCapabilities({ chatId: key, error: 'capability_read_superseded', source: 'stale' });
        }
        const capabilities = resolveGroupCapabilities({
          chatId: key,
          member,
          botProfile: profile,
          error,
          source: 'getChatMember'
        });
        this.groupCapabilities.set(key, capabilities);
        return capabilities;
      } finally {
        if (this.groupCapabilityInflight.get(key) === entry) this.groupCapabilityInflight.delete(key);
      }
    })();
    this.groupCapabilityInflight.set(key, entry);
    return entry.promise;
  }

  setGroupCapabilitiesFromMember(chatId, member, { source = 'my_chat_member' } = {}) {
    const key = String(chatId || '');
    if (!key) return null;
    const capabilities = resolveGroupCapabilities({
      chatId: key,
      member,
      botProfile: this.botProfile,
      source
    });
    // Invalidate any older in-flight getChatMember read before publishing the
    // event state. This prevents a stale admin result from overwriting a
    // demotion/removal.
    this.invalidateGroupCapabilityReads(key);
    this.groupCapabilities.set(key, capabilities);
    if (!capabilities.canRunJoinChallenge) {
      this.disableGroupOperations(key);
    }
    return capabilities;
  }

  disableGroupOperations(chatId = '') {
    const prefix = `${String(chatId || '')}:`;
    for (const key of [...this.joinChallenges.keys()]) {
      if (!key.startsWith(prefix)) continue;
      this.clearJoinChallengeEntry(key);
      this.solvedJoinChallenges.delete(key);
    }
  }

  async assertGroupOperationAllowed(chatId, method = '') {
    const key = String(chatId || '');
    if (!key || Number(key) > 0) return null; // private chats are not group moderation scope
    const capabilities = await this.getGroupCapabilities(key, { force: true });
    if (!capabilities.botOperationsEnabled) {
      throw new Error(`TRACaBot cannot ${method}: bot is not an active member of this group`);
    }
    if (method === 'deleteMessage' && !capabilities.canDeleteMessages) {
      throw new Error('TRACaBot cannot deleteMessage: Telegram delete permission unavailable');
    }
    if (['banChatMember', 'restrictChatMember', 'unbanChatMember'].includes(method) && !capabilities.canRestrictMembers) {
      throw new Error(`TRACaBot cannot ${method}: Telegram restrict/ban permission unavailable`);
    }
    return capabilities;
  }

  async unbanMember(chatId, userId, { effectKey = '', onlyIfBanned = true } = {}) {
    await this.assertGroupOperationAllowed(chatId, 'unbanChatMember');
    const payload = { chat_id: chatId, user_id: Number(userId) || userId };
    if (onlyIfBanned) payload.only_if_banned = true;
    return effectKey
      ? this.callEffect('unbanChatMember', payload, effectKey)
      : this.call('unbanChatMember', payload);
  }

  async deleteMessage(chatId, messageId) {
    if (!messageId) return null;
    return this.callEffect('deleteMessage', { chat_id: chatId, message_id: messageId });
  }

  async getBotId() {
    if (this.botId) return this.botId;
    const profile = await this.getBotProfile();
    return profile.id;
  }

  async hasBanRights(chatId) {
    return (await this.getGroupCapabilities(chatId, { force: true })).canRestrictMembers;
  }

  async hasRestrictRights(chatId) {
    return this.hasBanRights(chatId);
  }

  async hasDeleteRights(chatId) {
    return (await this.getGroupCapabilities(chatId, { force: true })).canDeleteMessages;
  }

  async dkgReachable() {
    try {
      await this.dkg.ensureContextGraph();
      return true;
    } catch {
      return false;
    }
  }

  async isTelegramChatAdmin(chatId, userId, { throwOnFailure = false, requireLiveLookup = false } = {}) {
    if (!userId) return false;
    if (!requireLiveLookup) {
      const admins = await this.getChatAdmins(chatId);
      if (admins.some((admin) => String(admin.id) === String(userId))) return true;
    }
    try {
      const member = await this.call('getChatMember', { chat_id: chatId, user_id: userId });
      return ['creator', 'administrator'].includes(member.status);
    } catch (error) {
      if (throwOnFailure) throw error;
      return false;
    }
  }

  async getChatAdmins(chatId) {
    const key = String(chatId || '');
    const cached = this.chatAdmins.get(key);
    if (cached && Date.now() - cached.timestamp < ADMIN_CACHE_TTL_MS) return cached.admins;
    try {
      const members = await this.call('getChatAdministrators', { chat_id: chatId });
      const admins = (members || []).map((member) => member.user).filter((user) => user?.id && user.is_bot !== true);
      this.chatAdmins.set(key, { timestamp: Date.now(), admins });
      return admins;
    } catch {
      // Fail closed: never authorize from an admin list older than its TTL.
      return [];
    }
  }

  async adminIdentities(chatId) {
    const discovered = await this.getChatAdmins(chatId);
    return [
      ...this.config.adminIds,
      ...(this.config.adminUsernames || []),
      ...discovered.flatMap(adminIdentityValues)
    ].map((value) => String(value).replace(/^@/, '').toLowerCase()).filter(Boolean);
  }
  }

  for (const key of Object.getOwnPropertyNames(TelegramTransportMethods.prototype)) {
    if (key === 'constructor') continue;
    Object.defineProperty(
      TelegramShieldBot.prototype,
      key,
      Object.getOwnPropertyDescriptor(TelegramTransportMethods.prototype, key)
    );
  }
}
