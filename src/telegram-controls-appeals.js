import { createHash, randomUUID } from 'node:crypto';
import { displayName } from './risk-engine.js';
import { groupCapabilityStatusLabel } from './group-capabilities.js';

export function attachControlsAppealsMethods(TelegramShieldBot, deps = {}) {
  const {
    boundedText,
    callbackData,
    inlineKeyboard,
    sameChat,
    button,
    shortId,
    ageLabel,
    eventsByTypes
  } = deps;

  class TelegramControlsAppealsMethods {
  appealCaseRef(ban = {}) {
    return `case-${createHash('sha256').update(`ban:${ban.id || ''}`).digest('hex').slice(0, 10)}`;
  }

  appealRef(receiptId = '') {
    return `ap-${createHash('sha256').update(String(receiptId)).digest('hex').slice(0, 10)}`;
  }

  banEventTargets(ban = {}, userId = '') {
    const target = ban.payload?.target || ban.user || {};
    const key = String(ban.payload?.target_key || '');
    return String(target.id || '') === String(userId) || key === `id:${userId}`;
  }

  eventTimeMs(event = {}) {
    const parsed = Date.parse(event.payload?.occurred_at || event.timestamp || '');
    return Number.isFinite(parsed) ? parsed : 0;
  }

  newerIndependentBanFor({ ban = {}, userId = '', chatId = '' } = {}) {
    const targetId = String(userId || ban.payload?.target?.id || ban.user?.id || '');
    const caseChatId = String(chatId || ban.chat?.id || ban.payload?.target_chat_id || '');
    const caseTime = this.eventTimeMs(ban);
    if (!targetId || !caseChatId || !caseTime) return null;
    return eventsByTypes(this.store, ['ban_executed']).find((event) => {
      if (event.event_type !== 'ban_executed') return false;
      if (String(event.id || '') === String(ban.id || '')) return false;
      if (event.payload?.provenance === 'automatic_evidence_policy') return false;
      if (ban.id && String(event.payload?.source_event_id || '') === String(ban.id)) return false;
      if (!this.banEventTargets(event, targetId)) return false;
      const eventChatId = event.payload?.target_chat_id || event.chat?.id || '';
      if (!sameChat(eventChatId, caseChatId)) return false;
      // Equal timestamps are ambiguous but conservative: a distinct ban at the
      // same second blocks an old unban/retry. True redelivery is deduped by
      // the stable native update/transition id, not by timestamp alone.
      return this.eventTimeMs(event) >= caseTime;
    }) || null;
  }

  appealResolutionFor(banId = '') {
    return [...eventsByTypes(this.store, ['appeal_resolved'])].reverse().find((event) => event.event_type === 'appeal_resolved'
      && String(event.payload?.ban_event_id || '') === String(banId || '')) || null;
  }

  appealCasesForUser(userId = '') {
    const id = String(userId || '');
    if (!id) return [];
    const caseEvents = eventsByTypes(this.store, ['appeal_resolved', 'ban_executed']);
    const resolutions = new Map();
    for (const event of caseEvents) {
      if (event.event_type === 'appeal_resolved' && event.payload?.ban_event_id) {
        resolutions.set(String(event.payload.ban_event_id), event);
      }
    }
    return caseEvents
      .filter((event) => event.event_type === 'ban_executed'
        && event.payload?.provenance !== 'automatic_evidence_policy'
        && this.banEventTargets(event, id))
      .sort((a, b) => Date.parse(b.timestamp || '') - Date.parse(a.timestamp || ''))
      .slice(0, 10)
      .map((ban) => {
        const resolution = resolutions.get(String(ban.id)) || null;
        return {
          ban,
          caseRef: this.appealCaseRef(ban),
          createdAt: ban.timestamp || '',
          status: resolution ? String(resolution.payload?.status || resolution.payload?.decision || 'resolved') : 'banned'
        };
      });
  }

  pendingAppeals(chatId = '') {
    const events = eventsByTypes(this.store, ['appeal_resolved', 'appeal_submitted']);
    const resolved = new Set(events
      .filter((event) => event.event_type === 'appeal_resolved' && event.payload?.appeal_ref)
      .map((event) => String(event.payload.appeal_ref)));
    return events
      .filter((event) => event.event_type === 'appeal_submitted' && event.payload?.appeal_ref && !resolved.has(String(event.payload.appeal_ref)))
      .filter((event) => !chatId || sameChat(event.payload?.target_chat_id, chatId))
      .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''))
      .slice(0, 20);
  }

  appealById(appealRef = '') {
    return eventsByTypes(this.store, ['appeal_submitted']).find((event) => event.event_type === 'appeal_submitted'
      && String(event.payload?.appeal_ref || '') === String(appealRef || '')) || null;
  }

  isAppealAdminForChat(userId = '', chatId = '') {
    if (!userId || !chatId) return Promise.resolve(false);
    // Only a current Telegram administrator of the affected group can resolve
    // an appeal. Configured bot owners do not inherit group jurisdiction.
    return this.isTelegramChatAdmin(chatId, userId, { requireLiveLookup: true, throwOnFailure: true })
      .catch(() => false);
  }

  joinAutoRemovalPaused(chatId = '') {
    const id = String(chatId || '');
    if (!id) return false;
    const row = [...eventsByTypes(this.store, ['join_auto_removal_setting_changed'])].reverse().find((event) => event.event_type === 'join_auto_removal_setting_changed'
      && sameChat(event.chat?.id || event.payload?.target_chat_id, id));
    return row?.payload?.paused === true;
  }

  async setJoinAutoRemovalPaused(chat = {}, paused = false, actor = {}, source = 'controls') {
    const chatId = String(chat.id || chat.chat_id || '');
    if (!chatId) throw new Error('missing chat for join auto-removal setting');
    const next = paused === true;
    if (this.joinAutoRemovalPaused(chatId) === next) return { paused: next, changed: false };
    const event = await this.record('join_auto_removal_setting_changed', {
      chat: { id: chatId, type: chat.type || 'supergroup', title: chat.title || '' },
      from: actor,
      message_id: chat.message_id
    }, {
      paused: next,
      moderator: actor,
      source,
      target_chat_id: chatId,
      evidence: [next
        ? 'Current group admin paused future automatic join removals; evidence capture and sharing remain active.'
        : 'Current group admin resumed future automatic join removals; configured policy still controls enforcement.']
    }, { writeDkg: false, idempotencyKey: `join-auto-removal-setting:${chatId}:${next}:${actor.id || actor.username || ''}:${this.currentUpdateId || Date.now()}` });
    return { paused: next, changed: true, event };
  }

  controlGroupCandidates() {
    const candidates = new Map();
    const remember = (id, title = '', lastAt = 0) => {
      const key = String(id || '');
      if (!/^-\d{1,24}$/.test(key)) return;
      const existing = candidates.get(key) || { id: key, title: '', lastAt: 0 };
      candidates.set(key, {
        id: key,
        title: existing.title || String(title || '').slice(0, 80),
        lastAt: Math.max(existing.lastAt, Number(lastAt) || 0)
      });
    };
    for (const event of this.store.all()) {
      const id = event.chat?.id || event.payload?.target_chat_id;
      remember(id, event.chat?.title || event.payload?.target_chat_title || '', Date.parse(event.timestamp || '') || 0);
    }
    for (const chat of this.seenChats.values()) remember(chat.id, chat.title || '', Date.now());
    return [...candidates.values()].sort((a, b) => b.lastAt - a.lastAt).slice(0, 20);
  }

  async controlGroupsForAdmin(userId = '') {
    const groups = [];
    for (const candidate of this.controlGroupCandidates()) {
      if (await this.isAppealAdminForChat(userId, candidate.id)) groups.push(candidate);
    }
    return groups;
  }

  isAutomaticJoinBan(event = {}) {
    return event.event_type === 'ban_executed'
      && (event.payload?.source === 'silent_join_protection'
        || event.payload?.source === 'autonomous_campaign_auto_ban'
        || event.payload?.source === 'corroborated_scam_auto_ban'
        || event.payload?.enforcement_observed_from === 'tracabot_join_protection'
        || event.payload?.enforcement_observed_from === 'tracabot_campaign_protection');
  }

  autoBanOverturned(banId = '') {
    return eventsByTypes(this.store, ['review_overturned', 'auto_ban_override']).some((event) => (event.event_type === 'review_overturned'
      && String(event.payload?.target_event_id || '') === String(banId || ''))
      || (event.event_type === 'auto_ban_override'
        && String(event.payload?.ban_event_id || '') === String(banId || '')
        && ['unban_completed', 'overturned', 'unban_pending', 'overturned_unban_pending'].includes(String(event.payload?.status || ''))));
  }

  autoBanOverrideRecord(banId = '') {
    return [...eventsByTypes(this.store, ['auto_ban_override'])].reverse().find((event) => event.event_type === 'auto_ban_override'
      && String(event.payload?.ban_event_id || '') === String(banId || '')) || null;
  }

  autoBanNeedsRetry(banId = '') {
    const status = String(this.autoBanOverrideRecord(banId)?.payload?.status || '');
    return status === 'unban_pending' || status === 'overturned_unban_pending';
  }

  recentAutoBansForChat(chatId = '', limit = 3) {
    const all = eventsByTypes(this.store, ['review_overturned', 'auto_ban_override', 'ban_executed']);
    const overturnedBanIds = new Set();
    const retryBanIds = new Set();
    const latestOverrideStatus = new Map();
    for (const event of all) {
      if (event.event_type === 'review_overturned' && event.payload?.target_event_id) {
        overturnedBanIds.add(String(event.payload.target_event_id));
      } else if (event.event_type === 'auto_ban_override' && event.payload?.ban_event_id) {
        const banId = String(event.payload.ban_event_id);
        const status = String(event.payload?.status || '');
        latestOverrideStatus.set(banId, status);
        if (['unban_completed', 'overturned', 'unban_pending', 'overturned_unban_pending'].includes(status)) {
          overturnedBanIds.add(banId);
        }
      }
    }
    for (const [banId, status] of latestOverrideStatus) {
      if (status === 'unban_pending' || status === 'overturned_unban_pending') retryBanIds.add(banId);
    }
    return all
      .filter((event) => this.isAutomaticJoinBan(event) && sameChat(event.chat?.id, chatId) && (!overturnedBanIds.has(String(event.id || '')) || retryBanIds.has(String(event.id || ''))))
      .sort((a, b) => Date.parse(b.timestamp || '') - Date.parse(a.timestamp || ''))
      .slice(0, limit);
  }

  controlFooterRows(userId = '', current = '') {
    const nav = [
      ['🛡️ Protection controls', 'controls', 'controls'],
      ['🩺 Status', 'controls-status', 'status'],
      ['🚨 Recent automatic bans', 'controls-recent', 'recent'],
      ['📣 Appeals', 'appeals', 'appeals']
    ].filter((item) => item[2] !== current);
    const rows = [];
    for (let index = 0; index < nav.length; index += 2) {
      rows.push(nav.slice(index, index + 2).map(([label, action]) => button(label, callbackData(action, userId))));
    }
    const refreshAction = current === 'status' ? 'controls-status'
      : current === 'recent' ? 'controls-recent'
        : current === 'appeals' ? 'appeals' : 'controls-refresh';
    rows.push([button('🔄 Refresh', callbackData(refreshAction, userId)), button('✖️ Close', callbackData('close', userId))]);
    return rows;
  }

  async controlsView(userId = '') {
    const groups = await this.controlGroupsForAdmin(userId);
    const rows = [];
    const lines = [
      '🛡️ Protection controls',
      '',
      'Only current Telegram admins of the affected group can pause removals or review auto-bans. Bot owners do not bypass group administration.',
      'Pausing stops future automatic join removals only. Evidence capture and sharing continue. Resume cannot enable a policy configured off.',
      ''
    ];
    if (!groups.length) {
      lines.push('No groups were found where you are a current Telegram admin.');
      rows.push(...this.controlFooterRows(userId, 'controls'));
      return { text: lines.join('\n'), rows, groups };
    }
    const recent = [];
    for (const group of groups) {
      const paused = this.joinAutoRemovalPaused(group.id);
      const policyEnabled = this.config.joinAutoRemove === true;
      const allowedChats = this.config.joinAutoRemoveChats || [];
      const chatAllowed = !allowedChats.length || allowedChats.map(String).includes(group.id);
      const state = paused ? '⏸️ Paused by admin' : (policyEnabled && chatAllowed ? '▶️ Running' : '⚪ Configured off');
      const capabilities = await this.getGroupCapabilities(group.id, { force: true }).catch(() => null);
      lines.push(`• ${group.title || group.id} — ${state} · ${capabilities ? groupCapabilityStatusLabel(capabilities) : '⚠️ degraded'}`);
      rows.push([button(`${paused ? '▶️ Resume' : '⏸️ Pause'} future join removals · ${(group.title || group.id).slice(0, 24)}`, callbackData('controls-join-toggle', userId, group.id, paused ? 'off' : 'on'))]);
      for (const ban of this.recentAutoBansForChat(group.id, 3)) recent.push({ ban, group });
    }
    recent.sort((a, b) => Date.parse(b.ban.timestamp || '') - Date.parse(a.ban.timestamp || ''));
    if (recent.length) {
      lines.push('', 'Recent automatic join bans');
      for (const { ban, group } of recent.slice(0, 8)) {
        const target = ban.payload?.target || ban.user || {};
        lines.push(`• ${displayName(target) || target.id || 'target'} · ${ageLabel(ban.timestamp)} · ${group.title || group.id}`);
        rows.push([button(`Review auto-ban · ${(displayName(target) || target.id || 'target').slice(0, 24)}`, callbackData('controls-ban-open', userId, shortId(ban.id)))]);
      }
    } else {
      lines.push('', 'No recent automatic join bans need review.');
    }
    rows.push(...this.controlFooterRows(userId, 'controls'));
    return { text: lines.join('\n'), rows, groups };
  }

  async protectionStatusView(userId = '') {
    const groups = await this.controlGroupsForAdmin(userId);
    const lines = [
      '🩺 Protection status',
      '',
      'Live current-admin scope only. Bot owners without group admin status see nothing here.',
      ''
    ];
    if (!groups.length) {
      lines.push('No groups were found where you are a current Telegram admin.');
      return { text: lines.join('\n'), rows: this.controlFooterRows(userId, 'status'), groups };
    }
    const trustedLayers = (this.config.joinTrustedLayers || ['local']).join(', ');
    for (const group of groups) {
      const paused = this.joinAutoRemovalPaused(group.id);
      const policyEnabled = this.config.joinAutoRemove === true;
      const allowedChats = this.config.joinAutoRemoveChats || [];
      const chatAllowed = !allowedChats.length || allowedChats.map(String).includes(group.id);
      const capabilities = await this.getGroupCapabilities(group.id, { force: true }).catch(() => null);
      const state = paused ? '⏸️ Paused by admin' : (policyEnabled && chatAllowed ? '▶️ Running' : '⚪ Configured off');
      const coverage = capabilities?.coverage || {};
      lines.push(`• ${group.title || group.id} — ${state}`);
      lines.push(`  Mode: ${capabilities ? groupCapabilityStatusLabel(capabilities) : '⚠️ Degraded / permission lookup unavailable'}`);
      lines.push(`  Auto-remove config: ${policyEnabled ? (chatAllowed ? 'on for this group' : 'off for this group') : 'off'}; trusted layers: ${trustedLayers}`);
      lines.push(`  Autonomous campaign auto-ban: ${this.autonomousStateLabel(group.id)}`);
      lines.push(`  Bot rights: restrict/ban ${capabilities?.canRestrictMembers ? '✅' : '❌'}, delete ${capabilities?.canDeleteMessages ? '✅' : '❌'}; pause is separate from unban`);
      lines.push(`  Coverage: ban feed ${coverage.banCapture === 'live_chat_member' ? 'live admin' : (coverage.banCapture === 'unknown' ? 'unknown/degraded' : 'none')}; joins ${coverage.joins === 'live_chat_member_and_service' ? 'live chat_member + service messages' : (coverage.joins === 'service_messages_only' ? 'service messages only (partial)' : (coverage.joins === 'unknown' ? 'unknown/degraded' : 'none'))}`);
      lines.push(`  Messages: ${capabilities?.ordinaryMessageVisibility === 'all' ? 'all group messages' : capabilities?.ordinaryMessageVisibility === 'broader_delivery_unverified' ? 'broader delivery configured; effective coverage unverified (leave/re-add may be required)' : capabilities?.ordinaryMessageVisibility === 'limited' ? 'privacy-limited visibility' : capabilities?.ordinaryMessageVisibility === 'none' ? 'none (bot removed)' : 'unknown'}; history: never available`);
    }
    return { text: lines.join('\n'), rows: this.controlFooterRows(userId, 'status'), groups };
  }

  async recentAutoBansView(userId = '') {
    const groups = await this.controlGroupsForAdmin(userId);
    const recent = [];
    for (const group of groups) {
      for (const ban of this.recentAutoBansForChat(group.id, 5)) recent.push({ ban, group });
    }
    recent.sort((a, b) => Date.parse(b.ban.timestamp || '') - Date.parse(a.ban.timestamp || ''));
    const lines = [
      '🚨 Recent automatic join bans',
      '',
      'Only bans from groups where you are a current Telegram admin are shown.',
      ''
    ];
    const rows = [];
    if (!recent.length) {
      lines.push('No recent automatic join bans need review.');
    } else {
      for (const { ban, group } of recent.slice(0, 10)) {
        const target = ban.payload?.target || ban.user || {};
        lines.push(`• ${displayName(target) || target.id || 'target'} · ${ageLabel(ban.timestamp)} · ${group.title || group.id}`);
        rows.push([button(`Review auto-ban · ${(displayName(target) || target.id || 'target').slice(0, 24)}`, callbackData('controls-ban-open', userId, shortId(ban.id)))]);
      }
      lines.push('', 'Select one to review. Override / allow return is an admin action and does not need a member appeal.');
    }
    rows.push(...this.controlFooterRows(userId, 'recent'));
    return { text: lines.join('\n'), rows, groups };
  }

  async handleControlsCommand(message = {}) {
    const isPrivate = message.chat?.type === 'private' || Number(message.chat?.id || 0) > 0;
    if (!isPrivate) {
      await this.sendCleanCommandReply(message, 'Protection controls are private. Open a private chat with this bot and send /controls.');
      return;
    }
    const view = await this.controlsView(message.from?.id || message.from?.username || '');
    await this.sendInteractiveReply(message.chat.id, view.text, view.rows, { reply_to_message_id: message.message_id });
  }

  async handleStatusCommand(message = {}) {
    const isPrivate = message.chat?.type === 'private' || Number(message.chat?.id || 0) > 0;
    if (!isPrivate) {
      await this.sendCleanCommandReply(message, 'Capability status is private. Open a private chat with this bot and send /status. Group admins can also open Status from the bot menu.');
      return;
    }
    const view = await this.protectionStatusView(message.from?.id || message.from?.username || '');
    await this.sendInteractiveReply(message.chat.id, view.text, view.rows, { reply_to_message_id: message.message_id });
  }

  async showAutoBanControl(shortEventId = '', admin = {}, sourceChat = {}) {
    const ban = this.findEvent(shortEventId);
    if (!ban || !this.isAutomaticJoinBan(ban)) return { ok: false, error: 'auto_ban_not_found' };
    const chatId = String(ban.chat?.id || ban.payload?.target_chat_id || '');
    if (!await this.isAppealAdminForChat(admin.id, chatId)) return { ok: false, error: 'not_chat_admin' };
    const target = ban.payload?.target || ban.user || {};
    const latestOverride = this.autoBanOverrideRecord(ban.id);
    const correction = eventsByTypes(this.store, ['review_overturned']).find((event) => event.event_type === 'review_overturned'
      && String(event.payload?.target_event_id || '') === String(ban.id));
    const overridden = Boolean(correction || latestOverride);
    const unbanPending = latestOverride?.payload?.status === 'unban_pending' || latestOverride?.payload?.status === 'overturned_unban_pending';
    const status = unbanPending ? 'local override recorded; Telegram unban pending'
      : overridden ? 'local override already recorded' : 'active automatic removal';
    const text = [
      '🛡️ Automatic join ban',
      '',
      `Target: ${displayName(target) || target.id || 'unknown'}`,
      `Group: ${ban.chat?.title || chatId}`,
      `When: ${ageLabel(ban.timestamp)}`,
      `Status: ${status}`,
      '',
      'Override records a group-scoped local correction and requests an idempotent Telegram unban. It does not revoke a creator-curator global record.',
      'If you pause future removals, that is separate from whether this user was actually unbanned.'
    ].join('\n');
    const rows = unbanPending
      ? [
        [button('🔁 Retry unban', callbackData('controls-ban-retry', admin.id || 'admin', shortId(ban.id)))],
        [button('↩️ Back', callbackData('controls-recent', admin.id || 'admin')), button('✖️ Close', callbackData('close', admin.id || 'admin'))]
      ]
      : overridden
        ? [[button('🔄 Refresh controls', callbackData('controls-refresh', admin.id || 'admin')), button('✖️ Close', callbackData('close', admin.id || 'admin'))]]
        : [
          [button('Override / allow return', callbackData('controls-ban-confirm', admin.id || 'admin', shortId(ban.id)))],
          [button('↩️ Back', callbackData('controls-refresh', admin.id || 'admin')), button('✖️ Close', callbackData('close', admin.id || 'admin'))]
        ];
    return { ok: true, text, rows, ban, target, chatId, overridden, unbanPending };
  }

  async overrideAutomaticBan({ ban = null, admin = {}, sourceChat = {}, reason = '' } = {}) {
    if (!ban || !this.isAutomaticJoinBan(ban)) return { ok: false, error: 'auto_ban_not_found' };
    const chatId = String(ban.chat?.id || ban.payload?.target_chat_id || '');
    if (!chatId) return { ok: false, error: 'ban_chat_unavailable' };
    if (!await this.isAppealAdminForChat(admin.id, chatId)) return { ok: false, error: 'not_chat_admin' };
    const existing = eventsByTypes(this.store, ['review_overturned']).find((event) => event.event_type === 'review_overturned'
      && String(event.payload?.target_event_id || '') === String(ban.id))
      || this.autoBanOverrideRecord(ban.id)
      || eventsByTypes(this.store, ['auto_ban_override']).find((event) => event.event_type === 'auto_ban_override' && event.payload?.ban_event_id === ban.id);
    if (existing) {
      const latestOverride = this.autoBanOverrideRecord(ban.id);
      return {
        ok: true,
        already: true,
        correction: existing,
        ban,
        unbanPending: latestOverride?.payload?.status === 'unban_pending'
          || latestOverride?.payload?.status === 'overturned_unban_pending'
      };
    }
    const target = ban.payload?.target || ban.user || {};
    if (!target.id) return { ok: false, error: 'missing_target' };
    const newerBan = this.newerIndependentBanFor({ ban, userId: target.id, chatId });
    if (newerBan) {
      return { ok: false, error: 'ban_superseded', newer_ban_event_id: newerBan.id, ban };
    }
    const source = 'telegram_admin_auto_ban_override';
    const resolutionChat = { id: sourceChat.id || `auto:${ban.id}`, type: sourceChat.type || 'private', title: sourceChat.title || 'auto-ban override' };
    const adminMessage = { chat: resolutionChat, from: admin, message_id: sourceChat.message_id };
    const resolutionReason = boundedText(reason || 'current group admin overrode an automatic join removal', 500);
    const correction = await this.record('review_overturned', {
      chat: ban.chat || { id: chatId, type: 'supergroup' },
      from: admin,
      date: Math.floor(Date.now() / 1000)
    }, {
      target_event_id: ban.id,
      evidence_root_ids: this.localProtectionLineage(ban),
      review_decision: 'reject',
      reviewed_target: target,
      reviewed_target_key: `id:${target.id}`,
      target_chat_id: chatId,
      target_chat_title: ban.chat?.title || '',
      target_chat_type: ban.chat?.type || 'supergroup',
      review_chat_id: resolutionChat.id,
      review_scope: 'same_channel',
      review_jurisdiction: 'local_channel',
      review_weight: 1,
      local_approval: false,
      correction_source: source,
      local_override: true,
      creator_global_record_unchanged: true,
      reason: resolutionReason,
      reviewer: admin,
      moderator: admin,
      admin_verified: true,
      retracted: true,
      evidence: [`Current group admin overrode automatic join ban ${ban.id}: ${resolutionReason}`]
    }, { writeDkg: false, idempotencyKey: `auto-ban-override:${ban.id}` });
    await this.record('creator_reconsideration_requested', adminMessage, {
      target,
      target_key: `id:${target.id}`,
      ban_event_id: ban.id,
      status: 'pending_creator_review',
      local_only: true,
      consent_to_share: false,
      evidence: ['Automatic join ban local override queued for creator-curator reconsideration; no global record was revoked locally.']
    }, { writeDkg: false, idempotencyKey: `auto-ban-reconsider:${ban.id}` });
    const unban = await this.unbanForAppeal(chatId, target.id, `auto-ban-override:${ban.id}`, adminMessage, { reconcileFirst: true });
    const resolution = await this.record('auto_ban_override', adminMessage, {
      ban_event_id: ban.id,
      target,
      target_key: `id:${target.id}`,
      target_chat_id: chatId,
      decision: 'overturn',
      status: unban.ok ? 'unban_completed' : 'unban_pending',
      unban_ok: unban.ok === true,
      unban_attempts: unban.attempts || 0,
      unban_error: unban.error ? String(unban.error).slice(0, 240) : '',
      correction_event_id: correction.id,
      moderator: admin,
      creator_global_record_unchanged: true,
      evidence: [unban.ok
        ? 'Local correction recorded and Telegram unban completed. Unban only permits return; it cannot add a user.'
        : 'Local correction recorded but Telegram unban did not complete; admins still see failure state.']
    }, { writeDkg: false, idempotencyKey: `auto-ban-override-result:${ban.id}` });
    return { ok: true, already: false, correction, resolution, unban, ban, target, chatId };
  }

  async retryAutomaticBanOverride({ ban = null, admin = {}, sourceChat = {}, requestId = '' } = {}) {
    if (!ban || !this.isAutomaticJoinBan(ban)) return { ok: false, error: 'auto_ban_not_found' };
    const chatId = String(ban.chat?.id || ban.payload?.target_chat_id || '');
    if (!chatId) return { ok: false, error: 'ban_chat_unavailable' };
    if (!await this.isAppealAdminForChat(admin.id, chatId)) return { ok: false, error: 'not_chat_admin' };
    const correction = eventsByTypes(this.store, ['review_overturned']).find((event) => event.event_type === 'review_overturned'
      && String(event.payload?.target_event_id || '') === String(ban.id));
    if (!correction) return { ok: false, error: 'override_not_found' };
    const target = ban.payload?.target || ban.user || {};
    if (!target.id) return { ok: false, error: 'missing_target' };
    const newerBan = this.newerIndependentBanFor({ ban, userId: target.id, chatId });
    if (newerBan) {
      return { ok: false, error: 'ban_superseded', newer_ban_event_id: newerBan.id, ban };
    }
    const resolutionChat = { id: sourceChat.id || `auto:${ban.id}`, type: sourceChat.type || 'private', title: sourceChat.title || 'auto-ban override retry' };
    const adminMessage = { chat: resolutionChat, from: admin, message_id: sourceChat.message_id };
    const unban = await this.unbanForAppeal(chatId, target.id, `auto-ban-override:${ban.id}`, adminMessage, { reconcileFirst: true });
    const priorRetries = eventsByTypes(this.store, ['auto_ban_override']).filter((event) => event.event_type === 'auto_ban_override'
      && String(event.payload?.ban_event_id || '') === String(ban.id)).length;
    const retryKey = requestId
      ? `auto-ban-override-retry:${ban.id}:${requestId}`
      : `auto-ban-override-retry:${ban.id}:${priorRetries}:${unban.ok ? 'ok' : 'pending'}`;
    const resolution = await this.record('auto_ban_override', adminMessage, {
      ban_event_id: ban.id,
      target,
      target_key: `id:${target.id}`,
      target_chat_id: chatId,
      decision: 'overturn',
      status: unban.ok ? 'unban_completed' : 'unban_pending',
      unban_ok: unban.ok === true,
      unban_attempts: unban.attempts || 0,
      unban_error: unban.error ? String(unban.error).slice(0, 240) : '',
      correction_event_id: correction.id,
      moderator: admin,
      retry: true,
      creator_global_record_unchanged: true,
      evidence: [unban.ok
        ? 'Safe unban retry completed after a local auto-ban correction; unban only permits return.'
        : 'Safe unban retry did not complete; the local correction remains and the failure is still visible to admins.']
    }, { writeDkg: false, idempotencyKey: retryKey });
    return { ok: true, already: false, correction, resolution, unban, ban, target, chatId };
  }

  appealStatusLine(item = {}) {
    const age = ageLabel(item.createdAt);
    return `• ${item.caseRef} · ${age} · ${item.status}`;
  }

  async handleAppealCommand(message) {
    const userId = String(message.from?.id || '');
    const isPrivate = message.chat?.type === 'private' || Number(message.chat?.id || 0) > 0;
    if (!userId) return;
    if (!isPrivate) {
      const username = this.ownBotUsername() || await this.botUsername().catch(() => '');
      const link = username ? `https://t.me/${username}` : '';
      await this.sendCleanCommandReply(message, [
        'Appeals are handled in a private chat so other members do not see your case.',
        link ? `Open ${link} and send /appeal there.` : 'Open a private chat with this bot and send /appeal there.',
        'Telegram only lets the bot message you privately after you start it. Your ban case is stored locally from the group action, so you can start the private chat later.'
      ].join('\n'), { disable_web_page_preview: true });
      return;
    }
    const arg = this.commandText(message, 'appeal');
    const cases = this.appealCasesForUser(userId);
    if (!cases.length) {
      await this.sendCleanCommandReply(message, [
        'No locally stored ban case is linked to this Telegram account.',
        'If you were banned, start this private chat and send /appeal after the group action is recorded. The bot cannot message you first, but it can look up your own case when you arrive here.',
        'Include the case code and a short reason: /appeal case-abc123 I believe this was a mistake.'
      ].join('\n'));
      return;
    }
    const [selector = '', ...reasonParts] = arg.split(/\s+/).filter(Boolean);
    const reason = reasonParts.join(' ').replace(/\s+/g, ' ').trim();
    if (!selector) {
      await this.sendCleanCommandReply(message, [
        'Your local ban case(s):',
        ...cases.map(this.appealStatusLine.bind(this)),
        '',
        'To appeal one case, send: /appeal <case code> <short reason>',
        'Example: /appeal ' + cases[0].caseRef + ' I believe this was a false positive.',
        'Only you and authorized admins for the affected group can see the case details.'
      ].join('\n'));
      return;
    }
    const numeric = /^\d{1,2}$/.test(selector) ? Number(selector) - 1 : -1;
    const selected = numeric >= 0 ? cases[numeric] : cases.find((item) => item.caseRef === selector || String(item.ban.id).startsWith(selector));
    if (!selected) {
      await this.sendCleanCommandReply(message, 'That case code does not match a ban stored for this Telegram account. Send /appeal to list your own cases.');
      return;
    }
    if (selected.status === 'overturned' || selected.status === 'overturned_unban_pending') {
      await this.sendCleanCommandReply(message, `Case ${selected.caseRef} was already overturned. A local unban was requested; if you still cannot return, ask a group admin because Telegram may have restricted the account separately.`);
      return;
    }
    if (selected.status === 'upheld') {
      await this.sendCleanCommandReply(message, `Case ${selected.caseRef} was finally upheld by the group admin. Re-appealing the same local ban is not accepted. Ask the group admin to reopen it with new evidence.`);
      return;
    }
    if (reason.length < 10 || reason.length > (this.config.appealMaxReasonChars || 500)) {
      await this.sendCleanCommandReply(message, `Add a short reason (10-${this.config.appealMaxReasonChars || 500} characters) after the case code.`);
      return;
    }
    const now = Date.now();
    const dedupMs = (this.config.appealDedupHours || 24) * 60 * 60 * 1000;
    const submittedAppeals = eventsByTypes(this.store, ['appeal_submitted']);
    const open = submittedAppeals.some((event) => event.event_type === 'appeal_submitted'
      && event.payload?.appealant_id === userId
      && String(event.payload?.ban_event_id || '') === String(selected.ban.id)
      && now - Date.parse(event.timestamp || '') < dedupMs
      && !this.appealResolutionFor(selected.ban.id));
    if (open) {
      await this.sendCleanCommandReply(message, `An appeal for ${selected.caseRef} is already pending. Admins will review it; duplicate submissions are not stored.`);
      return;
    }
    const perHour = submittedAppeals.filter((event) => event.event_type === 'appeal_submitted'
      && event.payload?.appealant_id === userId
      && now - Date.parse(event.timestamp || '') < 60 * 60 * 1000).length;
    if (perHour >= (this.config.appealMaxPerHour || 3)) {
      await this.sendCleanCommandReply(message, 'Too many appeals in the last hour. Try again later.');
      return;
    }
    const receiptId = `appeal-${randomUUID()}`;
    const appealRef = this.appealRef(receiptId);
    const banChat = selected.ban.chat || {};
    const event = await this.record('appeal_submitted', {
      chat: { id: message.chat.id, type: 'private' },
      from: message.from,
      message_id: message.message_id
    }, {
      appeal_receipt_id: receiptId,
      appeal_ref: appealRef,
      ban_event_id: selected.ban.id,
      case_ref: selected.caseRef,
      appealant_id: userId,
      target: { id: userId },
      target_key: `id:${userId}`,
      target_chat_id: String(banChat.id || selected.ban.payload?.target_chat_id || ''),
      target_chat_type: String(banChat.type || selected.ban.payload?.target_chat_type || ''),
      reason: boundedText(reason, this.config.appealMaxReasonChars || 500),
      provenance: 'telegram_private_appeal',
      status: 'pending',
      consent_to_share: false,
      local_only: true,
      evidence: [`Private appeal submitted for own local ban case ${selected.caseRef}; no group broadcast.`]
    }, { writeDkg: false, idempotencyKey: `appeal-submit:${selected.ban.id}:${message.message_id || this.currentUpdateId || receiptId}` });
    await this.notifyAppealAdmins(event);
    await this.sendCleanCommandReply(message, [
      `Appeal received for ${selected.caseRef}. Receipt: ${appealRef}.`,
      'Admins for the affected group can review it. If they overturn the ban, the bot asks Telegram to lift it. Telegram permission or API failures are retried and shown to admins.',
      'A local admin override does not change a creator-curator global record; a curator reconsideration request is queued locally.'
    ].join('\n'));
  }

  async notifyAppealAdmins(appeal = {}) {
    const chatId = String(appeal.payload?.target_chat_id || '');
    if (!chatId) return;
    const recipients = new Set();
    try {
      const members = await this.call('getChatAdministrators', { chat_id: chatId });
      for (const member of members || []) {
        if (member?.user?.id && member.user.is_bot !== true) recipients.add(String(member.user.id));
      }
    } catch {
      // Fail closed: no unrelated owner or cached recipient gets appeal details.
      return;
    }
    const text = [
      '📣 New private ban appeal',
      `Case: ${appeal.payload?.case_ref || 'unknown'} · Ref: ${appeal.payload?.appeal_ref || 'unknown'}`,
      `Reason: ${String(appeal.payload?.reason || '').slice(0, 400)}`,
      'Only admins for the affected group can resolve this. The creator-curator global record is unchanged by a local decision.'
    ].join('\n');
    const keyboard = inlineKeyboard([[
      button('✅ Uphold ban', callbackData('appeal-uphold', 'admin', appeal.payload?.appeal_ref || '')),
      button('↩️ Overturn', callbackData('appeal-overturn', 'admin', appeal.payload?.appeal_ref || ''))
    ]]);
    for (const recipient of recipients) {
      // Telegram blocks bot-initiated DMs until the admin starts the bot. A
      // failed notice is expected and never changes the appeal state.
      this.send(recipient, text, { reply_markup: keyboard }).catch(() => null);
    }
  }

  async appealsView(userId = '') {
    const appeals = this.pendingAppeals('');
    const visible = [];
    for (const appeal of appeals) {
      if (await this.isAppealAdminForChat(userId, appeal.payload?.target_chat_id)) visible.push(appeal);
    }
    if (!visible.length) {
      return {
        text: 'No pending appeals are available to you. Appeals appear after a banned user starts a private chat and submits /appeal.',
        rows: this.controlFooterRows(userId, 'appeals'),
        appeals: []
      };
    }
    const lines = ['📣 Pending private ban appeals', ''];
    const rows = [];
    for (const appeal of visible.slice(0, 8)) {
      lines.push(`• ${appeal.payload?.case_ref || 'case'} · ${ageLabel(appeal.timestamp)} · ${String(appeal.payload?.reason || '').slice(0, 180)}`);
      rows.push([
        button('✅ Uphold', callbackData('appeal-uphold', 'admin', appeal.payload?.appeal_ref || '')),
        button('↩️ Overturn', callbackData('appeal-overturn', 'admin', appeal.payload?.appeal_ref || ''))
      ]);
    }
    lines.push('', 'Uphold keeps the local ban. Overturn records a local correction and asks Telegram to lift the ban. A local decision never rewrites the creator-curator global record.');
    rows.push(...this.controlFooterRows(userId, 'appeals'));
    return { text: lines.join('\n'), rows, appeals: visible };
  }

  async handleAppealsCommand(message) {
    const fromId = String(message.from?.id || '');
    const isPrivate = message.chat?.type === 'private' || Number(message.chat?.id || 0) > 0;
    const chatId = String(message.chat?.id || '');
    if (!isPrivate) {
      if (!await this.isTelegramChatAdmin(chatId, fromId, { requireLiveLookup: true, throwOnFailure: true }).catch(() => false)) {
        await this.sendCleanCommandReply(message, 'Appeal review is restricted to actual admins of this group.');
        return;
      }
      await this.sendCleanCommandReply(message, 'Private appeal details are not posted in the group. Open a private chat with this bot and send /appeals to review pending cases for groups you moderate.');
      return;
    }
    const view = await this.appealsView(fromId);
    await this.sendInteractiveReply(message.chat.id, view.text, view.rows, { reply_to_message_id: message.message_id });
  }

  async resolveAppeal({ appealRef = '', admin = {}, decision = 'uphold', reason = '', sourceChat = {} } = {}) {
    const appeal = this.appealById(appealRef);
    if (!appeal) return { ok: false, error: 'appeal_not_found' };
    if (this.appealResolutionFor(appeal.payload?.ban_event_id)) return { ok: false, error: 'appeal_already_resolved' };
    const ban = this.store.findById?.(appeal.payload?.ban_event_id) || eventsByTypes(this.store, ['ban_executed']).find((event) => event.id === appeal.payload?.ban_event_id);
    if (!ban) return { ok: false, error: 'ban_not_found' };
    const banChatId = String(ban.chat?.id || appeal.payload?.target_chat_id || '');
    if (!banChatId) return { ok: false, error: 'ban_chat_unavailable' };
    if (!await this.isAppealAdminForChat(admin.id, banChatId)) return { ok: false, error: 'not_chat_admin' };
    const newerBan = decision === 'overturn'
      ? this.newerIndependentBanFor({
        ban,
        userId: appeal.payload?.appealant_id || ban.payload?.target?.id || ban.user?.id,
        chatId: banChatId
      })
      : null;
    if (newerBan) {
      return { ok: false, error: 'ban_superseded', newer_ban_event_id: newerBan.id, ban };
    }
    const resolution = decision === 'overturn' ? 'overturn' : 'uphold';
    const resolutionReason = boundedText(reason || (resolution === 'overturn' ? 'group admin overturned the ban from a private appeal' : 'group admin upheld the ban from a private appeal'), 500);
    const resolutionChat = { id: sourceChat.id || `appeal:${appealRef}`, type: sourceChat.type || 'private', title: sourceChat.title || 'appeal review' };
    const adminMessage = { chat: resolutionChat, from: admin, message_id: sourceChat.message_id };
    let unban = null;
    if (resolution === 'overturn') {
      const correction = await this.record('review_overturned', {
        chat: ban.chat || { id: banChatId, type: appeal.payload?.target_chat_type || 'supergroup' },
        from: admin,
        date: Math.floor(Date.now() / 1000)
      }, {
        target_event_id: ban.id,
        evidence_root_ids: this.localProtectionLineage(ban),
        review_decision: 'reject',
        reviewed_target: ban.payload?.target || ban.user || { id: appeal.payload?.appealant_id },
        reviewed_target_key: `id:${appeal.payload?.appealant_id || ''}`,
        target_chat_id: banChatId,
        target_chat_title: ban.chat?.title || '',
        target_chat_type: ban.chat?.type || 'supergroup',
        review_chat_id: resolutionChat.id,
        review_scope: 'same_channel',
        review_jurisdiction: 'local_channel',
        review_weight: 1,
        local_approval: false,
        correction_source: 'telegram_private_appeal_overturn',
        appeal_ref: appealRef,
        appeal_receipt_id: appeal.payload?.appeal_receipt_id || '',
        local_override: true,
        creator_global_record_unchanged: true,
        reason: resolutionReason,
        reviewer: admin,
        admin_verified: true,
        retracted: true,
        evidence: [`Group admin overturned local ban ${ban.id} from private appeal ${appealRef}: ${resolutionReason}`]
      }, { writeDkg: false, idempotencyKey: `appeal-overturn:${appealRef}` });
      await this.record('creator_reconsideration_requested', adminMessage, {
        target: { id: appeal.payload?.appealant_id },
        target_key: `id:${appeal.payload?.appealant_id || ''}`,
        ban_event_id: ban.id,
        appeal_ref: appealRef,
        status: 'pending_creator_review',
        local_only: true,
        consent_to_share: false,
        evidence: ['Local appeal correction is queued for creator-curator reconsideration; no global record was revoked locally.']
      }, { writeDkg: false, idempotencyKey: `appeal-reconsider:${appealRef}` });
      unban = await this.unbanForAppeal(banChatId, appeal.payload?.appealant_id, appealRef, adminMessage);
      await this.record('appeal_resolved', adminMessage, {
        appeal_ref: appealRef,
        appeal_receipt_id: appeal.payload?.appeal_receipt_id || '',
        ban_event_id: ban.id,
        case_ref: appeal.payload?.case_ref || '',
        target: { id: appeal.payload?.appealant_id },
        target_key: `id:${appeal.payload?.appealant_id || ''}`,
        target_chat_id: banChatId,
        decision: 'overturn',
        status: unban?.ok ? 'overturned' : 'overturned_unban_pending',
        correction_event_id: correction.id,
        unban_ok: unban?.ok === true,
        unban_attempts: unban?.attempts || 0,
        unban_error: unban?.error ? String(unban.error).slice(0, 240) : '',
        creator_global_record_unchanged: true,
        moderator: admin,
        reason: resolutionReason,
        evidence: [`Appeal ${appealRef} overturned locally; creator global record untouched.`]
      }, { writeDkg: false, idempotencyKey: `appeal-resolved:${appealRef}` });
    } else {
      await this.record('appeal_resolved', adminMessage, {
        appeal_ref: appealRef,
        appeal_receipt_id: appeal.payload?.appeal_receipt_id || '',
        ban_event_id: ban.id,
        case_ref: appeal.payload?.case_ref || '',
        target: { id: appeal.payload?.appealant_id },
        target_key: `id:${appeal.payload?.appealant_id || ''}`,
        target_chat_id: banChatId,
        decision: 'uphold',
        status: 'upheld',
        creator_global_record_unchanged: true,
        moderator: admin,
        reason: resolutionReason,
        evidence: [`Appeal ${appealRef} upheld locally; creator global record untouched.`]
      }, { writeDkg: false, idempotencyKey: `appeal-resolved:${appealRef}` });
    }
    const userText = resolution === 'overturn'
      ? (unban?.ok
        ? 'Your appeal was upheld. A local admin overturned the ban and Telegram was asked to lift it. You can try to return to the group. Telegram permissions can still block re-entry.'
        : `Your appeal was upheld. A local admin overturned the ban, but Telegram unban did not succeed after ${unban?.attempts || 0} attempt(s). The failure is visible to admins; ask them to retry.`)
      : 'Your appeal was reviewed. The local ban was upheld.';
    this.send(appeal.payload?.appealant_id, userText).catch(() => null);
    return { ok: true, decision: resolution, unban, appeal, ban };
  }

  async retryAppealUnban(appealRef = '', admin = {}, sourceChat = {}) {
    const appeal = this.appealById(appealRef);
    if (!appeal) return { ok: false, error: 'appeal_not_found' };
    const resolution = this.appealResolutionFor(appeal.payload?.ban_event_id);
    if (!resolution || resolution.payload?.decision !== 'overturn') return { ok: false, error: 'appeal_not_overturned' };
    const banChatId = String(resolution.payload?.target_chat_id || appeal.payload?.target_chat_id || '');
    if (!await this.isAppealAdminForChat(admin.id, banChatId)) return { ok: false, error: 'not_chat_admin' };
    const caseBan = this.findEvent(appeal.payload?.ban_event_id) || {
      id: appeal.payload?.ban_event_id || '',
      timestamp: appeal.timestamp || '',
      chat: { id: banChatId },
      payload: {
        target: { id: appeal.payload?.appealant_id },
        target_chat_id: banChatId
      }
    };
    const newerBan = this.newerIndependentBanFor({
      ban: caseBan,
      userId: appeal.payload?.appealant_id,
      chatId: banChatId
    });
    if (newerBan) {
      return { ok: false, error: 'ban_superseded', newer_ban_event_id: newerBan.id, ban: caseBan };
    }
    const adminMessage = { chat: sourceChat, from: admin, message_id: sourceChat.message_id };
    const unban = await this.unbanForAppeal(banChatId, appeal.payload?.appealant_id, appealRef, adminMessage, { reconcileFirst: true });
    await this.record('appeal_unban_retry_result', adminMessage, {
      appeal_ref: appealRef,
      target: { id: appeal.payload?.appealant_id },
      target_chat_id: banChatId,
      ok: unban.ok,
      attempts: unban.attempts,
      error: unban.error ? String(unban.error).slice(0, 240) : '',
      evidence: ['Admin requested a manual retry of the idempotent Telegram unban.']
    }, { writeDkg: false, idempotencyKey: `appeal-unban-retry-result:${appealRef}:${Date.now()}` });
    return { ok: unban.ok, unban, error: unban.ok ? '' : 'unban_failed' };
  }

  async unbanForAppeal(chatId = '', userId = '', appealRef = '', adminMessage = {}, { reconcileFirst = false } = {}) {
    if (!chatId || !userId) return { ok: false, attempts: 0, error: 'missing_target' };
    if (!await this.hasBanRights(chatId)) {
      await this.record('appeal_unban_failed', adminMessage, {
        appeal_ref: appealRef,
        target: { id: userId },
        target_chat_id: chatId,
        attempt: 0,
        error: 'missing_ban_rights',
        evidence: ['Appeal overturn recorded; Telegram unban could not run because the bot lacks ban rights.']
      }, { writeDkg: false, idempotencyKey: `appeal-unban-missing-rights:${appealRef}` });
      return { ok: false, attempts: 0, error: 'missing_ban_rights' };
    }
    const reconcile = async () => {
      try {
        const member = await this.call('getChatMember', { chat_id: chatId, user_id: Number(userId) || userId });
        // Telegram reports a still-banned user as "kicked". Any other state
        // means the idempotent unban already took effect or is unnecessary.
        return member && member.status !== 'kicked' ? { ok: true } : { ok: false };
      } catch {
        return { ok: false, unknown: true };
      }
    };
    if (reconcileFirst) {
      const current = await reconcile();
      if (current.ok) {
        await this.record('appeal_unban_completed', adminMessage, {
          appeal_ref: appealRef,
          target: { id: userId },
          target_chat_id: chatId,
          attempts: 0,
          reconciled: true,
          evidence: ['Telegram member state already permitted return; no duplicate unban call was made.']
        }, { writeDkg: false, idempotencyKey: `appeal-unban-reconciled:${appealRef}` });
        return { ok: true, attempts: 0, reconciled: true };
      }
    }
    let lastError = '';
    const runId = randomUUID();
    for (let attempt = 1; attempt <= 3; attempt += 1) {
      if (attempt > 1) {
        const current = await reconcile();
        if (current.ok) {
          await this.record('appeal_unban_completed', adminMessage, {
            appeal_ref: appealRef,
            target: { id: userId },
            target_chat_id: chatId,
            attempts: attempt - 1,
            reconciled: true,
            evidence: ['A retry reconciled the current Telegram member state; no duplicate unban call was made.']
          }, { writeDkg: false, idempotencyKey: `appeal-unban-reconciled:${appealRef}` });
          return { ok: true, attempts: attempt - 1, reconciled: true };
        }
      }
      try {
        // A distinct key per attempt is required after an uncertain timeout:
        // the previous effect may still be unresolved, but unban is idempotent
        // and only permits return. It cannot add a user.
        await this.callEffect('unbanChatMember', { chat_id: chatId, user_id: Number(userId) || userId, only_if_banned: true }, `appeal-unban:${appealRef}:${runId}:${attempt}`);
        await this.record('appeal_unban_completed', adminMessage, {
          appeal_ref: appealRef,
          target: { id: userId },
          target_chat_id: chatId,
          attempts: attempt,
          run_id: runId,
          evidence: ['Telegram unban succeeded. Unban can only permit return; it cannot add a user back.']
        }, { writeDkg: false, idempotencyKey: `appeal-unban-completed:${appealRef}:${runId}:${attempt}` });
        return { ok: true, attempts: attempt };
      } catch (error) {
        lastError = error instanceof Error ? error.message : String(error);
        await this.record('appeal_unban_failed', adminMessage, {
          appeal_ref: appealRef,
          target: { id: userId },
          target_chat_id: chatId,
          attempt,
          run_id: runId,
          outcome_unknown: error?.telegramOutcomeUnknown === true,
          error: String(lastError).slice(0, 240),
          evidence: [`Telegram unban attempt ${attempt} failed; visible to admins and safe to retry.`]
        }, { writeDkg: false, idempotencyKey: `appeal-unban-failed:${appealRef}:${runId}:${attempt}` });
      }
    }
    return { ok: false, attempts: 3, error: lastError || 'unban_failed' };
  }
  }

  for (const key of Object.getOwnPropertyNames(TelegramControlsAppealsMethods.prototype)) {
    if (key === 'constructor') continue;
    Object.defineProperty(
      TelegramShieldBot.prototype,
      key,
      Object.getOwnPropertyDescriptor(TelegramControlsAppealsMethods.prototype, key)
    );
  }
}
