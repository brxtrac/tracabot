import { createHash } from 'node:crypto';
import {
  buildSuite1CampaignAdvisory,
  detectCampaignClusters,
  extractCampaignIndicators,
  matchMessageToCampaigns,
  normalizeExactHostname
} from './campaign-detector.js';
import { evaluateAutonomousEnforcement } from './auto-ban-policy.js';
import {
  extractStructuralSuspicion,
  mergeLlmFallbackVerdict,
  reasonScamWithFallbackLlm
} from './scam-reasoner.js';

export function attachAutonomousMethods(TelegramShieldBot, deps = {}) {
  const {
    messageText,
    sameChat,
    targetKey,
    eventsByTypes
  } = deps;

  class TelegramAutonomousMethods {
  isAutonomousEnforcementEnabled(chatId = '') {
    return this.chatAutonomousCampaignState(chatId).enabled;
  }

  campaignPayloadFields(campaign = {}) {
    const exactHostnames = [...new Set((campaign.domains || []).map((domain) => normalizeExactHostname(domain)).filter(Boolean))].slice(0, 15);
    const wallets = Array.isArray(campaign.wallets) ? campaign.wallets : [];
    const patterns = Array.isArray(campaign.patterns) ? campaign.patterns : [];
    const indicatorType = exactHostnames.length
      ? 'domain'
      : wallets.length
        ? 'wallet'
        : patterns.length
          ? 'pattern'
          : 'other';
    const communityCount = (campaign.affectedCommunities || []).length;
    const rootCount = (campaign.evidenceRoots || campaign.events || []).length;
    return {
      exact_hostnames: exactHostnames,
      campaign_indicator_type: indicatorType,
      campaign_actor_count: Math.max((campaign.targets || []).length, 0),
      campaign_status: communityCount >= 2 && rootCount >= 2 ? 'confirmed_campaign' : 'suspected_campaign'
    };
  }

  async queryCachedCampaignIndicators(chatId = '', indicators = {}) {
    if (!this.dkg || typeof this.dkg.queryCampaignIndicators !== 'function') return [];
    const domains = [...new Set((indicators.exactHostnames || indicators.domains || []).filter(Boolean))].slice(0, 5);
    const wallets = [...new Set((indicators.wallets || []).filter(Boolean))].slice(0, 5);
    const templates = [...new Set([
      ...(indicators.templates || []),
      ...(indicators.templateFingerprint ? [indicators.templateFingerprint] : [])
    ].filter(Boolean))].slice(0, 5);
    const telegramTargets = [...new Set([
      ...(indicators.telegramTargetRefs || []),
      ...(indicators.telegramTargets || [])
    ].filter(Boolean))].slice(0, 5);
    // Only query SWM ban-history aliases when the current message has active spam/scam content
    const aliases = indicators.hasScamContent === true
      ? [...new Set((indicators.aliases || []).filter(Boolean))].slice(0, 5)
      : [];
    if (!domains.length && !wallets.length && !templates.length && !telegramTargets.length && !aliases.length) return [];

    const now = Date.now();
    const cacheKey = [
      domains.slice().sort().join(','),
      wallets.slice().sort().join(','),
      templates.slice().sort().join(','),
      telegramTargets.slice().sort().join(','),
      aliases.slice().sort().join(',')
    ].join('|');
    const cached = this.campaignIntelCache.get(cacheKey);
    if (cached && now - cached.timestamp < 60_000) {
      this.campaignIntelCache.delete(cacheKey);
      this.campaignIntelCache.set(cacheKey, cached);
      return cached.campaigns;
    }
    if (!this.takeAssessToken(`campaign:${chatId || 'global'}`, this.config.assessBudgetPerChatPerMinute || 12, now)) {
      return cached?.campaigns || [];
    }
    try {
      const response = await this.dkg.queryCampaignIndicators({ domains, wallets, templates, telegramTargets, aliases });
      const campaigns = response?.ok && Array.isArray(response.campaigns) ? response.campaigns : [];
      if (this.campaignIntelCache.size >= 200) {
        this.campaignIntelCache.delete(this.campaignIntelCache.keys().next().value);
      }
      this.campaignIntelCache.set(cacheKey, { timestamp: now, campaigns });
      return campaigns;
    } catch {
      return [];
    }
  }

  async detectActiveCampaigns({ chatId = '', text = '', target = {}, risk = {}, messageId = '', messageDate = 0 } = {}) {
    const now = Date.now();
    const safeDomains = typeof this.effectiveSafeDomains === 'function'
      ? this.effectiveSafeDomains(chatId).hostnames
      : this.config.campaignSafeDomains;
    const ownBot = this.ownBotUsername() || this.config.telegramBotUsername || '';
    const indicators = extractCampaignIndicators({
      text,
      target,
      risk,
      safeDomains,
      ownBotUsername: ownBot
    });
    const dkgCampaigns = await this.queryCachedCampaignIndicators(chatId, indicators);
    const waveWindowHours = Number(typeof this.chatCampaignWaveWindowHours === 'function' ? this.chatCampaignWaveWindowHours(chatId) : (this.config.campaignWaveWindowHours || 24));
    const waveWindowMs = waveWindowHours * 60 * 60 * 1000;
    const minWaveActors = Math.max(2, Number(typeof this.chatCampaignMinWaveActors === 'function' ? this.chatCampaignMinWaveActors(chatId) : (this.config.campaignMinWaveActors || 2)));
    const observed = typeof this.store.recentObservedMessages === 'function'
      ? this.store.recentObservedMessages({ since: now - waveWindowMs, limit: 400 })
      : [];
    const targetIdStr = String(target?.id || '');
    const msgIdNum = Number(messageId || 0) || 0;
    const hasCurrentObserved = observed.some((row) => (
      String(row.chat_id || '') === String(chatId || '')
      && String(row.user_id || '') === targetIdStr
      && (msgIdNum ? Number(row.message_id || 0) === msgIdNum : row.text === text)
    ));
    const observedMessages = !hasCurrentObserved && text && targetIdStr
      ? [
          ...observed,
          {
            chat_id: String(chatId || ''),
            user_id: targetIdStr,
            message_id: msgIdNum,
            text,
            caption: '',
            message_date: messageDate ? Number(messageDate) : Math.floor(now / 1000),
            observed_at: now
          }
        ]
      : observed;

    const allEvents = eventsByTypes(this.store, ['appeal_resolved', 'review_overturned', 'review_upheld', 'ban_executed', 'restrict_executed', 'fraud_finding', 'unsafe_chat_event', 'channel_observation', 'dm_scam_report', 'report_submitted', 'scam_detection', 'risk_review_needed', 'risk_action_suppressed', 'report_review_needed', 'ban_requested_no_reply', 'ban_requested_no_rights', 'proactive_cross_group_warning', 'creator_attestation', 'fraud_campaign']);
    const creatorCampaigns = allEvents
      .filter((event) => event.event_type === 'creator_attestation' && (event.payload?.signature_verified === true || event.payload?.verified === true))
      .map((event) => ({
        attestationId: event.payload?.attestation_id || event.id,
        verified: true,
        signatureVerified: true,
        exactHostnames: event.payload?.exact_hostnames || event.payload?.domains || [],
        domains: event.payload?.domains || [],
        wallets: event.payload?.wallets || [],
        patterns: event.payload?.patterns || [],
        communityId: event.payload?.community_id || '',
        scamType: event.payload?.scam_type || '',
        issuedAt: event.timestamp
      }));

    const clusters = detectCampaignClusters({
      events: allEvents,
      observedMessages,
      dkgCampaigns,
      creatorCampaigns,
      now,
      windowMs: 7 * 24 * 60 * 60 * 1000,
      banHistoryWindowMs: 90 * 24 * 60 * 60 * 1000,
      waveWindowMs,
      minWaveActors,
      safeDomains,
      ownBotUsername: ownBot
    });

    const match = matchMessageToCampaigns({
      text,
      target,
      risk,
      clusters,
      safeDomains,
      ownBotUsername: ownBot
    });

    return { indicators, clusters, match };
  }

  async performConfirmedAutonomousBan(chatId, target = {}, sourceMessageIds = [], effectPrefix = '', deleteMessages = true) {
    try {
      return await this.enforceConfirmedScam(chatId, target, sourceMessageIds, effectPrefix, {
        autonomousEnforcement: true,
        deleteMessages
      });
    } catch {
      return { banned: false, reason: 'ban_api_failed', attempted: 0, deleted: 0, failed: 0 };
    }
  }

  async sweepConfirmedWaveParticipants(triggerMessage, decision, cluster, effectiveRisk, triggeringTarget) {
    const chatId = triggerMessage?.chat?.id;
    if (!chatId || !cluster?.waveParticipants?.length) return [];
    const results = [];
    const waveWindowMs = Number(typeof this.chatCampaignWaveWindowHours === 'function' ? this.chatCampaignWaveWindowHours(chatId) : (this.config.campaignWaveWindowHours || 24)) * 60 * 60 * 1000;
    const sinceMs = Date.now() - waveWindowMs;
    const allEvents = this.store.all();
    const overturnedBanIds = new Set();
    for (const ev of allEvents) {
      if (ev.event_type === 'review_overturned' && ev.payload?.target_event_id) {
        overturnedBanIds.add(String(ev.payload.target_event_id));
      } else if (ev.event_type === 'auto_ban_override' && ev.payload?.ban_event_id
        && ['unban_completed', 'overturned', 'unban_pending', 'overturned_unban_pending'].includes(String(ev.payload?.status || ''))) {
        overturnedBanIds.add(String(ev.payload.ban_event_id));
      }
    }
    const alreadyBannedIds = new Set(
      allEvents
        .filter((event) => (
          event.event_type === 'ban_executed'
          && sameChat(event.chat?.id, chatId)
          && Date.parse(event.timestamp || '') >= sinceMs
          && !overturnedBanIds.has(String(event.id || ''))
        ))
        .map((event) => String(event.payload?.target?.id || event.user?.id || ''))
        .filter(Boolean)
    );
    const candidates = cluster.waveParticipants
      .filter((participant) => (
        String(participant.chatId) === String(chatId)
        && participant.userId
        && String(participant.userId) !== String(triggeringTarget?.id || '')
        && !alreadyBannedIds.has(String(participant.userId))
      ))
      .slice(0, 5);

    const campaignHash = createHash('sha256').update(String(decision.campaignKey || 'wave')).digest('hex').slice(0, 16);
    for (const participant of candidates) {
      const targetUser = {
        id: /^\d+$/.test(String(participant.userId)) ? Number(participant.userId) : String(participant.userId)
      };
      const observed = this.observedUsers.get(`${chatId}:${participant.userId}`)?.user;
      if (observed?.username) targetUser.username = observed.username;
      if (observed?.first_name) targetUser.first_name = observed.first_name;
      if (this.localProtectionOverride(targetUser, chatId)) continue;
      if (this.isBotOwner(targetUser)) continue;
      const effectKey = `autonomous-wave:${chatId}:${participant.userId}:${campaignHash}`;
      const msgIds = decision.deleteMessages && participant.messageId ? [participant.messageId] : [];
      const enforcement = await this.performConfirmedAutonomousBan(chatId, targetUser, msgIds, effectKey, decision.deleteMessages);
      if (enforcement?.banned) {
        const sanitizedMessage = {
          ...triggerMessage,
          from: targetUser,
          text: '',
          caption: '',
          entities: [],
          caption_entities: [],
          reply_to_message: null,
          message_id: participant.messageId || triggerMessage.message_id
        };
        await this.recordBanEvidenceInBackground(
          sanitizedMessage,
          targetUser,
          { ...effectiveRisk, message_text: '', target: targetUser, target_key: targetKey(targetUser) },
          decision.summary,
          {
            source: decision.source,
            observedFrom: 'tracabot_campaign_protection',
            adminVerified: false,
            reasonProvided: true,
            performedBy: { kind: 'autonomous_policy', policy_version: decision.policyVersion, campaign_key: decision.campaignKey || '' },
            repliedMessageId: participant.messageId || '',
            repliedMessageDeleted: enforcement.deleted > 0,
            deletedMessageCount: enforcement.deleted || 0,
            deleteAttemptCount: enforcement.attempted || 0,
            idempotencyKey: effectKey
          }
        );
      }
      results.push({ userId: participant.userId, ...enforcement });
    }
    return results;
  }

  async executeAutonomousEnforcement(message, target = {}, risk = {}, { findingProvenance = 'target_authored', policy = null } = {}) {
    const chatId = message.chat?.id;
    if (!chatId || !this.isAutonomousEnforcementEnabled(chatId)) {
      return { handled: false, action: 'observe', risk, recordedScamDetection: false };
    }
    const fullText = messageText(message);
    const chatPolicy = policy || this.chatPolicy(chatId);
    const ownBot = this.ownBotUsername() || this.config.telegramBotUsername || '';
    const safeDomains = typeof this.effectiveSafeDomains === 'function'
      ? this.effectiveSafeDomains(chatId).hostnames
      : this.config.campaignSafeDomains;
    const llmScamReasoningOn = typeof this.chatLlmScamReasoningEnabled === 'function'
      ? this.chatLlmScamReasoningEnabled(chatId)
      : (this.config.llmScamReasoning === true);
    const llmScamReasoningMinConf = typeof this.chatLlmScamReasoningMinConfidence === 'function'
      ? this.chatLlmScamReasoningMinConfidence(chatId)
      : this.config.llmScamReasoningMinConfidence;
    const effectiveLlmConfig = {
      ...this.config,
      llmScamReasoning: llmScamReasoningOn,
      llmScamReasoningMinConfidence: llmScamReasoningMinConf,
      campaignSafeDomains: safeDomains
    };
    const quickIndicators = extractCampaignIndicators({
      text: fullText,
      target,
      risk,
      safeDomains,
      ownBotUsername: ownBot
    });

    const hasFallbackTrigger = llmScamReasoningOn
      && !quickIndicators.warningContext
      && extractStructuralSuspicion({ text: fullText, message, risk, indicators: quickIndicators, safeDomains }).triggerSignals.length > 0;

    if (
      Number(risk?.confidence || 0) < chatPolicy.warnThreshold
      && !quickIndicators.campaignKeys.length
      && !quickIndicators.templateFingerprint
      && !(quickIndicators.hasScamContent && quickIndicators.aliases?.length)
      && !hasFallbackTrigger
    ) {
      return { handled: false, action: 'observe', risk, recordedScamDetection: false };
    }

    const paused = this.joinAutoRemovalPaused(chatId);
    const targetIsOwner = this.isBotOwner(target);
    const localOverride = Boolean(this.localProtectionOverride(target, chatId));

    const { match } = await this.detectActiveCampaigns({
      chatId,
      text: fullText,
      target,
      risk,
      messageId: message.message_id,
      messageDate: message.date
    });

    const activeCluster = match.confirmedMatch || match.bestMatch;
    let effectiveRisk = quickIndicators.warningContext || localOverride
      ? risk
      : {
          ...risk,
          domains: [...new Set([...(risk.domains || []), ...quickIndicators.exactHostnames])],
          wallets: [...new Set([...(risk.wallets || []), ...quickIndicators.wallets])],
          telegram_targets: [...new Set([...(risk.telegram_targets || []), ...quickIndicators.telegramTargets])]
        };
    if (activeCluster && !quickIndicators.warningContext && !localOverride) {
      const confirmed = match.confirmedMatch;
      effectiveRisk = {
        ...effectiveRisk,
        ...(confirmed ? {
          confidence: Math.max(Number(effectiveRisk.confidence || 0), Number(confirmed.confidence || 0)),
          scam_type: (effectiveRisk.scam_type && effectiveRisk.scam_type !== 'none' && effectiveRisk.scam_type !== 'other') ? effectiveRisk.scam_type : (confirmed.scamType || 'coordinated_campaign'),
          patterns: [...new Set([...(effectiveRisk.patterns || []), ...(confirmed.patterns || []), 'coordinated-scam-campaign'])]
        } : {}),
        domains: [...new Set([...(effectiveRisk.domains || []), ...(activeCluster.exactHostnames || [])])],
        wallets: [...new Set([...(effectiveRisk.wallets || []), ...(activeCluster.wallets || [])])],
        campaign_key: activeCluster.campaignKey,
        public_campaign_key: activeCluster.publicCampaignKey,
        campaign_status: activeCluster.status,
        campaign_actor_count: activeCluster.distinctActorCount,
        campaign_indicator_type: activeCluster.indicatorType,
        exact_hostnames: activeCluster.exactHostnames || [],
        evidence: [...new Set([...(effectiveRisk.evidence || []), ...(activeCluster.reasons || [])])]
      };
    }

    if (llmScamReasoningOn && !quickIndicators.warningContext && !localOverride) {
      const swmSummary = await this.cachedSwmBanSummary().catch(() => null);
      const llmOutcome = await reasonScamWithFallbackLlm({
        llm: this.llm,
        text: fullText,
        message,
        risk: effectiveRisk,
        campaignMatch: match,
        indicators: quickIndicators,
        swmSummary,
        localEvents: eventsByTypes(this.store, ['ban_executed', 'review_upheld', 'fraud_campaign']).slice(-200),
        policy: chatPolicy,
        config: effectiveLlmConfig,
        rateLimiter: this.llmScamRateLimiter
      });
      effectiveRisk = mergeLlmFallbackVerdict({ risk: effectiveRisk, llmOutcome, config: effectiveLlmConfig });
    }

    let targetIsAdmin = false;
    let adminLookupOk = true;
    if (
      target?.id
      && /^\d{4,24}$/.test(String(target.id))
      && target.is_bot !== true
      && !targetIsOwner
      && !paused
      && !localOverride
      && !quickIndicators.warningContext
    ) {
      try {
        targetIsAdmin = await this.isTelegramChatAdmin(chatId, target.id, { throwOnFailure: true, requireLiveLookup: true });
      } catch {
        adminLookupOk = false;
      }
    }

    const caps = await this.getGroupCapabilities(chatId).catch(() => null);
    const canBan = Boolean(caps?.canRemoveMembers);
    const canDelete = Boolean(caps?.canDeleteMessages);

    const decision = evaluateAutonomousEnforcement({
      target,
      text: fullText,
      risk: effectiveRisk,
      campaignMatch: match,
      chatId,
      policy: {
        enabled: true,
        profile: chatPolicy.profile,
        safeDomains,
        allowedChatIds: [...(this.config.autonomousAutoBanChats || [])],
        paused,
        targetIsOwner,
        adminLookupOk,
        targetIsAdmin,
        localOverride,
        findingProvenance,
        llmOnly: Boolean(effectiveRisk?.ai_generated && Number(effectiveRisk?.concrete_signal_count || 0) === 0)
          || Boolean(effectiveRisk?.llm_fallback_used && !effectiveRisk?.llm_corroborated && Number(effectiveRisk?.concrete_signal_count || 0) === 0),
        campaignAutoBanMinConfidence: chatPolicy.campaignAutoBanMinConfidence ?? this.config.campaignAutoBanMinConfidence,
        banThreshold: chatPolicy.banThreshold,
        restrictThreshold: chatPolicy.restrictThreshold,
        actionThreshold: chatPolicy.actionThreshold,
        minWaveActors: typeof this.chatCampaignMinWaveActors === 'function' ? this.chatCampaignMinWaveActors(chatId) : this.config.campaignMinWaveActors,
        canBan,
        canDelete,
        autoDelete: typeof this.chatAutoDeleteEnabled === 'function' ? this.chatAutoDeleteEnabled(chatId) : (this.config.autonomousAutoDelete !== false && this.config.autoDelete !== false),
        autoRestrict: this.config.autoRestrict === true,
        allowActiveScamAutoBan: this.config.autoBan !== false
      }
    });

    const skipRecordReasons = new Set([
      'protected_admin',
      'protected_owner',
      'protected_bot',
      'local_overturn_or_false_positive',
      'warning_or_quoted_context'
    ]);
    if (activeCluster && !quickIndicators.warningContext && !skipRecordReasons.has(decision.reason)) {
      const priorDetected = eventsByTypes(this.store, ['autonomous_campaign_detected']).filter((event) => (
        event.event_type === 'autonomous_campaign_detected'
        && String(event.chat?.id || '') === String(chatId)
        && event.payload?.campaign_key === activeCluster.campaignKey
      )).at(-1);
      const escalated = !priorDetected
        || (priorDetected.payload?.campaign_status !== 'confirmed_campaign' && activeCluster.status === 'confirmed_campaign')
        || Number(activeCluster.distinctActorCount || 0) > Number(priorDetected.payload?.campaign_actor_count || 0);
      if (escalated) {
        const advisory = buildSuite1CampaignAdvisory(activeCluster, { config: this.config });
        await this.record('autonomous_campaign_detected', message, {
          campaign_key: activeCluster.campaignKey,
          public_campaign_key: activeCluster.publicCampaignKey,
          campaign_status: activeCluster.status,
          campaign_indicator_type: activeCluster.indicatorType,
          campaign_actor_count: activeCluster.distinctActorCount,
          exact_hostnames: activeCluster.exactHostnames || [],
          wallets: activeCluster.wallets || [],
          patterns: activeCluster.patterns || [],
          confidence: activeCluster.confidence,
          evidence_root_ids: activeCluster.evidenceRootIds || [],
          reasons: activeCluster.reasons || [],
          suite1_advisory: advisory,
          local_only: true,
          public_visibility: 'local'
        }, { writeDkg: false });
      }
    }

    let recordedScamDetection = false;
    if (effectiveRisk.confidence >= chatPolicy.warnThreshold && !quickIndicators.warningContext && !skipRecordReasons.has(decision.reason)) {
      await this.record('scam_detection', message, effectiveRisk);
      await this.recordChannelObservation(message, effectiveRisk);
      await this.maybeRecordCampaign(message, effectiveRisk);
      recordedScamDetection = true;
    }

    const suppressReasons = new Set([
      'enforcement_paused_by_admin',
      'admin_lookup_failed',
      'protected_admin',
      'protected_owner',
      'protected_bot',
      'local_overturn_or_false_positive',
      'warning_or_quoted_context',
      'model_only_not_allowed',
      'uncorroborated_llm_fallback_not_allowed'
    ]);
    if (suppressReasons.has(decision.reason)) {
      if (['enforcement_paused_by_admin', 'admin_lookup_failed', 'model_only_not_allowed', 'uncorroborated_llm_fallback_not_allowed'].includes(decision.reason)
        && effectiveRisk.confidence >= chatPolicy.warnThreshold) {
        await this.record('risk_review_needed', { ...message, from: target }, {
          ...effectiveRisk,
          target,
          target_key: targetKey(target),
          autonomous_decision_reason: decision.reason,
          policy_version: decision.policyVersion,
          campaign_key: decision.campaignKey || '',
          reason: decision.summary
        }, { writeDkg: false });
      }
      return { handled: true, action: decision.action, decision, risk: effectiveRisk, recordedScamDetection };
    }

    if (decision.action === 'ban') {
      const banKeyHash = decision.campaignKey
        ? createHash('sha256').update(String(decision.campaignKey)).digest('hex').slice(0, 16)
        : (message.message_id || Date.now());
      const effectKey = `autonomous-ban:${chatId}:${target.id}:${banKeyHash}`;
      const msgIds = decision.deleteMessages && message.message_id ? [message.message_id] : [];
      const enforcement = await this.performConfirmedAutonomousBan(chatId, target, msgIds, effectKey, decision.deleteMessages);
      if (enforcement.banned) {
        await this.recordBanEvidenceInBackground(message, target, effectiveRisk, decision.summary, {
          source: decision.source,
          observedFrom: 'tracabot_campaign_protection',
          adminVerified: false,
          reasonProvided: true,
          performedBy: { kind: 'autonomous_policy', policy_version: decision.policyVersion, campaign_key: decision.campaignKey || '' },
          repliedMessageId: message.message_id || '',
          repliedMessageDeleted: enforcement.deleted > 0,
          deletedMessageCount: enforcement.deleted || 0,
          deleteAttemptCount: enforcement.attempted || 0,
          idempotencyKey: effectKey
        });
        if (decision.triggerWaveSweep && match.confirmedMatch?.waveParticipants?.length) {
          await this.sweepConfirmedWaveParticipants(message, decision, match.confirmedMatch, effectiveRisk, target);
        }
        return { handled: true, action: 'ban', decision, enforcement, risk: effectiveRisk, recordedScamDetection };
      }
      if (decision.deleteMessages && canDelete && message.message_id && enforcement.reason === 'missing_ban_rights') {
        await this.deleteMessage(chatId, message.message_id).catch(() => null);
      }
      await this.record('risk_review_needed', { ...message, from: target }, {
        ...effectiveRisk,
        target,
        target_key: targetKey(target),
        autonomous_decision_reason: enforcement.reason || 'ban_blocked',
        policy_version: decision.policyVersion,
        campaign_key: decision.campaignKey || '',
        reason: decision.summary
      }, { writeDkg: false });
      return { handled: true, action: 'flag', decision, enforcement, risk: effectiveRisk, recordedScamDetection };
    }

    if (decision.action === 'restrict_and_review') {
      let deleted = false;
      if (decision.deleteMessages && message.message_id) {
        deleted = await this.deleteMessage(chatId, message.message_id).then(() => true).catch(() => false);
      }
      const restricted = await this.muteMember(chatId, target.id).then(() => true).catch(() => false);
      if (restricted) {
        await this.record('restrict_executed', { ...message, from: target }, {
          ...effectiveRisk,
          target,
          target_key: targetKey(target),
          source: 'tracabot_campaign_protection',
          policy_version: decision.policyVersion,
          campaign_key: decision.campaignKey || '',
          replied_message_deleted: deleted,
          reason: decision.summary
        }, { writeDkg: false });
      }
      await this.record('risk_review_needed', { ...message, from: target }, {
        ...effectiveRisk,
        target,
        target_key: targetKey(target),
        autonomous_decision_reason: decision.reason,
        policy_version: decision.policyVersion,
        campaign_key: decision.campaignKey || '',
        reason: decision.summary
      }, { writeDkg: false });
      return { handled: true, action: decision.action, decision, risk: effectiveRisk, recordedScamDetection };
    }

    if (decision.action === 'delete_and_review') {
      let deleted = false;
      if (decision.deleteMessages && message.message_id) {
        deleted = await this.deleteMessage(chatId, message.message_id).then(() => true).catch(() => false);
      }
      await this.record('risk_review_needed', { ...message, from: target }, {
        ...effectiveRisk,
        target,
        target_key: targetKey(target),
        autonomous_decision_reason: decision.reason,
        policy_version: decision.policyVersion,
        campaign_key: decision.campaignKey || '',
        replied_message_deleted: deleted,
        reason: decision.summary
      }, { writeDkg: false });
      return { handled: true, action: decision.action, decision, risk: effectiveRisk, recordedScamDetection };
    }

    return { handled: false, action: decision.action, decision, risk: effectiveRisk, recordedScamDetection };
  }
  }

  for (const key of Object.getOwnPropertyNames(TelegramAutonomousMethods.prototype)) {
    if (key === 'constructor') continue;
    Object.defineProperty(
      TelegramShieldBot.prototype,
      key,
      Object.getOwnPropertyDescriptor(TelegramAutonomousMethods.prototype, key)
    );
  }
}
