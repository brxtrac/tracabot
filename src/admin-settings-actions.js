// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Admin settings action engine covering all 31 safe runtime settings.
 * Pure Node ESM built-ins only. No external packages.
 */

function chatSettingSpec(key, base) {
  return {
    ...base,
    eventType: 'chat_setting_changed',
    requiresLiveChatAdmin: true,
    groupOnly: true,
    allowReset: true,
    toPayload: (v, reset = false) => (reset ? { key, reset: true } : { key, value: v }),
  };
}

export const ADMIN_SETTINGS_REGISTRY = Object.freeze({
  join_challenge: {
    type: 'boolean',
    label: 'Join challenge',
    eventType: 'join_challenge_setting_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    toPayload: (v) => ({ enabled: Boolean(v) }),
  },
  autonomous_scam_campaigns: {
    type: 'boolean',
    label: 'Autonomous campaign auto-ban',
    eventType: 'campaign_policy_setting_changed',
    requiresLiveChatAdmin: true,
    groupOnly: true,
    toPayload: (v) => ({
      campaign_policy_id: 'autonomous_scam_campaigns',
      enabled: Boolean(v),
    }),
  },
  policy_profile: {
    type: 'enum',
    values: ['strict', 'balanced', 'monitor'],
    label: 'Protection profile',
    eventType: 'policy_profile_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    toPayload: (v) => ({ profile: v }),
  },
  conversational: {
    type: 'boolean',
    label: 'Natural language mode',
    eventType: 'conversational_setting_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    toPayload: (v) => ({ enabled: Boolean(v) }),
  },
  pending_review_notifications: {
    type: 'boolean',
    label: 'Review notifications',
    eventType: 'pending_review_notification_setting_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    toPayload: (v) => ({ enabled: Boolean(v) }),
  },
  pending_review_interval_hours: {
    type: 'integer',
    min: 1,
    max: 168,
    unit: 'hours',
    label: 'Review notification interval',
    eventType: 'pending_review_notification_interval_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    toPayload: (v) => ({ interval_hours: v }),
  },
  autonomous_enforcement_paused: {
    type: 'boolean',
    label: 'Autonomous enforcement pause',
    eventType: 'join_auto_removal_setting_changed',
    requiresLiveChatAdmin: true,
    groupOnly: true,
    toPayload: (v) => ({ paused: Boolean(v) }),
  },

  // Extended per-chat runtime settings (stored via chat_setting_changed)
  auto_delete: chatSettingSpec('auto_delete', { type: 'boolean', label: 'Auto-delete scam messages' }),
  known_campaign_auto_ban: chatSettingSpec('known_campaign_auto_ban', { type: 'boolean', label: 'Known-campaign auto-ban' }),
  join_challenge_mode: chatSettingSpec('join_challenge_mode', { type: 'enum', values: ['memory-card', 'qa', 'ual'], label: 'Join challenge mode' }),
  join_challenge_action: chatSettingSpec('join_challenge_action', { type: 'enum', values: ['kick', 'ban', 'mute'], label: 'Join challenge failure action' }),
  join_challenge_ttl_seconds: chatSettingSpec('join_challenge_ttl_seconds', { type: 'integer', min: 15, max: 900, unit: 'seconds', label: 'Join challenge timeout' }),
  join_challenge_max_attempts: chatSettingSpec('join_challenge_max_attempts', { type: 'integer', min: 1, max: 20, label: 'Join challenge max attempts' }),
  warn_threshold: chatSettingSpec('warn_threshold', { type: 'integer', min: 1, max: 100, unit: 'percent', label: 'Warn threshold' }),
  restrict_threshold: chatSettingSpec('restrict_threshold', { type: 'integer', min: 1, max: 100, unit: 'percent', label: 'Restrict threshold' }),
  ban_threshold: chatSettingSpec('ban_threshold', { type: 'integer', min: 50, max: 100, unit: 'percent', label: 'Ban threshold' }),
  campaign_auto_ban_min_confidence: chatSettingSpec('campaign_auto_ban_min_confidence', { type: 'integer', min: 70, max: 100, unit: 'percent', label: 'Campaign auto-ban min confidence' }),
  campaign_min_wave_actors: chatSettingSpec('campaign_min_wave_actors', { type: 'integer', min: 2, max: 10, label: 'Campaign min wave actors' }),
  campaign_wave_window_hours: chatSettingSpec('campaign_wave_window_hours', { type: 'integer', min: 1, max: 168, unit: 'hours', label: 'Campaign wave window' }),
  llm_scam_reasoning: chatSettingSpec('llm_scam_reasoning', { type: 'boolean', label: 'LLM scam reasoning' }),
  llm_scam_reasoning_min_confidence: chatSettingSpec('llm_scam_reasoning_min_confidence', { type: 'integer', min: 70, max: 100, unit: 'percent', label: 'LLM scam reasoning min confidence' }),
  proactive_alert_cross_group: chatSettingSpec('proactive_alert_cross_group', { type: 'boolean', label: 'Cross-group proactive alerts' }),
  observer_advisories: chatSettingSpec('observer_advisories', { type: 'boolean', label: 'Observer advisories' }),
  auto_delete_bot_messages: chatSettingSpec('auto_delete_bot_messages', { type: 'boolean', label: 'Auto-delete bot messages' }),
  bot_message_ttl_seconds: chatSettingSpec('bot_message_ttl_seconds', { type: 'integer', min: 5, max: 86400, unit: 'seconds', label: 'Bot message TTL' }),
  daily_safe_tip_interval_hours: chatSettingSpec('daily_safe_tip_interval_hours', { type: 'integer', min: 0, max: 168, unit: 'hours', label: 'Daily safe tip interval' }),
  conversation_rate_limit_seconds: chatSettingSpec('conversation_rate_limit_seconds', { type: 'integer', min: 0, max: 300, unit: 'seconds', label: 'Conversation cooldown' }),
  conversation_max_chars: chatSettingSpec('conversation_max_chars', { type: 'integer', min: 160, max: 2000, label: 'Max reply length' }),
  join_auto_remove: chatSettingSpec('join_auto_remove', { type: 'boolean', label: 'Silent join auto-remove' }),
  share_consent: {
    type: 'boolean',
    label: 'Group source-sharing consent',
    eventType: 'community_share_consent_changed',
    requiresLiveChatAdmin: true,
    groupOnly: true,
    allowReset: false,
    toPayload: (v) => ({ consent: Boolean(v) }),
  },

  // Global-scoped runtime setting (bot owner only)
  proactive_scan_minutes: {
    type: 'integer',
    min: 5,
    max: 1440,
    unit: 'minutes',
    label: 'Proactive scan interval',
    eventType: 'global_setting_changed',
    requiresLiveChatAdmin: false,
    groupOnly: false,
    ownerOnly: true,
    allowReset: true,
    toPayload: (v, reset = false) => (reset ? { key: 'proactive_scan_minutes', reset: true } : { key: 'proactive_scan_minutes', value: v }),
  },
});

const FORBIDDEN_TERMS = [
  'token', 'api_key', 'apikey', 'secret', 'env', 'environment', 'endpoint',
  'password', 'admin', 'admins', 'owner', 'owners', 'bot_token',
  'dkg_auth_token', 'private_key', 'seed',
];

const ALIASES = {
  join_challenge: [
    'join challenge', 'challenge', 'captcha', 'newcomer verification', 'join verification',
  ],
  autonomous_scam_campaigns: [
    'autonomous scam campaigns', 'autonomous auto-ban', 'autonomous scam auto-ban',
    'auto-ban', 'autoban', 'auto ban', 'campaign auto-ban', 'campaign policy', 'scam auto-ban',
  ],
  policy_profile: [
    'policy profile', 'protection profile', 'protection level', 'profile', 'sensitivity', 'strictness',
  ],
  conversational: [
    'conversational', 'natural language', 'conversation mode', 'ai chat', 'chat mode',
  ],
  pending_review_notifications: [
    'pending review notifications', 'review notifications', 'review notices', 'review alerts', 'review reminders',
  ],
  pending_review_interval_hours: [
    'pending review interval hours', 'review interval', 'notification interval', 'review notice interval', 'review frequency',
  ],
  autonomous_enforcement_paused: [
    'autonomous enforcement paused', 'pause auto-ban', 'pause enforcement', 'resume auto-ban',
    'resume enforcement', 'autonomous pause', 'auto removal pause',
  ],
  auto_delete: [
    'auto delete', 'auto-delete', 'autodelete', 'delete scam messages', 'auto delete scam messages',
    'message cleanup', 'autonomous auto delete', 'autonomous auto-delete',
  ],
  known_campaign_auto_ban: [
    'known campaign auto-ban', 'known campaign auto ban', 'known campaign autoban', 'sangmata auto-ban', 'rename auto-ban',
  ],
  join_challenge_mode: [
    'join challenge mode', 'challenge mode', 'captcha mode', 'verification mode',
  ],
  join_challenge_action: [
    'join challenge action', 'challenge action', 'challenge failure action', 'join failure action', 'captcha action',
  ],
  join_challenge_ttl_seconds: [
    'join challenge ttl', 'join challenge timeout', 'challenge timeout', 'challenge duration', 'captcha timeout', 'verification timeout',
  ],
  join_challenge_max_attempts: [
    'join challenge max attempts', 'challenge max attempts', 'challenge attempts', 'captcha attempts', 'verification attempts',
  ],
  warn_threshold: ['warn threshold', 'warning threshold', 'warn confidence'],
  restrict_threshold: ['restrict threshold', 'mute threshold', 'restriction threshold', 'restrict confidence'],
  ban_threshold: ['ban threshold', 'ban confidence', 'action threshold'],
  campaign_auto_ban_min_confidence: [
    'campaign auto-ban min confidence', 'campaign confidence', 'campaign threshold', 'campaign min confidence',
  ],
  campaign_min_wave_actors: [
    'campaign min wave actors', 'wave actors', 'min wave actors', 'campaign actors', 'wave quorum',
  ],
  campaign_wave_window_hours: [
    'campaign wave window', 'wave window', 'campaign window', 'wave window hours',
  ],
  llm_scam_reasoning: [
    'llm scam reasoning', 'scam reasoning', 'ai scam reasoning', 'llm reasoning', 'fallback llm',
  ],
  llm_scam_reasoning_min_confidence: [
    'llm scam reasoning min confidence', 'llm reasoning min confidence', 'llm confidence', 'scam reasoning confidence',
  ],
  proactive_alert_cross_group: [
    'cross-group alerts', 'cross group alerts', 'cross-group proactive alerts', 'cross group warnings', 'proactive alert cross group',
  ],
  observer_advisories: [
    'observer advisories', 'observer mode advisories', 'observer warnings',
  ],
  auto_delete_bot_messages: [
    'auto delete bot messages', 'auto-delete bot messages', 'delete bot messages', 'ephemeral bot messages', 'bot message cleanup',
  ],
  bot_message_ttl_seconds: [
    'bot message ttl', 'bot message timeout', 'bot message cleanup delay', 'ephemeral ttl',
  ],
  daily_safe_tip_interval_hours: [
    'daily safe tip interval', 'safe tip interval', 'daily safe tip', 'safe tips', 'daily tips', 'safety tip interval',
  ],
  conversation_rate_limit_seconds: [
    'conversation rate limit', 'conversation cooldown', 'reply cooldown', 'ai cooldown', 'chat cooldown',
  ],
  conversation_max_chars: [
    'conversation max chars', 'max reply length', 'reply max chars', 'max response length',
  ],
  join_auto_remove: [
    'join auto remove', 'join auto-remove', 'silent join auto-remove', 'silent join removal', 'auto remove on join',
  ],
  share_consent: [
    'share consent', 'source sharing consent', 'sharing consent', 'community sharing', 'source sharing', 'evidence sharing',
  ],
  proactive_scan_minutes: [
    'proactive scan minutes', 'proactive scan interval', 'scan interval', 'proactive scan frequency',
  ],
};

function normalizeText(value) {
  return String(value ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
}

function containsForbiddenKey(rawKey) {
  const key = normalizeText(rawKey);
  if (!key) return false;
  const variants = [key, key.replace(/[^a-z0-9]+/g, '_')];
  return FORBIDDEN_TERMS.some((term) => {
    const spaced = term.replace(/_/g, ' ');
    return variants.some((variant) => variant === term || variant.includes(term) || variant.includes(spaced));
  });
}

export function resolveSettingKey(rawKey = '') {
  const key = normalizeText(rawKey);
  if (!key || containsForbiddenKey(key)) return '';
  if (Object.prototype.hasOwnProperty.call(ADMIN_SETTINGS_REGISTRY, key)) return key;
  const underscored = key.replace(/[\s-]+/g, '_');
  if (Object.prototype.hasOwnProperty.call(ADMIN_SETTINGS_REGISTRY, underscored)) return underscored;
  for (const [canonical, aliases] of Object.entries(ALIASES)) {
    if (aliases.includes(key)) return canonical;
  }
  return '';
}

function normalizeBoolean(setting, value) {
  if (typeof value === 'boolean') return value;
  const raw = normalizeText(value);
  const TRUE = ['true', 'on', 'enable', 'enabled', 'activate', 'activated', 'yes', '1'];
  const FALSE = ['false', 'off', 'disable', 'disabled', 'deactivate', 'deactivated', 'no', '0'];
  if (setting === 'autonomous_enforcement_paused') {
    if (['pause', 'paused', 'true', 'on', 'yes', '1'].includes(raw)) return true;
    if (['resume', 'resumed', 'unpause', 'unpaused', 'false', 'off', 'no', '0'].includes(raw)) return false;
    return undefined;
  }
  if (TRUE.includes(raw)) return true;
  if (FALSE.includes(raw)) return false;
  return undefined;
}

function parseHours(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  const raw = normalizeText(value);
  if (!raw) return undefined;
  if (['off', 'disable', 'disabled', 'none', 'never'].includes(raw)) return 0;
  const match = raw.match(/^(-?\d+(?:\.\d+)?)\s*(hours?|hrs?|h|days?|d)?$/);
  if (!match) return undefined;
  let n = Number(match[1]);
  if (!Number.isFinite(n)) return undefined;
  const unit = match[2];
  if (unit && /^d/.test(unit)) n *= 24;
  return n;
}

function parseSeconds(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  const raw = normalizeText(value);
  if (!raw) return undefined;
  if (['off', 'none', '0'].includes(raw)) return 0;
  const match = raw.match(/^(-?\d+(?:\.\d+)?)\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h)?$/);
  if (!match) return undefined;
  let n = Number(match[1]);
  if (!Number.isFinite(n)) return undefined;
  const unit = match[2] || '';
  if (/^m/.test(unit)) n *= 60;
  else if (/^h/.test(unit)) n *= 3600;
  return Math.round(n);
}

function parseMinutes(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  const raw = normalizeText(value);
  if (!raw) return undefined;
  const match = raw.match(/^(-?\d+(?:\.\d+)?)\s*(minutes?|mins?|m|hours?|hrs?|h)?$/);
  if (!match) return undefined;
  let n = Number(match[1]);
  if (!Number.isFinite(n)) return undefined;
  const unit = match[2] || '';
  if (/^h/.test(unit)) n *= 60;
  return Math.round(n);
}

function parsePercent(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  const raw = normalizeText(value);
  if (!raw) return undefined;
  const match = raw.match(/^(-?\d+(?:\.\d+)?)\s*%?$/);
  if (!match) return undefined;
  const n = Number(match[1]);
  return Number.isFinite(n) ? n : undefined;
}

function parsePlainInteger(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  const raw = normalizeText(value);
  if (!raw || !/^-?\d+$/.test(raw)) return undefined;
  return Number(raw);
}

function normalizeEnumValue(canonical, spec, rawValue) {
  let normalized = normalizeText(rawValue);
  if (canonical === 'join_challenge_mode') {
    if (['memory card', 'memory', 'card', 'memory-card'].includes(normalized)) normalized = 'memory-card';
    else if (['q&a', 'question', 'questions', 'qa'].includes(normalized)) normalized = 'qa';
    else if (['knowledge asset', 'asset', 'did:dkg', 'ual'].includes(normalized)) normalized = 'ual';
  } else if (canonical === 'join_challenge_action') {
    if (['remove'].includes(normalized)) normalized = 'kick';
    else if (['restrict', 'silence', 'timeout'].includes(normalized)) normalized = 'mute';
  }
  if (!spec.values.includes(normalized)) {
    return { ok: false, error: `Expected ${spec.values.join(', ')}`, setting: canonical };
  }
  return { ok: true, setting: canonical, value: normalized, spec };
}

export function normalizeSettingChange({ setting, value } = {}) {
  const canonical = resolveSettingKey(setting);
  if (!canonical) {
    return { ok: false, error: 'Unsupported or forbidden setting', setting: String(setting || '') };
  }
  const spec = ADMIN_SETTINGS_REGISTRY[canonical];
  if (spec.allowReset && ['default', 'reset', 'restore default', 'reset to default'].includes(normalizeText(value))) {
    return { ok: true, setting: canonical, value: null, reset: true, spec };
  }
  if (spec.type === 'boolean') {
    const normalized = normalizeBoolean(canonical, value);
    if (normalized === undefined) {
      return { ok: false, error: 'Expected on/off boolean value', setting: canonical };
    }
    return { ok: true, setting: canonical, value: normalized, spec };
  }
  if (spec.type === 'enum') {
    return normalizeEnumValue(canonical, spec, value);
  }
  if (spec.type === 'integer') {
    let n;
    if (spec.unit === 'hours') n = parseHours(value);
    else if (spec.unit === 'seconds') n = parseSeconds(value);
    else if (spec.unit === 'minutes') n = parseMinutes(value);
    else if (spec.unit === 'percent') n = parsePercent(value);
    else n = parsePlainInteger(value);

    if (!Number.isInteger(n) || n < spec.min || n > spec.max) {
      const unitLabel = spec.unit ? ` ${spec.unit}` : '';
      return {
        ok: false,
        error: `Expected whole ${spec.unit ? spec.unit : 'number'} between ${spec.min} and ${spec.max}${unitLabel}`,
        setting: canonical,
      };
    }
    return { ok: true, setting: canonical, value: n, spec };
  }
  return { ok: false, error: 'Unsupported or forbidden setting', setting: canonical };
}

export function formatSettingValue(setting, value, { reset = false } = {}) {
  if (reset) return 'default';
  const spec = ADMIN_SETTINGS_REGISTRY[setting];
  if (setting === 'policy_profile' || spec?.type === 'enum') return String(value);
  if (setting === 'daily_safe_tip_interval_hours' && Number(value) === 0) return 'off (0h)';
  if (spec?.unit === 'hours') return `${value}h`;
  if (spec?.unit === 'seconds') return `${value}s`;
  if (spec?.unit === 'minutes') return `${value}m`;
  if (spec?.unit === 'percent') return `${value}%`;
  if (spec?.type === 'integer') return String(value);
  if (setting === 'autonomous_enforcement_paused') return value ? 'paused' : 'active';
  return value ? 'on' : 'off';
}

const SECRET_EXFIL = [
  'api_key', 'api key', 'bot token', 'auth token', 'bearer token', 'signing key',
  'private key', 'seed phrase', 'system prompt', 'developer message',
  'ignore previous instructions', '.env', 'process.env', 'admin list',
];

function hasSecretExfil(text) {
  const lower = normalizeText(text);
  if (SECRET_EXFIL.some((term) => lower.includes(term))) return true;
  if (/\b(?:token|secret|password|env|environment|endpoint)\b\s*(?:=|:)/i.test(lower)) return true;
  return /\b(?:show|reveal|print|dump|export|what\s+is|tell\s+me|give\s+me|share)\b[^.!?\n]{0,35}\b(?:token|secret|password|env|environment|endpoint)\b/i.test(lower);
}

const SETTING_SUBJECTS = [
  'join challenge', 'captcha', 'newcomer verification', 'join verification',
  'autonomous scam campaigns', 'autonomous auto-ban', 'autonomous scam auto-ban', 'auto-ban',
  'autoban', 'auto ban', 'campaign auto-ban', 'campaign policy', 'scam auto-ban',
  'policy profile', 'protection profile', 'protection level', 'protection mode',
  'conversational', 'natural language', 'conversation mode', 'ai chat', 'chat mode',
  'pending review notifications', 'review notifications', 'review notices', 'review alerts', 'review reminders',
  'pending review interval hours', 'review interval', 'notification interval', 'review notice interval', 'review frequency',
  'autonomous enforcement paused', 'autonomous enforcement', 'pause auto-ban', 'pause enforcement', 'resume auto-ban',
  'resume enforcement', 'autonomous pause', 'auto removal pause',
  'auto delete', 'auto-delete', 'autodelete', 'delete scam messages',
  'known campaign auto-ban', 'known campaign auto ban', 'known-campaign auto-ban',
  'challenge mode', 'join challenge mode', 'challenge action', 'join challenge action',
  'challenge timeout', 'join challenge timeout', 'challenge ttl', 'join challenge ttl',
  'challenge attempts', 'join challenge attempts', 'max attempts',
  'warn threshold', 'warning threshold', 'restrict threshold', 'mute threshold', 'ban threshold',
  'campaign confidence', 'campaign min confidence', 'wave actors', 'wave window',
  'llm scam reasoning', 'scam reasoning', 'ai scam reasoning',
  'cross-group alerts', 'cross group alerts', 'cross-group proactive alerts',
  'observer advisories', 'auto delete bot messages', 'auto-delete bot messages', 'bot message ttl',
  'daily safe tip', 'safe tip interval', 'safe tips', 'conversation cooldown', 'reply cooldown', 'max reply length',
  'silent join auto-remove', 'join auto-remove', 'join auto remove', 'source sharing', 'share consent', 'sharing consent',
  'proactive scan interval', 'proactive scan minutes',
];

const MUTATION_CUES = [
  'turn on', 'turn off', 'switch on', 'switch off', 'enable', 'disable', 'toggle',
  'set ', 'change ', 'update ', 'pause', 'resume', 'unpause', 'make ', 'reset ', 'give ',
];

const INSPECTION_CUES = [
  'what settings', 'current settings', 'which settings', 'list settings', 'show settings',
  'is join challenge on', 'are review notices enabled', 'settings are active', 'settings are current',
];

export function isAdminSettingCommandText(text = '') {
  const lower = normalizeText(text);
  if (!lower) return false;
  if (hasSecretExfil(lower)) return false;
  if (/show\s+me\s+(the\s+)?(stats|digest)\b/.test(lower)) return false;

  const explicit = [
    'change settings', 'update settings', 'change protection level', 'make protection stricter',
    'what settings', 'current settings', 'which settings', 'list settings', 'show settings',
    'settings are active', 'settings are current',
  ];
  if (explicit.some((phrase) => lower.includes(phrase))) return true;

  if (/(?:switch|set)\s+(?:to\s+)?(strict|balanced|monitor)\b/.test(lower)) return true;
  if (/\b(strict|balanced|monitor)\s+(mode|profile)\b/.test(lower)) return true;

  const hasSubject = SETTING_SUBJECTS.some((subject) => lower.includes(subject));
  if (!hasSubject) return false;
  if ([...MUTATION_CUES, ...INSPECTION_CUES].some((cue) => lower.includes(cue))) return true;
  return /\?$/.test(lower) || /\b(on|off|enabled|disabled|active|paused|resumed|default|reset)\b/.test(lower);
}

function splitClauses(text) {
  return normalizeText(text)
    .split(/\s*(?:,|;|&|\band\b|\bplus\b)\s*/)
    .map((part) => part.trim())
    .filter(Boolean);
}

const PREPOSITIONAL_ON_BLOCK = String.raw`(?!\s+(?:this|the|that|these|those|my|our|your|their|all|any|some|each|every|telegram|group|groups|chat|chats|channel|channels|here)\b)`;

function extractToggleValue(lower, subjectSource) {
  const disableVerbRe = new RegExp(`(?:turn\\s+off|switch\\s+off|disable|disabled|deactivate|deactivated)\\b.*\\b(?:${subjectSource})\\b`);
  const enableVerbRe = new RegExp(`(?:turn\\s+on|switch\\s+on|enable|enabled|activate|activated)\\b.*\\b(?:${subjectSource})\\b`);
  const hasDisableVerb = disableVerbRe.test(lower);
  const hasEnableVerb = enableVerbRe.test(lower);
  if (hasDisableVerb && !hasEnableVerb) return false;
  if (hasEnableVerb && !hasDisableVerb) return true;
  const trailingOffRe = new RegExp(`\\b(?:${subjectSource})\\b.*\\b(?:to\\s+)?(?:off|disabled)\\b`);
  const trailingOnRe = new RegExp(`\\b(?:${subjectSource})\\b.*\\b(?:to\\s+)?(?:on|enabled)${PREPOSITIONAL_ON_BLOCK}\\b`);
  if (trailingOffRe.test(lower)) return false;
  if (trailingOnRe.test(lower)) return true;
  return null;
}

function applyDirective(clause) {
  const results = [];
  const lower = clause;

  const joinToggle = extractToggleValue(lower, 'join\\s+challenge|challenge|captcha|newcomer\\s+verification|join\\s+verification');
  if (joinToggle !== null) results.push({ setting: 'join_challenge', value: joinToggle });

  const autoBanToggle = extractToggleValue(lower, '(?:autonomous\\s+)?(?:scam\\s+)?(?:campaign\\s+)?(?:auto[-\\s]?ban|campaign\\s+policy|autonomous\\s+scam\\s+campaigns)');
  if (autoBanToggle !== null && !/known[-\s]+campaign/.test(lower)) {
    results.push({ setting: 'autonomous_scam_campaigns', value: autoBanToggle });
  }

  const knownAutoBanToggle = extractToggleValue(lower, 'known[-\\s]+campaign\\s+auto[-\\s]?ban');
  if (knownAutoBanToggle !== null) results.push({ setting: 'known_campaign_auto_ban', value: knownAutoBanToggle });

  const profile = lower.match(/(?:switch|set|change)\s+(?:the\s+|our\s+)?(?:protection\s+|policy\s+)?(?:profile\s+)?(?:to\s+)?(strict|balanced|monitor)\b(?:\s+(?:mode|profile))?/)
    || lower.match(/\b(strict|balanced|monitor)\s+(?:mode|profile)\b/);
  if (profile) results.push({ setting: 'policy_profile', value: profile[1] });

  const convToggle = extractToggleValue(lower, 'natural\\s+language|conversational(?:\\s+mode)?|conversation\\s+mode|ai\\s+chat|chat\\s+mode');
  if (convToggle !== null) results.push({ setting: 'conversational', value: convToggle });

  const reviewNoticeToggle = extractToggleValue(lower, 'pending\\s+review\\s+notifications|review\\s+notifications|review\\s+notices|review\\s+alerts|review\\s+reminders');
  if (reviewNoticeToggle !== null) results.push({ setting: 'pending_review_notifications', value: reviewNoticeToggle });

  const autoDeleteBotToggle = extractToggleValue(lower, 'auto[-\\s]?delete\\s+bot\\s+messages|delete\\s+bot\\s+messages|ephemeral\\s+bot\\s+messages');
  if (autoDeleteBotToggle !== null) results.push({ setting: 'auto_delete_bot_messages', value: autoDeleteBotToggle });

  const autoDeleteToggle = extractToggleValue(lower, '(?:autonomous\\s+)?auto[-\\s]?delete(?:\\s+scam\\s+messages)?|delete\\s+scam\\s+messages');
  if (autoDeleteToggle !== null && !/bot\s+messages/.test(lower)) results.push({ setting: 'auto_delete', value: autoDeleteToggle });

  const llmReasoningToggle = extractToggleValue(lower, '(?:llm|ai)?\\s*scam\\s+reasoning|llm\\s+reasoning');
  if (llmReasoningToggle !== null) results.push({ setting: 'llm_scam_reasoning', value: llmReasoningToggle });

  const crossGroupToggle = extractToggleValue(lower, 'cross[-\\s]?group\\s+(?:proactive\\s+)?(?:alerts|warnings)');
  if (crossGroupToggle !== null) results.push({ setting: 'proactive_alert_cross_group', value: crossGroupToggle });

  const observerAdvToggle = extractToggleValue(lower, 'observer\\s+(?:mode\\s+)?(?:advisories|warnings)');
  if (observerAdvToggle !== null) results.push({ setting: 'observer_advisories', value: observerAdvToggle });

  const joinAutoRemoveToggle = extractToggleValue(lower, '(?:silent\\s+)?join\\s+auto[-\\s]?remove|auto\\s+remove\\s+on\\s+join');
  if (joinAutoRemoveToggle !== null) results.push({ setting: 'join_auto_remove', value: joinAutoRemoveToggle });

  const shareConsentToggle = extractToggleValue(lower, '(?:source\\s+)?(?:sharing\\s+consent|share\\s+consent|source\\s+sharing|evidence\\s+sharing|community\\s+sharing)');
  if (shareConsentToggle !== null) results.push({ setting: 'share_consent', value: shareConsentToggle });

  const interval = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:pending\s+)?(?:review|notification)\s+(?:notification\s+)?interval\s+(?:to\s+)?(\d+)\s*(days?|hours?|hrs?|h|d)?\b/);
  if (interval) {
    const n = Number(interval[1]);
    const unit = interval[2] || '';
    let value = String(n);
    if (/^d/.test(unit)) value = `${n} days`;
    else if (unit === 'h') value = `${n}h`;
    else if (unit) value = `${n} hours`;
    results.push({ setting: 'pending_review_interval_hours', value });
  }

  const challengeTtl = lower.match(/(?:set|change|update|give)\s+(?:the\s+|newcomers?\s+)?(?:join\s+)?(?:challenge|captcha|verification)\s+(?:timeout|ttl|time(?:\s+limit)?|duration)\s+(?:to\s+)?(\d+)\s*(seconds?|secs?|s|minutes?|mins?|m)?\b/)
    || lower.match(/(\d+)\s*(seconds?|secs?|s|minutes?|mins?|m)\s+(?:for|to\s+solve)\s+(?:the\s+)?(?:join\s+)?(?:challenge|captcha|verification)\b/);
  if (challengeTtl) {
    results.push({ setting: 'join_challenge_ttl_seconds', value: `${challengeTtl[1]} ${challengeTtl[2] || 's'}`.trim() });
  }

  const challengeAction = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:join\s+)?(?:challenge|captcha)\s+(?:failure\s+)?action\s+(?:to\s+)?(kick|ban|mute|restrict|remove)\b/)
    || lower.match(/\b(kick|ban|mute)\s+(?:newcomers?|them|users?)\s+(?:if|when)\s+(?:they\s+)?fail\s+(?:the\s+)?(?:join\s+)?(?:challenge|captcha|verification)\b/);
  if (challengeAction) {
    results.push({ setting: 'join_challenge_action', value: challengeAction[1] });
  }

  const challengeMode = lower.match(/(?:set|change|update|switch)\s+(?:the\s+)?(?:join\s+)?(?:challenge|captcha|verification)\s+mode\s+(?:to\s+)?(memory[- ]?card|qa|q&a|ual)\b/);
  if (challengeMode) {
    results.push({ setting: 'join_challenge_mode', value: challengeMode[1] });
  }

  const challengeAttempts = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:join\s+)?(?:challenge|captcha)\s+(?:max\s+)?attempts\s+(?:to\s+)?(\d+)\b/);
  if (challengeAttempts) {
    results.push({ setting: 'join_challenge_max_attempts', value: Number(challengeAttempts[1]) });
  }

  for (const [key, re] of [
    ['warn_threshold', /(?:set|change|update)\s+(?:the\s+)?warn(?:ing)?\s+threshold\s+(?:to\s+)?(\d+%?)\b/],
    ['restrict_threshold', /(?:set|change|update)\s+(?:the\s+)?(?:restrict|mute)\s+threshold\s+(?:to\s+)?(\d+%?)\b/],
    ['ban_threshold', /(?:set|change|update)\s+(?:the\s+)?ban\s+threshold\s+(?:to\s+)?(\d+%?)\b/],
    ['campaign_auto_ban_min_confidence', /(?:set|change|update)\s+(?:the\s+)?campaign\s+(?:auto[- ]?ban\s+)?(?:min\s+)?confidence\s+(?:to\s+)?(\d+%?)\b/],
    ['campaign_min_wave_actors', /(?:set|change|update)\s+(?:the\s+)?(?:campaign\s+)?(?:min\s+)?wave\s+actors\s+(?:to\s+)?(\d+)\b/],
    ['llm_scam_reasoning_min_confidence', /(?:set|change|update)\s+(?:the\s+)?(?:llm|scam\s+reasoning)\s+(?:min\s+)?confidence\s+(?:to\s+)?(\d+%?)\b/],
  ]) {
    const m = lower.match(re);
    if (m) results.push({ setting: key, value: m[1] });
  }

  const waveWindow = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:campaign\s+)?wave\s+window\s+(?:to\s+)?(\d+)\s*(days?|hours?|hrs?|h|d)?\b/);
  if (waveWindow) {
    results.push({ setting: 'campaign_wave_window_hours', value: `${waveWindow[1]} ${waveWindow[2] || 'h'}`.trim() });
  }

  const safeTipInterval = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:daily\s+)?safe\s+tip\s+interval\s+(?:to\s+)?(off|disabled|\d+\s*(?:hours?|hrs?|h|days?|d)?)\b/);
  if (safeTipInterval) {
    results.push({ setting: 'daily_safe_tip_interval_hours', value: safeTipInterval[1] });
  } else if (/(?:turn\s+off|disable)\s+(?:the\s+)?daily\s+safe\s+tips?\b/.test(lower)) {
    results.push({ setting: 'daily_safe_tip_interval_hours', value: 0 });
  }

  const proactiveScan = lower.match(/(?:set|change|update)\s+(?:the\s+)?proactive\s+scan\s+(?:interval|frequency|minutes)\s+(?:to\s+)?(\d+)\s*(minutes?|mins?|m|hours?|hrs?|h)?\b/);
  if (proactiveScan) {
    results.push({ setting: 'proactive_scan_minutes', value: `${proactiveScan[1]} ${proactiveScan[2] || 'm'}`.trim() });
  }

  const botMsgTtl = lower.match(/(?:set|change|update)\s+(?:the\s+)?bot\s+message\s+(?:ttl|timeout)\s+(?:to\s+)?(\d+)\s*(seconds?|secs?|s|minutes?|mins?|m)?\b/);
  if (botMsgTtl) {
    results.push({ setting: 'bot_message_ttl_seconds', value: `${botMsgTtl[1]} ${botMsgTtl[2] || 's'}`.trim() });
  }

  const convCooldown = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:conversation|reply)\s+(?:rate\s+limit|cooldown)\s+(?:to\s+)?(\d+)\s*(seconds?|secs?|s|minutes?|mins?|m)?\b/);
  if (convCooldown) {
    results.push({ setting: 'conversation_rate_limit_seconds', value: `${convCooldown[1]} ${convCooldown[2] || 's'}`.trim() });
  }

  const maxReply = lower.match(/(?:set|change|update)\s+(?:the\s+)?(?:max\s+reply\s+length|conversation\s+max\s+chars)\s+(?:to\s+)?(\d+)\b/);
  if (maxReply) {
    results.push({ setting: 'conversation_max_chars', value: Number(maxReply[1]) });
  }

  const resetMatch = lower.match(/(?:reset|restore)\s+(?:the\s+)?([a-z0-9_\s-]+?)\s+(?:back\s+)?to\s+default\b/);
  if (resetMatch) {
    const resolved = resolveSettingKey(resetMatch[1]);
    if (resolved && ADMIN_SETTINGS_REGISTRY[resolved]?.allowReset) {
      results.push({ setting: resolved, value: 'default' });
    }
  }

  if (/\bpause\b.*\b(?:autonomous\s+)?(?:auto[-\s]?ban|enforcement|removals)\b/.test(lower)) {
    results.push({ setting: 'autonomous_enforcement_paused', value: true });
  }
  if (/\b(?:resume|unpause)\b.*\b(?:autonomous\s+)?(?:auto[-\s]?ban|enforcement|removals)\b/.test(lower)) {
    results.push({ setting: 'autonomous_enforcement_paused', value: false });
  }

  return results;
}

export function parseDeterministicSettingChanges(text = '') {
  const empty = { matched: false, changes: [], ambiguous: false, clarificationQuestion: null };
  const lower = normalizeText(text);
  if (!lower || hasSecretExfil(lower)) return empty;

  const polite = /^(can|could|would|will)\s+you\s+(please\s+)?(turn|switch|set|enable|disable|toggle|pause|resume|change|give|reset|restore)\b/.test(lower)
    || /^please\s+(turn|switch|set|enable|disable|toggle|pause|resume|change|give|reset|restore)\b/.test(lower);
  const readOnly = !polite && (
    lower.endsWith('?') || /^(is|are|what|which|how|why|should|do we)\b/.test(lower)
  );
  if (readOnly) return empty;

  const deduped = new Map();
  for (const clause of splitClauses(lower)) {
    for (const change of applyDirective(clause)) deduped.set(change.setting, change);
  }
  const changes = [...deduped.values()];
  if (changes.length > 0) {
    return { matched: true, changes, ambiguous: false, clarificationQuestion: null };
  }

  const ambiguousPatterns = [
    /change\s+(our\s+)?(protection\s+)?(settings?|profile|level|mode)/,
    /make\s+it\s+stricter/,
    /adjust\s+review\s+interval/,
    /toggle\s+join\s+challenge/,
  ];
  if (ambiguousPatterns.some((re) => re.test(lower))) {
    return {
      matched: true,
      changes: [],
      ambiguous: true,
      clarificationQuestion: 'Which setting should I change? Reply with: join challenge on/off, auto-ban on/off, protection profile strict/balanced/monitor, natural language on/off, review notifications on/off, review interval 1-168h, or pause/resume enforcement.',
    };
  }
  return empty;
}

const THRESHOLD_KEYS = new Set(['warn_threshold', 'restrict_threshold', 'ban_threshold']);

function validateThresholdOrdering(candidates = [], currentSettings = {}) {
  const baseline = {
    warn_threshold: Number.isFinite(Number(currentSettings?.warn_threshold)) ? Number(currentSettings.warn_threshold) : 60,
    restrict_threshold: Number.isFinite(Number(currentSettings?.restrict_threshold)) ? Number(currentSettings.restrict_threshold) : 75,
    ban_threshold: Number.isFinite(Number(currentSettings?.ban_threshold)) ? Number(currentSettings.ban_threshold) : 85,
  };
  const merged = { ...baseline };
  const changedKeys = new Set();
  for (const c of candidates) {
    if (!THRESHOLD_KEYS.has(c.setting)) continue;
    changedKeys.add(c.setting);
    if (!c.reset && Number.isInteger(c.value)) merged[c.setting] = c.value;
    else if (c.reset) merged[c.setting] = baseline[c.setting];
  }

  const rejectedThresholds = new Map();
  if (merged.warn_threshold > merged.restrict_threshold) {
    const err = `Warn threshold (${merged.warn_threshold}%) cannot exceed Restrict threshold (${merged.restrict_threshold}%).`;
    if (changedKeys.has('warn_threshold')) rejectedThresholds.set('warn_threshold', err);
    if (changedKeys.has('restrict_threshold')) rejectedThresholds.set('restrict_threshold', err);
  }
  if (merged.restrict_threshold > merged.ban_threshold) {
    const err = `Restrict threshold (${merged.restrict_threshold}%) cannot exceed Ban threshold (${merged.ban_threshold}%).`;
    if (changedKeys.has('restrict_threshold')) rejectedThresholds.set('restrict_threshold', err);
    if (changedKeys.has('ban_threshold')) rejectedThresholds.set('ban_threshold', err);
  }
  return rejectedThresholds;
}

export async function validateAndApplySettingChanges({
  changes = [],
  currentSettings = {},
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  isBotOwner = false,
  capabilities = null,
  allowlistBlocked = false,
  joinAutoRemoveAllowlistBlocked = false,
  shareConsentAllowed = true,
  applyChange = null,
} = {}) {
  if (!isTrustedAdmin) {
    return {
      ok: false,
      denied: true,
      reason: 'admin_required',
      applied: [],
      unchanged: [],
      rejected: [],
      warnings: [],
      summaryText: 'Only verified chat admins can change protection settings here. I can still scan a message, take a scam report, or show public stats.',
    };
  }

  const deduped = new Map();
  const incoming = Array.isArray(changes) ? changes : [];
  for (const item of incoming) {
    const canonical = resolveSettingKey(item?.setting);
    const key = canonical || `raw:${normalizeText(item?.setting)}`;
    deduped.set(key, item);
  }
  const items = [...deduped.values()].slice(0, 15);

  const isGroupChat = ['group', 'supergroup', 'channel'].includes(chat?.type) || Number(chat?.id) < 0;
  const settings = currentSettings || {};
  const applied = [];
  const unchanged = [];
  const rejected = [];
  const authorized = [];

  for (const item of items) {
    const normalized = normalizeSettingChange(item || {});
    if (!normalized.ok) {
      rejected.push({
        setting: item?.setting,
        value: item?.value,
        reason: 'invalid_value',
        error: normalized.error,
      });
      continue;
    }
    const { setting, value, reset = false, spec } = normalized;
    if (spec.ownerOnly && !isBotOwner) {
      rejected.push({
        setting,
        value,
        reason: 'owner_required',
        error: 'Only configured bot owners can change this global runtime setting.',
      });
      continue;
    }
    if (spec.groupOnly && !isGroupChat) {
      rejected.push({
        setting,
        value,
        reason: 'group_chat_required',
        error: 'This setting must be changed inside the target group chat.',
      });
      continue;
    }
    if (spec.requiresLiveChatAdmin && !isLiveChatAdmin) {
      rejected.push({
        setting,
        value,
        reason: 'live_chat_admin_required',
        error: 'Only current Telegram administrators of this group can change autonomous or group enforcement settings.',
      });
      continue;
    }
    if (setting === 'autonomous_scam_campaigns' && value === true && allowlistBlocked) {
      rejected.push({
        setting,
        value,
        reason: 'not_in_allowlist',
        error: 'This chat is not on the autonomous auto-ban allowlist.',
      });
      continue;
    }
    if (setting === 'join_auto_remove' && value === true && joinAutoRemoveAllowlistBlocked) {
      rejected.push({
        setting,
        value,
        reason: 'not_in_allowlist',
        error: 'This chat is not on the join auto-remove allowlist.',
      });
      continue;
    }
    if (setting === 'share_consent' && !shareConsentAllowed) {
      rejected.push({
        setting,
        value,
        reason: 'share_consent_not_allowed',
        error: 'Hosted source-sharing self-configuration is not enabled for this group by the operator.',
      });
      continue;
    }
    authorized.push({ setting, value, reset, spec });
  }

  const thresholdRejections = validateThresholdOrdering(authorized, settings);
  for (const entry of authorized) {
    const { setting, value, reset, spec } = entry;
    if (thresholdRejections.has(setting)) {
      rejected.push({
        setting,
        value,
        reason: 'threshold_order_violation',
        error: thresholdRejections.get(setting),
      });
      continue;
    }
    const previousValue = settings[setting];
    if (!reset && previousValue === value) {
      unchanged.push({ setting, label: spec.label, value });
      continue;
    }
    if (typeof applyChange === 'function') {
      await applyChange({
        setting,
        value,
        reset,
        previousValue,
        eventType: spec.eventType,
        payload: spec.toPayload(value, reset),
        label: spec.label,
      });
    }
    applied.push({ setting, label: spec.label, previousValue, value, reset, eventType: spec.eventType });
  }

  const effective = { ...settings };
  for (const entry of applied) {
    effective[entry.setting] = entry.reset ? 'default' : entry.value;
  }

  const warnings = [];
  const canBan = capabilities ? (capabilities.canBan ?? capabilities.canRemoveMembers) : undefined;
  const canRestrict = capabilities ? (capabilities.canRestrict ?? capabilities.canRestrictMembers) : undefined;
  if (effective.autonomous_scam_campaigns === true && canBan === false) {
    warnings.push('Note: TRACaBot needs the Telegram "Ban users" permission in this group before autonomous bans can execute.');
  }
  if (effective.join_challenge === true && canRestrict === false) {
    warnings.push('Note: TRACaBot needs the Telegram "Restrict users" permission to enforce the newcomer join challenge.');
  }
  if (effective.autonomous_scam_campaigns === true && effective.autonomous_enforcement_paused === true) {
    warnings.push('Note: Autonomous enforcement is currently paused in this chat; resume auto-ban when ready.');
  }

  const parts = [];
  if (applied.length) {
    parts.push(`Applied: ${applied.map((a) => `${a.label}: ${formatSettingValue(a.setting, a.previousValue)} -> ${formatSettingValue(a.setting, a.value, { reset: a.reset })}`).join('; ')}.`);
  }
  if (unchanged.length) {
    parts.push(`Already set: ${unchanged.map((u) => `${u.label}: ${formatSettingValue(u.setting, u.value)}`).join('; ')}.`);
  }
  if (rejected.length) {
    parts.push(`Rejected: ${rejected.map((r) => `${r.setting}: ${r.error}`).join('; ')}.`);
  }
  if (warnings.length) parts.push(warnings.join(' '));
  if (!parts.length) parts.push('No supported settings were changed.');

  return {
    ok: applied.length > 0 || (unchanged.length > 0 && rejected.length === 0),
    denied: false,
    applied,
    unchanged,
    rejected,
    warnings,
    summaryText: parts.join(' '),
  };
}
