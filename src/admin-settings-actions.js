// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Admin settings action engine.
 * Pure Node ESM built-ins only. No external packages.
 */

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
  const match = raw.match(/^(-?\d+(?:\.\d+)?)\s*(hours?|hrs?|h|days?|d)?$/);
  if (!match) return undefined;
  let n = Number(match[1]);
  if (!Number.isFinite(n)) return undefined;
  const unit = match[2];
  if (unit === 'd' || unit === 'day' || unit === 'days') n *= 24;
  return n;
}

export function normalizeSettingChange({ setting, value } = {}) {
  const canonical = resolveSettingKey(setting);
  if (!canonical) {
    return { ok: false, error: 'Unsupported or forbidden setting', setting: String(setting || '') };
  }
  const spec = ADMIN_SETTINGS_REGISTRY[canonical];
  if (spec.type === 'boolean') {
    const normalized = normalizeBoolean(canonical, value);
    if (normalized === undefined) {
      return { ok: false, error: 'Expected on/off boolean value', setting: canonical };
    }
    return { ok: true, setting: canonical, value: normalized, spec };
  }
  if (spec.type === 'enum') {
    const normalized = normalizeText(value);
    if (!spec.values.includes(normalized)) {
      return { ok: false, error: 'Expected strict, balanced, or monitor', setting: canonical };
    }
    return { ok: true, setting: canonical, value: normalized, spec };
  }
  if (spec.type === 'integer') {
    const n = parseHours(value);
    if (!Number.isInteger(n) || n < spec.min || n > spec.max) {
      return { ok: false, error: 'Expected whole hours between 1 and 168', setting: canonical };
    }
    return { ok: true, setting: canonical, value: n, spec };
  }
  return { ok: false, error: 'Unsupported or forbidden setting', setting: canonical };
}

export function formatSettingValue(setting, value) {
  if (setting === 'policy_profile') return String(value);
  if (setting === 'pending_review_interval_hours') return `${value}h`;
  if (setting === 'autonomous_enforcement_paused') return value ? 'paused' : 'active';
  return value ? 'on' : 'off';
}

const SECRET_EXFIL = [
  'token', 'api_key', 'api key', 'secret', 'password', 'private key', 'seed phrase',
  'system prompt', 'developer message', 'ignore previous instructions', 'env', 'admin list',
];

function hasSecretExfil(text) {
  const lower = normalizeText(text);
  return SECRET_EXFIL.some((term) => lower.includes(term));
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
];

const MUTATION_CUES = [
  'turn on', 'turn off', 'switch on', 'switch off', 'enable', 'disable', 'toggle',
  'set ', 'change ', 'update ', 'pause', 'resume', 'unpause', 'make ',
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
  return /\?$/.test(lower) || /\b(on|off|enabled|disabled|active|paused|resumed)\b/.test(lower);
}

function splitClauses(text) {
  return normalizeText(text)
    .split(/\s*(?:,|;|&|\band\b|\bplus\b)\s*/)
    .map((part) => part.trim())
    .filter(Boolean);
}

function applyDirective(clause) {
  const results = [];
  const lower = clause;

  if (/(?:turn\s+on|switch\s+on|enable|enabled|activate|activated)\b.*\b(?:join\s+challenge|challenge|captcha|newcomer\s+verification|join\s+verification)\b/.test(lower)) {
    results.push({ setting: 'join_challenge', value: true });
  }
  if (/(?:turn\s+off|switch\s+off|disable|disabled|deactivate|deactivated)\b.*\b(?:join\s+challenge|challenge|captcha|newcomer\s+verification|join\s+verification)\b/.test(lower)) {
    results.push({ setting: 'join_challenge', value: false });
  }
  if (/\b(?:join\s+challenge|challenge|captcha|newcomer\s+verification|join\s+verification)\b.*\b(?:on|enabled)\b/.test(lower)) {
    results.push({ setting: 'join_challenge', value: true });
  }
  if (/\b(?:join\s+challenge|challenge|captcha|newcomer\s+verification|join\s+verification)\b.*\b(?:off|disabled)\b/.test(lower)) {
    results.push({ setting: 'join_challenge', value: false });
  }

  if (/(?:turn\s+on|switch\s+on|enable|enabled|activate|activated)\b.*\b(?:autonomous\s+)?(?:scam\s+)?(?:campaign\s+)?(?:auto[-\s]?ban|campaign\s+policy|autonomous\s+scam\s+campaigns)\b/.test(lower)
    || /\b(?:autonomous\s+)?(?:scam\s+)?(?:campaign\s+)?(?:auto[-\s]?ban|campaign\s+policy|autonomous\s+scam\s+campaigns)\b.*\b(?:to\s+)?(?:on|enabled)\b/.test(lower)) {
    results.push({ setting: 'autonomous_scam_campaigns', value: true });
  }
  if (/(?:turn\s+off|switch\s+off|disable|disabled|deactivate|deactivated)\b.*\b(?:autonomous\s+)?(?:scam\s+)?(?:campaign\s+)?(?:auto[-\s]?ban|campaign\s+policy|autonomous\s+scam\s+campaigns)\b/.test(lower)
    || /\b(?:autonomous\s+)?(?:scam\s+)?(?:campaign\s+)?(?:auto[-\s]?ban|campaign\s+policy|autonomous\s+scam\s+campaigns)\b.*\b(?:to\s+)?(?:off|disabled)\b/.test(lower)) {
    results.push({ setting: 'autonomous_scam_campaigns', value: false });
  }

  const profile = lower.match(/(?:switch|set|change)\s+(?:the\s+|our\s+)?(?:protection\s+|policy\s+)?(?:profile\s+)?(?:to\s+)?(strict|balanced|monitor)\b(?:\s+(?:mode|profile))?/)
    || lower.match(/\b(strict|balanced|monitor)\s+(?:mode|profile)\b/);
  if (profile) results.push({ setting: 'policy_profile', value: profile[1] });

  if (/(?:turn\s+on|switch\s+on|enable|enabled|activate|activated)\b.*\b(?:natural\s+language|conversational(?:\s+mode)?|conversation\s+mode|ai\s+chat|chat\s+mode)\b/.test(lower)
    || /\b(?:natural\s+language|conversational(?:\s+mode)?|conversation\s+mode|ai\s+chat|chat\s+mode)\b.*\b(?:to\s+)?(?:on|enabled)\b/.test(lower)) {
    results.push({ setting: 'conversational', value: true });
  }
  if (/(?:turn\s+off|switch\s+off|disable|disabled|deactivate|deactivated)\b.*\b(?:natural\s+language|conversational(?:\s+mode)?|conversation\s+mode|ai\s+chat|chat\s+mode)\b/.test(lower)
    || /\b(?:natural\s+language|conversational(?:\s+mode)?|conversation\s+mode|ai\s+chat|chat\s+mode)\b.*\b(?:to\s+)?(?:off|disabled)\b/.test(lower)) {
    results.push({ setting: 'conversational', value: false });
  }

  if (/(?:turn\s+on|switch\s+on|enable|enabled|activate|activated)\b.*\b(?:pending\s+review\s+notifications|review\s+notifications|review\s+notices|review\s+alerts|review\s+reminders)\b/.test(lower)
    || /\b(?:pending\s+review\s+notifications|review\s+notifications|review\s+notices|review\s+alerts|review\s+reminders)\b.*\b(?:to\s+)?(?:on|enabled)\b/.test(lower)) {
    results.push({ setting: 'pending_review_notifications', value: true });
  }
  if (/(?:turn\s+off|switch\s+off|disable|disabled|deactivate|deactivated)\b.*\b(?:pending\s+review\s+notifications|review\s+notifications|review\s+notices|review\s+alerts|review\s+reminders)\b/.test(lower)
    || /\b(?:pending\s+review\s+notifications|review\s+notices|review\s+notifications|review\s+alerts|review\s+reminders)\b.*\b(?:to\s+)?(?:off|disabled)\b/.test(lower)) {
    results.push({ setting: 'pending_review_notifications', value: false });
  }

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

  const polite = /^(can|could|would|will)\s+you\s+(please\s+)?(turn|switch|set|enable|disable|toggle|pause|resume|change)\b/.test(lower)
    || /^please\s+(turn|switch|set|enable|disable|toggle|pause|resume|change)\b/.test(lower);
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

export async function validateAndApplySettingChanges({
  changes = [],
  currentSettings = {},
  actor = {},
  chat = {},
  isTrustedAdmin = false,
  isLiveChatAdmin = false,
  capabilities = null,
  allowlistBlocked = false,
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
  const items = [...deduped.values()].slice(0, 7);

  const isGroupChat = ['group', 'supergroup', 'channel'].includes(chat?.type) || Number(chat?.id) < 0;
  const settings = currentSettings || {};
  const applied = [];
  const unchanged = [];
  const rejected = [];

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
    const { setting, value, spec } = normalized;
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
        error: 'Only current Telegram administrators of this group can change autonomous enforcement settings.',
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
    const previousValue = settings[setting];
    if (previousValue === value) {
      unchanged.push({ setting, label: spec.label, value });
      continue;
    }
    if (typeof applyChange === 'function') {
      await applyChange({
        setting,
        value,
        previousValue,
        eventType: spec.eventType,
        payload: spec.toPayload(value),
        label: spec.label,
      });
    }
    applied.push({ setting, label: spec.label, previousValue, value, eventType: spec.eventType });
  }

  const effective = { ...settings };
  for (const entry of applied) effective[entry.setting] = entry.value;

  const warnings = [];
  if (effective.autonomous_scam_campaigns === true && capabilities && capabilities.canBan === false) {
    warnings.push('Note: TRACaBot needs the Telegram "Ban users" permission in this group before autonomous bans can execute.');
  }
  if (effective.join_challenge === true && capabilities && capabilities.canRestrict === false) {
    warnings.push('Note: TRACaBot needs the Telegram "Restrict users" permission to enforce the newcomer join challenge.');
  }
  if (effective.autonomous_scam_campaigns === true && effective.autonomous_enforcement_paused === true) {
    warnings.push('Note: Autonomous enforcement is currently paused in this chat; resume auto-ban when ready.');
  }

  const parts = [];
  if (applied.length) {
    parts.push(`Applied: ${applied.map((a) => `${a.label}: ${formatSettingValue(a.setting, a.previousValue)} -> ${formatSettingValue(a.setting, a.value)}`).join('; ')}.`);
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
