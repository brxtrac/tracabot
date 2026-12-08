import { createHash } from 'node:crypto';
import { normalizeExactHostname } from './campaign-detector.js';

export const PUBLIC_USER_HASH_PREFIX = 'tg_uid_sha256:v1:';
export const PUBLIC_ALIAS_HASH_PREFIX = 'tg_alias_sha256:v1:';
export const PUBLIC_USER_HASH_DOMAIN = 'tracabot:v1:telegram:user:';
export const PUBLIC_ALIAS_HASH_DOMAIN = 'tracabot:v1:telegram:alias:';

export const DEFAULT_PUBLIC_CONTEXT_GRAPH = '0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot';
export const DEFAULT_CURATOR_ISSUER = 'did:dkg:agent:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad';

export const PUBLIC_USER_HASH_RE = /^tg_uid_sha256:v1:[a-f0-9]{64}$/;
export const PUBLIC_ALIAS_HASH_RE = /^tg_alias_sha256:v1:[a-f0-9]{64}$/;

const USER_ID_RE = /^[1-9]\d{0,19}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const WALLET_RE = /^(?:0x[a-fA-F0-9]{40}|(?:bc1|BC1)[ac-hj-np-zAC-HJ-NP-Z02-9]{25,62}|T[1-9A-HJ-NP-Za-km-z]{33}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|[1-9A-HJ-NP-Za-km-z]{32,44})$/;

function sha256Hex(value = '') {
  return createHash('sha256').update(String(value), 'utf8').digest('hex');
}

/**
 * Normalize a numeric Telegram user ID; returns empty string for non-numeric or invalid IDs.
 */
export function normalizeTelegramUserId(value = '') {
  const trimmed = String(value ?? '').trim();
  return USER_ID_RE.test(trimmed) ? trimmed : '';
}

/**
 * Normalize a Telegram handle/alias (NFKC, lowercase, no leading @, keep letters/digits/_/-).
 */
export function normalizeTelegramAlias(value = '') {
  const normalized = String(value ?? '')
    .normalize('NFKC')
    .toLowerCase()
    .trim()
    .replace(/^@+/, '')
    .replace(/[^\p{L}\p{N}_-]/gu, '');
  return normalized.length >= 2 ? normalized.slice(0, 128) : '';
}

/**
 * Compute the keyless deterministic public SHA-256 token for a Telegram user ID.
 * External agents use this exact formula to query shared graph records without private keys.
 */
export function publicTelegramUserHash(userId = '') {
  const trimmed = String(userId ?? '').trim();
  if (PUBLIC_USER_HASH_RE.test(trimmed)) return trimmed;
  const normalized = normalizeTelegramUserId(trimmed);
  if (!normalized) return '';
  return `${PUBLIC_USER_HASH_PREFIX}${sha256Hex(`${PUBLIC_USER_HASH_DOMAIN}${normalized}`)}`;
}

/**
 * Compute the keyless deterministic public SHA-256 token for a Telegram alias/username.
 */
export function publicTelegramAliasHash(alias = '') {
  const trimmed = String(alias ?? '').trim();
  if (PUBLIC_ALIAS_HASH_RE.test(trimmed)) return trimmed;
  const normalized = normalizeTelegramAlias(trimmed);
  if (!normalized) return '';
  return `${PUBLIC_ALIAS_HASH_PREFIX}${sha256Hex(`${PUBLIC_ALIAS_HASH_DOMAIN}${normalized}`)}`;
}

/**
 * Normalize a domain or URL into a canonical lowercase domain without leading www.
 */
export function normalizePublicDomain(value = '') {
  const raw = String(value ?? '').trim();
  if (!raw) return '';
  let host = raw;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    try {
      const parsed = new URL(host);
      if (parsed.username || parsed.password) return '';
      host = parsed.hostname;
    } catch {
      return '';
    }
  }
  const exact = normalizeExactHostname(host);
  if (!exact) return '';
  const candidate = exact.replace(/^www\./, '');
  return DOMAIN_RE.test(candidate) ? candidate : '';
}

/**
 * Normalize a crypto wallet address (lowercases EVM 0x40; preserves case-sensitive chains).
 */
export function normalizePublicWallet(value = '') {
  const trimmed = String(value ?? '').trim();
  if (!WALLET_RE.test(trimmed)) return '';
  if (/^0x[a-fA-F0-9]{40}$/.test(trimmed)) return trimmed.toLowerCase();
  return trimmed;
}

export const PUBLIC_HASH_SPEC = Object.freeze({
  user: Object.freeze({
    prefix: PUBLIC_USER_HASH_PREFIX,
    algorithm: 'sha256',
    domainSeparator: PUBLIC_USER_HASH_DOMAIN,
    normalization: 'trim -> numeric regex /^[1-9]\\d{0,19}$/',
    formula: 'tg_uid_sha256:v1: + hex(sha256("tracabot:v1:telegram:user:" + userId))',
    predicate: 'https://tracabot.org/ontology#publicTargetHash'
  }),
  alias: Object.freeze({
    prefix: PUBLIC_ALIAS_HASH_PREFIX,
    algorithm: 'sha256',
    domainSeparator: PUBLIC_ALIAS_HASH_DOMAIN,
    normalization: 'NFKC -> lowercase -> trim -> strip leading @ -> strip [^\\p{L}\\p{N}_-] -> len >= 2',
    formula: 'tg_alias_sha256:v1: + hex(sha256("tracabot:v1:telegram:alias:" + normalizedAlias))',
    predicate: 'https://tracabot.org/ontology#publicAliasHash'
  })
});
