import { createHash, sign, verify } from 'node:crypto';
import { isIP } from 'node:net';

export const HOSTNAME_ADVISORY_SCHEMA = 'tracabot-hostname-advisory-v0.1';

export const HOSTNAME_ADVISORY_STATES = Object.freeze([
  'active',
  'withdrawn',
  'expired',
  'no_advisory',
  'invalid',
  'unavailable'
]);

const DEFAULT_AUDIENCE = 'tracabot-community-advisory';
const DEFAULT_LIMITATIONS = Object.freeze([
  'Reviewed exact-hostname context advisory only; unknown safety is not safe.',
  'Never an automatic enforcement or ban instruction.',
  'Multiple issuers remain separately attributed; contradictions are shown, not adjudicated.'
]);

/**
 * Return the canonical exact hostname, or '' when the input is not a safe
 * exact DNS hostname. This never strips www, expands a parent domain, or
 * matches subdomains.
 */
export function canonicalExactHostname(value = '') {
  if (typeof value !== 'string' || value.length === 0) return '';
  if (/[\s\u0000-\u001f\u007f]/.test(value)) return '';
  if (value.includes('://') || /[@/?#:*]/.test(value)) return '';
  if (!/^[a-z0-9.-]+$/.test(value)) return '';

  let host = value;
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.endsWith('.') || host.includes('..')) return '';
  if (host.length > 253) return '';
  if (isIP(host) !== 0) return '';
  if (host === 'localhost') return '';

  const labels = host.split('.');
  if (labels.length < 2) return '';
  if (labels.some((label) => label.length === 0 || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) {
    return '';
  }

  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9]{2,59}$/.test(tld)) return '';

  return host;
}

function canonicalJson(value) {
  if (value === undefined || value === null) return 'null';
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function signPayload(unsignedPayload, privateKeyPem) {
  const data = Buffer.from(canonicalJson(unsignedPayload), 'utf8');
  return sign(null, data, privateKeyPem).toString('base64');
}

function verifyPayload(unsignedPayload, publicKeyPem, signature) {
  const data = Buffer.from(canonicalJson(unsignedPayload), 'utf8');
  return verify(null, data, publicKeyPem, Buffer.from(signature, 'base64'));
}

function invalidAdvisory(reason) {
  return { valid: false, state: 'invalid', reason, canAutoEnforce: false };
}

export function createReviewedHostnameAdvisory(options = {}) {
  const {
    hostname = '',
    reviewEvent = null,
    evidenceRootIds = [],
    issuerDid = '',
    audience = DEFAULT_AUDIENCE,
    classification = 'phishing_host',
    ttlDays = 30,
    revision = 1,
    state = 'active',
    correctsAdvisoryId = '',
    advisoryId = '',
    privateKeyPem = '',
    keyId = '',
    now = Date.now()
  } = options;

  const canonicalHost = canonicalExactHostname(hostname);
  if (!canonicalHost) throw new Error('Invalid exact hostname');

  if (state !== 'active' && state !== 'withdrawn') {
    throw new Error('Hostname advisory state must be active or withdrawn');
  }
  if (!Number.isInteger(revision) || revision < 1) {
    throw new Error('Hostname advisory revision must be an integer >= 1');
  }
  for (const value of [issuerDid, keyId, audience, privateKeyPem]) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error('issuerDid, keyId, audience, and privateKeyPem are required');
    }
  }
  if (state === 'active') {
    if (reviewEvent?.event_type !== 'review_upheld' || reviewEvent?.payload?.admin_verified !== true) {
      throw new Error('Reviewed moderator approval is required for active hostname advisory');
    }
  }

  const rootIds = (Array.isArray(evidenceRootIds) ? evidenceRootIds : [])
    .filter(Boolean)
    .map((id) => String(id));
  const sortedUniqueRootIds = [...new Set(rootIds)].sort();
  const evidenceDigest = `sha256:${createHash('sha256')
    .update(sortedUniqueRootIds.join('|'))
    .digest('hex')}`;

  const ttl = Math.max(1, Number(ttlDays) || 30);
  const issuedAtMs = new Date(now).getTime();
  const unsignedPayload = {
    schemaVersion: HOSTNAME_ADVISORY_SCHEMA,
    advisoryId: advisoryId || `adv_${createHash('sha256').update(`${issuerDid}:${canonicalHost}:${audience}`).digest('hex').slice(0, 24)}`,
    subject: {
      type: 'exact_hostname',
      hostname: canonicalHost
    },
    issuerDid,
    keyId,
    audience,
    classification: String(classification || 'phishing_host'),
    state,
    revision,
    issuedAt: new Date(issuedAtMs).toISOString(),
    expiresAt: new Date(issuedAtMs + ttl * 86400000).toISOString(),
    evidenceDigest,
    correctsAdvisoryId: String(correctsAdvisoryId || ''),
    canAutoEnforce: false,
    limitations: [
      'Reviewed exact-hostname context advisory only; unknown safety is not safe; never an automatic enforcement or ban instruction.'
    ]
  };

  return {
    ...unsignedPayload,
    signature: signPayload(unsignedPayload, privateKeyPem)
  };
}

export function verifyHostnameAdvisory(advisory, options = {}) {
  const {
    expectedHostname = '',
    expectedAudience = DEFAULT_AUDIENCE,
    trustedIssuers = {},
    now = Date.now()
  } = options;

  if (!advisory || typeof advisory !== 'object' || Array.isArray(advisory)) {
    return invalidAdvisory('invalid_advisory');
  }
  if (advisory.schemaVersion !== HOSTNAME_ADVISORY_SCHEMA) return invalidAdvisory('unsupported_schema');
  if (advisory.canAutoEnforce !== false) return invalidAdvisory('auto_enforcement_not_allowed');

  const subject = advisory.subject;
  const subjectHost = canonicalExactHostname(subject?.hostname);
  if (!subjectHost || subjectHost !== subject?.hostname || subject?.type !== 'exact_hostname') {
    return invalidAdvisory('invalid_subject');
  }
  if (expectedHostname) {
    if (canonicalExactHostname(expectedHostname) !== subject.hostname) {
      return invalidAdvisory('subject_mismatch');
    }
  }
  if (expectedAudience !== advisory.audience) return invalidAdvisory('audience_mismatch');
  if (!Number.isInteger(advisory.revision) || advisory.revision < 1) {
    return invalidAdvisory('invalid_revision');
  }

  const issuedAt = Date.parse(advisory.issuedAt);
  const expiresAt = Date.parse(advisory.expiresAt);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) || expiresAt <= issuedAt) {
    return invalidAdvisory('invalid_validity_window');
  }

  const trust = trustedIssuers?.[advisory.issuerDid];
  if (trust === undefined || trust === null) return invalidAdvisory('untrusted_issuer');

  let publicKeyPem = '';
  if (typeof trust === 'string') {
    publicKeyPem = trust;
  } else if (typeof trust === 'object' && !Array.isArray(trust)) {
    if (!Array.isArray(trust.keyIds) || !trust.keyIds.includes(advisory.keyId)) {
      return invalidAdvisory('untrusted_issuer');
    }
    publicKeyPem = typeof trust.publicKeyPem === 'string' ? trust.publicKeyPem : '';
  }
  if (!publicKeyPem) return invalidAdvisory('untrusted_issuer');

  const { signature, ...unsigned } = advisory;
  let signatureValid = false;
  try {
    signatureValid = verifyPayload(unsigned, publicKeyPem, signature);
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) return invalidAdvisory('invalid_signature');

  if (advisory.state === 'withdrawn') {
    return { valid: true, state: 'withdrawn', advisory, canAutoEnforce: false };
  }
  if (advisory.state !== 'active') return invalidAdvisory('invalid_state');
  if (expiresAt <= now) {
    return { valid: true, state: 'expired', advisory, canAutoEnforce: false };
  }
  return { valid: true, state: 'active', advisory, canAutoEnforce: false };
}

export function evaluateHostnameAdvisorySet(advisories = [], options = {}) {
  const {
    hostname = '',
    expectedAudience = DEFAULT_AUDIENCE,
    trustedIssuers = {},
    lookupAvailable = true,
    now = Date.now()
  } = options;

  const exactHost = canonicalExactHostname(hostname);

  if (lookupAvailable === false) {
    return {
      state: 'unavailable',
      hostname: exactHost,
      activeAdvisories: [],
      withdrawnAdvisories: [],
      expiredAdvisories: [],
      invalidCount: 0,
      contradictions: [],
      canAutoEnforce: false,
      limitations: [...DEFAULT_LIMITATIONS]
    };
  }

  if (!exactHost) {
    return {
      state: 'invalid',
      hostname: '',
      activeAdvisories: [],
      withdrawnAdvisories: [],
      expiredAdvisories: [],
      invalidCount: 0,
      contradictions: [],
      canAutoEnforce: false,
      limitations: [...DEFAULT_LIMITATIONS]
    };
  }

  const list = Array.isArray(advisories) ? advisories : [];
  let invalidCount = 0;
  const winners = new Map();

  for (const item of list) {
    const result = verifyHostnameAdvisory(item, {
      expectedHostname: exactHost,
      expectedAudience,
      trustedIssuers,
      now
    });
    if (!result.valid) {
      invalidCount += 1;
      continue;
    }

    const key = `${result.advisory.issuerDid}::${result.advisory.advisoryId}`;
    const current = winners.get(key);
    if (!current) {
      winners.set(key, result);
      continue;
    }
    if (result.advisory.revision > current.advisory.revision) {
      winners.set(key, result);
    } else if (
      result.advisory.revision === current.advisory.revision
      && current.state !== 'withdrawn'
      && result.state === 'withdrawn'
    ) {
      winners.set(key, result);
    }
  }

  const activeAdvisories = [];
  const withdrawnAdvisories = [];
  const expiredAdvisories = [];

  for (const result of winners.values()) {
    const advisory = result.advisory;
    let effectiveState = 'invalid';
    if (advisory.state === 'withdrawn') {
      effectiveState = 'withdrawn';
    } else if (advisory.state === 'active' && Date.parse(advisory.expiresAt) <= now) {
      effectiveState = 'expired';
    } else if (advisory.state === 'active') {
      effectiveState = 'active';
    }

    if (effectiveState === 'active') activeAdvisories.push(advisory);
    else if (effectiveState === 'withdrawn') withdrawnAdvisories.push(advisory);
    else if (effectiveState === 'expired') expiredAdvisories.push(advisory);
  }

  const activeIssuers = [...new Set(activeAdvisories.map((item) => item.issuerDid))].sort();
  const withdrawnIssuers = [...new Set(withdrawnAdvisories.map((item) => item.issuerDid))].sort();
  const contradictions = activeIssuers.length > 0 && withdrawnIssuers.length > 0
    ? [{ host: exactHost, activeIssuers, withdrawnIssuers }]
    : [];

  let state = 'no_advisory';
  if (activeAdvisories.length > 0) state = 'active';
  else if (withdrawnAdvisories.length > 0) state = 'withdrawn';
  else if (expiredAdvisories.length > 0) state = 'expired';

  return {
    state,
    hostname: exactHost,
    activeAdvisories,
    withdrawnAdvisories,
    expiredAdvisories,
    invalidCount,
    contradictions,
    canAutoEnforce: false,
    limitations: [...DEFAULT_LIMITATIONS]
  };
}
