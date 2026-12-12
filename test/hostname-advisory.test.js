import { createHash, generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  HOSTNAME_ADVISORY_SCHEMA,
  HOSTNAME_ADVISORY_STATES,
  canonicalExactHostname,
  createReviewedHostnameAdvisory,
  evaluateHostnameAdvisorySet,
  verifyHostnameAdvisory
} from '../src/hostname-advisory.js';

const AUDIENCE = 'tracabot-community-advisory';
const NOW = 1700000000000;

function createIssuer(label) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    did: `did:dkg:agent:community-${label}`,
    keyId: `key-community-${label}`,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString()
  };
}

const issuerA = createIssuer('a');
const issuerB = createIssuer('b');

function activeReviewEvent() {
  return {
    event_type: 'review_upheld',
    payload: {
      admin_verified: true,
      reviewer_role: 'admin'
    }
  };
}

function trustFor(issuer, overrides = {}) {
  return {
    [issuer.did]: {
      publicKeyPem: issuer.publicKeyPem,
      keyIds: [issuer.keyId],
      ...overrides
    }
  };
}

function makeAdvisory(issuer, overrides = {}) {
  return createReviewedHostnameAdvisory({
    hostname: 'phish.example',
    reviewEvent: activeReviewEvent(),
    evidenceRootIds: ['event-2', 'event-1', 'event-1'],
    issuerDid: issuer.did,
    keyId: issuer.keyId,
    audience: AUDIENCE,
    privateKeyPem: issuer.privateKeyPem,
    ttlDays: 30,
    now: NOW,
    ...overrides
  });
}

function assertInvalid(result, reason) {
  assert.equal(result.valid, false);
  assert.equal(result.state, 'invalid');
  assert.equal(result.canAutoEnforce, false);
  if (reason) assert.equal(result.reason, reason);
}

test('1. reviewed exact-host advisory verifies active for an unrelated community', () => {
  assert.deepEqual(HOSTNAME_ADVISORY_STATES, [
    'active',
    'withdrawn',
    'expired',
    'no_advisory',
    'invalid',
    'unavailable'
  ]);
  assert.ok(Object.isFrozen(HOSTNAME_ADVISORY_STATES));

  const advisory = makeAdvisory(issuerA);
  assert.equal(advisory.schemaVersion, HOSTNAME_ADVISORY_SCHEMA);
  assert.match(advisory.advisoryId, /^adv_[a-f0-9]{24}$/);
  assert.equal(advisory.subject.type, 'exact_hostname');
  assert.equal(advisory.subject.hostname, 'phish.example');
  assert.equal(advisory.canAutoEnforce, false);
  assert.equal(
    advisory.evidenceDigest,
    `sha256:${createHash('sha256').update('event-1|event-2').digest('hex')}`
  );
  assert.equal(typeof advisory.signature, 'string');
  assert.ok(advisory.signature.length > 0);

  const result = verifyHostnameAdvisory(advisory, {
    expectedHostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers: trustFor(issuerA),
    now: NOW
  });
  assert.equal(result.valid, true);
  assert.equal(result.state, 'active');
  assert.equal(result.canAutoEnforce, false);
  assert.equal(result.advisory, advisory);

  const communityB = evaluateHostnameAdvisorySet([advisory], {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers: trustFor(issuerA),
    now: NOW
  });
  assert.equal(communityB.state, 'active');
  assert.equal(communityB.hostname, 'phish.example');
  assert.deepEqual(communityB.activeAdvisories, [advisory]);
  assert.equal(communityB.canAutoEnforce, false);
  assert.ok(Array.isArray(communityB.limitations));
});

test('2. active advisories require reviewed admin-verified approval', () => {
  assert.throws(
    () => makeAdvisory(issuerA, {
      reviewEvent: { event_type: 'ban_executed', payload: { admin_verified: true } }
    }),
    /Reviewed moderator approval is required for active hostname advisory/
  );
  assert.throws(
    () => makeAdvisory(issuerA, {
      reviewEvent: { event_type: 'review_upheld', payload: { admin_verified: false } }
    }),
    /Reviewed moderator approval is required for active hostname advisory/
  );
  assert.throws(
    () => makeAdvisory(issuerA, { reviewEvent: null }),
    /Reviewed moderator approval is required for active hostname advisory/
  );

  const withdrawn = createReviewedHostnameAdvisory({
    hostname: 'phish.example',
    state: 'withdrawn',
    issuerDid: issuerA.did,
    keyId: issuerA.keyId,
    audience: AUDIENCE,
    privateKeyPem: issuerA.privateKeyPem,
    now: NOW
  });
  assert.equal(withdrawn.state, 'withdrawn');
});

test('3. exact hostname canonicalization and matching are strict', () => {
  assert.equal(canonicalExactHostname('phish.example'), 'phish.example');
  assert.equal(canonicalExactHostname('phish.example.'), 'phish.example');
  assert.equal(canonicalExactHostname('www.phish.example'), 'www.phish.example');
  assert.equal(canonicalExactHostname('sub.phish.example'), 'sub.phish.example');

  const invalidHosts = [
    '',
    'Phish.example',
    'PHISH.EXAMPLE',
    ' phish.example',
    'phish.example ',
    'https://phish.example',
    'http://phish.example/path',
    'phish.example/path',
    'phish.example?x=1',
    'phish.example#frag',
    'phish.example:443',
    'user@phish.example',
    'user:pass@phish.example',
    '*.phish.example',
    '127.0.0.1',
    '192.168.1.1',
    '[::1]',
    '::1',
    'localhost',
    'localhost.',
    'example',
    '-bad.example',
    'bad-.example',
    'phish..example',
    '.phish.example',
    'phish.example..',
    'phish.123',
    'phish.c',
    'phish_example.com',
    'münich.example'
  ];
  invalidHosts.push(`${'a'.repeat(64)}.example`);
  invalidHosts.push(Array.from({ length: 5 }, () => 'a'.repeat(60)).join('.'));

  for (const input of invalidHosts) {
    assert.equal(canonicalExactHostname(input), '', input);
  }

  const advisory = makeAdvisory(issuerA);
  const baseOptions = {
    expectedAudience: AUDIENCE,
    trustedIssuers: trustFor(issuerA),
    now: NOW
  };

  const exact = evaluateHostnameAdvisorySet([advisory], {
    ...baseOptions,
    hostname: 'phish.example'
  });
  assert.equal(exact.state, 'active');

  const www = evaluateHostnameAdvisorySet([advisory], {
    ...baseOptions,
    hostname: 'www.phish.example'
  });
  assert.equal(www.state, 'no_advisory');
  assert.equal(www.invalidCount, 1);
  assert.deepEqual(www.activeAdvisories, []);

  const subdomain = evaluateHostnameAdvisorySet([advisory], {
    ...baseOptions,
    hostname: 'sub.phish.example'
  });
  assert.equal(subdomain.state, 'no_advisory');
  assert.equal(subdomain.invalidCount, 1);

  const urlQuery = evaluateHostnameAdvisorySet([advisory], {
    ...baseOptions,
    hostname: 'https://phish.example/path'
  });
  assert.equal(urlQuery.state, 'invalid');
  assert.equal(urlQuery.hostname, '');
});

test('4. revision ordering lets a withdrawal supersede an active advisory', () => {
  const revisionOne = makeAdvisory(issuerA, { revision: 1, now: NOW });
  const revisionTwoWithdrawal = createReviewedHostnameAdvisory({
    hostname: 'phish.example',
    state: 'withdrawn',
    revision: 2,
    issuerDid: issuerA.did,
    keyId: issuerA.keyId,
    audience: AUDIENCE,
    privateKeyPem: issuerA.privateKeyPem,
    correctsAdvisoryId: revisionOne.advisoryId,
    now: NOW + 1000
  });
  assert.equal(revisionTwoWithdrawal.advisoryId, revisionOne.advisoryId);

  const options = {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers: trustFor(issuerA),
    now: NOW + 2000
  };

  assert.equal(evaluateHostnameAdvisorySet([revisionOne], options).state, 'active');

  const withdrawn = evaluateHostnameAdvisorySet([revisionOne, revisionTwoWithdrawal], options);
  assert.equal(withdrawn.state, 'withdrawn');
  assert.equal(withdrawn.activeAdvisories.length, 0);
  assert.deepEqual(withdrawn.withdrawnAdvisories, [revisionTwoWithdrawal]);

  const sameRevisionActive = makeAdvisory(issuerA, { revision: 2, now: NOW + 3000 });
  const sameRevisionWithdrawn = makeAdvisory(issuerA, {
    revision: 2,
    state: 'withdrawn',
    now: NOW + 3000
  });
  const tieOptions = { ...options, now: NOW + 4000 };
  assert.equal(
    evaluateHostnameAdvisorySet([sameRevisionActive, sameRevisionWithdrawn], tieOptions).state,
    'withdrawn'
  );
  assert.equal(
    evaluateHostnameAdvisorySet([sameRevisionWithdrawn, sameRevisionActive], tieOptions).state,
    'withdrawn'
  );
});

test('5. forged, tampered, misaddressed, untrusted, and version-skewed advisories fail closed', () => {
  const advisory = makeAdvisory(issuerA);
  const base = {
    expectedHostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers: trustFor(issuerA),
    now: NOW
  };

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    signature: Buffer.alloc(64, 7).toString('base64')
  }, base), 'invalid_signature');

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    classification: 'malware_host'
  }, base), 'invalid_signature');

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    subject: { ...advisory.subject, hostname: 'other.example' }
  }, {
    ...base,
    expectedHostname: 'other.example'
  }), 'invalid_signature');

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    audience: 'tracabot-other-audience'
  }, base), 'audience_mismatch');

  assertInvalid(verifyHostnameAdvisory(advisory, {
    ...base,
    trustedIssuers: {}
  }), 'untrusted_issuer');

  assertInvalid(verifyHostnameAdvisory(advisory, {
    ...base,
    trustedIssuers: {
      [issuerA.did]: {
        publicKeyPem: issuerA.publicKeyPem,
        keyIds: ['different-key']
      }
    }
  }), 'untrusted_issuer');

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    schemaVersion: 'tracabot-hostname-advisory-v9'
  }, base), 'unsupported_schema');

  assertInvalid(verifyHostnameAdvisory({
    ...advisory,
    canAutoEnforce: true
  }, base));

  assertInvalid(verifyHostnameAdvisory(advisory, {
    ...base,
    expectedHostname: 'other.example'
  }), 'subject_mismatch');
});

test('6. expiry, lookup unavailability, and empty sets map to explicit states', () => {
  const advisory = makeAdvisory(issuerA, { ttlDays: 1, now: NOW });
  const trustedIssuers = trustFor(issuerA);
  const expiresAt = Date.parse(advisory.expiresAt);

  const expired = verifyHostnameAdvisory(advisory, {
    expectedHostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers,
    now: expiresAt
  });
  assert.equal(expired.valid, true);
  assert.equal(expired.state, 'expired');

  const expiredSet = evaluateHostnameAdvisorySet([advisory], {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers,
    now: expiresAt + 1
  });
  assert.equal(expiredSet.state, 'expired');
  assert.deepEqual(expiredSet.expiredAdvisories, [advisory]);

  const unavailable = evaluateHostnameAdvisorySet([advisory], {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers,
    lookupAvailable: false,
    now: NOW
  });
  assert.equal(unavailable.state, 'unavailable');
  assert.equal(unavailable.hostname, 'phish.example');
  assert.equal(unavailable.invalidCount, 0);
  assert.deepEqual(unavailable.activeAdvisories, []);
  assert.equal(unavailable.canAutoEnforce, false);
  assert.ok(unavailable.limitations.length > 0);

  const none = evaluateHostnameAdvisorySet([], {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers,
    now: NOW
  });
  assert.equal(none.state, 'no_advisory');
  assert.equal(none.invalidCount, 0);
  assert.equal(none.canAutoEnforce, false);
});

test('7. multiple issuers remain separately attributed and contradictions are explicit', () => {
  const activeA = makeAdvisory(issuerA, { now: NOW });
  const withdrawnB = createReviewedHostnameAdvisory({
    hostname: 'phish.example',
    state: 'withdrawn',
    issuerDid: issuerB.did,
    keyId: issuerB.keyId,
    audience: AUDIENCE,
    privateKeyPem: issuerB.privateKeyPem,
    now: NOW
  });

  const trustedIssuers = {
    ...trustFor(issuerA),
    ...trustFor(issuerB)
  };

  const evaluation = evaluateHostnameAdvisorySet([activeA, withdrawnB], {
    hostname: 'phish.example',
    expectedAudience: AUDIENCE,
    trustedIssuers,
    now: NOW
  });

  assert.equal(evaluation.state, 'active');
  assert.deepEqual(evaluation.activeAdvisories, [activeA]);
  assert.deepEqual(evaluation.withdrawnAdvisories, [withdrawnB]);
  assert.deepEqual(evaluation.contradictions, [{
    host: 'phish.example',
    activeIssuers: [issuerA.did],
    withdrawnIssuers: [issuerB.did]
  }]);
  assert.equal(evaluation.canAutoEnforce, false);
});

test('8. serialized advisories contain no raw report text, usernames, or private keys', () => {
  const rawMessage = 'Victim @alice reported a fake refund from phish.example';
  const advisory = createReviewedHostnameAdvisory({
    hostname: 'phish.example',
    reviewEvent: activeReviewEvent(),
    evidenceRootIds: ['event-root-1', 'event-root-2'],
    issuerDid: issuerA.did,
    keyId: issuerA.keyId,
    audience: AUDIENCE,
    privateKeyPem: issuerA.privateKeyPem,
    now: NOW,
    rawMessage,
    messageText: rawMessage,
    reporterUsername: '@alice',
    username: '@alice',
    chatId: 123456789,
    appealText: 'private appeal text'
  });

  const serialized = JSON.stringify(advisory);
  assert.equal(serialized.includes('@alice'), false);
  assert.equal(serialized.includes('Victim'), false);
  assert.equal(serialized.includes('fake refund'), false);
  assert.equal(serialized.includes('private appeal text'), false);
  assert.equal(serialized.includes('BEGIN PRIVATE KEY'), false);
  assert.equal(serialized.includes('rawMessage'), false);
  assert.equal(serialized.includes('username'), false);

  const allowedKeys = new Set([
    'schemaVersion',
    'advisoryId',
    'subject',
    'issuerDid',
    'keyId',
    'audience',
    'classification',
    'state',
    'revision',
    'issuedAt',
    'expiresAt',
    'evidenceDigest',
    'correctsAdvisoryId',
    'canAutoEnforce',
    'limitations',
    'signature'
  ]);
  for (const key of Object.keys(advisory)) {
    assert.ok(allowedKeys.has(key), `unexpected advisory field: ${key}`);
  }
});
