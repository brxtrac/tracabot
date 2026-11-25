import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { EventStore } from '../src/store.js';
import {
  FEDERATION_QUEUE_TYPE,
  FEDERATION_SENT_TYPE,
  FEDERATION_FAILED_TYPE,
  federationSubmissionFor,
  flushFederationQueue,
  queueFederationSubmission
} from '../src/federation-client.js';

function makeStore() {
  return new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-federation-')), 'events.jsonl'));
}

function config(overrides = {}) {
  return {
    submitSharedEvidence: true,
    creatorSubmitUrl: 'https://creator.example/api/public/evidence',
    creatorSubmitToken: 'test-token-at-least-16-chars',
    instanceId: 'instance-a',
    ...overrides
  };
}

function sourceEvent() {
  return {
    id: 'event-source-1',
    event_type: 'fraud_finding',
    user: { id: '123456789', username: 'fake_support' },
    payload: { target: { id: '123456789' }, scam_type: 'impersonation' }
  };
}

function promotedEvent() {
  return {
    id: 'event-promoted-1',
    event_type: 'fraud_finding',
    user: { id: '123456789' },
    payload: {
      target: { id: '123456789' },
      claim_level: 'high_confidence_flag',
      scam_type: 'impersonation',
      domains: ['fake-support.example'],
      wallets: [],
      patterns: ['fake-support'],
      evidence: ['private evidence text must not be submitted verbatim']
    }
  };
}

test('federation submission is opt-in and sanitizes private evidence text', () => {
  assert.equal(federationSubmissionFor({ promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: config({ submitSharedEvidence: false }) }), null);
  const submission = federationSubmissionFor({ promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: config() });
  assert.equal(submission.claimType, 'observation');
  assert.equal(submission.subject.telegramUserId, '123456789');
  assert.deepEqual(submission.indicators.domains, ['fake-support.example']);
  assert.doesNotMatch(JSON.stringify(submission), /private evidence text/);
  assert.doesNotMatch(JSON.stringify(submission), /@fake_support/);
});

test('federation queue is idempotent and opt-out prevents new sends', async () => {
  const store = makeStore();
  const first = queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: config() });
  const second = queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: config() });
  assert.equal(first.queued, true);
  assert.equal(second.duplicate, true);
  assert.equal(store.all().filter((event) => event.event_type === FEDERATION_QUEUE_TYPE).length, 1);

  const disabled = await flushFederationQueue({ store, config: config({ submitSharedEvidence: false }), fetchImpl: async () => { throw new Error('must not send'); } });
  assert.equal(disabled.disabled, true);
  assert.equal(store.all().some((event) => event.event_type === FEDERATION_SENT_TYPE), false);
});

test('federation flush sends once, records success, and does not resend', async () => {
  const store = makeStore();
  const cfg = config();
  queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return { ok: true, status: 202, async text() { return JSON.stringify({ publicId: 'evt_public', eventId: 'remote-1' }); } };
  };
  const first = await flushFederationQueue({ store, config: cfg, fetchImpl });
  assert.equal(first.sent, 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].options.headers['idempotency-key'], store.all().find((event) => event.event_type === FEDERATION_QUEUE_TYPE).payload.queue_id);
  assert.equal(store.all().find((event) => event.event_type === FEDERATION_SENT_TYPE).payload.remote_event_id, 'remote-1');
  const second = await flushFederationQueue({ store, config: cfg, fetchImpl });
  assert.equal(second.sent, 0);
  assert.equal(calls.length, 1);
});

test('backlog drains oldest-first without starving older pending submissions', async () => {
  const store = makeStore();
  const cfg = config();
  for (let index = 0; index < 15; index += 1) {
    queueFederationSubmission({
      store,
      promotedEvent: { ...promotedEvent(), id: `promoted-${index}` },
      sourceEvent: { ...sourceEvent(), id: `source-${index}` },
      config: cfg
    });
  }
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push(JSON.parse(options.body).subject.telegramUserId);
    return { ok: true, status: 202, async text() { return '{}'; } };
  };
  const first = await flushFederationQueue({ store, config: cfg, fetchImpl, limit: 10 });
  assert.equal(first.sent, 10);
  assert.equal(calls.length, 10);
  const second = await flushFederationQueue({ store, config: cfg, fetchImpl, limit: 10 });
  assert.equal(second.sent, 5);
  assert.equal(calls.length, 15);
});

test('federation flush rejects redirects and insecure non-loopback transport without sending bearer auth', async () => {
  const store = makeStore();
  const cfg = config();
  queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
  const calls = [];
  const redirectFetch = async (url, options) => {
    calls.push({ url, options });
    return { ok: false, status: 307, headers: { get: () => 'https://other.example/collect' } };
  };
  const redirected = await flushFederationQueue({ store, config: cfg, fetchImpl: redirectFetch });
  assert.equal(redirected.failed, 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].options.redirect, 'manual');
  assert.match(store.all().find((event) => event.event_type === FEDERATION_FAILED_TYPE).payload.error, /redirects are not allowed/);

  const secondStore = makeStore();
  const insecureCfg = config({ creatorSubmitUrl: 'http://creator.example/api/public/evidence' });
  queueFederationSubmission({ store: secondStore, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: insecureCfg });
  let insecureCalls = 0;
  const insecure = await flushFederationQueue({
    store: secondStore,
    config: insecureCfg,
    fetchImpl: async () => { insecureCalls += 1; throw new Error('must not send'); }
  });
  assert.equal(insecure.failed, 1);
  assert.equal(insecureCalls, 0);
  assert.match(secondStore.all().find((event) => event.event_type === FEDERATION_FAILED_TYPE).payload.error, /HTTPS outside exact loopback/);
});

test('federation failure is bounded, recorded, and retried after backoff', async () => {
  const store = makeStore();
  const cfg = config();
  queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
  let calls = 0;
  const failing = async () => { calls += 1; return { ok: false, status: 503, async text() { return 'unavailable'; } }; };
  const now = Date.parse('2026-11-06T12:00:00.000Z');
  const first = await flushFederationQueue({ store, config: cfg, fetchImpl: failing, now });
  assert.equal(first.failed, 1);
  const failure = store.all().find((event) => event.event_type === FEDERATION_FAILED_TYPE);
  assert.equal(failure.payload.attempts, 1);
  assert.ok(Date.parse(failure.payload.retry_at) > now);
  const second = await flushFederationQueue({ store, config: cfg, fetchImpl: failing, now: now + 1000 });
  assert.equal(second.sent, 0);
  assert.equal(second.skipped, 1);
  assert.equal(calls, 1);
  const third = await flushFederationQueue({ store, config: cfg, fetchImpl: failing, now: Date.parse(failure.payload.retry_at) + 1 });
  assert.equal(third.failed, 1);
  assert.equal(calls, 2);
});

const FEDERATION_ABANDONED_TYPE = 'federation_submission_abandoned';

function rejecting(status, calls) {
  return async () => { calls.push(status); return { ok: false, status, async text() { return 'rejected'; } }; };
}

async function quietly(fn) {
  const warnings = [];
  const original = console.warn;
  console.warn = (message) => { warnings.push(String(message)); };
  try { return { result: await fn(), warnings }; } finally { console.warn = original; }
}

test('permanent 4xx rejection is terminal, recorded as abandoned, and not retried', async () => {
  const store = makeStore();
  const cfg = config();
  queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
  const calls = [];
  const now = Date.parse('2026-11-06T12:00:00.000Z');
  const { result, warnings } = await quietly(() => flushFederationQueue({ store, config: cfg, fetchImpl: rejecting(400, calls), now }));
  assert.equal(result.failed, 1);
  assert.equal(result.abandoned, 1);
  assert.equal(result.configError, false);
  const failure = store.all().find((event) => event.event_type === FEDERATION_FAILED_TYPE);
  assert.equal(failure.payload.permanent, true);
  assert.equal(failure.payload.retry_at, undefined);
  const abandoned = store.all().filter((event) => event.event_type === FEDERATION_ABANDONED_TYPE);
  assert.equal(abandoned.length, 1);
  assert.equal(abandoned[0].payload.reason, 'rejected');
  assert.equal(abandoned[0].payload.status, 400);
  assert.match(warnings.join('\n'), /abandoned/);
  // Far past any backoff: the item is never sent again.
  const later = await flushFederationQueue({ store, config: cfg, fetchImpl: rejecting(400, calls), now: now + 7 * 24 * 60 * 60 * 1000 });
  assert.equal(later.failed, 0);
  assert.deepEqual(calls, [400]);
});

test('401 and 403 rejections are surfaced as configuration errors', async () => {
  for (const status of [401, 403]) {
    const store = makeStore();
    const cfg = config();
    queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
    const { result, warnings } = await quietly(() => flushFederationQueue({ store, config: cfg, fetchImpl: rejecting(status, []) }));
    assert.equal(result.configError, true);
    assert.equal(store.all().find((event) => event.event_type === FEDERATION_ABANDONED_TYPE).payload.reason, 'config_error');
    assert.match(warnings.join('\n'), /TRACABOT_CREATOR_SUBMIT_TOKEN/);
  }
});

test('408, 429 and 5xx stay retryable; exhausting attempts is recorded as abandoned', async () => {
  for (const status of [408, 429, 503]) {
    const store = makeStore();
    const cfg = config();
    queueFederationSubmission({ store, promotedEvent: promotedEvent(), sourceEvent: sourceEvent(), config: cfg });
    const calls = [];
    let now = Date.parse('2026-11-06T12:00:00.000Z');
    let outcome;
    for (let attempt = 1; attempt <= 8; attempt += 1) {
      outcome = await quietly(() => flushFederationQueue({ store, config: cfg, fetchImpl: rejecting(status, calls), now }));
      const abandoned = store.all().filter((event) => event.event_type === FEDERATION_ABANDONED_TYPE);
      assert.equal(abandoned.length, attempt === 8 ? 1 : 0, `status ${status} attempt ${attempt}`);
      now += 2 * 60 * 60 * 1000;
    }
    assert.equal(calls.length, 8);
    assert.equal(store.all().find((event) => event.event_type === FEDERATION_ABANDONED_TYPE).payload.reason, 'max_attempts');
    assert.match(outcome.warnings.join('\n'), /abandoned after 8 attempt/);
    const after = await flushFederationQueue({ store, config: cfg, fetchImpl: rejecting(status, calls), now });
    assert.equal(after.failed, 0);
    assert.equal(calls.length, 8);
  }
});
