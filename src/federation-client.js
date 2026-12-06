import { createHash } from 'node:crypto';
import { fetchService } from './secure-transport.js';

export const FEDERATION_QUEUE_TYPE = 'federation_submission_queued';
export const FEDERATION_SENT_TYPE = 'federation_submission_sent';
export const FEDERATION_FAILED_TYPE = 'federation_submission_failed';
export const FEDERATION_ABANDONED_TYPE = 'federation_submission_abandoned';
const MAX_ATTEMPTS = 8;

// 4xx responses will not succeed on retry, except request timeout and rate limit.
function isPermanentStatus(status) {
  return Number.isInteger(status) && status >= 400 && status < 500 && status !== 408 && status !== 429;
}

function text(value = '') {
  return String(value ?? '').trim();
}

function bounded(value = '', max = 300) {
  return text(value).slice(0, max);
}

function hash(value = '') {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 24);
}

function configured(config = {}) {
  return config.submitSharedEvidence === true && Boolean(config.creatorSubmitUrl) && Boolean(config.creatorSubmitToken);
}

function numericTelegramId(value = '') {
  const id = text(value);
  return /^\d{4,24}$/.test(id) ? id : '';
}

export function federationSubmissionFor({ promotedEvent = {}, sourceEvent = {}, config = {} } = {}) {
  if (!configured(config)) return null;
  const p = promotedEvent.payload || {};
  const target = p.target || sourceEvent.user || {};
  const telegramUserId = numericTelegramId(target.id || target.telegramUserId);
  if (!telegramUserId) return null;
  if (p.test_mode === true || p.source === 'test-command-loop') return null;
  const domains = (p.domains || []).slice(0, 10).map((item) => bounded(item, 160)).filter(Boolean);
  const wallets = (p.wallets || []).slice(0, 10).map((item) => bounded(item, 160)).filter(Boolean);
  const patterns = (p.patterns || []).slice(0, 10).map((item) => bounded(item, 64)).filter(Boolean);
  const claimType = p.claim_level === 'allegation' ? 'allegation' : 'observation';
  const summary = [
    `Instance ${bounded(config.instanceId || 'unnamed', 64)} shared ${claimType} evidence for a stable Telegram identity.`,
    `Claim: ${bounded(p.claim_level || 'observation', 32)}. Type: ${bounded(p.scam_type || 'unknown', 64)}.`,
    domains.length ? `Domains: ${domains.join(', ')}.` : '',
    wallets.length ? `Wallets: ${wallets.join(', ')}.` : '',
    patterns.length ? `Patterns: ${patterns.join(', ')}.` : ''
  ].filter(Boolean).join(' ').slice(0, 1000);
  return {
    claimType,
    consentToShare: true,
    instanceId: bounded(config.instanceId, 64),
    summary,
    subject: { telegramUserId },
    indicators: { domains, wallets, patterns }
  };
}

export function queueFederationSubmission({ store, promotedEvent = {}, sourceEvent = {}, config = {}, now = Date.now() } = {}) {
  if (!store || !configured(config)) return null;
  const submission = federationSubmissionFor({ promotedEvent, sourceEvent, config });
  if (!submission) return null;
  const queueId = hash(`${config.instanceId || 'instance'}:${sourceEvent.id || promotedEvent.id || ''}`);
  const existing = store.all().some((event) => event.event_type === FEDERATION_QUEUE_TYPE && event.payload?.queue_id === queueId);
  if (existing) return { queueId, duplicate: true };
  const event = {
    id: `federation-queue:${queueId}`,
    event_type: FEDERATION_QUEUE_TYPE,
    timestamp: new Date(now).toISOString(),
    local_only: true,
    agentDid: promotedEvent.agentDid || '',
    chat: { id: 'federation-queue' },
    user: { id: 'federation-queue', kind: 'system' },
    payload: {
      queue_id: queueId,
      instance_id: config.instanceId || '',
      source_event_id: sourceEvent.id || '',
      promoted_event_id: promotedEvent.id || '',
      submission,
      attempts: 0,
      evidence: ['Opt-in creator-graph submission queued; contains only bounded indicators and a stable platform ID.']
    }
  };
  store.append(event);
  return { queueId, queued: true };
}

function latestOutcome(events = [], queueId = '') {
  const sent = events.find((event) => event.event_type === FEDERATION_SENT_TYPE && event.payload?.queue_id === queueId);
  if (sent) return { sent: true };
  if (events.some((event) => event.event_type === FEDERATION_ABANDONED_TYPE && event.payload?.queue_id === queueId)) return { abandoned: true };
  const failures = events
    .filter((event) => event.event_type === FEDERATION_FAILED_TYPE && event.payload?.queue_id === queueId)
    .sort((a, b) => Date.parse(b.timestamp || '') - Date.parse(a.timestamp || ''));
  return failures[0] ? { failure: failures[0] } : null;
}

async function postOnce({ config, submission, queueId, fetchImpl, timeoutMs }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchService(config.creatorSubmitUrl, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${config.creatorSubmitToken}`,
        'content-type': 'application/json',
        'idempotency-key': queueId
      },
      body: JSON.stringify(submission),
      signal: controller.signal
    }, { fetchImpl, label: 'creator submission' });
    const body = await response.text().catch(() => '');
    if (!response.ok) {
      const error = new Error(`creator submission rejected with ${response.status}: ${body.slice(0, 200)}`);
      error.status = response.status;
      throw error;
    }
    let parsed = {};
    try { parsed = JSON.parse(body || '{}'); } catch { parsed = {}; }
    return { status: response.status, publicId: parsed.publicId || '', eventId: parsed.eventId || '' };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Retry queued opt-in submissions. Never throws; bot protection keeps running
 * when the creator endpoint is unreachable. Disabling opt-in stops new sends.
 */
export async function flushFederationQueue({ store, config = {}, fetchImpl = globalThis.fetch, now = null, limit = 10 } = {}) {
  if (!store) throw new Error('flushFederationQueue requires store');
  if (!configured(config)) return { disabled: true, sent: 0, failed: 0, skipped: 0 };
  if (typeof fetchImpl !== 'function') return { disabled: true, sent: 0, failed: 0, skipped: 0, error: 'fetch_unavailable' };
  const events = store.all();
  const explicitNow = Number.isFinite(now);
  const currentNow = () => (explicitNow ? now : Date.now());
  const outcomesByQueueId = new Map();
  for (const event of events) {
    const qid = event?.payload?.queue_id || '';
    if (!qid) continue;
    let bucket = outcomesByQueueId.get(qid);
    if (!bucket) {
      bucket = { sent: null, failure: null, abandoned: null };
      outcomesByQueueId.set(qid, bucket);
    }
    if (event.event_type === FEDERATION_SENT_TYPE) bucket.sent = event;
    else if (event.event_type === FEDERATION_FAILED_TYPE) bucket.failure = event;
    else if (event.event_type === FEDERATION_ABANDONED_TYPE) bucket.abandoned = event;
  }
  const queuedAll = events
    .filter((event) => event.event_type === FEDERATION_QUEUE_TYPE)
    .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''));
  const pending = queuedAll.filter((event) => {
    const queueId = event.payload?.queue_id || '';
    if (!queueId) return false;
    const outcome = outcomesByQueueId.get(queueId);
    if (outcome?.sent || outcome?.abandoned) return false;
    const attempts = Number(outcome?.failure?.payload?.attempts || 0);
    if (attempts >= MAX_ATTEMPTS) return false;
    const retryAt = Date.parse(outcome?.failure?.payload?.retry_at || '');
    return !(Number.isFinite(retryAt) && retryAt > currentNow());
  });
  const queued = pending.slice(0, Math.max(1, Number(limit) || 10));
  let sent = 0;
  let failed = 0;
  let abandoned = 0;
  let configError = false;
  let skipped = queuedAll.length - queued.length;
  for (const event of queued) {
    const queueId = event.payload?.queue_id || '';
    if (!queueId) continue;
    const outcome = outcomesByQueueId.get(queueId) || latestOutcome(events, queueId);
    const attempts = Number(outcome?.failure?.payload?.attempts || 0);
    try {
      const response = await postOnce({
        config,
        submission: event.payload.submission,
        queueId,
        fetchImpl,
        timeoutMs: Math.max(1000, Number(config.creatorSubmitTimeoutMs) || 15000)
      });
      const sentAt = currentNow();
      store.append({
        id: `federation-sent:${queueId}:${attempts + 1}`,
        event_type: FEDERATION_SENT_TYPE,
        timestamp: new Date(sentAt).toISOString(),
        local_only: true,
        payload: {
          queue_id: queueId,
          status: response.status,
          public_id: bounded(response.publicId, 64),
          remote_event_id: bounded(response.eventId, 120),
          evidence: ['Creator endpoint accepted the sanitized opt-in submission.']
        }
      });
      sent += 1;
    } catch (error) {
      const failAt = currentNow();
      const nextAttempts = attempts + 1;
      const backoffMs = Math.min(60 * 60 * 1000, 30000 * (2 ** Math.min(6, nextAttempts)));
      const status = Number(error?.status) || 0;
      const permanent = isPermanentStatus(status);
      const giveUp = permanent || nextAttempts >= MAX_ATTEMPTS;
      const message = bounded(error instanceof Error ? error.message : String(error), 300);
      store.append({
        id: `federation-failed:${queueId}:${nextAttempts}`,
        event_type: FEDERATION_FAILED_TYPE,
        timestamp: new Date(failAt).toISOString(),
        local_only: true,
        payload: {
          queue_id: queueId,
          attempts: nextAttempts,
          status,
          permanent,
          error: message,
          ...(giveUp ? {} : { retry_at: new Date(failAt + backoffMs).toISOString() }),
          evidence: [giveUp
            ? 'Creator endpoint rejected the submission; it will not be retried.'
            : 'Creator endpoint unavailable or rejected the submission; retry is bounded.']
        }
      });
      failed += 1;
      if (giveUp) {
        const authError = status === 401 || status === 403;
        const reason = permanent ? (authError ? 'config_error' : 'rejected') : 'max_attempts';
        store.append({
          id: `federation-abandoned:${queueId}`,
          event_type: FEDERATION_ABANDONED_TYPE,
          timestamp: new Date(failAt).toISOString(),
          local_only: true,
          payload: {
            queue_id: queueId,
            attempts: nextAttempts,
            status,
            reason,
            error: message,
            evidence: [`Opt-in creator-graph submission abandoned (${reason}); it was not shared.`]
          }
        });
        abandoned += 1;
        if (authError) {
          configError = true;
          console.warn(`federation submission ${queueId} abandoned: creator endpoint returned ${status}; check TRACABOT_CREATOR_SUBMIT_TOKEN (configuration error)`);
        } else {
          console.warn(`federation submission ${queueId} abandoned after ${nextAttempts} attempt(s) (${reason}): ${message}`);
        }
      }
    }
  }
  return { disabled: false, sent, failed, abandoned, configError, skipped, queued: queued.length };
}

export { configured as federationConfigured };
