import { analyzeMessage } from './scam-analyzer.js';
import { assessForwardedReport, reliabilityFromOutcomes } from './forwarded-report.js';
import {
  enqueueCommunityEvidence,
  reportEvidenceRecord,
  REPORT_PUBLICATION_CATEGORIES,
  REPORT_PUBLICATION_POLICY_VERSION
} from './community-evidence.js';

export const FORWARDED_CURATION_LIMITS = Object.freeze({
  intervalMs: 15 * 60 * 1000,
  kickFloorMs: 60 * 1000,
  batchSize: 10,
  maxAttempts: 3,
  possibleNextMs: 24 * 60 * 60 * 1000,
  insufficientNextMs: 7 * 24 * 60 * 60 * 1000,
  errorBackoffMs: [5 * 60 * 1000, 30 * 60 * 1000, 2 * 60 * 60 * 1000],
  maxReassessRows: 10
});

export const FORWARDED_CURATION_RULESET = 'tracabot-forwarded-curation-v1';

const AUTHORITY_CLAIM_RE = /\b(?:official|telegram|support|admin|moderator|owner|staff|security team|account manager)\b/i;
const CONCRETE_ASK_RE = /\b(?:wallet|seed phrase|private key|recovery phrase|passcode|password|verification code|payment|pay|fee|deposit|invest|click|verify|connect|dm me|message me|send me)\b/i;

function boundedReason(value = '') {
  return String(value || '').replace(/\s+/g, ' ').trim().slice(0, 300);
}

/**
 * Deterministic, local-only classification. It never returns a confirmation,
 * sanction, publication or human verification. "Possible" categories are
 * review aids, not findings.
 */
export function curationDecision({ assessment = {}, content = '', reportStatus = 'pending' } = {}) {
  if (reportStatus === 'reversed' || reportStatus === 'false_report') {
    return {
      status: 'invalidated',
      category: 'contradicted_or_withdrawn',
      reasons: ['A human correction invalidated the automated provisional category.']
    };
  }
  const indicators = new Set(assessment.indicators || []);
  const contentScore = Number(assessment.contentScore ?? assessment.score ?? 0);
  const benign = Boolean(assessment.contentContext?.active);
  const impersonationSignal = indicators.has('impersonation') || indicators.has('admin-lookalike');
  const authorityClaim = AUTHORITY_CLAIM_RE.test(content);
  const concreteAsk = CONCRETE_ASK_RE.test(content);
  const attributable = assessment.attribution?.attributable === true;

  if (!benign && impersonationSignal && authorityClaim && concreteAsk) {
    return {
      status: 'assessed',
      category: 'possible_impersonation',
      reasons: [
        'Content claims an official/admin identity and asks for a credential, payment, or off-platform action.',
        'Identity and authority mismatch is suspected from content only; it is not verified impersonation.'
      ]
    };
  }
  if (!benign && contentScore >= 40) {
    const codes = [...indicators].slice(0, 5);
    return {
      status: 'assessed',
      category: 'possible_scam_attempt',
      reasons: [
        codes.length
          ? `Deterministic content indicators: ${codes.join(', ')}.`
          : 'Deterministic content score crossed the possible-scam threshold.',
        'This is a suspected scam attempt for local review, not a confirmed fraud finding.'
      ]
    };
  }
  const reasons = [];
  if (benign) reasons.push('Warning or quotation context was present, so the content was not treated as a solicitation.');
  if (!attributable) reasons.push('No Telegram-verifiable individual sender; this is a message-level report.');
  if (!reasons.length) reasons.push('Not enough deterministic evidence for a possible-scam category; the report is retained.');
  return { status: 'insufficient_evidence', category: 'insufficient_evidence', reasons };
}

function nextAtFor(decision, attempts, now) {
  if (decision.status === 'invalidated') return '';
  if (attempts >= FORWARDED_CURATION_LIMITS.maxAttempts) return '';
  if (decision.category === 'possible_impersonation' || decision.category === 'possible_scam_attempt') {
    return new Date(now + FORWARDED_CURATION_LIMITS.possibleNextMs).toISOString();
  }
  return new Date(now + FORWARDED_CURATION_LIMITS.insufficientNextMs).toISOString();
}

async function priorEvidenceFor({ dkg, targetUserId }) {
  if (!targetUserId || typeof dkg?.queryProtectionEvidence !== 'function') {
    return { evidence: [], lookup: targetUserId ? 'unavailable' : 'not_checked' };
  }
  try {
    const result = await dkg.queryProtectionEvidence({ userId: targetUserId });
    if (!result?.ok) return { evidence: [], lookup: 'unavailable' };
    return { evidence: result.evidence || [], lookup: result.complete === false ? 'partial' : 'available' };
  } catch {
    return { evidence: [], lookup: 'unavailable' };
  }
}

function evidenceRefs(row = {}, assessment = {}) {
  return {
    report_id: row.report_id,
    content_fingerprint: row.content_fingerprint,
    origin_type: row.origin_type,
    assessment_indicators: (assessment.indicators || []).slice(0, 8),
    prior_evidence_count: Number(assessment.priorEvidence?.count || 0),
    prior_evidence_lookup: assessment.priorEvidence?.lookup || 'unknown',
    corroboration_count: Number(assessment.corroboration?.count || 0)
  };
}

/**
 * Bounded local cycle. No DKG writes, no public output, no human outcome.
 * Results are idempotent; a second run before next_at does nothing.
 */
export async function curateForwardedReports({
  store,
  dkg = null,
  config = {},
  now = Date.now(),
  batchSize = FORWARDED_CURATION_LIMITS.batchSize,
  rulesetVersion = FORWARDED_CURATION_RULESET,
  logger = console
} = {}) {
  if (!store?.listForwardedReportsDueForCuration) return { processed: 0, results: [] };
  store.incrementMetric?.('forwarded_curation_cycles');
  const rows = store.listForwardedReportsDueForCuration({
    now,
    limit: Math.max(1, Math.min(50, Number(batchSize) || FORWARDED_CURATION_LIMITS.batchSize))
  });
  const results = [];
  for (const row of rows) {
    const attempts = Number(row.curation_attempts || 0) + 1;
    try {
      if (!row.content_text) {
        const saved = store.saveForwardedCuration({
          reportId: row.report_id,
          status: 'invalidated',
          category: 'insufficient_evidence',
          rulesetVersion,
          reasons: ['Content retention expired before automated assessment; the automated category was invalidated.'],
          evidenceRefs: evidenceRefs(row, row.assessment || {}),
          attempts,
          nextAt: '',
          assessedAt: new Date(now).toISOString(),
          invalidatedReason: 'content retention expired'
        });
        if (saved?.saved === false) throw new Error('curation state was not saved');
        results.push({ reportId: row.report_id, status: 'invalidated', category: 'insufficient_evidence' });
        continue;
      }
      const origin = {
        attributable: Boolean(row.target_user_id),
        target: row.target_user_id ? { id: row.target_user_id, kind: 'user' } : null,
        originType: row.origin_type,
        limitation: row.assessment?.attribution?.limitation || ''
      };
      const analysis = analyzeMessage({ text: row.content_text, user: origin.target || {}, globalIntel: null });
      const prior = await priorEvidenceFor({ dkg, targetUserId: row.target_user_id });
      const reliability = reliabilityFromOutcomes(store.reviewedOutcomesForSubmitter?.(row.submitter_id) || {});
      const corroboration = row.target_user_id ? Number(store.substantiatedReportsForTarget?.(row.target_user_id) || 0) : 0;
      const assessment = assessForwardedReport({
        origin,
        content: row.content_text,
        analysis,
        priorEvidence: prior.evidence,
        priorEvidenceLookup: prior.lookup,
        corroboration,
        reliability
      });
      const decision = curationDecision({
        assessment,
        content: row.content_text,
        reportStatus: row.status
      });
      const status = decision.status === 'assessed' ? 'assessed' : decision.status;
      const saved = store.saveForwardedCuration({
        reportId: row.report_id,
        status,
        category: decision.category,
        rulesetVersion,
        reasons: decision.reasons.map(boundedReason),
        evidenceRefs: evidenceRefs(row, assessment),
        attempts,
        nextAt: nextAtFor(decision, attempts, now),
        assessedAt: new Date(now).toISOString()
      });
      // Never queue a public revision from a category that was not durably
      // stored; the delivery recheck would see a different local state.
      if (saved?.saved === false) throw new Error('curation state was not saved');
      store.incrementMetric?.(`forwarded_curation_${decision.category}`);
      results.push({ reportId: row.report_id, status, category: decision.category });
      if (config?.graphProjection === true) {
        const curation = {
          status,
          category: decision.category,
          ruleset_version: rulesetVersion,
          reasons: decision.reasons.map(boundedReason),
          human_verified: false
        };
        const reportScoped = row.publication_policy === REPORT_PUBLICATION_POLICY_VERSION;
        if (reportScoped) {
          if (REPORT_PUBLICATION_CATEGORIES.includes(decision.category)) {
            const record = reportEvidenceRecord({ ...row, curation }, { config, now });
            const latest = store.latestCommunityEvidenceForClaim?.(record.claim_id) || null;
            const priorCategory = (latest?.record?.evidence?.classes || []).find((item) => REPORT_PUBLICATION_CATEGORIES.includes(item)) || '';
            const changed = latest?.status === 'sent' && priorCategory && priorCategory !== decision.category;
            enqueueCommunityEvidence({
              store,
              config,
              now,
              report: { ...row, curation },
              record: changed
                ? reportEvidenceRecord({ ...row, curation }, {
                  config,
                  now,
                  revisionOverride: Math.max(Number(latest.revision || 0) + 1, 2),
                  revisionReason: 'automated reassessment changed the report category; a new revision supersedes the earlier context'
                })
                : record
            });
          }
        } else if (row.source_chat_id
          && ['possible_impersonation', 'possible_scam_attempt', 'contradicted_or_withdrawn'].includes(decision.category)) {
          enqueueCommunityEvidence({
            store,
            config,
            now,
            report: { ...row, curation },
            record: reportEvidenceRecord({ ...row, curation }, { config, now })
          });
        }
      }
    } catch (error) {
      const backoff = FORWARDED_CURATION_LIMITS.errorBackoffMs[Math.min(attempts - 1, FORWARDED_CURATION_LIMITS.errorBackoffMs.length - 1)];
      const exhausted = attempts >= FORWARDED_CURATION_LIMITS.maxAttempts;
      store.saveForwardedCuration({
        reportId: row.report_id,
        status: exhausted ? 'deferred' : 'error',
        category: 'insufficient_evidence',
        rulesetVersion,
        reasons: [boundedReason(`Automated assessment failed; ${exhausted ? 'retries exhausted' : 'bounded retry scheduled'}.`)],
        evidenceRefs: evidenceRefs(row, row.assessment || {}),
        attempts,
        nextAt: exhausted ? '' : new Date(now + backoff).toISOString(),
        assessedAt: new Date(now).toISOString()
      });
      store.incrementMetric?.('forwarded_curation_errors');
      logger?.error?.(`forwarded curation failed for ${row.report_id}: ${error instanceof Error ? error.message : String(error)}`);
      results.push({ reportId: row.report_id, status: exhausted ? 'deferred' : 'error' });
    }
  }
  return { processed: rows.length, results };
}
