import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { loadConfig } from '../src/config.js';

test('loadConfig rejects unsafe context graph names', () => {
  assert.throws(() => loadConfig({ TRACABOT_CONTEXT_GRAPH: 'bad graph' }), /TRACABOT_CONTEXT_GRAPH/);
  assert.throws(() => loadConfig({ TRACABOT_CONTEXT_GRAPH: '../bad' }), /TRACABOT_CONTEXT_GRAPH/);
  assert.throws(() => loadConfig({ TRACABOT_CONTEXT_GRAPH: 'owner/project/extra' }), /TRACABOT_CONTEXT_GRAPH/);
});

test('loadConfig accepts wallet-scoped context graph names', () => {
  const config = loadConfig({ TRACABOT_CONTEXT_GRAPH: '0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot' });
  assert.equal(config.contextGraph, '0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot');
});

test('loadConfig defaults to public tracabot graph and disables VM publish', () => {
  const config = loadConfig({});
  assert.equal(config.contextGraph, 'tracabot');
  assert.equal(config.dkgReads, true);
  assert.equal(config.dkgWrites, true);
  assert.equal(config.dkgPublishVerified, false);
  assert.equal(loadConfig({ TRACABOT_DKG_PUBLISH_VERIFIED: 'true' }).dkgPublishVerified, true);
  assert.equal(config.storePath, './data/tracabot-events.sqlite');
  assert.equal(config.legacyStorePath, './data/tracabot-events.jsonl');
});

test('loadConfig bounds native ban context capture defaults', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.banContextMaxMessages, 20);
  assert.equal(defaults.banContextMaxAgeMinutes, 1440);
  assert.equal(loadConfig({ TRACABOT_BAN_CONTEXT_MAX_MESSAGES: '50' }).banContextMaxMessages, 50);
  assert.equal(loadConfig({ TRACABOT_BAN_CONTEXT_MAX_AGE_MINUTES: '10080' }).banContextMaxAgeMinutes, 10080);
  assert.throws(() => loadConfig({ TRACABOT_BAN_CONTEXT_MAX_MESSAGES: '51' }), /TRACABOT_BAN_CONTEXT_MAX_MESSAGES/);
  assert.throws(() => loadConfig({ TRACABOT_BAN_CONTEXT_MAX_AGE_MINUTES: '10081' }), /TRACABOT_BAN_CONTEXT_MAX_AGE_MINUTES/);
});

test('loadConfig supports explicit SQLite and legacy migration paths', () => {
  const config = loadConfig({ TRACABOT_DB_PATH: '/tmp/tracabot.sqlite', TRACABOT_LEGACY_STORE_PATH: '/tmp/tracabot.jsonl' });
  assert.equal(config.databasePath, '/tmp/tracabot.sqlite');
  assert.equal(config.legacyStorePath, '/tmp/tracabot.jsonl');
});

test('loadConfig parses on-chain publish context graph id', () => {
  const config = loadConfig({ TRACABOT_PUBLISH_CONTEXT_GRAPH_ID: '13' });
  assert.equal(config.publishContextGraphId, '13');
  assert.throws(() => loadConfig({ TRACABOT_PUBLISH_CONTEXT_GRAPH_ID: 'tracabot' }), /TRACABOT_PUBLISH_CONTEXT_GRAPH_ID/);
});

test('loadConfig parses community scope settings', () => {
  const config = loadConfig({
    TRACABOT_COMMUNITY_ID: '-100123',
    TRACABOT_COMMUNITY_NAME: 'Example DAO',
    TRACABOT_COMMUNITY_TYPE: 'telegram_group',
    TRACABOT_POLICY_ID: 'strict-v1'
  });
  assert.equal(config.communityId, '-100123');
  assert.equal(config.communityName, 'Example DAO');
  assert.equal(config.communityType, 'telegram_group');
  assert.equal(config.policyId, 'strict-v1');
});

test('loadConfig grants owner/admin authority to numeric IDs only', () => {
  const config = loadConfig({ TRACABOT_BOT_OWNER_IDS: '1234,@brx', TRACABOT_ADMINS: '42,@alice' });
  assert.equal(config.botOwnerIds.has('1234'), true);
  assert.equal(config.botOwnerIds.has('brx'), false);
  assert.equal(config.adminIds.has('42'), true);
  assert.equal(config.adminIds.has('alice'), false);
  // Usernames survive only as protected names for impersonation detection.
  assert.equal(config.adminUsernames.has('alice'), true);
  assert.equal(config.adminUsernames.has('brx'), true);
});

test('loadConfig exposes optional Telegram bot username', () => {
  assert.equal(loadConfig({ TRACABOT_BOT_USERNAME: 'my_guardian_bot' }).botUsername, 'my_guardian_bot');
  assert.equal(loadConfig({}).botUsername, '');
});

test('loadConfig parses boolean environment values strictly', () => {
  assert.equal(loadConfig({}).autoRestrict, false);
  assert.equal(loadConfig({}).autoBan, false);
  assert.equal(loadConfig({ TRACABOT_AUTO_BAN: '0' }).autoBan, false);
  assert.equal(loadConfig({ TRACABOT_AUTO_BAN: 'yes' }).autoBan, true);
  assert.throws(() => loadConfig({ TRACABOT_AUTO_BAN: 'maybe' }), /Invalid boolean/);
});

test('loadConfig known-campaign auto-ban defaults and parsing', () => {
  assert.equal(loadConfig({}).knownCampaignAutoBan, true);
  assert.equal(loadConfig({}).knownCampaignMinBanRoots, 2);
  assert.deepEqual(loadConfig({}).knownCampaignPatterns, []);
  assert.equal(loadConfig({ TRACABOT_KNOWN_CAMPAIGN_AUTO_BAN: 'false' }).knownCampaignAutoBan, false);
  assert.equal(loadConfig({ TRACABOT_KNOWN_CAMPAIGN_MIN_BAN_ROOTS: '3' }).knownCampaignMinBanRoots, 3);
  assert.deepEqual(
    loadConfig({ TRACABOT_KNOWN_CAMPAIGN_PATTERNS: 'bc game, OtherWave' }).knownCampaignPatterns,
    ['bc game', 'OtherWave']
  );
});

test('loadConfig defaults silent join protection and validates opt-in safeguards', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.joinAutoRemove, false);
  assert.deepEqual(defaults.joinAutoRemoveChats, []);
  assert.equal(defaults.joinEvidenceMaxAgeDays, 180);
  assert.equal(defaults.joinMinConfirmedRoots, 1);
  assert.deepEqual(defaults.joinTrustedLayers, ['local']);
  assert.deepEqual(defaults.joinTrustedSources, []);
  assert.deepEqual(defaults.artifactOptOutChats, []);
  assert.equal(defaults.submitSharedEvidence, false);
  const optedIn = loadConfig({
    TRACABOT_INSTANCE_ID: 'instance-one',
    TRACABOT_JOIN_AUTO_REMOVE: 'true',
    TRACABOT_JOIN_AUTO_REMOVE_CHATS: '-100123, -100456',
    TRACABOT_JOIN_EVIDENCE_MAX_AGE_DAYS: '30',
    TRACABOT_JOIN_MIN_CONFIRMED_ROOTS: '2',
    TRACABOT_JOIN_TRUSTED_LAYERS: 'verified-memory,local',
    TRACABOT_JOIN_TRUSTED_SOURCES: 'creator-curator,local_admin_review',
    TRACABOT_ARTIFACT_OPT_OUT_CHATS: '-100123, -100456',
    TRACABOT_SUBMIT_SHARED_EVIDENCE: 'true',
    TRACABOT_CREATOR_SUBMIT_URL: 'https://creator.example/api/public/evidence',
    TRACABOT_CREATOR_SUBMIT_TOKEN: 'token-at-least-16-chars'
  });
  assert.equal(optedIn.instanceId, 'instance-one');
  assert.equal(optedIn.joinAutoRemove, true);
  assert.deepEqual(optedIn.joinAutoRemoveChats, ['-100123', '-100456']);
  assert.equal(optedIn.joinEvidenceMaxAgeDays, 30);
  assert.equal(optedIn.joinMinConfirmedRoots, 2);
  assert.deepEqual(optedIn.joinTrustedSources, ['creator-curator', 'local_admin_review']);
  assert.deepEqual(optedIn.artifactOptOutChats, ['-100123', '-100456']);
  assert.equal(optedIn.submitSharedEvidence, true);
  assert.throws(() => loadConfig({ TRACABOT_INSTANCE_ID: 'bad id!' }), /TRACABOT_INSTANCE_ID/);
  assert.throws(() => loadConfig({ TRACABOT_ARTIFACT_OPT_OUT_CHATS: 'all-groups' }), /TRACABOT_ARTIFACT_OPT_OUT_CHATS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_EVIDENCE_MAX_AGE_DAYS: '0' }), /TRACABOT_JOIN_EVIDENCE_MAX_AGE_DAYS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_AUTO_REMOVE_CHATS: 'all-groups' }), /TRACABOT_JOIN_AUTO_REMOVE_CHATS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_MIN_CONFIRMED_ROOTS: '6' }), /TRACABOT_JOIN_MIN_CONFIRMED_ROOTS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_TRUSTED_LAYERS: 'anything' }), /TRACABOT_JOIN_TRUSTED_LAYERS/);
  assert.throws(() => loadConfig({ TRACABOT_SUBMIT_SHARED_EVIDENCE: 'true' }), /TRACABOT_CREATOR_SUBMIT_URL/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_SUBMIT_URL: 'ftp://creator.example' }), /http or https/);
});

test('loadConfig requires explicit opt-in for unauthenticated skill writes', () => {
  assert.equal(loadConfig({}).skillAllowUnauthenticatedWrites, false);
  assert.equal(loadConfig({ TRACABOT_SKILL_ALLOW_UNAUTHENTICATED_WRITES: 'true' }).skillAllowUnauthenticatedWrites, true);
});

test('loadConfig parses graduated autonomous enforcement thresholds', () => {
  const config = loadConfig({
    TRACABOT_WARN_THRESHOLD: '55',
    TRACABOT_RESTRICT_THRESHOLD: '76',
    TRACABOT_BAN_THRESHOLD: '92',
    TRACABOT_AUTO_DELETE: 'false',
    TRACABOT_AUTO_RESTRICT: 'true'
  });
  assert.equal(config.warnThreshold, 55);
  assert.equal(config.restrictThreshold, 76);
  assert.equal(config.banThreshold, 92);
  assert.equal(config.autoDelete, false);
  assert.equal(config.autoRestrict, true);
  assert.throws(() => loadConfig({ TRACABOT_WARN_THRESHOLD: '80', TRACABOT_RESTRICT_THRESHOLD: '70' }), /TRACABOT_RESTRICT_THRESHOLD/);
});

test('loadConfig parses conversational safety settings', () => {
  const config = loadConfig({
    TRACABOT_CONVERSATIONAL: 'true',
    TRACABOT_LLM_PROVIDER: 'auto',
    TRACABOT_CONVERSATION_MIN_CONFIDENCE: '55',
    TRACABOT_PROACTIVE_REPLY_THRESHOLD: '78',
    TRACABOT_CONVERSATION_RATE_LIMIT_SECONDS: '15',
    TRACABOT_CONVERSATION_MAX_CHARS: '500'
  });
  assert.equal(config.conversational, true);
  assert.equal(config.llmProvider, 'auto');
  assert.equal(config.conversationMinConfidence, 55);
  assert.equal(config.proactiveReplyThreshold, 78);
  assert.equal(config.conversationRateLimitSeconds, 15);
  assert.equal(config.conversationMaxChars, 500);
  assert.throws(() => loadConfig({ TRACABOT_CONVERSATION_MIN_CONFIDENCE: '90', TRACABOT_PROACTIVE_REPLY_THRESHOLD: '80' }), /TRACABOT_PROACTIVE_REPLY_THRESHOLD/);
});

test('loadConfig parses DKG join challenge settings', () => {
  assert.equal(loadConfig({}).joinChallengeMode, 'memory-card');
  assert.equal(loadConfig({ TRACABOT_JOIN_CHALLENGE_MODE: 'memory-card' }).joinChallengeMode, 'memory-card');
  const config = loadConfig({
    TRACABOT_JOIN_CHALLENGE: 'true',
    TRACABOT_JOIN_CHALLENGE_TTL_SECONDS: '90',
    TRACABOT_JOIN_CHALLENGE_ACTION: 'ban',
    TRACABOT_JOIN_CHALLENGE_MODE: 'qa',
    TRACABOT_JOIN_CHALLENGE_ASSET_URL: 'https://dkg.origintrail.io/explore?ual=did:dkg:test/1',
    TRACABOT_JOIN_CHALLENGE_QA_BANK: '[{"id":"signal","question":"What is the signal color?","answers":["amber"]}]',
    TRACABOT_JOIN_CHALLENGE_MAX_ATTEMPTS: '5',
    TRACABOT_JOIN_CHALLENGE_REPEAT_FAILURE_THRESHOLD: '3',
    TRACABOT_JOIN_CHALLENGE_REPEAT_BAD_ATTEMPT_THRESHOLD: '4',
    TRACABOT_JOIN_CHALLENGE_DELETE_ON_PASS: 'false',
    TRACABOT_JOIN_CHALLENGE_DELETE_BAD_ATTEMPTS: 'true',
    TRACABOT_JOIN_CHALLENGE_DKG_VALIDATE: 'false',
    TRACABOT_AUTO_DELETE_BOT_MESSAGES: 'false',
    TRACABOT_BOT_MESSAGE_TTL_SECONDS: '30',
    TRACABOT_CHALLENGE_MESSAGE_TTL_SECONDS: '180',
    TRACABOT_SUCCESS_MESSAGE_TTL_SECONDS: '20'
  });
  assert.equal(config.joinChallenge, true);
  assert.equal(config.joinChallengeMode, 'qa');
  assert.equal(config.joinChallengeAssetUrl, 'https://dkg.origintrail.io/explore?ual=did:dkg:test/1');
  assert.deepEqual(config.joinChallengeQaBank, [{ id: 'signal', question: 'What is the signal color?', answers: ['amber'] }]);
  assert.equal(config.joinChallengeTtlSeconds, 90);
  assert.equal(config.joinChallengeMaxAttempts, 5);
  assert.equal(config.joinChallengeRepeatFailureThreshold, 3);
  assert.equal(config.joinChallengeRepeatBadAttemptThreshold, 4);
  assert.equal(config.joinChallengeAction, 'ban');
  assert.equal(config.joinChallengeDeleteOnPass, false);
  assert.equal(config.joinChallengeDeleteBadAttempts, true);
  assert.equal(config.joinChallengeDkgValidate, false);
  assert.equal(config.autoDeleteBotMessages, false);
  assert.equal(config.botMessageTtlSeconds, 30);
  assert.equal(config.challengeMessageTtlSeconds, 180);
  assert.equal(config.successMessageTtlSeconds, 20);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_CHALLENGE_TTL_SECONDS: '5' }), /TRACABOT_JOIN_CHALLENGE_TTL_SECONDS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_CHALLENGE_MAX_ATTEMPTS: '0' }), /TRACABOT_JOIN_CHALLENGE_MAX_ATTEMPTS/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_CHALLENGE_REPEAT_FAILURE_THRESHOLD: '1' }), /TRACABOT_JOIN_CHALLENGE_REPEAT_FAILURE_THRESHOLD/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_CHALLENGE_REPEAT_BAD_ATTEMPT_THRESHOLD: '0' }), /TRACABOT_JOIN_CHALLENGE_REPEAT_BAD_ATTEMPT_THRESHOLD/);
  assert.throws(() => loadConfig({ TRACABOT_JOIN_CHALLENGE_QA_BANK: 'not json' }), /TRACABOT_JOIN_CHALLENGE_QA_BANK/);
  assert.throws(() => loadConfig({ TRACABOT_BOT_MESSAGE_TTL_SECONDS: '1' }), /TRACABOT_BOT_MESSAGE_TTL_SECONDS/);
});

test('loadConfig rejects unsupported DKG modes', () => {
  assert.throws(() => loadConfig({ TRACABOT_DKG_MODE: 'shell' }), /openclaw-adapter/);
});

test('loadConfig parses channel shared-memory policy', () => {
  const config = loadConfig({
    TRACABOT_CHANNEL_MEMORY: 'true',
    TRACABOT_CHANNEL_MEMORY_MIN_CONFIDENCE: '85',
    TRACABOT_CHANNEL_MEMORY_MAX_TEXT_CHARS: '900'
  });
  assert.equal(config.channelMemory, true);
  assert.equal(config.channelMemoryMinConfidence, 85);
  assert.equal(config.channelMemoryMaxTextChars, 900);
  assert.throws(() => loadConfig({ TRACABOT_CHANNEL_MEMORY_MIN_CONFIDENCE: '40' }), /TRACABOT_CHANNEL_MEMORY_MIN_CONFIDENCE/);
  assert.throws(() => loadConfig({ TRACABOT_CHANNEL_MEMORY_MAX_TEXT_CHARS: '80' }), /TRACABOT_CHANNEL_MEMORY_MAX_TEXT_CHARS/);
});

test('loadConfig parses conversation artifact working-memory policy', () => {
  const config = loadConfig({
    TRACABOT_WM_ARTIFACTS: 'true',
    TRACABOT_WM_ARTIFACT_SHARE_LOW_CONFIDENCE: 'true',
    TRACABOT_WM_ARTIFACT_REDACT: 'false',
    TRACABOT_WM_ARTIFACT_MIN_CONFIDENCE: '35',
    TRACABOT_WM_ARTIFACT_MAX_TEXT_CHARS: '600'
  });
  assert.equal(config.wmArtifacts, true);
  assert.equal(config.wmArtifactShareLowConfidence, true);
  assert.equal(config.wmArtifactRedact, false);
  assert.equal(config.wmArtifactMinConfidence, 35);
  assert.equal(config.wmArtifactMaxTextChars, 600);
  assert.throws(() => loadConfig({ TRACABOT_WM_ARTIFACT_MIN_CONFIDENCE: '120' }), /TRACABOT_WM_ARTIFACT_MIN_CONFIDENCE/);
  assert.throws(() => loadConfig({ TRACABOT_WM_ARTIFACT_MAX_TEXT_CHARS: '80' }), /TRACABOT_WM_ARTIFACT_MAX_TEXT_CHARS/);
});

test('loadConfig validates evidence policy and community write tokens', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.autoPromoteEvidence, true);
  assert.equal(defaults.publicHost, '127.0.0.1');
  assert.deepEqual(defaults.communityTokens, []);
  assert.equal(defaults.evidenceHighConfidenceThreshold, 85);
  assert.equal(defaults.evidenceMinIndependentCommunities, 2);

  const config = loadConfig({
    TRACABOT_EVIDENCE_HIGH_CONFIDENCE_THRESHOLD: '90',
    TRACABOT_EVIDENCE_MIN_INDEPENDENT_COMMUNITIES: '3',
    TRACABOT_COMMUNITY_TOKENS: JSON.stringify([
      { token: '0123456789abcdef', communityId: 'community-one', name: 'One' }
    ])
  });
  assert.equal(config.evidenceHighConfidenceThreshold, 90);
  assert.equal(config.evidenceMinIndependentCommunities, 3);
  assert.equal(config.communityTokens[0].communityId, 'community-one');
  assert.throws(() => loadConfig({ TRACABOT_COMMUNITY_TOKENS: 'not-json' }), /TRACABOT_COMMUNITY_TOKENS/);
  assert.throws(() => loadConfig({ TRACABOT_COMMUNITY_TOKENS: JSON.stringify([{ token: 'short', communityId: 'x' }]) }), /at least 16/);
  assert.throws(() => loadConfig({ TRACABOT_EVIDENCE_PROMOTION_THRESHOLD: '101' }), /TRACABOT_EVIDENCE_PROMOTION_THRESHOLD/);
  assert.throws(() => loadConfig({ TRACABOT_PUBLIC_MAX_BODY_BYTES: '10' }), /TRACABOT_PUBLIC_MAX_BODY_BYTES/);
});

test('loadConfig parses creator-curator and appeal limits', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.creatorCuratorUrl, '');
  assert.equal(defaults.creatorCuratorIssuer, 'tracabot-creator-curator');
  assert.equal(defaults.creatorCuratorMinConfidence, 90);
  assert.equal(defaults.creatorCuratorMinRoots, 1);
  assert.equal(defaults.creatorCuratorStorePath, './data/creator-attestations.json');
  assert.equal(defaults.creatorCuratorReadRateLimitPerHour, 120);
  assert.equal(defaults.creatorCuratorWriteRateLimitPerHour, 30);
  assert.equal(defaults.appealMaxPerHour, 3);
  assert.equal(defaults.appealDedupHours, 24);
  assert.equal(defaults.appealMaxReasonChars, 500);

  const publicKey = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
  const config = loadConfig({
    TRACABOT_JOIN_TRUSTED_LAYERS: 'creator-curator,local',
    TRACABOT_CREATOR_CURATOR_URL: 'https://creator.example/',
    TRACABOT_CREATOR_CURATOR_PUBLIC_KEY: publicKey,
    TRACABOT_CREATOR_CURATOR_READ_TOKEN: 'creator-read-token-123456',
    TRACABOT_APPEAL_MAX_PER_HOUR: '5',
    TRACABOT_APPEAL_DEDUP_HOURS: '12',
    TRACABOT_APPEAL_MAX_REASON_CHARS: '600',
    TRACABOT_CREATOR_CURATOR_READ_RATE_LIMIT_PER_HOUR: '7',
    TRACABOT_CREATOR_CURATOR_WRITE_RATE_LIMIT_PER_HOUR: '4'
  });
  assert.deepEqual(config.joinTrustedLayers, ['creator-curator', 'local']);
  assert.equal(config.creatorCuratorUrl, 'https://creator.example');
  assert.equal(config.appealMaxPerHour, 5);
  assert.equal(config.appealDedupHours, 12);
  assert.equal(config.appealMaxReasonChars, 600);
  assert.equal(config.creatorCuratorReadRateLimitPerHour, 7);
  assert.equal(config.creatorCuratorWriteRateLimitPerHour, 4);

  assert.throws(() => loadConfig({ TRACABOT_JOIN_TRUSTED_LAYERS: 'creator' }), /TRACABOT_JOIN_TRUSTED_LAYERS/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_CURATOR_URL: 'https://creator.example' }), /requires TRACABOT_CREATOR_CURATOR_PUBLIC_KEY/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_CURATOR_TOKEN: 'short' }), /TRACABOT_CREATOR_CURATOR_TOKEN/);
  assert.throws(() => loadConfig({ TRACABOT_APPEAL_MAX_PER_HOUR: '0' }), /TRACABOT_APPEAL_MAX_PER_HOUR/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_CURATOR_READ_RATE_LIMIT_PER_HOUR: '0' }), /TRACABOT_CREATOR_CURATOR_READ_RATE_LIMIT_PER_HOUR/);

  const secureOptions = {
    TRACABOT_CREATOR_CURATOR_PUBLIC_KEY: publicKey,
    TRACABOT_CREATOR_CURATOR_READ_TOKEN: 'creator-read-token-123456'
  };
  assert.throws(() => loadConfig({ ...secureOptions, TRACABOT_CREATOR_CURATOR_URL: 'http://creator.example' }), /HTTPS outside exact loopback/);
  assert.throws(() => loadConfig({ ...secureOptions, TRACABOT_CREATOR_CURATOR_URL: 'https://[REDACTED_USER]:[REDACTED_PASS]@creator.example' }), /credentials/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_SUBMIT_URL: 'http://creator.example/api' }), /HTTPS outside exact loopback/);
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_SUBMIT_URL: 'https://[REDACTED_USER]:[REDACTED_PASS]@creator.example/api' }), /credentials/);
  assert.equal(loadConfig({ ...secureOptions, TRACABOT_CREATOR_CURATOR_URL: 'http://127.0.0.1:8787' }).creatorCuratorUrl, 'http://127.0.0.1:8787');
  assert.equal(loadConfig({ ...secureOptions, TRACABOT_CREATOR_CURATOR_URL: 'http://[::1]:8787' }).creatorCuratorUrl, 'http://[::1]:8787');
  assert.equal(loadConfig({ TRACABOT_CREATOR_SUBMIT_URL: 'http://127.0.0.1:8787/api/public/evidence' }).creatorSubmitUrl, 'http://127.0.0.1:8787/api/public/evidence');
  assert.throws(() => loadConfig({ TRACABOT_CREATOR_SUBMIT_URL: 'http://127.0.0.2:8787/api' }), /HTTPS outside exact loopback/);
});

test('loadConfig keeps observer advisories off by default and parses explicit opt-in', () => {
  assert.equal(loadConfig({}).observerAdvisories, false);
  assert.equal(loadConfig({ TRACABOT_OBSERVER_ADVISORIES: 'true' }).observerAdvisories, true);
  assert.throws(() => loadConfig({ TRACABOT_OBSERVER_ADVISORIES: 'maybe' }), /Invalid boolean/);
});

test('loadConfig parses pending review notification policy', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.pendingReviewNotifications, true);
  assert.equal(defaults.pendingReviewNotificationIntervalHours, 12);

  const config = loadConfig({
    TRACABOT_PENDING_REVIEW_NOTIFICATIONS: 'false',
    TRACABOT_PENDING_REVIEW_NOTIFICATION_INTERVAL_HOURS: '24'
  });
  assert.equal(config.pendingReviewNotifications, false);
  assert.equal(config.pendingReviewNotificationIntervalHours, 24);
  assert.throws(() => loadConfig({ TRACABOT_PENDING_REVIEW_NOTIFICATIONS: 'maybe' }), /Invalid boolean/);
  assert.throws(() => loadConfig({ TRACABOT_PENDING_REVIEW_NOTIFICATION_INTERVAL_HOURS: '0' }), /TRACABOT_PENDING_REVIEW_NOTIFICATION_INTERVAL_HOURS/);
  assert.throws(() => loadConfig({ TRACABOT_PENDING_REVIEW_NOTIFICATION_INTERVAL_HOURS: '169' }), /TRACABOT_PENDING_REVIEW_NOTIFICATION_INTERVAL_HOURS/);
});

test('loadConfig defaults graph projection off and requires explicit chat consent values', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.graphProjection, false);
  assert.equal(defaults.graphProjectionBatch, 5);
  assert.equal(defaults.graphProjectionGraph, '');
  assert.equal(defaults.graphProjectionIssuer, '');
  assert.equal(defaults.graphProjectionAuthToken, '');
  assert.deepEqual(defaults.shareConsentChats, []);
  assert.deepEqual(defaults.hostedGroupAllowlist, []);
  assert.throws(() => loadConfig({ TRACABOT_GRAPH_PROJECTION: 'true' }), /TRACABOT_GRAPH_PROJECTION_GRAPH/);
  const configured = loadConfig({
    TRACABOT_GRAPH_PROJECTION: 'true',
    TRACABOT_GRAPH_PROJECTION_BATCH: '8',
    TRACABOT_GRAPH_PROJECTION_GRAPH: '0x1111111111111111111111111111111111111111/tracabot',
    TRACABOT_GRAPH_PROJECTION_ISSUER: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN: 't'.repeat(32),
    TRACABOT_SHARE_CONSENT_CHATS: '-100123, -100456',
    TRACABOT_HOSTED_GROUP_ALLOWLIST: '-100789'
  });
  assert.equal(configured.graphProjection, true);
  assert.equal(configured.graphProjectionBatch, 8);
  assert.equal(configured.graphProjectionGraph, '0x1111111111111111111111111111111111111111/tracabot');
  assert.equal(configured.graphProjectionIssuer, 'did:dkg:agent:0x1111111111111111111111111111111111111111');
  assert.deepEqual(configured.shareConsentChats, ['-100123', '-100456']);
  assert.deepEqual(configured.hostedGroupAllowlist, ['-100789']);
  assert.throws(() => loadConfig({ TRACABOT_GRAPH_PROJECTION_BATCH: '0' }), /TRACABOT_GRAPH_PROJECTION_BATCH/);
  assert.throws(() => loadConfig({ TRACABOT_SHARE_CONSENT_CHATS: '-100123, not-a-chat' }), /TRACABOT_SHARE_CONSENT_CHATS/);
  assert.equal(loadConfig({
    TRACABOT_CONTEXT_GRAPH: '0x1111111111111111111111111111111111111111/tracabot',
    TRACABOT_GRAPH_PROJECTION_GRAPH: '0x1111111111111111111111111111111111111111/tracabot'
  }).graphProjectionGraph, '0x1111111111111111111111111111111111111111/tracabot');
  assert.throws(() => loadConfig({ TRACABOT_GRAPH_PROJECTION_ISSUER: 'did:dkg:agent:nope' }), /TRACABOT_GRAPH_PROJECTION_ISSUER/);
  assert.throws(() => loadConfig({ TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN: 'short' }), /TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN/);
  assert.throws(() => loadConfig({
    TRACABOT_GRAPH_PROJECTION: 'true',
    TRACABOT_GRAPH_PROJECTION_GRAPH: '0x1111111111111111111111111111111111111111/tracabot',
    TRACABOT_GRAPH_PROJECTION_ISSUER: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN: 'n'.repeat(32),
    DKG_AUTH_TOKEN: 'n'.repeat(32)
  }), /node-operator token/);
});

test('public campaign read limit and cache window are configurable and bounded', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.publicReadRateLimitPerHour, 600);
  assert.equal(defaults.publicCampaignCacheMs, 30000);
  const custom = loadConfig({ TRACABOT_PUBLIC_READ_RATE_LIMIT_PER_HOUR: '60', TRACABOT_PUBLIC_CAMPAIGN_CACHE_MS: '60000' });
  assert.equal(custom.publicReadRateLimitPerHour, 60);
  assert.equal(custom.publicCampaignCacheMs, 60000);
  assert.throws(() => loadConfig({ TRACABOT_PUBLIC_READ_RATE_LIMIT_PER_HOUR: '0.5' }), /TRACABOT_PUBLIC_READ_RATE_LIMIT_PER_HOUR/);
  assert.throws(() => loadConfig({ TRACABOT_PUBLIC_CAMPAIGN_CACHE_MS: '10' }), /TRACABOT_PUBLIC_CAMPAIGN_CACHE_MS/);
});

test('loadConfig defaults autonomous campaign enforcement off and parses valid overrides', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.autonomousCampaignAutoBan, false);
  assert.deepEqual(defaults.autonomousAutoBanChats, []);
  assert.equal(defaults.autonomousAutoDelete, true);
  assert.equal(defaults.campaignMinWaveActors, 2);
  assert.equal(defaults.campaignWaveWindowHours, 24);
  assert.equal(defaults.campaignAutoBanMinConfidence, 85);
  assert.deepEqual(defaults.campaignSafeDomains, []);

  const configured = loadConfig({
    TRACABOT_AUTONOMOUS_CAMPAIGN_AUTO_BAN: 'true',
    TRACABOT_AUTONOMOUS_AUTO_BAN_CHATS: '-100111, -100222',
    TRACABOT_AUTONOMOUS_AUTO_DELETE: 'false',
    TRACABOT_CAMPAIGN_MIN_WAVE_ACTORS: '3',
    TRACABOT_CAMPAIGN_WAVE_WINDOW_HOURS: '48',
    TRACABOT_CAMPAIGN_AUTO_BAN_MIN_CONFIDENCE: '90',
    TRACABOT_CAMPAIGN_SAFE_DOMAINS: 'safe.example, another.example'
  });
  assert.equal(configured.autonomousCampaignAutoBan, true);
  assert.deepEqual(configured.autonomousAutoBanChats, ['-100111', '-100222']);
  assert.equal(configured.autonomousAutoDelete, false);
  assert.equal(configured.campaignMinWaveActors, 3);
  assert.equal(configured.campaignWaveWindowHours, 48);
  assert.equal(configured.campaignAutoBanMinConfidence, 90);
  assert.deepEqual(configured.campaignSafeDomains, ['safe.example', 'another.example']);

  assert.throws(() => loadConfig({ TRACABOT_AUTONOMOUS_AUTO_BAN_CHATS: 'bad-chat-id' }), /TRACABOT_AUTONOMOUS_AUTO_BAN_CHATS/);
  assert.throws(() => loadConfig({ TRACABOT_CAMPAIGN_MIN_WAVE_ACTORS: '1' }), /TRACABOT_CAMPAIGN_MIN_WAVE_ACTORS/);
  assert.throws(() => loadConfig({ TRACABOT_CAMPAIGN_WAVE_WINDOW_HOURS: '0' }), /TRACABOT_CAMPAIGN_WAVE_WINDOW_HOURS/);
  assert.throws(() => loadConfig({ TRACABOT_CAMPAIGN_AUTO_BAN_MIN_CONFIDENCE: '65' }), /TRACABOT_CAMPAIGN_AUTO_BAN_MIN_CONFIDENCE/);
});

test('loadConfig parses LLM reasoning and scam-reasoning controls', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.llmReasoningEffort, '');
  assert.equal(defaults.llmScamReasoning, false);
  assert.equal(defaults.llmScamReasoningMinConfidence, 85);
  assert.equal(defaults.llmScamReasoningRateLimitPerMin, 10);

  const configured = loadConfig({
    TRACABOT_LLM_REASONING_EFFORT: ' High ',
    TRACABOT_LLM_SCAM_REASONING: 'true',
    TRACABOT_LLM_SCAM_REASONING_MIN_CONFIDENCE: '90',
    TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN: '25'
  });
  assert.equal(configured.llmReasoningEffort, 'high');
  assert.equal(configured.llmScamReasoning, true);
  assert.equal(configured.llmScamReasoningMinConfidence, 90);
  assert.equal(configured.llmScamReasoningRateLimitPerMin, 25);

  assert.equal(loadConfig({ TRACABOT_LLM_REASONING_EFFORT: 'low' }).llmReasoningEffort, 'low');
  assert.equal(loadConfig({ TRACABOT_LLM_REASONING_EFFORT: 'medium' }).llmReasoningEffort, 'medium');
  assert.throws(() => loadConfig({ TRACABOT_LLM_REASONING_EFFORT: 'extreme' }), /TRACABOT_LLM_REASONING_EFFORT must be low, medium, or high/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING: 'maybe' }), /Invalid boolean/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING_MIN_CONFIDENCE: '69' }), /TRACABOT_LLM_SCAM_REASONING_MIN_CONFIDENCE must be a number from 70 to 100/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING_MIN_CONFIDENCE: '101' }), /TRACABOT_LLM_SCAM_REASONING_MIN_CONFIDENCE must be a number from 70 to 100/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN: '0' }), /TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN must be an integer from 1 to 60/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN: '61' }), /TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN must be an integer from 1 to 60/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN: '2.5' }), /TRACABOT_LLM_SCAM_REASONING_RATE_LIMIT_PER_MIN must be an integer from 1 to 60/);
});

test('loadConfig accepts TRACABOT_LLM_MAX_TOKENS up to 4096 and validates bounds', () => {
  assert.equal(loadConfig({}).llmMaxTokens, 220);
  assert.equal(loadConfig({ TRACABOT_LLM_MAX_TOKENS: '4096' }).llmMaxTokens, 4096);
  assert.throws(() => loadConfig({ TRACABOT_LLM_MAX_TOKENS: '31' }), /TRACABOT_LLM_MAX_TOKENS must be a number from 32 to 4096/);
  assert.throws(() => loadConfig({ TRACABOT_LLM_MAX_TOKENS: '4097' }), /TRACABOT_LLM_MAX_TOKENS must be a number from 32 to 4096/);
});

test('loadConfig falls back to OPENCODE_GO_API_KEY for OpenCode providers', () => {
  assert.equal(loadConfig({ TRACABOT_LLM_PROVIDER: 'opencode-go', OPENCODE_GO_API_KEY: 'oc-key' }).llmApiKey, 'oc-key');
  assert.equal(loadConfig({ TRACABOT_LLM_PROVIDER: 'opencode', OPENCODE_GO_API_KEY: 'oc-key' }).llmApiKey, 'oc-key');
  assert.equal(loadConfig({ TRACABOT_LLM_PROVIDER: 'http', OPENCODE_GO_API_KEY: 'oc-key' }).llmApiKey, '');
  assert.equal(loadConfig({ TRACABOT_LLM_PROVIDER: 'opencode-go', TRACABOT_LLM_API_KEY: 'explicit', OPENCODE_GO_API_KEY: 'oc-key' }).llmApiKey, 'explicit');
});
