import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DkgClient, pseudonym } from '../src/dkg-client.js';
import { curateWorkingMemory } from '../src/curator.js';
import { LlmClient } from '../src/llm-client.js';
import { TracabotSkillService } from '../src/skill-service.js';
import { EventStore } from '../src/store.js';
import { TelegramShieldBot } from '../src/telegram.js';

test('sortConversationArtifact blocks unauthenticated writes when skillAllowUnauthenticatedWrites is false', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-p0-skill-'));
  const dkgWrites = [];
  const service = new TracabotSkillService({
    config: {
      adminIds: new Set(['1']),
      actionThreshold: 85,
      agentDid: 'did:dkg:agent:test',
      skillWriteToken: 'secret-write-token',
      skillAllowUnauthenticatedWrites: false,
    },
    analyzer: ({ text }) => ({
      is_scam: /support|wallet/i.test(text),
      confidence: /support|wallet/i.test(text) ? 75 : 0,
      scam_type: 'impersonation',
      evidence: ['support wallet lure'],
      recommended_action: 'warn',
    }),
    dkg: {
      async queryRiskIndicators() {
        return { riskScore: 20, reportsAcrossCommunities: 1, wallets: [], domains: [], patterns: ['impersonation'], evidence: [{ eventId: 'prior' }] };
      },
      async writeEvent(event) {
        dkgWrites.push(event);
        return { ual: 'did:dkg:context-graph:tracabot/_shared_memory', eventId: event.id };
      },
    },
    store: new EventStore(join(dir, 'events.jsonl')),
  });

  const blocked = await service.sortConversationArtifact({
    telegramUserId: '8388593201',
    text: 'fake support DM says verify wallet now 0x0000000000000000000000000000000000000001',
    artifactKind: 'tactic_candidate',
  });
  assert.equal(blocked.writesDkg, false);
  assert.equal(blocked.writeBlocked, true);
  assert.equal(dkgWrites.length, 0);
  assert.equal(service.store.all().length, 0);

  const authorized = await service.sortConversationArtifact({
    writeToken: 'secret-write-token',
    telegramUserId: '8388593201',
    text: 'fake support DM says verify wallet now 0x0000000000000000000000000000000000000001',
    artifactKind: 'tactic_candidate',
  });
  assert.equal(authorized.writesDkg, true);
  assert.equal(dkgWrites.length, 1);
  assert.equal(service.store.all().length, 1);
});

test('decideArtefactAction with omitted telegramUserId does not falsely match prior reviews', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-p0-decide-'));
  const store = new EventStore(join(dir, 'events.jsonl'));
  store.append({
    id: 'rev-1',
    event_type: 'review_upheld',
    timestamp: new Date().toISOString(),
    user: { id: '999', username: 'scammer' },
    payload: { target: { id: '999' }, target_key: 'id:999' },
  });

  const service = new TracabotSkillService({
    config: { adminIds: new Set(), actionThreshold: 85, agentDid: 'did:dkg:agent:test' },
    dkg: { async queryRiskIndicators() { return {}; } },
    store,
  });

  const decision = await service.decideArtefactAction({
    text: 'normal benign question with no user id',
  });
  assert.equal(decision.prior_reviews_found, 0);
  assert.equal(decision.recommendation, 'local_wm_draft');
});

test('stageConversationArtifact uses bare DCTERMS_CREATED IRI and queryProtectionEvidence accepts expanded dcterms:creator', async () => {
  const createdAssets = [];
  const pseudonymKey = '0123456789abcdef0123456789abcdef';
  const targetUserId = '123456';
  const expectedIdentity = pseudonym(pseudonymKey, 'telegram-user', targetUserId);
  const issuer = 'did:dkg:curator:trusted';

  const dkg = new DkgClient({
    contextGraph: 'tracabot',
    dkgWrites: true,
    dkgReads: true,
    dkgPseudonymKey: pseudonymKey,
    graphProjection: true,
    graphProjectionGraph: 'tracabot-projection',
    graphProjectionIssuer: issuer,
  });

  dkg.ensureContextGraph = async () => 'tracabot';
  dkg.verifyProjectionGraph = async () => ({ ok: true });
  dkg.client = async () => ({
    async createKnowledgeAsset(_graph, _name, opts) {
      createdAssets.push(opts);
      return { ual: 'did:dkg:otp:0x01' };
    },
  });

  await dkg.stageConversationArtifact({
    id: 'draft-1',
    timestamp: '2026-11-23T00:00:00.000Z',
    chat: { id: '-100123' },
    user: { id: targetUserId },
    payload: { message_text: 'suspicious link', confidence: 75, scam_type: 'phishing', artifact_quality: 80 },
  });
  const createdPreds = createdAssets[0].quads.map((q) => q.predicate);
  assert.ok(createdPreds.includes('http://purl.org/dc/terms/created'));
  assert.ok(!createdPreds.includes('<http://purl.org/dc/terms/created>'));

  dkg.queryBindingsStrict = async () => [];
  dkg.queryProjectionBindingsStrict = async () => [
    {
      g: { value: 'did:dkg:context-graph:tracabot-projection/_shared_memory' },
      s: { value: 'https://tracabot.org/ontology#event/evt-proj-1' },
      eventType: { value: 'ban_executed' },
      claimId: { value: 'claim-1' },
      authorityClass: { value: 'curator_promotion' },
      curatorIssuer: { value: issuer },
      creatorUri: { value: issuer },
      confidence: { value: '95' },
      created: { value: '2026-11-23T00:00:00.000Z' },
      targetIdentity: { value: expectedIdentity },
    },
  ];

  const evidence = await dkg.queryProtectionEvidence({ userId: targetUserId });
  assert.equal(evidence.ok, true);
  assert.equal(evidence.evidence.length, 1);
  assert.equal(evidence.evidence[0].eventId, 'evt-proj-1');
});

test('curateWorkingMemory resolves/discards rejected drafts instead of leaving them in WM', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-p0-curator-'));
  const resolvedCalls = [];
  const fakeDkg = {
    async pendingConversationArtifacts() {
      return [
        {
          id: 'draft-reject-1',
          text: 'discussion mentioning https://example.org validators and staking governance',
          quality: 75,
          confidence: 75,
          expires: new Date(Date.now() + 86_400_000).toISOString(),
          scamType: 'other',
        },
      ];
    },
    async resolveConversationArtifact(id, opts) {
      resolvedCalls.push({ id, opts });
    },
  };

  const results = await curateWorkingMemory({
    dkg: fakeDkg,
    ledgerPath: join(dir, 'curator.sqlite'),
    policyPath: join(dir, 'missing-policy.md'),
    reviewer: async () => ({
      action: 'reject',
      category: 'insufficient',
      reason: 'benign governance discussion mentioning example domain without scam intent',
      evidence: 'validators and staking governance',
    }),
  });

  assert.equal(results[0].action, 'reject');
  assert.equal(resolvedCalls.length, 1);
  assert.equal(resolvedCalls[0].id, 'draft-reject-1');
  assert.equal(resolvedCalls[0].opts, undefined);
});

test('LlmClient.completeHttp strips trailing /v1 before appending /v1/chat/completions', async () => {
  const requestedUrls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    requestedUrls.push(String(url));
    return new Response(
      JSON.stringify({ choices: [{ message: { content: 'ok' } }] }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };
  try {
    const client = new LlmClient({
      llmProvider: 'http',
      llmBaseUrl: 'http://127.0.0.1:11434/v1',
      llmModel: 'test-model',
    });
    const res = await client.completeHttp({ system: 'sys', user: 'hi' });
    assert.equal(res.ok, true);
    assert.equal(requestedUrls[0], 'http://127.0.0.1:11434/v1/chat/completions');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('Telegram warn-ban HTML reply escapes special characters in target display name', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-p0-tg-'));
  const store = new EventStore(join(dir, 'events.jsonl'));
  const edited = [];

  const bot = new TelegramShieldBot({
    config: {
      telegramToken: 'test',
      botUsername: 'tracethembot',
      adminIds: new Set(['1']),
      botOwnerIds: new Set(),
      autoDelete: true,
      autoRestrict: false,
      autoBan: false,
      knownCampaignAutoBan: false,
      warnThreshold: 60,
      restrictThreshold: 75,
      banThreshold: 85,
      actionThreshold: 85,
      proactiveScanMinutes: 30,
      contextGraph: 'tracabot',
      agentDid: 'did:dkg:agent:test',
    },
    store,
    dkg: { async writeEvent() { return null; } },
  });

  store.append({
    id: 'warn-evt-1',
    event_type: 'proactive_cross_group_warning',
    timestamp: new Date().toISOString(),
    chat: { id: -100555 },
    user: { id: '777', first_name: '<script>alert(1)</script> & Co' },
    payload: { review_status: 'pending', target: { id: '777', first_name: '<script>alert(1)</script> & Co' } },
  });

  bot.isTrustedModerator = async () => true;
  bot.answerCallback = async () => {};
  bot.enforceConfirmedScam = async () => ({ banned: true, deleted: 1, attempted: 1 });
  bot.recordBanEvidenceInBackground = async () => {};
  bot.editInteractiveMessage = async (_chatId, _msgId, text, _kb, opts) => {
    edited.push({ text, opts });
  };

  const handled = await bot.handleCallbackQuery({
    id: 'cb-1',
    from: { id: 1, username: 'admin' },
    message: { message_id: 42, chat: { id: -100555, type: 'supergroup' } },
    data: 'tc:v1:warn-ban:1:warn-evt-1',
  });

  assert.equal(handled, true);
  assert.equal(edited.length, 1);
  assert.equal(edited[0].opts.parse_mode, 'HTML');
  assert.ok(!edited[0].text.includes('<script>'));
  assert.ok(edited[0].text.includes('&lt;script&gt;alert(1)&lt;/script&gt; &amp; Co'));
});
