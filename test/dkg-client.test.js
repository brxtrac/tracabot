import test from 'node:test';
import assert from 'node:assert/strict';
import { DkgClient as BaseDkgClient, extractDomains, extractPatterns, extractWallets, pseudonym } from '../src/dkg-client.js';
import { PUBLIC_EVIDENCE_PATTERNS } from '../src/evidence-policy.js';

const TEST_PSEUDONYM_KEY = 'test-pseudonym-key-at-least-32-bytes';

class DkgClient extends BaseDkgClient {
  constructor(config, dependencies) {
    super({ dkgPseudonymKey: TEST_PSEUDONYM_KEY, ...config }, dependencies);
  }
}

test('admin history distinguishes reused aliases from the same Telegram ID after rename', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const root = { s: 'https://tracabot.org/ontology#event/prior-ban',
    g: 'did:dkg:context-graph:tracabot/_shared_memory', eventType: 'ban_executed',
    confidence: '95', adminVerified: 'true' };
  const queries = [];
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    return sparql.includes('telegramUserId> "111"') || sparql.includes('actorAlias> "bcgame"') ? [root] : [];
  };
  const reusedAlias = await dkg.queryAdminHistoryForActor({ userId: '222', aliases: ['BC GAME'] });
  assert.equal(reusedAlias.hasPriorAdminAction, true);
  assert.equal(reusedAlias.events[0].exactActorMatch, false);
  assert.ok(queries.some((sparql) => sparql.includes('actorAlias> "bcgame"')));
  queries.length = 0;
  const renamedActor = await dkg.queryAdminHistoryForActor({ userId: '111', aliases: ['New Name'] });
  assert.equal(renamedActor.events[0].exactActorMatch, true);
  assert.equal(queries.some((sparql) => sparql.includes('actorAlias>')), false);
  const aliasOnly = await dkg.queryAdminHistoryForActor({ aliases: ['BC GAME'] });
  assert.equal(aliasOnly.events[0].exactActorMatch, false);
});

test('protection evidence uses exact stable identity only and reports claim metadata', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const queries = [];
  dkg.queryBindingsStrict = async (sparql, options) => {
    queries.push({ sparql, options });
    if (options.view === 'verifiable-memory') {
      return [{
        g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
        s: 'https://tracabot.org/ontology#event/confirmed-1',
        eventType: 'review_upheld',
        claimLevel: 'confirmed_scam',
        confidence: '96',
        adminVerified: 'true',
        source: 'creator-curator',
        provenance: 'admin_review',
        publisherApprovalVerified: 'true',
        created: '2026-11-01T10:00:00.000Z',
        communityToken: 'community-a',
        targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '111'),
        sourceEventId: 'underlying-finding',
        evidenceRootId: 'underlying-finding'
      }];
    }
    return [
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/community-1',
        eventType: 'evidence_submission',
        claimLevel: 'allegation',
        confidence: '0',
        source: 'fork-instance',
        created: '2026-11-02T10:00:00.000Z'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/test-1',
        eventType: 'review_upheld',
        claimLevel: 'confirmed_scam',
        adminVerified: 'true',
        testMode: 'true',
        created: '2026-11-02T10:00:00.000Z'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/moderator-review',
        eventType: 'review_upheld',
        claimLevel: 'confirmed_scam',
        adminVerified: 'true',
        actorIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '111'),
        targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '999'),
        created: '2026-11-02T10:00:00.000Z'
      },
      {
        g: 'did:dkg:context-graph:other/_shared_memory',
        s: 'https://tracabot.org/ontology#event/foreign-1',
        eventType: 'review_upheld',
        claimLevel: 'confirmed_scam',
        adminVerified: 'true',
        created: '2026-11-02T10:00:00.000Z'
      }
    ];
  };
  const result = await dkg.queryProtectionEvidence({ userId: '111' });
  assert.equal(result.ok, true);
  assert.equal(result.complete, true);
  assert.equal(result.evidence.length, 2);
  const confirmed = result.evidence.find((item) => item.eventId === 'confirmed-1');
  const community = result.evidence.find((item) => item.eventId === 'community-1');
  assert.equal(confirmed.trustLayer, 'verified-memory');
  assert.equal(confirmed.claimLevel, 'confirmed_scam');
  assert.equal(confirmed.publisherApprovalVerified, false);
  assert.equal(confirmed.sourceEventId, 'underlying-finding');
  assert.deepEqual(confirmed.evidenceRootIds, ['underlying-finding']);
  assert.equal(community.trustLayer, 'shared-working-memory');
  assert.ok(queries.length >= 2);
  assert.match(queries[0].sparql, /actorIdentity/);
  assert.match(queries[0].sparql, /targetIdentity/);
  assert.doesNotMatch(queries[0].sparql, /actorAliasToken|targetAliasToken|telegramUserId/);
});

test('protection evidence marks a saturated unordered result as incomplete', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const rows = Array.from({ length: 100 }, (_, index) => ({
    g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
    s: `https://tracabot.org/ontology#event/fill-${index}`,
    eventType: 'fraud_finding',
    claimLevel: 'confirmed_scam',
    adminVerified: 'true',
    created: '2026-11-01T10:00:00.000Z',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '111')
  }));
  dkg.queryBindingsStrict = async () => rows;
  const result = await dkg.queryProtectionEvidence({ userId: '111' });
  assert.equal(result.ok, true);
  assert.equal(result.complete, false);
});

test('protection evidence fails closed on missing identity, missing key, and graph outage', async () => {
  const noIdentity = await new DkgClient({ contextGraph: 'tracabot' }).queryProtectionEvidence({ userId: '' });
  assert.equal(noIdentity.ok, false);
  assert.equal(noIdentity.error, 'missing_stable_identity');

  const noKey = await new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: '' }).queryProtectionEvidence({ userId: '111' });
  assert.equal(noKey.ok, false);
  assert.equal(noKey.error, 'pseudonym_key_not_configured');

  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindingsStrict = async () => { throw new Error('graph timeout'); };
  const outage = await dkg.queryProtectionEvidence({ userId: '111' });
  assert.equal(outage.ok, false);
  assert.match(outage.error, /graph timeout/);
  assert.deepEqual(outage.evidence, []);
});

test('text-derived campaign keys are hashed before shared graph writes', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: 'test-key-at-least-32-bytes-long-enough', dkgPublishVerified: false });
  const adapter = makeAdapterClient();
  dkg.client = async () => adapter;
  const raw = 'text:synthetic_reporter_contact private_evidence_secret';
  const result = await dkg.writeEvent({ id: 'private-campaign', event_type: 'fraud_campaign',
    payload: { campaign_key: raw, confidence: 91 } });
  const key = result.triples.find((triple) => triple.predicate.endsWith('#campaignKey'));
  assert.match(key.object, /^"campaign_sha256:[a-f0-9]{64}"$/);
  assert.doesNotMatch(JSON.stringify(adapter.calls), /synthetic_reporter_contact|private_evidence_secret/);
  assert.ok(adapter.calls.some((call) => call[0] === 'createKnowledgeAsset'));
});

test('direct shared write rejects explicit privacy denial even when the caller asks for DKG', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: 'test-key-at-least-32-bytes-long-enough', dkgPublishVerified: false });
  const adapter = makeAdapterClient();
  dkg.client = async () => adapter;
  await assert.rejects(() => dkg.writeEvent({
    id: 'direct-denied',
    event_type: 'fraud_finding',
    payload: { confidence: 95, local_confidence: 90, consent_to_share: false }
  }), /privacy denial/);
  await assert.rejects(() => dkg.writeEvent({
    id: 'direct-opt-out',
    event_type: 'fraud_finding',
    payload: { confidence: 95, local_confidence: 90, privacy_opt_out: true }
  }), /privacy denial/);
  assert.equal(adapter.calls.some((call) => call[0] === 'createKnowledgeAsset' || call[0] === 'share'), false);
});

test('public campaign query returns only sanitized shared-memory fields', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const rows = [
    { g: 'did:dkg:context-graph:tracabot/_shared_memory', s: 'https://tracabot.org/ontology#event/campaign-1',
      confidence: '91', scamType: 'impersonation', created: '2026-11-01T10:00:00.000Z',
      campaignKey: 'domain:verify-example.example', campaignEventCount: '4', campaignCommunityCount: '2',
      domain: 'verify-example.example', communityToken: 'community-token-a', claimLevel: 'high_confidence_flag',
      evidenceFingerprint: 'sha256:abc' },
    { g: 'did:dkg:context-graph:tracabot/_shared_memory', s: 'https://tracabot.org/ontology#event/campaign-1',
      confidence: '91', scamType: 'impersonation', created: '2026-11-01T10:00:00.000Z',
      wallet: '0x0000000000000000000000000000000000000001', pattern: 'fake-support' },
    { g: 'did:dkg:context-graph:other/_shared_memory', s: 'https://tracabot.org/ontology#event/campaign-2',
      confidence: '99', claimLevel: 'confirmed_scam', scamType: 'phishing' }
  ];
  let query = '';
  dkg.queryBindings = async (sparql) => { query += sparql; return rows; };
  const records = await dkg.queryPublicCampaigns({ limit: 10 });
  assert.equal(records.length, 1);
  assert.match(records[0].publicId, /^evt_/);
  assert.equal(records[0].claimLevel, 'high_confidence_flag');
  assert.deepEqual(records[0].indicators.domains, ['verify-example.example']);
  assert.deepEqual(records[0].indicators.wallets, ['0x0000000000000000000000000000000000000001']);
  assert.deepEqual(records[0].indicators.patterns, ['fake-support']);
  assert.equal(records[0].evidenceCount, 4);
  assert.match(query, /fraud_campaign/);
  assert.doesNotMatch(JSON.stringify(records), /telegramUserId|username|messageText/);
});

test('public campaign query is not cut off by multi-valued indicators', async () => {
  // Minimal engine stub: OPTIONAL joins on multi-valued indicators produce a
  // cartesian product per campaign, and every query honours its LIMIT.
  const graph = 'did:dkg:context-graph:tracabot/_shared_memory';
  const range = (prefix) => Array.from({ length: 20 }, (_, index) => `${prefix}${index}`);
  const campaigns = [
    { s: 'https://tracabot.org/ontology#event/campaign-big', created: '2026-11-02T10:00:00.000Z',
      domains: range('scam-').map((name) => `${name}.example`), wallets: Array.from({ length: 20 }, (_, index) => `0x${String(index + 1).padStart(40, '0')}`), patterns: PUBLIC_EVIDENCE_PATTERNS.slice(0, 20) },
    { s: 'https://tracabot.org/ontology#event/campaign-small', created: '2026-11-01T10:00:00.000Z',
      domains: ['small.example'], wallets: [], patterns: [] }
  ];
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    const limit = Number(sparql.match(/LIMIT (\d+)/)[1]);
    const base = (campaign) => ({ g: graph, s: campaign.s, confidence: '95', scamType: 'phishing', created: campaign.created, claimLevel: 'high_confidence_flag' });
    const rows = [];
    if (/VALUES \(\?g \?s\)|VALUES \?s/.test(sparql)) {
      for (const campaign of campaigns.filter((item) => sparql.includes(`<${item.s}>`))) {
        for (const domain of campaign.domains) rows.push({ g: graph, s: campaign.s, domain });
        for (const wallet of campaign.wallets) rows.push({ g: graph, s: campaign.s, wallet });
        for (const pattern of campaign.patterns) rows.push({ g: graph, s: campaign.s, pattern });
      }
    } else {
      for (const campaign of campaigns) {
        const joins = (key, values) => (sparql.includes(`OPTIONAL { ?s <https://tracabot.org/ontology#${key}>`) && values.length ? values : [undefined]);
        for (const domain of joins('scamDomain', campaign.domains)) {
          for (const wallet of joins('wallet', campaign.wallets)) {
            for (const pattern of joins('scamPattern', campaign.patterns)) rows.push({ ...base(campaign), domain, wallet, pattern });
          }
        }
      }
    }
    return rows.slice(0, limit);
  };
  const records = await dkg.queryPublicCampaigns({ limit: 10 });
  assert.equal(records.length, 2, 'the small campaign must not be pushed out by the big one');
  const big = records.find((record) => record.indicators.domains.includes('scam-0.example'));
  assert.equal(big.indicators.domains.length, 20);
  assert.equal(big.indicators.wallets.length, 20);
  assert.equal(big.indicators.patterns.length, Math.min(20, PUBLIC_EVIDENCE_PATTERNS.length));
  assert.ok(records.some((record) => record.indicators.domains.includes('small.example')));
  assert.equal(queries.length, 2);
  assert.doesNotMatch(queries[0], /scamDomain|wallet>|scamPattern/);
});

test('public campaign query never interpolates an unsafe subject IRI', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const queries = [];
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    return [{ g: 'did:dkg:context-graph:tracabot/_shared_memory', s: 'https://tracabot.org/ontology#event/x> } } DROP ALL #', confidence: '99' }];
  };
  const records = await dkg.queryPublicCampaigns({ limit: 5 });
  assert.equal(records.length, 0);
  assert.equal(queries.length, 1, 'no indicator query is built from an unsafe subject');
});

test('public campaign indicators come only from the campaign graph itself', async () => {
  const own = 'did:dkg:context-graph:tracabot/_shared_memory';
  const foreign = 'did:dkg:context-graph:tracabot/other-publisher';
  const subject = 'https://tracabot.org/ontology#event/campaign-own';
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    if (/VALUES \(\?g \?s\)|VALUES \?s/.test(sparql)) {
      // An engine that ignored the graph binding would also return the foreign row.
      return [
        { g: own, s: subject, domain: 'own-indicator.example' },
        { g: foreign, s: subject, domain: 'planted-by-other.example' },
        { g: foreign, s: subject, wallet: '0x00000000000000000000000000000000000000aa' }
      ];
    }
    return [{ g: own, s: subject, confidence: '95', scamType: 'phishing', created: '2026-11-02T10:00:00.000Z', claimLevel: 'high_confidence_flag' }];
  };
  const records = await dkg.queryPublicCampaigns({ limit: 5 });
  assert.equal(records.length, 1);
  assert.deepEqual(records[0].indicators.domains, ['own-indicator.example']);
  assert.deepEqual(records[0].indicators.wallets, []);
  assert.match(queries[1], /VALUES \(\?g \?s\) \{ \(<did:dkg:context-graph:tracabot\/_shared_memory> <https:\/\/tracabot\.org\/ontology#event\/campaign-own>\) \}/);
});

test('public campaign query rejects subject or graph IRIs with control bytes', async () => {
  for (const [s, g] of [
    ['https://tracabot.org/ontology#event/a\u0001b', 'did:dkg:context-graph:tracabot/_shared_memory'],
    ['https://tracabot.org/ontology#event/a\u007fb', 'did:dkg:context-graph:tracabot/_shared_memory'],
    ['https://tracabot.org/ontology#event/ok', 'did:dkg:context-graph:tracabot/_shared_memory\u0000x']
  ]) {
    const dkg = new DkgClient({ contextGraph: 'tracabot' });
    const queries = [];
    dkg.queryBindings = async (sparql) => { queries.push(sparql); return [{ g, s, confidence: '99' }]; };
    const records = await dkg.queryPublicCampaigns({ limit: 5 });
    assert.equal(records.length, 0);
    assert.equal(queries.length, 1, 'no indicator query is built from an IRI with control bytes');
  }
});

function makeAdapterClient({ publishError = null } = {}) {
  const calls = [];
  return {
    calls,
    async createContextGraph(id, name, description) {
      calls.push(['createContextGraph', id, name, description]);
      return { created: id, uri: `did:dkg:context-graph:${id}` };
    },
    async share(contextGraphId, quads, opts) {
      calls.push(['share', contextGraphId, quads, opts]);
      return {
        shareOperationId: 'swm-test',
        graph: `did:dkg:context-graph:${contextGraphId}/_shared_memory`,
        triplesWritten: quads.length
      };
    },
    async createKnowledgeAsset(contextGraphId, name, opts) {
      calls.push(['createKnowledgeAsset', contextGraphId, name, opts]);
      return { assertionUri: `did:dkg:context-graph:${contextGraphId}/_wm/${name}`, shareOperationId: 'swm-test', graph: `did:dkg:context-graph:${contextGraphId}/_shared_memory`, triplesWritten: opts.quads.length };
    },
    async knowledgeAssetPublish(contextGraphId, name) {
      calls.push(['knowledgeAssetPublish', contextGraphId, name]);
      if (publishError) throw publishError;
      return { status: 'published', assertionName: name };
    },
    async query() {
      return { result: { bindings: [] } };
    },
    getAuthToken: null
  };
}

function makeFlakyShareAdapterClient({ failures = [], success = {} } = {}) {
  const calls = [];
  return {
    calls,
    async createContextGraph(id, name, description) {
      calls.push(['createContextGraph', id, name, description]);
      return { created: id, uri: `did:dkg:context-graph:${id}` };
    },
    async share(contextGraphId, quads, opts) {
      calls.push(['share', contextGraphId, quads, opts]);
      const failure = failures.shift();
      if (failure) throw failure;
      return {
        shareOperationId: 'swm-retry-test',
        graph: `did:dkg:context-graph:${contextGraphId}/_shared_memory`,
        triplesWritten: quads.length,
        ...success
      };
    },
    async createKnowledgeAsset(contextGraphId, name, opts) {
      calls.push(['createKnowledgeAsset', contextGraphId, name, opts]);
      const failure = failures.shift();
      if (failure) throw failure;
      return { assertionUri: `did:dkg:context-graph:${contextGraphId}/_wm/${name}`, shareOperationId: 'swm-retry-test', graph: `did:dkg:context-graph:${contextGraphId}/_shared_memory`, triplesWritten: opts.quads.length };
    },
    async knowledgeAssetPublish(contextGraphId, name) {
      calls.push(['knowledgeAssetPublish', contextGraphId, name]);
      return { status: 'published', assertionName: name };
    },
    async query() {
      return { result: { bindings: [] } };
    },
    getAuthToken: null
  };
}

test('validates DKG UALs through adapter resolve or query', async () => {
  const resolving = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: { async resolve(ual) { return ual.includes('valid') ? { id: ual } : null; } } });
  assert.equal((await resolving.validateUal('did:dkg:valid-knowledge-asset')).ok, true);
  assert.equal((await resolving.validateUal('not-a-ual')).ok, false);
  const querying = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: { async query() { return { result: { bindings: [{ s: 'asset' }] } }; } } });
  assert.equal((await querying.validateUal('did:dkg:another-valid-asset')).ok, true);
});

test('DKG read and write kill switches fail closed', async () => {
  const disabledReads = new DkgClient({ contextGraph: 'tracabot', dkgReads: false }, { adapterClient: { async query() { throw new Error('query should not run'); } } });
  assert.deepEqual(await disabledReads.queryBindings('SELECT * WHERE { ?s ?p ?o }'), []);
  assert.deepEqual(await disabledReads.validateUal('did:dkg:valid-knowledge-asset'), { ok: false, reason: 'dkg_reads_disabled' });

  const disabledWrites = new DkgClient({ contextGraph: 'tracabot', dkgWrites: false }, { adapterClient: makeAdapterClient() });
  const result = await disabledWrites.writeEvent({ id: 'disabled', event_type: 'fraud_finding', timestamp: '2026-04-30T00:00:00.000Z', agentDid: 'did:dkg:agent:test', payload: { confidence: 90, local_confidence: 90 } });
  assert.equal(result.mode, 'dkg-disabled');
  assert.equal(result.eventId, 'disabled');
});

test('direct DKG writes require a strong pseudonym key', async () => {
  const dkg = new BaseDkgClient({ contextGraph: 'tracabot' }, { adapterClient: makeAdapterClient() });
  await assert.rejects(
    () => dkg.writeEvent({ id: 'missing-key', event_type: 'fraud_finding', payload: {} }),
    /TRACABOT_DKG_PSEUDONYM_KEY must be at least 32 bytes/
  );
});

test('extracts wallet addresses and scam patterns for DKG lookups', () => {
  const text = 'URGENT official support says verify wallet 0x1111111111111111111111111111111111111111 to claim free USDT airdrop';
  assert.deepEqual(extractWallets(text), ['0x1111111111111111111111111111111111111111']);
  assert.deepEqual(extractPatterns(text), ['fake-airdrop', 'wallet-drain', 'impersonation', 'urgency-pressure']);
});

test('extracts canonical domains for DKG lookups', () => {
  const text = 'Claim at https://www.fake-claim.example/path or t.me/fakeclaim and fake-claim.example again';
  assert.deepEqual(extractDomains(text), ['fake-claim.example', 't.me']);
});

test('extracts investment partnership lure patterns for DKG lookups', () => {
  const text = 'Who can I discuss Institutional Investment Partnership with? serious VC partners interested in your project';
  assert.deepEqual(extractPatterns(text), ['investment-partnership-lure']);
});

test('extracts gambling promotion patterns from emoji-obfuscated offers', () => {
  const text = '🔤🔤 GAME is dropping 💲1️⃣0️⃣0️⃣ for all new players! Claim the bonus and bet now. Funds hit your wallet instantly.';
  assert.deepEqual(extractPatterns(text), ['gambling-promotion']);
});

test('extracts gambling promotion patterns from fullwidth campaign text without hardcoded brand names', () => {
  const genericText = 'ＣＡＳＩＮＯ bonus for new players. Claim the bonus and get in now.';
  assert.deepEqual(extractPatterns(genericText), ['gambling-promotion']);
  const brandOnlyText = 'ＢＣ ＧＡＭＥ bonus for new players. Claim the bonus and get in now.';
  assert.deepEqual(extractPatterns(brandOnlyText), []);
});

test('does not extract gambling promotion patterns from ordinary discussion', () => {
  const text = 'The group discussed casino regulation and betting odds during the community call.';
  assert.deepEqual(extractPatterns(text), []);
});

test('ignores report-only DKG evidence without independent local confidence', async () => {
  const dkg = new DkgClient({ contextGraph: 'test' });
  dkg.queryBindings = async () => [
    {
      g: 'did:dkg:context-graph:test/_shared_memory',
      s: 'https://tracabot.org/ontology#event/weak',
      eventType: '"report_submitted"',
      confidence: '"100"',
      localConfidence: '"0"'
    },
    {
      g: 'did:dkg:context-graph:test/_shared_memory',
      s: 'https://tracabot.org/ontology#event/strong',
      eventType: '"fraud_finding"',
      confidence: '"95"',
      localConfidence: '"80"',
      chatId: '"-1001"'
    }
  ];
  const intel = await dkg.queryRiskIndicators({ username: 'BRX86' });
  assert.equal(intel.reportsAcrossCommunities, 1);
  assert.equal(intel.riskScore, 25);
  assert.deepEqual(intel.evidence.map((item) => item.eventId), ['strong']);
});

test('risk lookups ignore old graph and test command DKG evidence', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async () => [
    {
      g: 'did:dkg:context-graph:legacy-scam-intel/_shared_memory',
      s: 'https://tracabot.org/ontology#event/old',
      eventType: '"fraud_finding"',
      confidence: '"95"',
      localConfidence: '"90"',
      chatId: '"-1001"'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/demo',
      eventType: '"fraud_finding"',
      confidence: '"95"',
      localConfidence: '"90"',
      chatId: '"-100777"',
      username: '"scamadmin12345678"',
      testMode: '"true"'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/real',
      eventType: '"fraud_finding"',
      confidence: '"95"',
      localConfidence: '"90"',
      chatId: '"-1002"'
    }
  ];
  const intel = await dkg.queryRiskIndicators({ username: 'badactor' });
  assert.equal(intel.reportsAcrossCommunities, 1);
  assert.deepEqual(intel.evidence.map((item) => item.eventId), ['real']);
});

test('risk lookups prefer exact telegram identity over colliding aliases', async () => {
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    if (sparql.includes('#actorIdentity')) return [
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/by-id',
        eventType: 'ban_executed',
        confidence: '100',
        localConfidence: '0',
        chatId: '-1001'
      },
    ];
    return [{
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/by-colliding-alias',
      eventType: 'fraud_finding',
      confidence: '90',
      localConfidence: '75',
      chatId: '-1002'
    }];
  };
  const intel = await dkg.queryRiskIndicators({ username: 'new_handle', userId: 555, aliases: ['Old Fraud Name'] });
  assert.match(queries[0], /telegramUserId/);
  assert.match(queries[0], /actorIdentity/);
  assert.match(queries[0], /<http:\/\/purl\.org\/dc\/terms\/created>/);
  assert.doesNotMatch(queries[0], /dcterms:created/);
  assert.doesNotMatch(queries[0], /actorAlias/);
  assert.equal(queries.length, 1);
  assert.equal(intel.reportsAcrossCommunities, 1);
  assert.deepEqual(intel.evidence.map((item) => item.eventId), ['by-id']);
});

test('risk lookups fall back to HMAC aliases and legacy raw predicates', async () => {
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: 'test-secret' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    return [{ g: 'did:dkg:context-graph:tracabot/_verifiable_memory', s: 'https://tracabot.org/ontology#event/legacy', eventType: 'fraud_finding', confidence: '90', localConfidence: '75', communityToken: 'community-one' }];
  };
  const intel = await dkg.queryActor({ username: 'Old Fraud Name' });
  assert.match(queries[0], /actorAliasToken/);
  assert.match(queries[0], /actorAlias/);
  assert.match(queries[0], /username/);
  assert.doesNotMatch(queries[0], /Old Fraud Name/);
  assert.equal(intel.reportsAcrossCommunities, 1);
  assert.equal(intel.evidence[0].eventId, 'legacy');
});

test('admin history escapes identifiers and ignores false-positive or non-production bindings', async () => {
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    return [
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/false-positive-safe',
        eventType: 'review_overturned',
        confidence: '100',
        adminVerified: 'true',
        tracBackedGlobalAuthority: 'true'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        s: 'https://tracabot.org/ontology#event/fake-admin-clear',
        eventType: 'review_overturned',
        confidence: '100',
        adminVerified: ''
      },
      {
        g: 'did:dkg:context-graph:legacy/_shared_memory',
        eventType: 'ban_executed',
        confidence: '100'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        eventType: 'ban_executed',
        confidence: '100',
        testMode: 'true'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory',
        eventType: 'review_upheld',
        confidence: '90'
      }
    ];
  };
  const history = await dkg.queryAdminHistoryForActor({ username: 'bad" } UNION { ?x ?y ?z } #' });
  assert.equal(history.hasPriorAdminAction, true);
  assert.equal(history.hasPriorFalsePositive, true);
  assert.deepEqual(history.events.map((event) => event.eventType), ['review_upheld']);
  assert.deepEqual(history.falsePositiveEvents.map((event) => event.eventId), ['false-positive-safe']);
  assert.match(queries[0], /"badunionxyz"/);
  assert.match(queries[0], /targetAliasToken/);
  assert.match(queries[0], /targetUsername/);
  assert.match(queries[0], /targetKey/);
  assert.doesNotMatch(queries[0], /UNION \{ \?x \?y \?z \}/);
});

test('campaign moderation roots accept VM and admin-verified SWM hard decisions only', async () => {
  const calls = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql, options = {}) => {
    calls.push({ sparql, options });
    if (options.view === 'verifiable-memory') return [
      {
        g: 'did:dkg:context-graph:tracabot/_verifiable_memory/1',
        s: 'https://tracabot.org/ontology#event/vm-ban',
        eventType: 'ban_executed',
        confidence: '91',
        campaignLabel: 'alias:bcgame'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_verifiable_memory/2',
        s: 'https://tracabot.org/ontology#event/test-ban',
        eventType: 'ban_executed',
        confidence: '99',
        campaignLabel: 'BC GAME',
        testMode: 'true'
      }
    ];
    return [
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/3',
        s: 'https://tracabot.org/ontology#event/swm-upheld',
        eventType: 'review_upheld',
        confidence: '85',
        campaignLabel: 'Bc Game',
        adminVerified: 'true'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/4',
        s: 'https://tracabot.org/ontology#event/swm-unverified',
        eventType: 'ban_executed',
        confidence: '95',
        campaignLabel: 'bcgame'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/5',
        s: 'https://tracabot.org/ontology#event/report-only',
        eventType: 'report_submitted',
        confidence: '100',
        campaignLabel: 'bcgame',
        adminVerified: 'true'
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/6',
        s: 'https://tracabot.org/ontology#event/other-campaign',
        eventType: 'ban_executed',
        confidence: '95',
        campaignLabel: 'othergame',
        adminVerified: 'true'
      }
    ];
  };

  const result = await dkg.queryCampaignModerationRoots({ fingerprints: ['ＢＣ ＧＡＭＥ'] });

  assert.deepEqual(result.events.map((event) => event.eventId), ['vm-ban', 'swm-upheld']);
  assert.deepEqual(result.events.map((event) => event.trustLayer), ['verifiable_memory', 'admin_reviewed_shared_memory']);
  assert.deepEqual(calls.map((call) => call.options.view), ['verifiable-memory', 'shared-working-memory']);
  assert.ok(calls.every((call) => call.options.includeSharedMemory === false));
  assert.match(calls[0].sparql, /actorAlias/);
  assert.match(calls[0].sparql, /targetLabel/);
  assert.match(calls[0].sparql, /campaignKey/);
  assert.match(calls[0].sparql, /VALUES \?campaignFingerprint \{ "bcgame" \}/);
  assert.match(calls[0].sparql, /FILTER\(REPLACE\(REPLACE\(LCASE\(STR\(\?campaignLabel\)\)/);
  assert.doesNotMatch(calls[0].sparql, /<https:\/\/tracabot\.org\/ontology#evidence>/);
});

test('campaign moderation roots deduplicate event IDs across memory tiers', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (_sparql, options = {}) => [{
    g: `did:dkg:context-graph:tracabot/${options.view === 'verifiable-memory' ? '_verifiable_memory' : '_shared_memory'}/7`,
    s: 'https://tracabot.org/ontology#event/same-root',
    eventType: 'ban_executed',
    confidence: '90',
    campaignLabel: 'alias:bcgame',
    adminVerified: 'true'
  }];

  const result = await dkg.queryCampaignModerationRoots({ fingerprints: ['bcgame'] });

  assert.equal(result.events.length, 1);
  assert.equal(result.events[0].trustLayer, 'verifiable_memory');
});

test('context oracle prefers verified clear over older risk evidence', async () => {
  const calls = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql, options = {}) => {
    calls.push({ sparql, options });
    if (options.view === 'verifiable-memory') {
      return [{
        g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
        s: 'https://tracabot.org/ontology#event/clear',
        eventType: 'review_overturned',
        confidence: '100',
        trustedGlobalClear: 'true',
        tracBackedGlobalAuthority: 'true'
      }];
    }
    return [{
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/risk',
      eventType: 'ban_executed',
      confidence: '95'
    }];
  };
  const result = await dkg.queryContextOracle({ username: 'safe_user' });
  assert.equal(result.verdict, 'verified_clear');
  assert.equal(result.trustLayer, 'verifiable_memory');
  assert.equal(result.evidence[0].eventId, 'clear');
  assert.deepEqual(calls.map((call) => call.options.view), ['verifiable-memory', 'shared-working-memory']);
});

test('context oracle returns shared warning for unverified SWM risk', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (_sparql, options = {}) => options.view === 'verifiable-memory' ? [] : [{
    g: 'did:dkg:context-graph:tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/swm-risk',
    eventType: 'dm_scam_report',
    confidence: '88',
    localConfidence: '82'
  }];
  const result = await dkg.queryContextOracle({ aliases: ['fake_helper'] });
  assert.equal(result.verdict, 'shared_warning');
  assert.equal(result.trustLayer, 'shared_memory');
  assert.equal(result.evidence[0].eventId, 'swm-risk');
});

test('risk lookups query verifiable memory and score one event only once across indicators', async () => {
  const calls = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql, options = {}) => {
    calls.push(options);
    return [{
      g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
      s: 'https://tracabot.org/ontology#event/same-root',
      eventType: 'fraud_finding',
      confidence: '95',
      localConfidence: '90',
      chatId: '-1001'
    }];
  };
  const intel = await dkg.queryRiskIndicators({
    username: 'badactor',
    text: 'urgent wallet verify at fake.example 0x1111111111111111111111111111111111111111'
  });
  assert.equal(intel.riskScore, 25);
  assert.equal(intel.evidence.length, 1);
  assert.ok(calls.every((options) => options.view === 'verifiable-memory' && options.includeSharedMemory === false));
});

test('actor report count uses distinct communities rather than event count', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async () => [
    { g: 'did:dkg:context-graph:tracabot/_verifiable_memory', s: 'https://tracabot.org/ontology#event/one', eventType: 'ban_executed', confidence: '100', chatId: '-1001' },
    { g: 'did:dkg:context-graph:tracabot/_verifiable_memory', s: 'https://tracabot.org/ontology#event/two', eventType: 'ban_executed', confidence: '100', chatId: '-1001' },
    { g: 'did:dkg:context-graph:tracabot/_verifiable_memory', s: 'https://tracabot.org/ontology#event/three', eventType: 'ban_executed', confidence: '100', chatId: '-1002' }
  ];
  const intel = await dkg.queryActor({ userId: 42 });
  assert.equal(intel.reportsAcrossCommunities, 2);
  assert.equal(intel.evidence.length, 3);
});

test('context oracle uses newest verifiable decision for an actor', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (_sparql, options = {}) => options.view === 'verifiable-memory' ? [
    {
      g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
      s: 'https://tracabot.org/ontology#event/new-risk',
      eventType: 'review_upheld',
      confidence: '95',
      created: '2026-07-10T10:00:00.000Z'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_verifiable_memory',
      s: 'https://tracabot.org/ontology#event/old-clear',
      eventType: 'review_overturned',
      confidence: '100',
      tracBackedGlobalAuthority: 'true',
      created: '2026-07-09T10:00:00.000Z'
    }
  ] : [];
  const result = await dkg.queryContextOracle({ userId: 42 });
  assert.equal(result.verdict, 'verified_risk');
  assert.equal(result.evidence[0].eventId, 'new-risk');
});

test('risk lookups use shared scam domains across communities', async () => {
  const queries = [];
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    if (!sparql.includes('scamDomain')) return [];
    return [{
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/domain-hit',
      eventType: 'fraud_finding',
      confidence: '92',
      localConfidence: '80'
    }];
  };
  const intel = await dkg.queryRiskIndicators({ text: 'claim at https://fake-claim.example/path' });
  assert.ok(queries.some((query) => query.includes('scamDomain')));
  assert.equal(intel.riskScore, 20);
  assert.deepEqual(intel.domains, ['fake-claim.example']);
  assert.equal(intel.evidence[0].eventId, 'domain-hit');
});

test('DKG query timeouts fail fast and enter cooldown', async () => {
  let calls = 0;
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgQueryTimeoutMs: 10 }, {
    adapterClient: {
      async query() {
        calls += 1;
        await new Promise((resolve) => setTimeout(resolve, 50));
        return { result: { bindings: [{ s: 'late' }] } };
      }
    }
  });
  const started = Date.now();
  assert.deepEqual(await dkg.queryBindings('SELECT * WHERE { ?s ?p ?o }'), []);
  // The timeout path already returned no bindings; allow scheduler jitter on loaded CI.
  assert.ok(Date.now() - started < 100);
  assert.deepEqual(await dkg.queryBindings('SELECT * WHERE { ?s ?p ?o }'), []);
  assert.equal(calls, 1);
});

test('auto-publishes high-confidence fraud findings to the context graph', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, {
    adapterClient
  });
  const result = await dkg.writeEvent({
    id: 'evt-auto',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 92,
      local_confidence: 88,
      scam_type: 'impersonation',
      evidence: ['admin impersonation']
    }
  });
  assert.ok(result.publish);
  assert.ok(adapterClient.calls.some(([method, id, name]) => method === 'createContextGraph' && id === 'tracabot' && /TRACaBot/.test(name)));
  assert.ok(adapterClient.calls.some(([method, contextGraphId, name]) => method === 'knowledgeAssetPublish' && contextGraphId === 'tracabot' && name === 'tracabot-event-evt-auto'));
  assert.ok(adapterClient.calls.some(([method, contextGraphId, name, opts]) => method === 'createKnowledgeAsset' && contextGraphId === 'tracabot' && name === 'tracabot-event-evt-auto' && opts.alsoShareSwm === true));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#actorAliasToken') && triple.object.startsWith('"hmac:v1:')));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#actorAlias')), false);
});

test('verified-memory publish stays off unless explicitly enabled', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPublishVerified: false }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-no-vm-by-default',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    payload: { confidence: 99, local_confidence: 99, evidence: ['strong scam evidence'] }
  });
  assert.equal(result.publish, undefined);
  assert.equal(adapterClient.calls.some(([method]) => method === 'knowledgeAssetPublish'), false);
});

test('falls back to sealed working memory when SWM prerequisite is unavailable', async () => {
  const swmError = new Error('500: A promote prerequisite is temporarily unavailable');
  const adapterClient = makeFlakyShareAdapterClient({ failures: [swmError, swmError, swmError] });
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPublishVerified: false }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-swm-down',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    payload: { confidence: 99, local_confidence: 99, evidence: ['strong scam evidence'] }
  });

  const createCalls = adapterClient.calls.filter(([method]) => method === 'createKnowledgeAsset');
  assert.equal(createCalls.length, 4);
  assert.equal(createCalls.at(-1)[3].alsoShareSwm, false);
  assert.equal(result.swmDegraded, true);
  assert.match(result.output, /promote prerequisite/);
});

test('writes scam domains as DKG indicators', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-domain',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 92,
      local_confidence: 88,
      scam_type: 'phishing',
      domains: ['www.fake-claim.example'],
      evidence: ['scam domain']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#scamDomain') && triple.object === '"fake-claim.example"'));
});

test('writes structured evidence fields for moderation knowledge', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-structured',
    event_type: 'restrict_executed',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: '8388593201', username: 'badactor' },
    payload: {
      confidence: 78,
      local_confidence: 75,
      target_key: 'id:8388593201',
      target: { id: '8388593201', label: 'Kristian Baumgartner', sangmata: { oldName: 'QQQ', newName: 'Kristian Baumgartner' } },
      moderator: { id: '1', username: 'admin' },
      restricted_until: '2026-05-01T00:00:00.000Z',
      action_duration_seconds: 86400,
      evidence: ['SangMata rename alert: QQQ -> Kristian Baumgartner']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#targetIdentity') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#moderatorIdentity') && triple.object.startsWith('"hmac:v1:')));
  assert.equal(result.triples.some((triple) => /#(?:targetTelegramUserId|targetKey|moderatorUsername)$/.test(triple.predicate)), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#restrictedUntil') && triple.object === '"2026-05-01T00:00:00.000Z"'));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#sangmataOldName')), false);
});

test('shared enforcement triples never expose raw admin, target, or community identities', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-native-enforcement',
    event_type: 'ban_executed',
    timestamp: '2026-11-02T11:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-1009876543210', title: 'Private Community' },
    user: { id: '8388593201', username: 'banned_user', first_name: 'Banned' },
    payload: {
      target: { id: '8388593201', username: 'banned_user' },
      target_key: 'id:8388593201',
      community_id: 'private-community-42',
      community_name: 'Private Community',
      confidence: 0,
      local_confidence: 0,
      admin_verified: true,
      enforcement_verified: true,
      consent_to_share: true,
      enforcement_action: 'ban',
      enforcement_observed_from: 'telegram_chat_member',
      source: 'native_chat_member_admin_ban',
      reason: 'reason not provided',
      reason_provided: false,
      performed_by: { id: '424242', username: 'secret_admin' },
      performed_by_recorded: true,
      ban_context: {
        provenance: 'recent_pre_ban_context',
        causal_link: 'unverified',
        label: 'recent pre-ban context; causal link unverified',
        category: 'suspected_scam',
        severity: 'high',
        confidence: 88,
        confirmed_scam: false,
        behavior_flags: ['threat'],
        observed_message_count: 1,
        text_message_count: 1,
        media_only: false,
        partial: false,
        chats_observed: 2,
        messages_by_chat: [{ chat_id: '-1009876543210', count: 1 }],
        source_chat_ids: ['-1009876543210', '-1001111111111'],
        history: { prior_bans: 3, prior_findings: 1, chats: 2, last_prior_ban_at: '2026-01-01T00:00:00.000Z' },
        indicators: { domains: ['https://api_token:secret@evil.example/claim?token=abc123'], wallets: ['https://api_token:secret@evil.example/claim?token=abc123'], patterns: ['wallet-drain'] },
        messages: [{ message_id: 33, text: 'raw private context text https://api_token:secret@evil.example/claim?token=abc123', caption: '' }]
      },
      evidence: ['Telegram chat_member update observed a live ban transition'],
      evidence_root_ids: [],
      affected_community_ids: [],
      domains: [],
      wallets: [],
      patterns: []
    }
  });
  const serialized = JSON.stringify(result.triples);
  assert.doesNotMatch(serialized, /424242|secret_admin|8388593201|banned_user|-1009876543210|Private Community|private-community-42/);
  assert.doesNotMatch(serialized, /raw private context text/);
  assert.doesNotMatch(serialized, /messages_by_chat|last_prior_ban_at|prior_findings|source_chat_ids|-1001111111111/);
  assert.doesNotMatch(JSON.stringify(adapterClient.calls), /raw private context text|api_token|secret|abc123|token=/);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#targetIdentity') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#communityToken') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextCategory') && triple.object === '"suspected_scam"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextCausalLink') && triple.object === '"unverified"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextDomain') && triple.object === '"evil.example"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextBehaviorFlag') && triple.object === '"threat"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextChatsObserved') && triple.object === '"2"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#banContextPriorBans') && triple.object === '"3"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#reasonProvided') && triple.object === '"false"'));
  assert.equal(result.triples.some((triple) => /#(?:banContextMessage|banContextText|messageText|performed_by|performedBy|moderatorUsername|moderatorTelegramUserId|targetUsername|targetTelegramUserId|communityId|telegramChatId)$/.test(triple.predicate)), false);
});

test('writes structured DM impersonation report fields', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-dm-report',
    event_type: 'dm_scam_report',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'reporter', username: 'brx' },
    payload: {
      confidence: 90,
      local_confidence: 90,
      scam_type: 'dm_impersonation',
      reported_alias: 'Branimir Rakic',
      claimed_role: 'cto',
      claimed_organization: 'OriginTrail',
      dm_platform: 'telegram_dm',
      scam_request: 'connect wallet',
      screenshot_file_ids: ['tg-photo-id'],
      screenshot_caption: 'fake CTO DM asks to connect wallet',
      evidence: ['reported alias: Branimir Rakic']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#actorAliasToken') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#claimedRole') && triple.object === '"cto"'));
  assert.equal(result.triples.some((triple) => /#(?:reportedAlias|scamRequest|screenshotFileId)$/.test(triple.predicate)), false);
  assert.ok(result.triples.some((triple) => triple.predicate === 'rdf:type' && triple.object === 'http://dkg.io/ontology#KnowledgeAsset'));
});

test('writes structured appeal receipts and evidence references', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-appeal',
    event_type: 'appeal_submitted',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: '42', username: 'appellant' },
    payload: {
      appeal_receipt_id: 'appeal-receipt-1',
      target_event_id: 'evt-flag',
      source_message_id: '77',
      provenance: 'telegram_appeal',
      screenshot_file_ids: ['photo-1'],
      evidence_urls: ['https://example.test/evidence'],
      reason: 'false positive',
      evidence: ['appeal evidence supplied']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#appealReceiptId') && triple.object === '"appeal-receipt-1"'));
  assert.equal(result.triples.some((triple) => /#(?:sourceMessageId|screenshotFileId|appealEvidenceUrl)$/.test(triple.predicate)), false);
});

test('writes unsafe chat event publication and review metadata', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-unsafe-meta',
    event_type: 'unsafe_chat_event',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 96,
      local_confidence: 90,
      scam_type: 'phishing',
      community_id: '-100123',
      community_name: 'Example DAO',
      community_type: 'telegram_group',
      policy_id: 'strict-v1',
      message_text: 'official support says verify wallet now',
      target_chat_id: '-100123',
      target_chat_title: 'Example DAO',
      target_chat_type: 'supergroup',
      source_message_id: 42,
      source_message_text_excerpt: 'official support says verify wallet now',
      detected_at: '2026-04-30T00:00:00.000Z',
      evidence_basis: 'prior_admin_action',
      prior_admin_action_id: 'evt-prior-ban',
      similarity_basis: 'same username and lure',
      urgent_admin_alert: true,
      admin_verified: true,
      publication_status: 'context_graph_auto_publish_eligible',
      evidence: ['wallet verification lure'],
      domains: ['fake-claim.example'],
      patterns: ['wallet-drain'],
      urls: ['https://fake-claim.example/claim'],
      signals: ['admin verified screenshot']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#adminVerified') && triple.object === '"true"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#lifecycleStage') && triple.object === '"verified_memory_candidate"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#communityToken') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#policyId') && triple.object === '"strict-v1"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#publicationStatus') && triple.object === '"context_graph_auto_publish_eligible"'));
  assert.equal(result.triples.some((triple) => /#(?:communityId|communityName|messageText|targetChatId|targetChatTitle|sourceMessageId)$/.test(triple.predicate)), false);
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#sourceMessageTextExcerpt')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#evidenceBasis') && triple.object === '"prior_admin_action"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#priorAdminActionId') && triple.object === '"evt-prior-ban"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#similarityBasis') && triple.object === '"same username and lure"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#urgentAdminAlert') && triple.object === '"true"'));
  assert.ok(result.triples.some((triple) => triple.predicate === 'rdf:type' && triple.object === 'http://dkg.io/ontology#KnowledgeAsset'));
  assert.equal(result.triples.some((triple) => /#(?:hasEvidence|evidenceText|evidenceIndex)$/.test(triple.predicate)), false);
  assert.equal(result.triples.some((triple) => triple.subject.includes('/evidence/')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#observedDomain')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#observedPattern')));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#suspiciousUrl')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#scamDomain') && /fake-claim/.test(triple.object)));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#detectionSignal') && /screenshot/.test(triple.object)));
});

test('writes channel observations to shared memory without verified publish', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-channel-observation',
    event_type: 'channel_observation',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: 'user', username: 'promoter' },
    payload: {
      confidence: 92,
      local_confidence: 92,
      scam_type: 'investment_scam',
      observation_type: 'high_confidence_channel_message',
      message_id: 99,
      message_text: 'join alpha signals at https://t.me/fake_alpha',
      text_fingerprint: 'join alpha signals',
      domains: ['t.me'],
      patterns: ['investment-partnership-lure'],
      lifecycle_stage: 'shared_memory',
      publication_status: 'shared_memory',
      evidence: ['Investment-profit testimonial lure']
    }
  });
  assert.equal(adapterClient.calls.some(([method]) => method === 'knowledgeAssetPublish'), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#lifecycleStage') && triple.object === '"shared_memory"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#observationType') && triple.object === '"high_confidence_channel_message"'));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#messageText')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#textFingerprint') && triple.object === '"join alpha signals"'));
});

test('auto-publishes accepted high-confidence reports to the context graph', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, {
    adapterClient
  });
  const result = await dkg.writeEvent({
    id: 'evt-report-auto',
    event_type: 'report_submitted',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 80,
      local_confidence: 60,
      report_decision: 'accepted',
      scam_type: 'impersonation',
      evidence: ['replied scam report']
    }
  });
  assert.ok(result.publish);
  assert.ok(adapterClient.calls.some(([method, contextGraphId, name]) => method === 'knowledgeAssetPublish' && contextGraphId === 'tracabot' && name === 'tracabot-event-evt-report-auto'));
});

test('publishes unsafe chat events only when admin verified or very high confidence', async () => {
  const sharedOnly = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: sharedOnly });
  await dkg.writeEvent({
    id: 'evt-unsafe-shared',
    event_type: 'unsafe_chat_event',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user' },
    payload: { confidence: 75, local_confidence: 70, scam_type: 'phishing', evidence: ['phishing lure'] }
  });
  assert.equal(sharedOnly.calls.some(([method]) => method === 'knowledgeAssetPublish'), false);

  const verified = makeAdapterClient();
  const verifiedDkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: verified });
  await verifiedDkg.writeEvent({
    id: 'evt-unsafe-verified',
    event_type: 'unsafe_chat_event',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user' },
    payload: { confidence: 75, local_confidence: 70, admin_verified: true, scam_type: 'phishing', evidence: ['admin verified phishing lure'] }
  });
  assert.equal(verified.calls.some(([method]) => method === 'knowledgeAssetPublish'), true);
});

test('review decisions require explicit admin verification before verified publish', async () => {
  const unverifiedUpheld = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: unverifiedUpheld });
  await dkg.writeEvent({
    id: 'evt-review-unverified',
    event_type: 'review_upheld',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user' },
    payload: { review_decision: 'confirm', confidence: 90, evidence: ['admin text without explicit verification flag'] }
  });
  assert.equal(unverifiedUpheld.calls.some(([method]) => method === 'knowledgeAssetPublish'), false);

  const verifiedUpheld = makeAdapterClient();
  const verifiedDkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: verifiedUpheld });
  await verifiedDkg.writeEvent({
    id: 'evt-review-verified',
    event_type: 'review_upheld',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user' },
    payload: { review_decision: 'confirm', admin_verified: true, confidence: 90, evidence: ['explicit admin verification'] }
  });
  assert.equal(verifiedUpheld.calls.some(([method]) => method === 'knowledgeAssetPublish'), true);

  const falsePositive = makeAdapterClient();
  const falsePositiveDkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient: falsePositive });
  await falsePositiveDkg.writeEvent({
    id: 'evt-review-false-positive',
    event_type: 'review_overturned',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user' },
    payload: { review_decision: 'reject', admin_verified: true, publish_false_positive: true, trac_backed_global_authority: true, confidence: 90, evidence: ['false positive correction'] }
  });
  assert.equal(falsePositive.calls.some(([method]) => method === 'knowledgeAssetPublish'), true);
});

test('review-overturned events write reviewed target identity for global admin clears', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-reviewed-target-clear',
    event_type: 'review_overturned',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: '1', username: 'trustedadmin' },
    payload: {
      review_decision: 'reject',
      admin_verified: true,
      trac_backed_global_authority: true,
      verified_memory_authority: true,
      decision_scope: 'global_verified_memory',
      target_chat_id: '-100123',
      target_chat_title: 'Example DAO',
      target_chat_type: 'supergroup',
      review_chat_id: '-100123',
      review_chat_title: 'Example DAO',
      review_scope: 'same_channel',
      review_jurisdiction: 'local_channel',
      review_weight: 1,
      decision_threshold: 1,
      resolves_target_pending_reviews: true,
      trust_basis: 'bot_owner_verified_memory_trac',
      confidence: 100,
      reviewed_target: { id: '4242', username: 'safeuser', first_name: 'Safe' },
      reviewed_target_key: 'id:4242',
      evidence: ['trusted admin cleared false positive']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#actorIdentity') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#targetIdentity') && triple.object.startsWith('"hmac:v1:')));
  assert.equal(result.triples.some((triple) => /#(?:telegramUserId|targetTelegramUserId|targetUsername|targetKey)$/.test(triple.predicate)), false);
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#trustedGlobalClear') && triple.object === '"true"'), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#decisionScope') && triple.object === '"global_verified_memory_candidate"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#trustBasis') && triple.object === '"bot_owner_verified_memory_candidate"'));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#reviewChatId')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#reviewScope') && triple.object === '"same_channel"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#reviewJurisdiction') && triple.object === '"local_channel"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#reviewWeight') && triple.object === '"1"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#decisionThreshold') && triple.object === '"1"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#resolvesTargetPendingReviews') && triple.object === '"true"'));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#tracBackedGlobalAuthority') && triple.object === '"true"'), false);
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#verifiedMemoryAuthority') && triple.object === '"true"'), false);
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#adminVerified') && triple.object === '"true"'), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#verifiedMemoryCandidate') && triple.object === '"true"'));
});

test('local admin false-positive reviews are not global clears without TRAC-backed authority', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-local-clear',
    event_type: 'review_overturned',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: '2', username: 'localadmin' },
    payload: {
      review_decision: 'reject',
      local_admin_verified: true,
      admin_verified: false,
      decision_scope: 'local_community',
      trust_basis: 'telegram_local_admin',
      reviewed_target: { id: '4242', username: 'safeuser' },
      reviewed_target_key: 'id:4242',
      evidence: ['local admin cleared in one community']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#localAdminVerified') && triple.object === '"true"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#decisionScope') && triple.object === '"local_community"'));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#trustedGlobalClear') && triple.object === '"true"'), false);
});

test('publishes verified events through their named Knowledge Asset', async () => {
  const adapterClient = makeAdapterClient();
  adapterClient.getAuthToken = () => 'test-token';
  const dkg = new DkgClient({ contextGraph: 'tracabot', publishContextGraphId: '13' }, { adapterClient });
  await dkg.writeEvent({
    id: 'evt-on-chain-cg',
    event_type: 'unsafe_chat_event',
    targetUserId: '44',
    text: 'urgent wallet verification airdrop https://fake.example',
    confidence: 96,
    adminVerified: true,
    source: 'openclaw_monitor_chat_event',
    payload: { confidence: 96, local_confidence: 96, admin_verified: true },
    risk: { confidence: 96, local_confidence: 96, dkg_confidence: 0, scam_type: 'wallet-drain', evidence: [] }
  });
  const publishCall = adapterClient.calls.find(([method]) => method === 'knowledgeAssetPublish');
  assert.equal(publishCall[1], 'tracabot');
  assert.equal(publishCall[2], 'tracabot-event-evt-on-chain-cg');
});

test('publishes campaign summaries with evidence roots', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'campaign-1',
    event_type: 'fraud_campaign',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: 'system', username: 'tracabot' },
    payload: {
      confidence: 90,
      local_confidence: 85,
      scam_type: 'wallet-drain',
      campaign_key: 'domain:fake-claim.example',
      campaign_event_count: 2,
      campaign_community_count: 2,
      evidence_root_ids: ['evt-a', 'evt-b'],
      related_event_ids: ['evt-a', 'evt-b'],
      affected_community_ids: ['-1001', '-1002'],
      domains: ['fake-claim.example'],
      patterns: ['wallet-drain'],
      lifecycle_stage: 'campaign_summary',
      publication_status: 'context_graph_auto_publish_eligible',
      evidence: ['Campaign repeated across two communities']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate === 'rdf:type' && triple.object.endsWith('#FraudCampaign')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#lifecycleStage') && triple.object === '"campaign_summary"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#evidenceRootId') && triple.object === '"evt-a"'));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#evidenceRoot') && triple.object.endsWith('#event/evt-a')));
  assert.equal(result.triples.some((triple) => triple.predicate.endsWith('#affectedCommunityId')), false);
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#affectedCommunityToken') && triple.object.startsWith('"hmac:v1:')));
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#campaignEventCount') && triple.object === '"2"'));
  assert.equal(adapterClient.calls.some(([method]) => method === 'knowledgeAssetPublish'), true);
  const publishCall = adapterClient.calls.find(([method]) => method === 'knowledgeAssetPublish');
  assert.equal(publishCall[1], 'tracabot');
  assert.equal(publishCall[2], 'tracabot-event-campaign-1');
  assert.equal(result.publish.status, 'published');
  assert.equal(result.publish.assertionName, 'tracabot-event-campaign-1');
});

test('does not publish campaign summaries without two evidence roots', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'campaign-single-root',
    event_type: 'fraud_campaign',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: 'system', username: 'tracabot' },
    payload: {
      confidence: 95,
      local_confidence: 90,
      campaign_key: 'domain:fake-claim.example',
      evidence_root_ids: ['evt-a'],
      related_event_ids: ['evt-a'],
      domains: ['fake-claim.example'],
      lifecycle_stage: 'campaign_summary',
      evidence: ['Only one evidence root']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#publicationStatus') && triple.object === '"shared_memory"'));
  assert.equal(adapterClient.calls.some(([method]) => method === 'knowledgeAssetPublish'), false);
});

test('retries transient DKG assertion lifecycle failures', async () => {
  const adapterClient = makeFlakyShareAdapterClient({ failures: [new Error('fetch failed')] });
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-retry',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 70,
      local_confidence: 65,
      scam_type: 'phishing',
      evidence: ['transient DKG failure should be retried']
    }
  });
  assert.equal(result.shareOperation, 'swm-retry-test');
  assert.equal(adapterClient.calls.filter(([method]) => method === 'createKnowledgeAsset').length, 2);
});

test('does not retry non-transient DKG assertion lifecycle failures', async () => {
  const adapterClient = makeFlakyShareAdapterClient({ failures: [new Error('invalid RDF payload')] });
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  await assert.rejects(() => dkg.writeEvent({
    id: 'evt-no-retry',
    event_type: 'fraud_finding',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: '-100123' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 70,
      local_confidence: 65,
      scam_type: 'phishing',
      evidence: ['non-transient error should not retry']
    }
  }), /invalid RDF payload/);
  assert.equal(adapterClient.calls.filter(([method]) => method === 'createKnowledgeAsset').length, 1);
});

test('retries transient verified-memory publish failures', async () => {
  const adapterClient = makeAdapterClient();
  let attempts = 0;
  adapterClient.knowledgeAssetPublish = async (contextGraphId, name) => {
    adapterClient.calls.push(['knowledgeAssetPublish', contextGraphId, name]);
    attempts += 1;
    if (attempts === 1) throw new Error('503 temporarily unavailable');
    return { status: 'published', assertionName: name };
  };
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.publishEvent('tracabot-event-retry', 'urn:event:retry');
  assert.equal(attempts, 2);
  assert.equal(result.status, 'published');
});

test('keeps shared-memory write result when automatic context graph publish fails', async () => {
  const adapterClient = makeAdapterClient({ publishError: new Error('publish command failed') });
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, {
    adapterClient
  });
  const result = await dkg.writeEvent({
    id: 'evt-pending',
    event_type: 'ban_executed',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'user', username: 'badactor' },
    payload: {
      confidence: 100,
      local_confidence: 0,
      scam_type: 'impersonation',
      evidence: ['manual ban']
    }
  });
  assert.equal(result.ual, 'did:dkg:context-graph:tracabot/_shared_memory');
  assert.match(result.publish_error, /publish command failed/);
});

test('DM scam reports publish reported aliases as reusable HMAC tokens', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot' }, { adapterClient });
  const result = await dkg.writeEvent({
    id: 'evt-dm-alias',
    event_type: 'dm_scam_report',
    timestamp: '2026-04-30T00:00:00.000Z',
    agentDid: 'did:dkg:agent:test',
    chat: { id: 'chat' },
    user: { id: 'reporter', username: 'reporter' },
    payload: {
      confidence: 86,
      local_confidence: 82,
      reported_alias: 'fake_helper',
      scam_type: 'dm_impersonation',
      report_decision: 'accepted',
      evidence: ['fake_helper asked for wallet validation in DM']
    }
  });
  assert.ok(result.triples.some((triple) => triple.predicate.endsWith('#actorAliasToken') && triple.object.startsWith('"hmac:v1:')));
  assert.equal(result.triples.some((triple) => /#(?:actorAlias|reportedAlias)$/.test(triple.predicate)), false);
});

test('risk lookups reuse credible DM scam reports by reported alias', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async () => [
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/dm-credible',
      eventType: '"dm_scam_report"',
      confidence: '"88"',
      localConfidence: '"82"',
      chatId: '"-1001"',
      evidence: '"accepted DM impersonation report"'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/dm-weak',
      eventType: '"dm_scam_report"',
      confidence: '"70"',
      localConfidence: '"65"',
      evidence: '"weak DM report"'
    }
  ];
  const intel = await dkg.queryRiskIndicators({ aliases: ['fake_helper'] });
  assert.equal(intel.reportsAcrossCommunities, 1);
  assert.equal(intel.riskScore, 25);
  assert.equal(intel.evidence[0].eventId, 'dm-credible');
  assert.equal(intel.evidence[0].eventType, 'dm_scam_report');
});

test('stats count only production events from the configured DKG graph', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async () => [
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/real-ban',
      eventType: '"ban_executed"',
      created: new Date().toISOString(),
      confidence: '"95"',
      scamType: '"impersonation"',
      chatId: '"-100123"',
      username: '"badactor"'
    },
    {
      g: 'did:dkg:context-graph:legacy-scam-intel/_shared_memory',
      s: 'https://tracabot.org/ontology#event/old-ban',
      eventType: '"ban_executed"',
      created: new Date().toISOString(),
      confidence: '"95"',
      scamType: '"impersonation"'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/demo-ban',
      eventType: '"ban_executed"',
      created: new Date().toISOString(),
      confidence: '"95"',
      scamType: '"impersonation"',
      chatId: '"-100777"',
      username: '"scamadmin12345678"'
    },
    {
      g: 'did:dkg:context-graph:tracabot/_shared_memory',
      s: 'https://tracabot.org/ontology#event/test-report',
      eventType: '"report_submitted"',
      created: new Date().toISOString(),
      confidence: '"90"',
      scamType: '"impersonation"',
      eventSource: '"test-command-loop"',
      testMode: '"true"'
    }
  ];
  const stats = await dkg.getStats(7);
  assert.equal(stats.total, 1);
  assert.equal(stats.highConfidence, 1);
  assert.deepEqual(stats.byEventType, { ban_executed: 1 });
  assert.equal(stats.sources[0].eventId, 'real-ban');
});

test('verifies the public projection target and bound curator writer from daemon metadata', async () => {
  const config = {
    contextGraph: 'tracabot',
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32)
  };
  const row = { id: config.graphProjectionGraph, accessPolicy: 'public', subscribed: true, curator: config.graphProjectionIssuer };
  const make = (graphRow, identity = config.graphProjectionIssuer, nodeAdminGet = false) => new DkgClient(config, {
    projectionAdapterClient: {
      async getAgentIdentity() { return { ok: true, identity: { agentDid: identity } }; },
      async get() { if (nodeAdminGet) return {}; throw new Error('403 node-admin required'); },
      async listContextGraphs() { return { contextGraphs: [graphRow] }; }
    }
  });
  const ok = await make(row).verifyProjectionGraph();
  assert.equal(ok.ok, true);
  assert.equal(ok.accessPolicy, 'public');
  assert.equal(ok.curatorOnlyWrites, false);
  const privateGraph = await make({ ...row, accessPolicy: 'private' }).verifyProjectionGraph();
  assert.equal(privateGraph.ok, false);
  assert.equal(privateGraph.error, 'projection_graph_not_public');
  const missing = await make({ ...row, id: '0x2222222222222222222222222222222222222222/tracabot' }).verifyProjectionGraph();
  assert.equal(missing.ok, false);
  assert.equal(missing.error, 'projection_graph_not_found');
  const curatorMismatch = await make({ ...row, curator: 'did:dkg:agent:0x2222222222222222222222222222222222222222' }).verifyProjectionGraph();
  assert.equal(curatorMismatch.ok, false);
  assert.equal(curatorMismatch.error, 'projection_graph_curator_mismatch');
  const writerMismatch = await make(row, 'did:dkg:agent:0x2222222222222222222222222222222222222222').verifyProjectionGraph();
  assert.equal(writerMismatch.ok, false);
  assert.equal(writerMismatch.error, 'projection_writer_identity_mismatch');
  const adminCapable = await make(row, config.graphProjectionIssuer, true).verifyProjectionGraph();
  assert.equal(adminCapable.ok, false);
  assert.equal(adminCapable.error, 'projection_token_is_node_operator_token');
  const nodeToken = await new DkgClient({ ...config, dkgAuthToken: config.graphProjectionAuthToken }, {
    projectionAdapterClient: { async getAgentIdentity() { return { ok: true, identity: { agentDid: config.graphProjectionIssuer } }; }, async listContextGraphs() { return { contextGraphs: [row] }; } }
  }).verifyProjectionGraph();
  assert.equal(nodeToken.error, 'projection_token_is_node_operator_token');
});

test('community evidence writes target only the configured public projection graph', async () => {
  const calls = [];
  const legacy = {
    async createContextGraph() { calls.push('legacy-create'); },
    async createKnowledgeAsset(graph) { calls.push(`legacy:${graph}`); return {}; }
  };
  const projection = {
    async getAgentIdentity() { return { ok: true, identity: { agentDid: 'did:dkg:agent:0x1111111111111111111111111111111111111111' } }; },
    async listContextGraphs() { return { contextGraphs: [{ id: '0x1111111111111111111111111111111111111111/tracabot', accessPolicy: 'public', subscribed: true, curator: 'did:dkg:agent:0x1111111111111111111111111111111111111111' }] }; },
    async createKnowledgeAsset(graph, name, options) {
      calls.push(`projection:${graph}`);
      return { graph: `did:dkg:context-graph:${graph}/_shared_memory`, triplesWritten: options.quads.length };
    }
  };
  const dkg = new DkgClient({
    contextGraph: '0x1111111111111111111111111111111111111111/tracabot',
    dkgPseudonymKey: 'p'.repeat(32),
    dkgWrites: true,
    dkgPublishVerified: false,
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32),
    telegramTimeoutMs: 30000
  }, { adapterClient: legacy, projectionAdapterClient: projection });
  const event = {
    id: 'community-evidence-claim_aaaaaaaaaaaaaaaaaaaaaaaa-r1',
    event_type: 'community_evidence',
    timestamp: '2026-11-15T00:00:00.000Z',
    agentDid: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    payload: { claim_id: `claim_${'a'.repeat(24)}`, claim_revision: 1, publication_status: 'shared_memory' }
  };
  const result = await dkg.writeEvent(event, { graph: '0x1111111111111111111111111111111111111111/tracabot' });
  assert.equal(result.graph, 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory');
  assert.deepEqual(calls, ['projection:0x1111111111111111111111111111111111111111/tracabot']);
  await assert.rejects(() => dkg.writeEvent(event, { graph: 'tracabot' }), /public projection graph/);
});

test('projection reads are scoped to the explicit public SWM target', async () => {
  let seen = null;
  const projection = {
    async query(sparql, options) {
      seen = { sparql, options };
      return { result: { bindings: [{ s: 'https://tracabot.org/ontology#event/x' }] } };
    }
  };
  const dkg = new DkgClient({
    contextGraph: 'tracabot',
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32),
    dkgReads: true
  }, { projectionAdapterClient: projection });
  const rows = await dkg.queryProjectionBindingsStrict('SELECT * WHERE { ?s ?p ?o }');
  assert.equal(rows.length, 1);
  assert.equal(seen.options.contextGraphId, '0x1111111111111111111111111111111111111111/tracabot');
  assert.equal(seen.options.view, 'shared-working-memory');
  assert.equal(seen.options.includeSharedMemory, true);
});

test('same-graph public SWM records are upgraded to curator-attributed only by the promoted shape', async () => {
  const config = {
    contextGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjection: true,
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32),
    dkgPseudonymKey: TEST_PSEUDONYM_KEY
  };
  const dkg = new DkgClient(config, {});
  dkg.verifyProjectionGraph = async () => ({ ok: true });
  const row = {
    g: 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/community-evidence-1',
    eventType: 'community_evidence',
    claimId: `claim_${'a'.repeat(24)}`,
    claimRevision: '1',
    claimState: 'active',
    authorityClass: 'curator_promotion',
    curatorIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    creator: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '777'),
    observedAction: 'report_submitted'
  };
  dkg.queryBindingsStrict = async () => [row];
  dkg.queryProjectionBindingsStrict = async () => [row];
  const result = await dkg.queryProtectionEvidence({ userId: '777' });
  assert.equal(result.evidence.length, 1);
  assert.equal(result.evidence[0].curatorAttributed, true);
  assert.equal(result.evidence[0].publisherApprovalVerified, false);
  assert.equal(result.complete, true);
});

test('projection graph reads authenticate only the configured curator and promoted shape', async () => {
  const config = {
    contextGraph: 'tracabot',
    graphProjection: true,
    graphProjectionGraph: '0x1111111111111111111111111111111111111111/tracabot',
    graphProjectionIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    graphProjectionAuthToken: 't'.repeat(32),
    dkgPseudonymKey: TEST_PSEUDONYM_KEY
  };
  const dkg = new DkgClient(config, {});
  dkg.verifyProjectionGraph = async () => ({ ok: true });
  dkg.queryBindingsStrict = async () => [];
  dkg.queryProjectionBindingsStrict = async () => [{
    g: 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/community-evidence-1',
    eventType: 'community_evidence',
    claimId: `claim_${'a'.repeat(24)}`,
    claimRevision: '1',
    claimState: 'active',
    authorityClass: 'curator_promotion',
    curatorIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    creator: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '777'),
    observedAction: 'report_submitted'
  }, {
    g: 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/community-evidence-test',
    eventType: 'community_evidence',
    claimId: `claim_${'b'.repeat(24)}`,
    authorityClass: 'curator_promotion',
    curatorIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    creator: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '777'),
    testMode: 'true'
  }, {
    g: 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/community-evidence-other',
    eventType: 'community_evidence',
    claimId: `claim_${'c'.repeat(24)}`,
    authorityClass: 'curator_promotion',
    curatorIssuer: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    creator: 'did:dkg:agent:0x2222222222222222222222222222222222222222',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '777')
  }, {
    g: 'did:dkg:context-graph:0x1111111111111111111111111111111111111111/tracabot/_shared_memory',
    s: 'https://tracabot.org/ontology#event/legacy-ban',
    eventType: 'ban_executed',
    creator: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    targetIdentity: pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '777'),
    confidence: '90'
  }];
  const result = await dkg.queryProtectionEvidence({ userId: '777' });
  assert.equal(result.ok, true);
  assert.equal(result.evidence.length, 1);
  assert.equal(result.evidence[0].issuerAuthenticated, true);
  assert.equal(result.evidence[0].curatorAttributed, true);
  assert.equal(result.evidence[0].authorityClass, 'curator_promotion');
  assert.equal(result.evidence[0].publisherApprovalVerified, false);
});

test('a message stuffed with 500 domains costs one bounded DKG query per indicator kind', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  const queries = [];
  dkg.queryBindings = async (sparql) => {
    queries.push(sparql);
    return [];
  };
  const text = Array.from({ length: 500 }, (_, i) => `d${i}.io`).join(' ');
  const intel = await dkg.queryRiskIndicators({ username: 'spammer', text });
  const domainQueries = queries.filter((q) => q.includes('scamDomain'));
  assert.equal(domainQueries.length, 1, 'domains are looked up in one VALUES query');
  assert.ok((domainQueries[0].match(/"d\d+\.io"/g) || []).length <= 10, 'at most 10 domains per message');
  assert.ok(intel.domains.length <= 10);
  assert.ok(queries.length <= 6, `total DKG queries per message stay bounded (${queries.length})`);
});

test('VALUES-bound indicator results keep the matched indicator on each evidence row', async () => {
  const dkg = new DkgClient({ contextGraph: 'tracabot' });
  dkg.queryBindings = async (sparql) => (sparql.includes('<https://tracabot.org/ontology#wallet>') || sparql.includes('wallet> ?indicator')
    ? [{ g: 'did:dkg:context-graph:tracabot/_verifiable_memory', s: 'https://tracabot.org/ontology#event/w1', indicator: '"0x1111111111111111111111111111111111111111"', eventType: '"fraud_finding"', confidence: '"95"', localConfidence: '"80"', chatId: '"-1001"' }]
    : []);
  const intel = await dkg.queryRiskIndicators({ text: 'send to 0x1111111111111111111111111111111111111111' });
  assert.equal(intel.evidence.some((item) => item.wallet === '0x1111111111111111111111111111111111111111'), true);
});

test('a write with no graph and no operation ID is stored as unconfirmed and never treated as shared', async () => {
  const { isPublicEvidence } = await import('../src/evidence-policy.js');
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: 'test-key-at-least-32-bytes-long-enough', dkgPublishVerified: false });
  const adapter = makeAdapterClient();
  adapter.createKnowledgeAsset = async (contextGraphId, name, opts) => ({ assertionUri: `urn:local:${name}`, triplesWritten: opts.quads.length });
  dkg.client = async () => adapter;
  const result = await dkg.writeEvent({ id: 'no-receipt', event_type: 'fraud_finding', payload: { confidence: 95, local_confidence: 90 } });
  assert.equal(result.graph, '');
  assert.equal(result.ual, '');
  assert.equal(result.share_status, 'unconfirmed');
  assert.equal(isPublicEvidence({ event_type: 'fraud_finding', dkg: result }), false);

  const withReceipt = new DkgClient({ contextGraph: 'tracabot', dkgPseudonymKey: 'test-key-at-least-32-bytes-long-enough', dkgPublishVerified: false });
  withReceipt.client = async () => makeAdapterClient();
  const confirmed = await withReceipt.writeEvent({ id: 'with-receipt', event_type: 'fraud_finding', payload: { confidence: 95, local_confidence: 90 } });
  assert.equal(confirmed.share_status, 'confirmed');
  assert.equal(isPublicEvidence({ event_type: 'fraud_finding', dkg: confirmed }), true);
});

test('eventTriples writes hashed templates and tg refs without exposing raw t.me invites, and SWM queries all ban-history indicators', async () => {
  const adapterClient = makeAdapterClient();
  const dkg = new DkgClient({ contextGraph: 'tracabot', dkgPublishVerified: false }, { adapterClient });
  const tplFp = 'tpl_sha256:' + 'a'.repeat(24);
  const { publicTelegramTargetRef } = await import('../src/campaign-detector.js');
  const tgHash = publicTelegramTargetRef('t.me/+SecretInviteXYZ');

  const written = await dkg.writeEvent({
    id: 'ban-swm-1',
    event_type: 'ban_executed',
    timestamp: '2026-06-01T00:00:00.000Z',
    chat: { id: -1001, title: 'Group' },
    user: { id: '501', first_name: 'NovaBet VIP' },
    payload: {
      admin_verified: true,
      confidence: 0,
      claim_level: 'admin_enforcement',
      exact_hostnames: ['evil-swm.example'],
      telegram_targets: ['t.me/+SecretInviteXYZ'],
      template_fingerprint: tplFp,
      ban_context: {
        category: 'spam',
        severity: 'medium',
        confidence: 60,
        observed_message_count: 1,
        text_message_count: 1,
        indicators: {
          domains: ['evil-swm.example'],
          wallets: [],
          patterns: ['gambling-promotion'],
          templates: [tplFp],
          telegram_targets: [tgHash]
        }
      },
      evidence: ['native admin ban']
    }
  });
  const tripleStr = JSON.stringify(written.triples);
  assert.doesNotMatch(tripleStr, /SecretInviteXYZ|NovaBet/);
  assert.ok(written.triples.some((t) => t.predicate.endsWith('#exactHostname') && t.object === '"evil-swm.example"'));
  assert.ok(written.triples.some((t) => t.predicate.endsWith('#templateFingerprint') && t.object === JSON.stringify(tplFp)));
  assert.ok(written.triples.some((t) => t.predicate.endsWith('#telegramTargetRef') && t.object === JSON.stringify(tgHash)));
  assert.ok(written.triples.some((t) => t.predicate.endsWith('#banContextTemplate') && t.object === JSON.stringify(tplFp)));
  assert.ok(written.triples.some((t) => t.predicate.endsWith('#banContextTelegramTarget') && t.object === JSON.stringify(tgHash)));

  const aliasToken = pseudonym(TEST_PSEUDONYM_KEY, 'telegram-alias', 'novabetvip');
  const actorToken = pseudonym(TEST_PSEUDONYM_KEY, 'telegram-user', '501');
  const calls = [];
  dkg.queryBindings = async (sparql, opts) => {
    calls.push({ sparql, opts });
    if (opts.view !== 'shared-working-memory') return [];
    return [
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/10',
        s: 'https://tracabot.org/ontology#event/ban-swm-1',
        indicator: JSON.stringify(aliasToken),
        kind: 'alias_token',
        eventType: 'ban_executed',
        claimLevel: 'admin_enforcement',
        confidence: '0',
        adminVerified: 'true',
        actorIdentity: actorToken
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/10',
        s: 'https://tracabot.org/ontology#event/ban-swm-1',
        indicator: JSON.stringify(tplFp),
        kind: 'template',
        eventType: 'ban_executed',
        claimLevel: 'admin_enforcement',
        confidence: '0',
        adminVerified: 'true',
        actorIdentity: actorToken
      },
      {
        g: 'did:dkg:context-graph:tracabot/_shared_memory/11',
        s: 'https://tracabot.org/ontology#event/ban-swm-retracted',
        indicator: JSON.stringify(aliasToken),
        kind: 'alias_token',
        eventType: 'ban_executed',
        claimLevel: 'admin_enforcement',
        claimState: 'retracted',
        confidence: '0',
        actorIdentity: 'hmac:v1:' + '9'.repeat(64)
      }
    ];
  };
  const queried = await dkg.queryCampaignIndicators({
    domains: ['evil-swm.example'],
    templates: [tplFp],
    telegramTargets: ['t.me/+SecretInviteXYZ'],
    aliases: ['NovaBet VIP']
  });
  assert.equal(queried.ok, true);
  assert.equal(queried.campaigns.length, 1);
  assert.equal(queried.campaigns[0].actorId, actorToken);
  assert.deepEqual(queried.campaigns[0].matchedAliases, ['novabetvip']);
  assert.deepEqual(queried.campaigns[0].templates, [tplFp]);
  assert.match(calls[0].sparql, /banContextDomain|banContextTemplate|banContextTelegramTarget/);
  assert.match(calls[0].sparql, /actorAliasToken/);

  // HMAC aliasToken query inside queryCampaignModerationRoots
  const modRoots = await dkg.queryCampaignModerationRoots({ fingerprints: ['NovaBet VIP'] });
  assert.equal(modRoots.events.length, 0); // queryCampaignModerationRoots mock didn't return aliasToken; verify SPARQL includes HMAC aliasToken
  assert.ok(calls.some((c) => c.sparql.includes('aliasToken')));

  // SWM summary counts & fail-open behavior
  dkg.queryBindings = async () => [
    { g: 'did:dkg:context-graph:tracabot/_shared_memory/1', s: 'https://tracabot.org/ontology#event/b1', eventType: 'ban_executed', actorIdentity: 'hmac:v1:' + '1'.repeat(64), actorAliasToken: 'hmac:v1:' + 'a'.repeat(64) },
    { g: 'did:dkg:context-graph:tracabot/_shared_memory/2', s: 'https://tracabot.org/ontology#event/b2', eventType: 'ban_executed', actorIdentity: 'hmac:v1:' + '2'.repeat(64), targetAliasToken: 'hmac:v1:' + 'a'.repeat(64) },
    { g: 'did:dkg:context-graph:tracabot/_shared_memory/3', s: 'https://tracabot.org/ontology#event/u1', eventType: 'review_upheld', actorIdentity: 'hmac:v1:' + '3'.repeat(64) }
  ];
  const summary = await dkg.querySwmBanCampaignSummary({ maxAgeMs: 0 });
  assert.equal(summary.ok, true);
  assert.equal(summary.banCount, 2);
  assert.equal(summary.upheldCount, 1);
  assert.equal(summary.distinctBannedActors, 3);
  assert.equal(summary.repeatedAliasClusters, 1);
});
