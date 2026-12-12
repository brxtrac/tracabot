import test from 'node:test';
import assert from 'node:assert/strict';
import { cleanRdfValue, ScammerIntelClient } from '../src/scammer-intel.js';
import { publicTelegramAliasHash, publicTelegramUserHash } from '../src/public-identifiers.js';

const NS = 'https://tracabot.org/ontology#';

test('cleanRdfValue unwraps typed RDF literals, IRIs, and binding objects', () => {
  assert.equal(cleanRdfValue('"42"^^<http://www.w3.org/2001/XMLSchema#integer>'), '42');
  assert.equal(cleanRdfValue('<https://tracabot.org/ontology#event/1>'), 'https://tracabot.org/ontology#event/1');
  assert.equal(cleanRdfValue({ type: 'literal', value: 'ban_executed' }), 'ban_executed');
  assert.equal(cleanRdfValue('"hello \\"world\\""'), 'hello "world"');
});

test('checkTelegramUser distinguishes exact user matches, multi-community bans, indicators, and test exclusion', async () => {
  const uidHash = publicTelegramUserHash('777888999');
  const aliasHash = publicTelegramAliasHash('@scam_admin');
  const subject1 = `${NS}event/ce-1`;
  const subject2 = `${NS}event/ce-2`;
  const subjectTest = `${NS}event/ce-test`;

  const client = new ScammerIntelClient({
    queryFn: async (sparql) => {
      if (sparql.includes('VALUES ?s')) {
        return [
          { s: subject1, p: `${NS}scamDomain`, o: '"drainer.example"' },
          { s: subject1, p: `${NS}wallet`, o: '"0x1111111111111111111111111111111111111111"' },
          { s: subject1, p: `${NS}scamPattern`, o: '"wallet-drain"' },
          { s: subject1, p: `${NS}evidenceReason`, o: '"Bot moderation ban executed (confirmed_campaign_auto_ban)"' },
          { s: subject2, p: `${NS}publicAliasHash`, o: `"${aliasHash}"` }
        ];
      }
      return [
        {
          g: 'did:dkg:context-graph:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot/_shared_memory',
          s: subject1,
          eventType: '"community_evidence"',
          claimId: '"claim_111111111111111111111111"',
          claimRevision: '"1"^^<http://www.w3.org/2001/XMLSchema#integer>',
          claimState: '"active"',
          claimLevel: '"high_confidence_flag"',
          observedAction: '"ban"',
          inferredFinding: '"corroborated_scam"',
          verificationMethod: '"automated_local"',
          curatorIssuer: '"did:dkg:agent:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad"',
          communityToken: '"hmac:v1:comm_a"',
          created: '"2026-12-01T10:00:00.000Z"',
          publicTargetHash: `"${uidHash}"`,
          banContextCategory: '"suspected_scam"',
          banContextSeverity: '"high"',
          banContextConfidence: '"92"^^<http://www.w3.org/2001/XMLSchema#integer>',
          banContextMessageCount: '"4"^^<http://www.w3.org/2001/XMLSchema#integer>',
          banContextPriorBans: '"1"^^<http://www.w3.org/2001/XMLSchema#integer>',
          banContextCausalLink: '"unverified"'
        },
        {
          g: 'did:dkg:context-graph:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot/_shared_memory',
          s: subject2,
          eventType: '"community_evidence"',
          claimId: '"claim_222222222222222222222222"',
          claimRevision: '"1"',
          claimState: '"active"',
          observedAction: '"ban"',
          communityToken: '"hmac:v1:comm_b"',
          created: '"2026-12-02T10:00:00.000Z"',
          publicTargetHash: `"${uidHash}"`
        },
        {
          g: 'did:dkg:context-graph:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot/_shared_memory',
          s: subjectTest,
          eventType: '"community_evidence"',
          claimId: '"claim_test_should_ignore"',
          publicTargetHash: `"${uidHash}"`,
          testMode: '"true"'
        }
      ];
    }
  });

  const report = await client.checkTelegramUser({ userId: '777888999', username: '@scam_admin' });
  assert.equal(report.matchType, 'exact_user');
  assert.equal(report.riskTier, 'high_confidence_scam');
  assert.equal(report.recommendedPosture, 'block_or_escalate');
  assert.equal(report.summary.activeRecords, 2);
  assert.equal(report.summary.activeBans, 2);
  assert.equal(report.summary.distinctCommunities, 2);
  assert.equal(report.summary.curatorAttributedRecords, 1);
  assert.deepEqual(report.indicators.domains, ['drainer.example']);
  assert.deepEqual(report.indicators.wallets, ['0x1111111111111111111111111111111111111111']);
  assert.equal(report.banContexts.length, 1);
  assert.equal(report.banContexts[0].category, 'suspected_scam');
});

test('checkTelegramUser handles alias-only context and withdrawn retractions safely', async () => {
  const uidHash = publicTelegramUserHash('555111222');
  const aliasHash = publicTelegramAliasHash('support_helper');
  const clientAlias = new ScammerIntelClient({
    queryFn: async (sparql) => {
      if (sparql.includes('VALUES ?s')) return [{ s: `${NS}event/a1`, p: `${NS}publicAliasHash`, o: `"${aliasHash}"` }];
      return [{
        s: `${NS}event/a1`,
        eventType: '"ban_executed"',
        observedAction: '"ban"',
        communityToken: '"hmac:v1:comm_a"',
        created: '"2026-12-01T10:00:00.000Z"'
      }];
    }
  });
  const aliasReport = await clientAlias.checkTelegramUser({ username: '@support_helper' });
  assert.equal(aliasReport.matchType, 'alias_only');
  assert.equal(aliasReport.riskTier, 'reported_or_contextual');
  assert.equal(aliasReport.recommendedPosture, 'flag_only');

  const clientRetracted = new ScammerIntelClient({
    queryFn: async () => [
      {
        s: `${NS}event/r1`,
        eventType: '"community_evidence"',
        claimId: '"claim_retract_1"',
        claimRevision: '"1"',
        claimState: '"active"',
        observedAction: '"ban"',
        publicTargetHash: `"${uidHash}"`,
        created: '"2026-12-01T10:00:00.000Z"'
      },
      {
        s: `${NS}event/r2`,
        eventType: '"community_evidence"',
        claimId: '"claim_retract_1"',
        claimRevision: '"2"',
        claimState: '"withdrawn"',
        correctsClaimId: '"claim_retract_1"',
        observedAction: '"unban"',
        publicTargetHash: `"${uidHash}"`,
        created: '"2026-12-02T10:00:00.000Z"'
      }
    ]
  });
  const retractedReport = await clientRetracted.checkTelegramUser({ userId: '555111222' });
  assert.equal(retractedReport.riskTier, 'retracted');
  assert.equal(retractedReport.recommendedPosture, 'clear_retracted');
  assert.equal(retractedReport.summary.activeRecords, 0);
  assert.equal(retractedReport.summary.retractedRecords, 1);
});

test('checkIndicators extracts domains/wallets from text and queries bans, campaigns, and stats', async () => {
  const client = new ScammerIntelClient({
    queryFn: async (sparql) => {
      if (sparql.includes('?totalEvents')) return [{ totalEvents: '"10"' }];
      if (sparql.includes('?communityEvidenceRecords')) return [{ communityEvidenceRecords: '"4"' }];
      if (sparql.includes('?banRecords')) return [{ banRecords: '"6"' }];
      if (sparql.includes('?campaigns')) return [{ campaigns: '"2"' }];
      if (sparql.includes('?distinctCommunities')) return [{ distinctCommunities: '"3"' }];
      if (sparql.includes('?distinctDomains')) return [{ distinctDomains: '"5"' }];
      if (sparql.includes('?distinctWallets')) return [{ distinctWallets: '"1"' }];
      if (sparql.includes('VALUES ?s')) {
        return [
          { s: `${NS}event/ind-1`, p: `${NS}exactHostname`, o: '"phish.example"' },
          { s: `${NS}event/ind-1`, p: `${NS}wallet`, o: '"0x2222222222222222222222222222222222222222"' }
        ];
      }
      if (sparql.includes('campaign_detected') || sparql.includes('fraud_campaign')) {
        return [{
          s: `${NS}event/ind-1`,
          eventType: '"fraud_campaign"',
          claimLevel: '"high_confidence_flag"',
          confidence: '"94"',
          campaignStatus: '"confirmed_campaign"',
          campaignEventCount: '"4"',
          campaignCommunityCount: '"2"',
          created: '"2026-12-05T10:00:00.000Z"'
        }];
      }
      return [{
        s: `${NS}event/ind-1`,
        eventType: '"fraud_campaign"',
        claimLevel: '"high_confidence_flag"',
        observedAction: '"campaign_detected"',
        confidence: '"94"',
        communityToken: '"hmac:v1:comm_1"',
        created: '"2026-12-05T10:00:00.000Z"'
      }];
    }
  });

  const ind = await client.checkIndicators({
    text: 'Claim airdrop at https://phish.example/airdrop and send fee to 0x2222222222222222222222222222222222222222'
  });
  assert.equal(ind.matched, true);
  assert.equal(ind.riskTier, 'high_confidence_scam');
  assert.deepEqual(ind.query.domains, ['phish.example']);
  assert.deepEqual(ind.query.wallets, ['0x2222222222222222222222222222222222222222']);
  assert.equal(ind.campaigns.length, 1);

  const campaigns = await client.listCampaigns({ limit: 5 });
  assert.equal(campaigns.count, 1);
  assert.equal(campaigns.campaigns[0].campaignStatus, 'confirmed_campaign');

  const stats = await client.graphStats();
  assert.equal(stats.totalEvents, 10);
  assert.equal(stats.banRecords, 6);
  assert.equal(stats.communityEvidenceRecords, 4);
  assert.equal(stats.campaigns, 2);
  assert.equal(stats.verifiableMemoryEnabled, false);
});

test('resolveDkgConnection rejects public http:// DKG_NODE_URL', () => {
  assert.throws(
    () => new ScammerIntelClient({ nodeUrl: 'http://dkg.example.com:9200' }),
    /DKG_NODE_URL/
  );
});

test('sparqlQuery rejects 3xx redirects from the DKG query endpoint', async () => {
  const client = new ScammerIntelClient({ nodeUrl: 'http://127.0.0.1:9200' });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, {
    status: 302,
    headers: { location: 'https://evil.example/steal' }
  });
  try {
    await assert.rejects(
      client.sparqlQuery('SELECT * WHERE { ?s ?p ?o }'),
      /redirects are not allowed/
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('sparqlQuery allows loopback and private http:// DKG endpoints', async () => {
  const originalFetch = globalThis.fetch;
  try {
    for (const nodeUrl of ['http://127.0.0.1:9200', 'http://10.0.0.5:9200']) {
      const client = new ScammerIntelClient({ nodeUrl });
      let seenUrl = '';
      globalThis.fetch = async (url) => {
        seenUrl = String(url);
        return new Response(JSON.stringify({ result: { bindings: [{ s: 'urn:event/1' }] } }), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        });
      };
      const rows = await client.sparqlQuery('SELECT * WHERE { ?s ?p ?o }');
      assert.deepEqual(rows, [{ s: 'urn:event/1' }]);
      assert.equal(seenUrl, `${nodeUrl}/api/query`);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});
