import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import {
  ONTOLOGY_RESOURCE_URI,
  TOOL_DEFINITIONS,
  handleMcpMessage,
  startIntelMcpServer
} from '../src/intel-mcp-server.js';
import { ScammerIntelClient } from '../src/scammer-intel.js';
import { publicTelegramUserHash } from '../src/public-identifiers.js';

const NS = 'https://tracabot.org/ontology#';

function makeMockIntelClient() {
  const hash = publicTelegramUserHash('123456789');
  return new ScammerIntelClient({
    queryFn: async (sparql) => {
      if (sparql.includes('?totalEvents')) return [{ totalEvents: '"5"' }];
      if (sparql.includes('?communityEvidenceRecords')) return [{ communityEvidenceRecords: '"3"' }];
      if (sparql.includes('?banRecords')) return [{ banRecords: '"2"' }];
      if (sparql.includes('?campaigns')) return [{ campaigns: '"1"' }];
      if (sparql.includes('?distinctCommunities')) return [{ distinctCommunities: '"2"' }];
      if (sparql.includes('?distinctDomains')) return [{ distinctDomains: '"1"' }];
      if (sparql.includes('?distinctWallets')) return [{ distinctWallets: '"1"' }];
      if (sparql.includes('VALUES ?s')) {
        return [{ s: `${NS}event/e1`, p: `${NS}scamDomain`, o: '"scam.example"' }];
      }
      return [{
        s: `${NS}event/e1`,
        eventType: '"community_evidence"',
        claimId: '"claim_aaaaaaaaaaaaaaaaaaaaaaaa"',
        claimRevision: '"1"',
        claimState: '"active"',
        observedAction: '"ban"',
        communityToken: '"hmac:v1:comm1"',
        publicTargetHash: `"${hash}"`,
        created: '2026-12-06T12:00:00.000Z'
      }];
    }
  });
}

test('MCP protocol supports initialize, notifications, ping, tools/list, resources/list, and resources/read', async () => {
  const intelClient = makeMockIntelClient();

  const init = await handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'initialize' }, { intelClient });
  assert.equal(init.result.serverInfo.name, 'tracabot-intel-mcp');
  assert.equal(init.result.protocolVersion, '2024-11-05');

  const notif = await handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' }, { intelClient });
  assert.equal(notif, null);

  const ping = await handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'ping' }, { intelClient });
  assert.deepEqual(ping.result, {});

  const list = await handleMcpMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' }, { intelClient });
  assert.equal(list.result.tools.length, TOOL_DEFINITIONS.length);
  assert.equal(list.result.tools.length, 7);

  const resList = await handleMcpMessage({ jsonrpc: '2.0', id: 4, method: 'resources/list' }, { intelClient });
  assert.equal(resList.result.resources[0].uri, ONTOLOGY_RESOURCE_URI);

  const resRead = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 5,
    method: 'resources/read',
    params: { uri: ONTOLOGY_RESOURCE_URI }
  }, { intelClient });
  const spec = JSON.parse(resRead.result.contents[0].text);
  assert.equal(spec.verifiableMemoryEnabled, false);
  assert.equal(spec.queryCatalogSlug, 'tracabot-scam-intel');
});

test('MCP tools/call executes all 7 read-only tools and reports unknown tools/errors cleanly', async () => {
  const intelClient = makeMockIntelClient();
  const calls = [
    ['tracabot_check_user', { telegram_user_id: '123456789' }],
    ['tracabot_check_indicators', { text: 'visit https://scam.example now' }],
    ['tracabot_check_domain', { domain: 'scam.example' }],
    ['tracabot_check_wallet', { wallet: '0x3333333333333333333333333333333333333333' }],
    ['tracabot_recent_bans', { days: 30, limit: 10 }],
    ['tracabot_active_campaigns', { limit: 10 }],
    ['tracabot_graph_stats', {}]
  ];

  for (let i = 0; i < calls.length; i += 1) {
    const [name, args] = calls[i];
    const reply = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 10 + i,
      method: 'tools/call',
      params: { name, arguments: args }
    }, { intelClient });
    assert.ok(reply.result.structuredContent, `${name} should return structuredContent`);
    assert.equal(reply.result.isError, undefined);
  }

  const badTool = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 99,
    method: 'tools/call',
    params: { name: 'ban_user', arguments: {} }
  }, { intelClient });
  assert.equal(badTool.error.code, -32602);

  const invalidArg = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 100,
    method: 'tools/call',
    params: { name: 'tracabot_check_domain', arguments: { domain: 'not a valid domain' } }
  }, { intelClient });
  assert.equal(invalidArg.result.isError, true);
});

test('startIntelMcpServer processes stdio JSON-RPC stream in memory', async () => {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  let output = '';
  stdout.on('data', (chunk) => { output += chunk.toString('utf8'); });

  const server = startIntelMcpServer({ stdin, stdout, intelClient: makeMockIntelClient() });
  stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' })}\n`);
  stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'tracabot_graph_stats', arguments: {} } })}\n`);
  stdin.end();
  await new Promise((resolve) => stdin.once('close', resolve));
  await server.done();

  const lines = output.trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].result.serverInfo.name, 'tracabot-intel-mcp');
  assert.equal(lines[1].result.structuredContent.banRecords, 2);
});

test('startIntelMcpServer rejects oversized frames with JSON-RPC -32600 and keeps serving later frames', async () => {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  let output = '';
  stdout.on('data', (chunk) => { output += chunk.toString('utf8'); });

  const server = startIntelMcpServer({
    stdin,
    stdout,
    intelClient: makeMockIntelClient(),
    maxMessageBytes: 1024
  });

  const closed = new Promise((resolve) => stdin.once('close', resolve));

  const oversized = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'ping',
    params: { padding: 'x'.repeat(4096) }
  });
  assert.ok(Buffer.byteLength(oversized, 'utf8') > 1024);

  stdin.write(`${oversized}\n`);
  stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'initialize' })}\n`);
  stdin.end();
  await closed;
  await server.done();

  const lines = output.trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].jsonrpc, '2.0');
  assert.equal(lines[0].id, null);
  assert.equal(lines[0].error.code, -32600);
  assert.match(lines[0].error.message, /maximum frame size \(1024 bytes\)/);
  assert.equal(lines[1].id, 2);
  assert.equal(lines[1].result.serverInfo.name, 'tracabot-intel-mcp');
});
