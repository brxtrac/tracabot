import {
  DEFAULT_CURATOR_ISSUER,
  DEFAULT_PUBLIC_CONTEXT_GRAPH,
  PUBLIC_HASH_SPEC
} from './public-identifiers.js';
import { ScammerIntelClient } from './scammer-intel.js';
import { TRACABOT_QUERY_CATALOG_SLUG } from './query-catalog-definitions.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const ONTOLOGY_RESOURCE_URI = 'tracabot://ontology/scam-intel';
export const MAX_MCP_MESSAGE_BYTES = 1024 * 1024;

export const TOOL_DEFINITIONS = Object.freeze([
  Object.freeze({
    name: 'tracabot_check_user',
    description: 'Query TRACaBot Shared Working Memory Context Graph for scammer reports, ban enforcement context, indicators, and retractions associated with a Telegram numeric user ID and/or @username/aliases.',
    inputSchema: {
      type: 'object',
      properties: {
        telegram_user_id: { type: 'string', description: 'Numeric Telegram user ID (preferred for exact matching).' },
        username: { type: 'string', description: 'Telegram @username (hashed deterministically; alias matches are non-unique context).' },
        aliases: { type: 'array', items: { type: 'string' }, description: 'Optional display names or previous handles.' },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 50 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_check_indicators',
    description: 'Check message text, domains, wallets, or scam patterns against TRACaBot Context Graph scammer bans, findings, and coordinated campaigns.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Suspicious message or bio text from which domains, wallets, and scam patterns are extracted.' },
        domain: { type: 'string', description: 'Exact hostname or URL to look up.' },
        wallet: { type: 'string', description: 'Crypto wallet address (EVM, BTC, TRON, Solana) to look up.' },
        pattern: { type: 'string', description: 'Known scam pattern slug (e.g. wallet-drain, fake-support).' },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 50 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_check_domain',
    description: 'Check whether a domain or URL appears in TRACaBot Context Graph bans or phishing campaigns.',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      properties: {
        domain: { type: 'string', description: 'Domain name or URL to look up.' },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 50 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_check_wallet',
    description: 'Check whether a cryptocurrency wallet address appears in TRACaBot Context Graph scam bans or campaigns.',
    inputSchema: {
      type: 'object',
      required: ['wallet'],
      properties: {
        wallet: { type: 'string', description: 'Wallet address to check.' },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 50 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_recent_bans',
    description: 'List recent non-test Telegram bans and pre-ban scam context published to TRACaBot Shared Working Memory.',
    inputSchema: {
      type: 'object',
      properties: {
        days: { type: 'integer', minimum: 1, maximum: 365, default: 30 },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 25 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_active_campaigns',
    description: 'List active coordinated Telegram phishing/scam campaigns detected across communities.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 20 }
      }
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  }),
  Object.freeze({
    name: 'tracabot_graph_stats',
    description: 'Return live event, ban, campaign, domain, wallet, and community counts in TRACaBot Shared Working Memory.',
    inputSchema: {
      type: 'object',
      properties: {}
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false }
  })
]);

export function buildOntologyResourceSpec({
  contextGraphId = DEFAULT_PUBLIC_CONTEXT_GRAPH,
  curatorIssuer = DEFAULT_CURATOR_ISSUER
} = {}) {
  return {
    name: 'TRACaBot Telegram Scam Intelligence Context Graph',
    contextGraphId,
    subscribeCommand: `dkg subscribe ${contextGraphId}`,
    memoryLayer: 'shared-working-memory',
    verifiableMemoryEnabled: false,
    curatorIssuer,
    ontologyNamespace: 'https://tracabot.org/ontology#',
    queryCatalogSlug: TRACABOT_QUERY_CATALOG_SLUG,
    publicHashSpec: PUBLIC_HASH_SPEC,
    riskPostures: {
      confirmed_scam: 'block_or_escalate',
      high_confidence_scam: 'block_or_escalate',
      multi_community_banned: 'warn_and_review',
      single_community_enforcement: 'flag_only',
      reported_or_contextual: 'flag_only',
      retracted: 'clear_retracted',
      no_record: 'unknown_not_safe'
    },
    predicates: {
      identity: ['publicTargetHash', 'publicActorHash', 'publicAliasHash'],
      claims: ['eventType', 'claimId', 'claimRevision', 'claimState', 'claimLevel', 'observedAction', 'inferredFinding', 'verificationMethod', 'curatorIssuer', 'communityToken', 'correctsClaimId'],
      indicators: ['scamDomain', 'exactHostname', 'banContextDomain', 'wallet', 'banContextWallet', 'scamPattern', 'banContextPattern', 'templateFingerprint', 'telegramTargetRef'],
      context: ['banContextCategory', 'banContextSeverity', 'banContextConfidence', 'banContextMessageCount', 'banContextPriorBans', 'banContextBehaviorFlag', 'banContextCausalLink', 'evidenceClass', 'evidenceReason']
    }
  };
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data) {
  return {
    jsonrpc: '2.0',
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {})
    }
  };
}

async function runTool(name, args = {}, intelClient) {
  const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  switch (name) {
    case 'tracabot_check_user':
      return intelClient.checkTelegramUser({
        userId: safeArgs.telegram_user_id || safeArgs.userId || '',
        username: safeArgs.username || '',
        aliases: Array.isArray(safeArgs.aliases) ? safeArgs.aliases : [],
        limit: safeArgs.limit
      });
    case 'tracabot_check_indicators':
      return intelClient.checkIndicators({
        text: safeArgs.text || '',
        domain: safeArgs.domain || '',
        wallet: safeArgs.wallet || '',
        pattern: safeArgs.pattern || '',
        limit: safeArgs.limit
      });
    case 'tracabot_check_domain':
      return intelClient.checkIndicators({
        domain: safeArgs.domain || '',
        limit: safeArgs.limit
      });
    case 'tracabot_check_wallet':
      return intelClient.checkIndicators({
        wallet: safeArgs.wallet || '',
        limit: safeArgs.limit
      });
    case 'tracabot_recent_bans':
      return intelClient.listRecentBans({
        days: safeArgs.days,
        limit: safeArgs.limit
      });
    case 'tracabot_active_campaigns':
      return intelClient.listCampaigns({
        limit: safeArgs.limit
      });
    case 'tracabot_graph_stats':
      return intelClient.graphStats();
    default:
      return null;
  }
}

export async function handleMcpMessage(message, { intelClient } = {}) {
  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    return jsonRpcError(null, -32600, 'Invalid Request');
  }
  const hasId = Object.prototype.hasOwnProperty.call(message, 'id') && message.id !== undefined;
  const id = hasId ? message.id : null;
  const method = String(message.method || '');
  const params = message.params && typeof message.params === 'object' ? message.params : {};

  // Notifications carry no id and require no response.
  if (!hasId || message.id === null) {
    if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
      return null;
    }
    if (message.id === undefined) return null;
  }

  if (method === 'initialize') {
    return jsonRpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {
        tools: { listChanged: false },
        resources: { subscribe: false, listChanged: false }
      },
      serverInfo: {
        name: 'tracabot-intel-mcp',
        version: '1.0.0'
      },
      instructions: `Read-only Telegram scammer intelligence backed by TRACaBot DKG Shared Working Memory (${intelClient?.contextGraphId || DEFAULT_PUBLIC_CONTEXT_GRAPH}). Use tracabot_check_user or tracabot_check_indicators before trusting unfamiliar Telegram accounts, links, or wallets.`
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, { tools: TOOL_DEFINITIONS });
  }

  if (method === 'tools/call') {
    const toolName = String(params.name || '').trim();
    const known = TOOL_DEFINITIONS.some((tool) => tool.name === toolName);
    if (!known) {
      return jsonRpcError(id, -32602, `Unknown tool: ${toolName || '<empty>'}`);
    }
    if (!intelClient) {
      return jsonRpcError(id, -32603, 'ScammerIntelClient is not configured');
    }
    try {
      const data = await runTool(toolName, params.arguments || {}, intelClient);
      return jsonRpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        structuredContent: data
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      return jsonRpcResult(id, {
        isError: true,
        content: [{ type: 'text', text: msg }]
      });
    }
  }

  if (method === 'resources/list') {
    return jsonRpcResult(id, {
      resources: [
        {
          uri: ONTOLOGY_RESOURCE_URI,
          name: 'TRACaBot Scam Intelligence Ontology & Connection Spec',
          description: 'Context graph ID, keyless SHA-256 lookup formulas, trust postures, and SPARQL predicates.',
          mimeType: 'application/json'
        }
      ]
    });
  }

  if (method === 'resources/read') {
    const uri = String(params.uri || '').trim();
    if (uri !== ONTOLOGY_RESOURCE_URI) {
      return jsonRpcError(id, -32002, `Resource not found: ${uri || '<empty>'}`);
    }
    const spec = buildOntologyResourceSpec({
      contextGraphId: intelClient?.contextGraphId || DEFAULT_PUBLIC_CONTEXT_GRAPH,
      curatorIssuer: intelClient?.curatorIssuer || DEFAULT_CURATOR_ISSUER
    });
    return jsonRpcResult(id, {
      contents: [
        {
          uri: ONTOLOGY_RESOURCE_URI,
          mimeType: 'application/json',
          text: JSON.stringify(spec, null, 2)
        }
      ]
    });
  }

  return jsonRpcError(id, -32601, `Method not found: ${method || '<empty>'}`);
}

export function startIntelMcpServer({
  stdin = process.stdin,
  stdout = process.stdout,
  intelClient = new ScammerIntelClient(),
  maxMessageBytes = MAX_MCP_MESSAGE_BYTES
} = {}) {
  const maxBytes = Math.max(1024, Math.floor(Number(maxMessageBytes) || MAX_MCP_MESSAGE_BYTES));
  const writeMessage = (payload) => {
    if (!payload) return;
    stdout.write(`${JSON.stringify(payload)}\n`);
  };
  let chain = Promise.resolve();
  let lineChunks = [];
  let lineBytes = 0;
  let discarding = false;
  let finalized = false;

  const processLine = (line) => {
    const trimmed = String(line || '').trim();
    if (!trimmed) return;
    chain = chain.then(async () => {
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        writeMessage(jsonRpcError(null, -32700, 'Parse error'));
        return;
      }
      const reply = await handleMcpMessage(msg, { intelClient });
      if (reply) writeMessage(reply);
    }).catch((error) => {
      writeMessage(jsonRpcError(null, -32603, error instanceof Error ? error.message : String(error)));
    });
  };

  const rejectOversizedFrame = () => {
    chain = chain.then(() => {
      writeMessage(jsonRpcError(null, -32600, `Request exceeds maximum frame size (${maxBytes} bytes)`));
    }).catch((error) => {
      writeMessage(jsonRpcError(null, -32603, error instanceof Error ? error.message : String(error)));
    });
  };

  const resetLine = () => {
    lineChunks = [];
    lineBytes = 0;
  };

  const finishLine = () => {
    if (discarding) {
      discarding = false;
      resetLine();
      rejectOversizedFrame();
      return;
    }
    if (lineBytes === 0) {
      resetLine();
      return;
    }
    const line = Buffer.concat(lineChunks).toString('utf8');
    resetLine();
    processLine(line);
  };

  const onData = (chunk) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk ?? ''), 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const newlineIndex = buf.indexOf(0x0a, offset);
      const segmentEnd = newlineIndex === -1 ? buf.length : newlineIndex;
      const segment = buf.subarray(offset, segmentEnd);
      if (!discarding) {
        if (lineBytes + segment.length > maxBytes) {
          resetLine();
          discarding = true;
        } else {
          lineChunks.push(segment);
          lineBytes += segment.length;
        }
      }
      if (newlineIndex === -1) {
        return;
      }
      finishLine();
      offset = newlineIndex + 1;
    }
  };

  const finalize = () => {
    if (finalized) return;
    finalized = true;
    finishLine();
  };

  stdin.on('data', onData);
  stdin.on('end', finalize);
  stdin.on('close', finalize);

  return {
    close: () => {
      stdin.off('data', onData);
      stdin.off('end', finalize);
      stdin.off('close', finalize);
      resetLine();
      finalized = true;
    },
    done: () => chain
  };
}
