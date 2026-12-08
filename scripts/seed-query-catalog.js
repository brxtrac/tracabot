#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
  TRACABOT_CATALOG_QUERIES,
  TRACABOT_QUERY_CATALOG_DESCRIPTION,
  TRACABOT_QUERY_CATALOG_NAME,
  TRACABOT_QUERY_CATALOG_SLUG,
  buildCatalogQuads
} from '../src/query-catalog-definitions.js';
import { resolveDkgConnection } from '../src/scammer-intel.js';

const CORE_CANDIDATES = [
  '@origintrail-official/dkg-core/query-catalog',
  '/usr/lib/node_modules/@origintrail-official/dkg/node_modules/@origintrail-official/dkg-core/dist/query-catalog.js',
  '/root/.dkg/releases/current/node_modules/@origintrail-official/dkg-core/dist/query-catalog.js'
];

async function loadOfficialBuilder() {
  for (const candidate of CORE_CANDIDATES) {
    try {
      if (candidate.startsWith('/') && !existsSync(candidate)) continue;
      const spec = candidate.startsWith('/') ? pathToFileURL(candidate).href : candidate;
      const mod = await import(spec);
      if (typeof mod?.buildQueryCatalogWrite === 'function') {
        return mod.buildQueryCatalogWrite;
      }
    } catch {
      // Fallback to local zero-dependency builder below.
    }
  }
  return null;
}

function parseArgs(argv = []) {
  const args = { dryRun: false, graph: '', node: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--dry-run') args.dryRun = true;
    else if (token === '--graph' && argv[i + 1]) {
      args.graph = argv[++i];
    } else if (token === '--node' && argv[i + 1]) {
      args.node = argv[++i];
    }
  }
  return args;
}

async function dkgPostJson(nodeUrl, path, body, authToken, timeoutMs) {
  const headers = { 'Content-Type': 'application/json' };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${nodeUrl}${path}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: controller.signal
    });
    const text = await res.text().catch(() => '');
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok) {
      throw new Error(`${path} HTTP ${res.status}: ${(parsed?.error || text).slice(0, 300)}`);
    }
    return parsed || {};
  } finally {
    clearTimeout(timer);
  }
}

export async function seedQueryCatalog({
  dryRun = false,
  contextGraphId = '',
  nodeUrl = ''
} = {}) {
  const conn = resolveDkgConnection({ contextGraphId, nodeUrl });
  const officialBuilder = await loadOfficialBuilder();
  const built = TRACABOT_CATALOG_QUERIES.map((queryDef) => {
    if (officialBuilder) {
      const write = officialBuilder({
        contextGraphId: conn.contextGraphId,
        subGraph: queryDef.subGraph || '__context_graph',
        catalogSlug: TRACABOT_QUERY_CATALOG_SLUG,
        catalogName: TRACABOT_QUERY_CATALOG_NAME,
        catalogDescription: TRACABOT_QUERY_CATALOG_DESCRIPTION,
        catalogRank: 10,
        name: queryDef.name,
        description: queryDef.description,
        sparql: queryDef.sparql,
        rank: queryDef.rank,
        parameters: queryDef.parameters,
        view: queryDef.view
      });
      return {
        name: queryDef.name,
        slug: write.savedQuery?.slug || '',
        quads: write.quads
      };
    }
    const local = buildCatalogQuads(conn.contextGraphId, queryDef);
    return {
      name: queryDef.name,
      slug: local.slug,
      quads: local.quads
    };
  });

  if (dryRun) {
    return {
      dryRun: true,
      builder: officialBuilder ? 'dkg-core' : 'local',
      contextGraphId: conn.contextGraphId,
      catalogSlug: TRACABOT_QUERY_CATALOG_SLUG,
      queries: built.map((q) => ({ name: q.name, slug: q.slug, quadCount: q.quads.length }))
    };
  }

  if (!conn.authToken) {
    throw new Error('Missing DKG auth token (set TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN, DKG_AUTH_TOKEN, or ~/.dkg/auth.token)');
  }

  const writeResults = [];
  for (const item of built) {
    const res = await dkgPostJson(
      conn.nodeUrl,
      '/api/profile/query-catalog/write',
      { contextGraphId: conn.contextGraphId, quads: item.quads },
      conn.authToken,
      conn.timeoutMs
    );
    writeResults.push({
      name: item.name,
      slug: item.slug,
      status: res.status || 'written'
    });
  }

  const readBack = await dkgPostJson(
    conn.nodeUrl,
    '/api/profile/query-catalog/read',
    { contextGraphId: conn.contextGraphId },
    conn.authToken,
    conn.timeoutMs
  );

  const readItems = Array.isArray(readBack.items) ? readBack.items : [];
  const matchingCatalogItems = readItems.filter((item) => item.catalogSlug === TRACABOT_QUERY_CATALOG_SLUG);

  return {
    dryRun: false,
    builder: officialBuilder ? 'dkg-core' : 'local',
    nodeUrl: conn.nodeUrl,
    contextGraphId: conn.contextGraphId,
    catalogSlug: TRACABOT_QUERY_CATALOG_SLUG,
    written: writeResults,
    verifiedCount: matchingCatalogItems.length,
    verifiedNames: matchingCatalogItems.map((item) => item.name)
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = parseArgs(process.argv.slice(2));
  seedQueryCatalog({ dryRun: args.dryRun, contextGraphId: args.graph, nodeUrl: args.node })
    .then((summary) => {
      console.log(JSON.stringify(summary, null, 2));
    })
    .catch((error) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = 1;
    });
}
