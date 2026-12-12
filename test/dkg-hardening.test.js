import test from 'node:test';
import assert from 'node:assert/strict';
import { resolve as resolvePath } from 'node:path';
import { loadConfig } from '../src/config.js';
import {
  ADAPTER_PACKAGE,
  ADAPTER_PATHS,
  adapterCandidatePaths,
  parseWriteOutput,
  buildDkgHealthSnapshot
} from '../src/dkg-adapter.js';
import { DkgClient } from '../src/dkg-client.js';

const TELEGRAM_TOKEN = '123456:test';

function makeConfig(env = {}) {
  return loadConfig({ TELEGRAM_BOT_TOKEN: TELEGRAM_TOKEN, ...env });
}

function withTemporaryEnv(overrides, callback) {
  const previous = new Map();
  for (const [key, value] of Object.entries(overrides)) {
    previous.set(key, Object.prototype.hasOwnProperty.call(process.env, key) ? process.env[key] : undefined);
    process.env[key] = value;
  }
  try {
    return callback();
  } finally {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function samePath(left, right) {
  if (left === right) return true;
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  return resolvePath(left) === resolvePath(right);
}

function indexOfPath(paths, expected) {
  return paths.findIndex((candidate) => samePath(candidate, expected));
}

function findAdapterCandidates(config, env, requiredPaths = []) {
  const attempts = [
    () => adapterCandidatePaths(config, env),
    () => adapterCandidatePaths({ ...config, env }),
    () => adapterCandidatePaths({ config, env }),
    () => adapterCandidatePaths({ openClawDkgAdapterPath: config.openClawDkgAdapterPath, env }),
    () => adapterCandidatePaths(env, config),
    () => adapterCandidatePaths(config.openClawDkgAdapterPath, env),
    () => adapterCandidatePaths(config.openClawDkgAdapterPath, env.OPENCLAW_DKG_ADAPTER_PATH),
    () => adapterCandidatePaths(config.openClawDkgAdapterPath, env.TRACABOT_DKG_ADAPTER_PATH, env.OPENCLAW_DKG_ADAPTER_PATH),
    () => adapterCandidatePaths(config, [env.TRACABOT_DKG_ADAPTER_PATH, env.OPENCLAW_DKG_ADAPTER_PATH]),
    () => adapterCandidatePaths(env)
  ];
  let fallback;
  let lastError;
  for (const attempt of attempts) {
    try {
      const paths = attempt();
      if (!Array.isArray(paths)) continue;
      fallback = paths;
      const hasConfigured = indexOfPath(paths, config.openClawDkgAdapterPath) >= 0;
      const hasPackage = paths.includes(ADAPTER_PACKAGE);
      const hasRequired = requiredPaths.every((value) => indexOfPath(paths, value) >= 0);
      if (hasConfigured && hasPackage && hasRequired) return paths;
    } catch (error) {
      lastError = error;
    }
  }
  if (fallback) return fallback;
  throw lastError || new Error('adapterCandidatePaths did not return an array');
}

test('loadConfig prefers TRACABOT_DKG_ADAPTER_PATH over the OpenClaw fallback', () => {
  const config = makeConfig({
    TRACABOT_DKG_ADAPTER_PATH: '/custom/dkg/index.js',
    OPENCLAW_DKG_ADAPTER_PATH: '/fallback/index.js'
  });
  assert.equal(config.openClawDkgAdapterPath, '/custom/dkg/index.js');
});

test('loadConfig falls back to OPENCLAW_DKG_ADAPTER_PATH when TRACABOT path is absent', () => {
  const config = makeConfig({ OPENCLAW_DKG_ADAPTER_PATH: '/fallback/index.js' });
  assert.equal(config.openClawDkgAdapterPath, '/fallback/index.js');
});

test('adapterCandidatePaths places configured and env paths before package fallbacks', () => {
  const configured = '/custom/dkg/index.js';
  const envPath = '/fallback/dkg/index.js';
  const env = {
    TRACABOT_DKG_ADAPTER_PATH: configured,
    OPENCLAW_DKG_ADAPTER_PATH: envPath
  };
  const config = makeConfig({
    TRACABOT_DKG_ADAPTER_PATH: configured,
    OPENCLAW_DKG_ADAPTER_PATH: envPath
  });
  const paths = withTemporaryEnv(env, () => findAdapterCandidates(config, env, [envPath]));
  const configuredIndex = indexOfPath(paths, configured);
  const envIndex = indexOfPath(paths, envPath);
  const packageIndex = paths.indexOf(ADAPTER_PACKAGE);
  assert.ok(configuredIndex >= 0);
  assert.ok(envIndex >= 0);
  assert.ok(packageIndex >= 0);
  assert.ok(configuredIndex < packageIndex);
  assert.ok(envIndex < packageIndex);
  assert.equal(paths.filter((candidate) => samePath(candidate, configured)).length, 1);
  assert.equal(paths.filter((candidate) => samePath(candidate, envPath)).length, 1);
  const firstFallback = ADAPTER_PATHS[0];
  if (typeof firstFallback === 'string') {
    const fallbackIndex = indexOfPath(paths, firstFallback);
    assert.ok(fallbackIndex >= 0);
    assert.ok(packageIndex < fallbackIndex);
  }
});

test('adapterCandidatePaths deduplicates repeated paths while preserving order', () => {
  const configured = '/duplicate/dkg/index.js';
  const env = {
    TRACABOT_DKG_ADAPTER_PATH: configured,
    OPENCLAW_DKG_ADAPTER_PATH: configured
  };
  const config = makeConfig({
    TRACABOT_DKG_ADAPTER_PATH: configured,
    OPENCLAW_DKG_ADAPTER_PATH: configured
  });
  const paths = withTemporaryEnv(env, () => findAdapterCandidates(config, env));
  const configuredIndex = indexOfPath(paths, configured);
  const packageIndex = paths.indexOf(ADAPTER_PACKAGE);
  assert.ok(configuredIndex >= 0);
  assert.ok(packageIndex >= 0);
  assert.equal(paths.filter((candidate) => samePath(candidate, configured)).length, 1);
  assert.ok(configuredIndex < packageIndex);
});

test('parseWriteOutput accepts structured and JSON write output', () => {
  const structured = parseWriteOutput({ shareOperation: 'op-1', graph: 'did:dkg:g1' });
  assert.equal(structured.shareOperation, 'op-1');
  assert.equal(structured.graph, 'did:dkg:g1');

  const fromJson = parseWriteOutput(JSON.stringify({ shareOperation: 'op-2', graph: 'did:dkg:g2' }));
  assert.equal(fromJson.shareOperation, 'op-2');
  assert.equal(fromJson.graph, 'did:dkg:g2');
});

test('parseWriteOutput parses legacy CLI share text', () => {
  const parsed = parseWriteOutput('Share operation: op-3\nGraph: did:dkg:g3');
  assert.equal(parsed.shareOperation, 'op-3');
  assert.equal(parsed.graph, 'did:dkg:g3');
});

test('parseWriteOutput tolerates empty and malformed output', () => {
  for (const value of ['', '   ', 'not a write result', '{\"shareOperation\":']) {
    let parsed;
    assert.doesNotThrow(() => {
      parsed = parseWriteOutput(value);
    });
    assert.equal(parsed.shareOperation, '');
    assert.equal(parsed.graph, '');
  }
});

test('buildDkgHealthSnapshot opens the query circuit only for a future cooldown', () => {
  const config = {
    dkgMode: 'openclaw-adapter',
    contextGraph: 'tracabot',
    dkgReads: true,
    dkgWrites: true
  };
  const now = 1700000000000;

  for (const queryCooldownUntil of [0, now - 1]) {
    const snapshot = buildDkgHealthSnapshot({ config, queryCooldownUntil, now });
    assert.equal(typeof snapshot.queryCooldownUntil, 'number');
    assert.equal(snapshot.queryCooldownUntil, queryCooldownUntil);
    assert.equal(snapshot.queryCircuitOpen, false);
    assert.equal(snapshot.mode, 'openclaw-adapter');
    assert.equal(snapshot.contextGraph, 'tracabot');
    assert.equal(snapshot.readsEnabled, true);
    assert.equal(snapshot.writesEnabled, true);
  }

  const futureCooldown = now + 60000;
  const snapshot = buildDkgHealthSnapshot({ config, queryCooldownUntil: futureCooldown, now });
  assert.equal(typeof snapshot.queryCooldownUntil, 'number');
  assert.equal(snapshot.queryCooldownUntil, futureCooldown);
  assert.equal(snapshot.queryCircuitOpen, true);
  assert.equal(snapshot.mode, 'openclaw-adapter');
  assert.equal(snapshot.contextGraph, 'tracabot');
  assert.equal(snapshot.readsEnabled, true);
  assert.equal(snapshot.writesEnabled, true);
});

test('queryBindings opens the query circuit after a retryable adapter failure', async () => {
  const adapterClient = {
    async query() {
      throw new Error('503 Service Unavailable');
    }
  };
  const dkg = new DkgClient(
    { ...makeConfig(), dkgReads: true, dkgQueryTimeoutMs: 500 },
    { adapterClient }
  );
  const originalConsoleError = console.error;
  console.error = () => {};
  try {
    assert.deepEqual(await dkg.queryBindings('SELECT * WHERE { ?s ?p ?o }'), []);
    const snapshot = await dkg.healthSnapshot();
    assert.equal(snapshot.queryCircuitOpen, true);
    assert.equal(typeof snapshot.queryCooldownUntil, 'number');
    assert.ok(snapshot.queryCooldownUntil > Date.now());

    let queried = false;
    adapterClient.query = async () => {
      queried = true;
      return { result: { bindings: [] } };
    };
    assert.deepEqual(await dkg.queryBindings('SELECT * WHERE { ?s ?p ?o }'), []);
    assert.equal(queried, false);
  } finally {
    console.error = originalConsoleError;
  }
});

test('adapterCandidatePaths places the DKG_HOME adapter after the package and before static fallbacks', () => {
  const configured = '/custom/dkg/index.js';
  const homeName = 'tracabot-dkg-home-fixture';
  const dkgHome = resolvePath(homeName);
  const env = { DKG_HOME: dkgHome, TRACABOT_DKG_ADAPTER_PATH: configured };
  const config = makeConfig({ TRACABOT_DKG_ADAPTER_PATH: configured });
  const paths = withTemporaryEnv(env, () => {
    const attempts = [
      () => adapterCandidatePaths(config, env),
      () => adapterCandidatePaths({ ...config, env }),
      () => adapterCandidatePaths(env),
      () => adapterCandidatePaths(config)
    ];
    for (const attempt of attempts) {
      try {
        const candidates = attempt();
        if (!Array.isArray(candidates) || !candidates.includes(ADAPTER_PACKAGE)) continue;
        if (!candidates.some((candidate) => resolvePath(String(candidate)).includes(homeName))) continue;
        return candidates;
      } catch {
        // Try the next supported adapterCandidatePaths signature.
      }
    }
    return null;
  });
  assert.ok(paths, 'adapterCandidatePaths should include the DKG_HOME adapter path');
  const packageIndex = paths.indexOf(ADAPTER_PACKAGE);
  const homeIndex = paths.findIndex((candidate) => resolvePath(String(candidate)).includes(homeName));
  assert.ok(packageIndex >= 0);
  assert.ok(homeIndex >= 0);
  assert.ok(homeIndex > packageIndex, 'DKG_HOME adapter path should follow ADAPTER_PACKAGE');
  for (const fallback of ADAPTER_PATHS) {
    if (typeof fallback !== 'string') continue;
    const fallbackIndex = indexOfPath(paths, fallback);
    if (fallbackIndex < 0) continue;
    assert.ok(homeIndex < fallbackIndex, 'DKG_HOME adapter path should precede static ADAPTER_PATHS entries');
  }
});
