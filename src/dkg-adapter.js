import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const ADAPTER_PACKAGE = '@origintrail-official/dkg-adapter-openclaw';

export const ADAPTER_PATHS = Object.freeze([...new Set([
  resolve(homedir(), '.dkg', 'releases', 'current', 'node_modules', '@origintrail-official', 'dkg-adapter-openclaw', 'dist', 'index.js'),
  '/root/.dkg/releases/current/node_modules/@origintrail-official/dkg-adapter-openclaw/dist/index.js',
  '/usr/lib/node_modules/@origintrail-official/dkg/node_modules/@origintrail-official/dkg-adapter-openclaw/dist/index.js',
  '/usr/lib/node_modules/@origintrail-official/dkg-adapter-openclaw/dist/index.js'
])]);

export function adapterCandidatePaths(config = {}, env = process.env) {
  const envDkgHome = env?.DKG_HOME ? String(env.DKG_HOME).trim() : '';
  const configDkgHome = config?.dkgHome ? String(config.dkgHome).trim() : '';
  const candidates = [
    config.openClawDkgAdapterPath,
    env?.TRACABOT_DKG_ADAPTER_PATH,
    env?.OPENCLAW_DKG_ADAPTER_PATH,
    ADAPTER_PACKAGE,
    ...(envDkgHome
      ? [resolve(envDkgHome, 'releases', 'current', 'node_modules', '@origintrail-official', 'dkg-adapter-openclaw', 'dist', 'index.js')]
      : []),
    ...(configDkgHome
      ? [resolve(configDkgHome, 'releases', 'current', 'node_modules', '@origintrail-official', 'dkg-adapter-openclaw', 'dist', 'index.js')]
      : []),
    ...ADAPTER_PATHS
  ];
  const seen = new Set();
  const resolved = [];
  for (const value of candidates) {
    const candidate = String(value || '').trim();
    if (!candidate || seen.has(candidate)) continue;
    seen.add(candidate);
    resolved.push(candidate);
  }
  return resolved;
}

export async function loadOpenClawAdapter(config = {}, env = process.env) {
  const errors = [];
  for (const candidate of adapterCandidatePaths(config, env)) {
    if (isAbsolute(candidate) && !existsSync(candidate)) {
      errors.push(`${candidate}: file not found`);
      continue;
    }
    try {
      const specifier = isAbsolute(candidate) ? pathToFileURL(candidate).href : candidate;
      return await import(specifier);
    } catch (error) {
      errors.push(`${candidate}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  throw new Error(`OpenClaw DKG adapter is not available. Install ${ADAPTER_PACKAGE} or set TRACABOT_DKG_ADAPTER_PATH / OPENCLAW_DKG_ADAPTER_PATH. ${errors.join(' | ')}`);
}

export function parseWriteOutput(output = '') {
  let obj = null;
  if (output && typeof output === 'object' && !Array.isArray(output)) {
    obj = output;
  } else if (typeof output === 'string') {
    const text = output.trim();
    if (text) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) obj = parsed;
      } catch {
        obj = null;
      }
    }
  }

  if (obj) {
    return {
      shareOperation: String(obj.shareOperation || obj.shareOperationId || obj.workspaceOperationId || ''),
      graph: String(obj.graph || obj.ual || ''),
      ual: String(obj.ual || obj.graph || '')
    };
  }

  let shareOperation = '';
  let graph = '';
  let ual = '';
  try {
    const text = typeof output === 'string' ? output : '';
    const shareMatch = /Share operation:\s*(\S+)/.exec(text) || /"shareOperationId":\s*"([^"]+)"/.exec(text);
    if (shareMatch) shareOperation = shareMatch[1];
    const graphMatch = /Graph:\s*(\S+)/.exec(text) || /"graph":\s*"([^"]+)"/.exec(text);
    if (graphMatch) graph = graphMatch[1];
    ual = graph || ual;
  } catch {
    // Parsing must never throw on malformed adapter output.
  }
  return { shareOperation, graph, ual };
}

export function buildDkgHealthSnapshot({ config = {}, queryCooldownUntil = 0, now = Date.now() } = {}) {
  const input = arguments[0] && typeof arguments[0] === 'object' ? arguments[0] : {};
  const nestedConfig = input.config && typeof input.config === 'object' ? input.config : null;
  const effectiveConfig = nestedConfig || (config && typeof config === 'object' ? config : {});
  // Older callers passed the circuit deadline inside a runtime/state envelope;
  // keep accepting that while the public parameter shape stays unchanged.
  const runtime = input.runtime && typeof input.runtime === 'object'
    ? input.runtime
    : input.state && typeof input.state === 'object'
      ? input.state
      : null;
  const hasDirectCooldown = Object.prototype.hasOwnProperty.call(input, 'queryCooldownUntil');
  const cooldown = Number(
    hasDirectCooldown ? queryCooldownUntil : runtime?.queryCooldownUntil ?? 0
  );
  const readsEnabled = effectiveConfig.dkgReads !== false;
  const writesEnabled = effectiveConfig.dkgWrites !== false;
  return {
    mode: effectiveConfig.dkgMode || 'openclaw-adapter',
    contextGraph: effectiveConfig.contextGraph || '',
    readsEnabled,
    writesEnabled,
    reads: readsEnabled,
    writes: writesEnabled,
    dkgReads: readsEnabled,
    dkgWrites: writesEnabled,
    queryCircuitOpen: Boolean(cooldown && now < cooldown),
    queryCooldownUntil: cooldown
  };
}
