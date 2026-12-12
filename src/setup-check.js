import { statSync } from 'node:fs';
import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';

const REQUIRED_NODE_MAJOR = 22;
const REQUIRED_NODE_MINOR = 20;

function parseEnvBool(value, fallback = false) {
  const raw = String(value ?? '').trim().toLowerCase();
  if (!raw) return fallback;
  if (['true', '1', 'yes', 'on'].includes(raw)) return true;
  if (['false', '0', 'no', 'off'].includes(raw)) return false;
  return fallback;
}

export function parseEnvText(text = '') {
  const values = {};
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const index = line.indexOf('=');
    if (index < 1) continue;
    const key = line.slice(0, index).trim();
    if (!/^[A-Z_][A-Z0-9_]*$/.test(key)) continue;
    let value = line.slice(index + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    values[key] = value;
  }
  return values;
}

export function nodeVersionSupported(version = process.versions.node) {
  const [major, minor] = String(version || '').split('.').map(Number);
  return Number.isFinite(major) && (major > REQUIRED_NODE_MAJOR || (major === REQUIRED_NODE_MAJOR && minor >= REQUIRED_NODE_MINOR));
}

export function nodeMeetsDkg1012SecurityBaseline(version = process.versions.node) {
  const [major, minor = 0, patch = 0] = String(version || '').replace(/^v/, '').split('.').map(Number);
  if (!Number.isFinite(major) || !Number.isFinite(minor) || !Number.isFinite(patch)) return false;
  if (major === 22) return minor > 23 || (minor === 23 && patch >= 5);
  if (major === 24) return minor > 22 || (minor === 22 && patch >= 3);
  if (major === 26) return minor > 13 || (minor === 13 && patch >= 1);
  return major > 26;
}

export function isLoopbackUrl(raw = '') {
  try {
    const parsed = new URL(String(raw || '').trim());
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host === '::1') return true;
    if (isIP(host) === 4) return host.startsWith('127.');
    if (host.startsWith('::ffff:')) {
      const v4 = host.slice(7);
      return isIP(v4) === 4 && v4.startsWith('127.');
    }
    if (isIP(host) === 6) return /^0{0,4}(?::0{0,4}){6}:0{0,3}1$/.test(host);
    return false;
  } catch {
    return false;
  }
}

export function envFileMode(path = '') {
  try {
    return statSync(path).mode & 0o777;
  } catch {
    return null;
  }
}

/**
 * Local, offline setup validation. It returns only booleans and fixed messages;
 * never return or log token/key values.
 */
export function checkSetup(env = {}, { envPath = '', nodeVersion = process.versions.node } = {}) {
  const errors = [];
  const warnings = [];
  const token = String(env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!nodeVersionSupported(nodeVersion)) errors.push(`Node.js ${REQUIRED_NODE_MAJOR}.${REQUIRED_NODE_MINOR}+ is required.`);
  if (!token) errors.push('TELEGRAM_BOT_TOKEN is required from BotFather.');
  else if (token === 'your-bot-token') errors.push('TELEGRAM_BOT_TOKEN is still the .env.example placeholder; set your own BotFather HTTP API token.');
  else if (/^\d+$/.test(token)) errors.push('TELEGRAM_BOT_TOKEN is numeric only; use the BotFather HTTP API token, not the bot numeric ID.');
  else if (!/^\d{5,}:[A-Za-z0-9_-]{20,}$/.test(token)) warnings.push('TELEGRAM_BOT_TOKEN format is unusual; verify it is the BotFather API token.');
  for (const name of ['TRACABOT_ADMINS', 'TRACABOT_BOT_OWNER_IDS', 'TRACABOT_BOT_OWNER_ID']) {
    const usernames = String(env[name] || '').split(',').map((value) => value.trim()).filter((value) => value && !/^\d+$/.test(value));
    if (usernames.length) warnings.push(`${name} contains usernames (${usernames.join(', ')}); they grant no admin or owner rights because Telegram usernames can be re-registered. Use numeric Telegram user IDs.`);
  }
  if (!String(env.TRACABOT_ADMINS || '').trim()) warnings.push('TRACABOT_ADMINS is not set; live Telegram group admins still work, but add at least one numeric admin ID for predictable private operations.');
  const dkgWritesEnabled = parseEnvBool(env.TRACABOT_DKG_WRITES, true);
  if (dkgWritesEnabled) {
    const key = String(env.TRACABOT_DKG_PSEUDONYM_KEY || '');
    if (Buffer.byteLength(key, 'utf8') < 32) errors.push('TRACABOT_DKG_PSEUDONYM_KEY must be at least 32 bytes when DKG writes are enabled, or set TRACABOT_DKG_WRITES=false for local-only mode.');
    if (nodeVersionSupported(nodeVersion) && !nodeMeetsDkg1012SecurityBaseline(nodeVersion)) {
      warnings.push('Node.js is below the DKG v10.1.2 security baseline (22.23.5, 24.22.3, or 26.13.1); upgrade Node.js before starting a DKG node.');
    }
    warnings.push('DKG writes are enabled; verify the node, context graph and writer authorization before starting. Fresh installs should start local-only.');
  } else {
    warnings.push('DKG writes are disabled; local protection and reports work with explicitly reduced shared coverage.');
  }
  const provider = String(env.TRACABOT_LLM_PROVIDER || 'auto').toLowerCase();
  const llmBaseUrl = String(env.TRACABOT_LLM_BASE_URL || '').trim();
  if (provider !== 'off' && !llmBaseUrl && !['auto', 'openclaw', 'openclaw-auto'].includes(provider)) {
    warnings.push('LLM provider is configured without TRACABOT_LLM_BASE_URL; verify the endpoint/model or set TRACABOT_LLM_PROVIDER=off.');
  }
  if (['auto', 'openclaw', 'openclaw-auto'].includes(provider) && llmBaseUrl && !isLoopbackUrl(llmBaseUrl)) {
    warnings.push('TRACABOT_LLM_BASE_URL is non-loopback; DKG v10.1.2 sends its operator token to the OpenClaw bridge only on loopback (localhost, 127.0.0.0/8, or ::1).');
  }
  const graphProjectionEnabled = parseEnvBool(env.TRACABOT_GRAPH_PROJECTION, false);
  if (graphProjectionEnabled) {
    if (!String(env.TRACABOT_SHARE_CONSENT_CHATS || '').trim()) {
      warnings.push('TRACABOT_GRAPH_PROJECTION is true but no explicit TRACABOT_SHARE_CONSENT_CHATS are configured; projection stays blocked.');
    }
    if (!String(env.TRACABOT_GRAPH_PROJECTION_GRAPH || '').trim()) errors.push('TRACABOT_GRAPH_PROJECTION=true requires TRACABOT_GRAPH_PROJECTION_GRAPH pointing at the public context graph.');
    if (!String(env.TRACABOT_GRAPH_PROJECTION_ISSUER || '').trim()) errors.push('TRACABOT_GRAPH_PROJECTION=true requires TRACABOT_GRAPH_PROJECTION_ISSUER for the authenticated writer.');
    const projectionAuthToken = String(env.TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN || '').trim();
    if (!projectionAuthToken) errors.push('TRACABOT_GRAPH_PROJECTION=true requires a scoped TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN; never reuse the node-operator token.');
    else if (projectionAuthToken === String(env.TRACABOT_DKG_AUTH_TOKEN || '').trim()) {
      errors.push('TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN must not reuse TRACABOT_DKG_AUTH_TOKEN; configure a scoped curator writer token.');
    }
    warnings.push('Graph projection is enabled; the target must be the configured public graph, and the writer token must resolve to the configured curator agent. Verify it before starting.');
  } else if (String(env.TRACABOT_GRAPH_PROJECTION_GRAPH || '').trim()) {
    warnings.push('A projection graph is configured but TRACABOT_GRAPH_PROJECTION is off; no new shared write will occur.');
  }
  if (envPath) {
    const mode = envFileMode(envPath);
    if (mode === null) errors.push('The .env file does not exist.');
    else if (process.platform !== 'win32' && (mode & 0o077) !== 0) warnings.push('.env is readable by group/other users; run chmod 600 .env.');
  }
  const databasePath = String(env.TRACABOT_DB_PATH || env.TRACABOT_STORE_PATH || '');
  if (databasePath && !databasePath.startsWith('/') && !isAbsolute(databasePath)) warnings.push('Use an absolute TRACABOT_DB_PATH in production.');
  return {
    ok: errors.length === 0,
    errors,
    warnings,
    redacted: {
      node: nodeVersionSupported(nodeVersion) ? 'supported' : 'unsupported',
      telegramToken: token ? 'configured' : 'missing',
      admins: Boolean(String(env.TRACABOT_ADMINS || '').trim()),
      dkgWrites: dkgWritesEnabled,
      llmProvider: provider,
      graphProjection: graphProjectionEnabled,
      envFileMode: envPath && envFileMode(envPath) !== null ? `0${envFileMode(envPath).toString(8)}` : 'not_checked'
    }
  };
}
