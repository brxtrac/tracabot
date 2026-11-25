import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkSetup, nodeVersionSupported, parseEnvText } from '../src/setup-check.js';

const GOOD = {
  TELEGRAM_BOT_TOKEN: '123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi',
  TRACABOT_ADMINS: '123456789',
  TRACABOT_DKG_WRITES: 'false',
  TRACABOT_LLM_PROVIDER: 'off'
};

test('setup check accepts a local-only configuration without echoing secrets', () => {
  const result = checkSetup(GOOD, { nodeVersion: '22.20.0' });
  assert.equal(result.ok, true);
  assert.equal(result.redacted.telegramToken, 'configured');
  assert.equal(result.redacted.dkgWrites, false);
  assert.equal(JSON.stringify(result).includes(GOOD.TELEGRAM_BOT_TOKEN), false);
});

test('setup check rejects a numeric bot ID and missing admin', () => {
  const numeric = checkSetup({ ...GOOD, TELEGRAM_BOT_TOKEN: '123456789' }, { nodeVersion: '22.20.0' });
  assert.equal(numeric.ok, false);
  assert.match(numeric.errors.join(' '), /numeric only/);
  const noAdmin = checkSetup({ ...GOOD, TRACABOT_ADMINS: '' }, { nodeVersion: '22.20.0' });
  assert.equal(noAdmin.ok, true);
  assert.match(noAdmin.warnings.join(' '), /TRACABOT_ADMINS/);
});

test('setup check requires a pseudonym key for DKG writes and blocks empty projection consent', () => {
  const writes = checkSetup({ ...GOOD, TRACABOT_DKG_WRITES: 'true' }, { nodeVersion: '22.20.0' });
  assert.equal(writes.ok, false);
  assert.match(writes.errors.join(' '), /DKG_PSEUDONYM_KEY/);
  const projection = checkSetup({
    ...GOOD,
    TRACABOT_DKG_WRITES: 'true',
    TRACABOT_DKG_PSEUDONYM_KEY: 'x'.repeat(32),
    TRACABOT_GRAPH_PROJECTION: 'true',
    TRACABOT_SHARE_CONSENT_CHATS: ''
  }, { nodeVersion: '22.20.0' });
  assert.equal(projection.ok, false);
  assert.match(projection.warnings.join(' '), /projection stays blocked/);
  assert.match(projection.errors.join(' '), /TRACABOT_GRAPH_PROJECTION_GRAPH/);
  const configured = checkSetup({
    ...GOOD,
    TRACABOT_DKG_WRITES: 'true',
    TRACABOT_DKG_PSEUDONYM_KEY: 'x'.repeat(32),
    TRACABOT_GRAPH_PROJECTION: 'true',
    TRACABOT_GRAPH_PROJECTION_GRAPH: '0x1111111111111111111111111111111111111111/tracabot',
    TRACABOT_GRAPH_PROJECTION_ISSUER: 'did:dkg:agent:0x1111111111111111111111111111111111111111',
    TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN: 't'.repeat(32),
    TRACABOT_SHARE_CONSENT_CHATS: '-100123'
  }, { nodeVersion: '22.20.0' });
  assert.equal(configured.ok, true);
});

test('setup check reports .env permissions without reading values into output', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-setup-'));
  const path = join(dir, '.env');
  writeFileSync(path, 'TELEGRAM_BOT_TOKEN=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi\n');
  chmodSync(path, 0o644);
  const result = checkSetup(GOOD, { envPath: path, nodeVersion: '22.20.0' });
  assert.match(result.warnings.join(' '), /chmod 600/);
  chmodSync(path, 0o600);
  assert.equal(statSync(path).mode & 0o077, 0);
  assert.equal(checkSetup(GOOD, { envPath: path, nodeVersion: '22.20.0' }).warnings.some((item) => item.includes('chmod 600')), false);
});

test('quoted .env values parse and old Node is rejected', () => {
  const env = parseEnvText([
    '# comment',
    'TELEGRAM_BOT_TOKEN="123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"',
    "TRACABOT_ADMINS='123456789'",
    'TRACABOT_DKG_WRITES=false'
  ].join('\n'));
  assert.equal(env.TELEGRAM_BOT_TOKEN, '123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi');
  assert.equal(env.TRACABOT_ADMINS, '123456789');
  assert.equal(nodeVersionSupported('22.19.0'), false);
  assert.equal(nodeVersionSupported('22.20.0'), true);
  assert.equal(nodeVersionSupported('24.0.0'), true);
  assert.equal(checkSetup(GOOD, { nodeVersion: '20.0.0' }).ok, false);
});

test('setup check warns that username admins grant no rights', () => {
  const result = checkSetup({ ...GOOD, TRACABOT_ADMINS: '123456789,@alice' }, { nodeVersion: '22.20.0' });
  assert.match(result.warnings.join(' '), /TRACABOT_ADMINS contains usernames \(@alice\)/);
});
