import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');

function makeCheckout() {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-selfhost-'));
  mkdirSync(join(dir, 'scripts'));
  mkdirSync(join(dir, 'bin'));
  mkdirSync(join(dir, 'src'));
  cpSync(join(ROOT, 'scripts/self-host.sh'), join(dir, 'scripts/self-host.sh'));
  cpSync(join(ROOT, 'bin/tracabot-setup.js'), join(dir, 'bin/tracabot-setup.js'));
  cpSync(join(ROOT, 'src/setup-check.js'), join(dir, 'src/setup-check.js'));
  cpSync(join(ROOT, '.env.example'), join(dir, '.env.example'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'selfhost-fixture', type: 'module' }));
  return dir;
}

function runCheck(dir) {
  return spawnSync('bash', ['scripts/self-host.sh', '--check'], { cwd: dir, encoding: 'utf8' });
}

test('--check never creates .env on a clean checkout and fails until it exists', { skip: process.platform === 'win32' }, () => {
  const dir = makeCheckout();
  const result = runCheck(dir);

  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /never creates or modifies files/);
  assert.equal(existsSync(join(dir, '.env')), false);
});

test('--check is read-only for an existing .env, including its mode', { skip: process.platform === 'win32' }, () => {
  const dir = makeCheckout();
  const envPath = join(dir, '.env');
  const bytes = 'TELEGRAM_BOT_TOKEN=your-bot-token\nTRACABOT_ADMINS=123456789\n';
  writeFileSync(envPath, bytes, { mode: 0o644 });
  const modeBefore = statSync(envPath).mode;
  const mtimeBefore = statSync(envPath).mtimeMs;

  const result = runCheck(dir);

  assert.notEqual(result.status, 0);
  assert.match(result.stdout, /still the \.env\.example placeholder/);
  assert.equal(readFileSync(envPath, 'utf8'), bytes);
  assert.equal(statSync(envPath).mode, modeBefore);
  assert.equal(statSync(envPath).mtimeMs, mtimeBefore);
});

test('--check passes a real token with local-only DKG flags and still does not chmod', { skip: process.platform === 'win32' }, () => {
  const dir = makeCheckout();
  const envPath = join(dir, '.env');
  writeFileSync(
    envPath,
    [
      'TELEGRAM_BOT_TOKEN=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi',
      'TRACABOT_ADMINS=123456789',
      'TRACABOT_DKG_READS=false',
      'TRACABOT_DKG_WRITES=false',
      'TRACABOT_GRAPH_PROJECTION=false',
      ''
    ].join('\n'),
    { mode: 0o644 }
  );
  const modeBefore = statSync(envPath).mode;

  const result = runCheck(dir);

  assert.equal(result.status, 0, result.stderr);
  assert.equal(statSync(envPath).mode, modeBefore);
  assert.match(result.stdout, /TRACABOT_DKG_READS=false TRACABOT_DKG_WRITES=false TRACABOT_GRAPH_PROJECTION=false/);
});

test('.env.example documents local-only mode with all three DKG switches off', () => {
  const example = readFileSync(join(ROOT, '.env.example'), 'utf8');
  assert.match(example, /^TRACABOT_DKG_READS=false$/m);
  assert.match(example, /^TRACABOT_DKG_WRITES=false$/m);
  assert.match(example, /^TRACABOT_GRAPH_PROJECTION=false$/m);
});
