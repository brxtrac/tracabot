// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const DOC_PATH = resolve(import.meta.dirname, '..', 'AGENT_INSTALL.md');

function manualEnvSnippet() {
  const lines = readFileSync(DOC_PATH, 'utf8').split('\n');
  const start = lines.findIndex((line) => /^\s*\[ -e \.env \] \|\| \(cp \.env\.example \.env && chmod 600 \.env\)\s*$/.test(line));
  assert.notEqual(start, -1, 'AGENT_INSTALL.md must guard the .env copy with an existence check');
  const commandLines = [lines[start].trim()];
  for (let i = start + 1; i < lines.length && commandLines.length < 2; i += 1) {
    const line = lines[i].trim();
    if (line === '' || line.startsWith('```')) break;
    if (line === 'chmod 600 .env') commandLines.push(line);
  }
  return commandLines.join(' && ');
}

test('manual install docs never copy .env.example over an existing .env', () => {
  const doc = readFileSync(DOC_PATH, 'utf8');
  const unguarded = doc
    .split('\n')
    .filter((line) => /^\s*cp\s+\.env\.example\s+\.env\s*$/.test(line));
  assert.deepEqual(unguarded, [], 'every documented .env copy must be existence-guarded');
  assert.match(doc, /existing installation preserves `\.env`/);
});

test('the documented manual command preserves an existing .env byte-for-byte and sets 0600', { skip: process.platform === 'win32' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-env-guard-'));
  const snippet = manualEnvSnippet();
  const existing = 'TELEGRAM_BOT_TOKEN=123:keep\nTRACABOT_ADMINS=42\nTRACABOT_DKG_PSEUDONYM_KEY=keep-this-key\n';
  writeFileSync(join(dir, '.env.example'), 'TELEGRAM_BOT_TOKEN=replace-me\n');
  const envPath = join(dir, '.env');
  writeFileSync(envPath, existing, { mode: 0o644 });

  execFileSync('bash', ['-c', snippet], { cwd: dir });
  assert.equal(readFileSync(envPath, 'utf8'), existing);
  if (process.platform !== 'win32') {
    assert.equal(statSync(envPath).mode & 0o777, 0o600);
  }
});

test('the documented manual command creates a missing .env with mode 0600', { skip: process.platform === 'win32' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'tracabot-env-create-'));
  const example = 'TELEGRAM_BOT_TOKEN=replace-me\nTRACABOT_ADMINS=42\n';
  writeFileSync(join(dir, '.env.example'), example);
  const envPath = join(dir, '.env');
  assert.equal(existsSync(envPath), false);

  execFileSync('bash', ['-c', manualEnvSnippet()], { cwd: dir });
  assert.equal(readFileSync(envPath, 'utf8'), example);
  if (process.platform !== 'win32') {
    assert.equal(statSync(envPath).mode & 0o777, 0o600);
  }
});
