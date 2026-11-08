import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import {
  createCreatorAttestation,
  creatorStatus,
  loadCreatorState,
  revokeCreatorAttestation,
  withCreatorStoreLock
} from '../src/creator-curator.js';

const keys = generateKeyPairSync('ed25519');
const privateKey = keys.privateKey.export({ type: 'pkcs8', format: 'pem' });
const subject = { platform: 'telegram', user_id: '4242' };
const roots = [
  { id: 'ban:4242:a', event_type: 'ban_executed', community_id: '-100' },
  { id: 'ban:4242:b', event_type: 'ban_executed', community_id: '-200' }
];

function storePath() {
  return join(mkdtempSync(join(tmpdir(), 'tracabot-creator-store-')), 'creator.json');
}

test('re-attesting a revoked subject is refused unless the revocation is explicitly superseded', () => {
  const path = storePath();
  createCreatorAttestation({ storePath: path, privateKey, subject, roots });
  revokeCreatorAttestation({ storePath: path, privateKey, subject, reason: 'exculpatory evidence' });
  assert.throws(
    () => createCreatorAttestation({ storePath: path, privateKey, subject, roots }),
    /revoked creator attestation/
  );
  assert.equal(creatorStatus({ storePath: path, privateKey, subject }).payload.status, 'revoked');

  createCreatorAttestation({ storePath: path, privateKey, subject, roots, supersedeRevocation: true });
  const records = loadCreatorState(path).records;
  assert.equal(records.length, 2, 'the revocation record is kept for audit');
  assert.equal(records[0].status, 'revoked');
  assert.equal(records[0].revocation_reason, 'exculpatory evidence');
  assert.equal(records[1].status, 'active');
  assert.equal(records[1].supersedes_revocation, records[0].revoked_at);
  assert.equal(creatorStatus({ storePath: path, privateKey, subject }).payload.status, 'active');
});

test('re-attesting an active subject keeps the earlier attestation as superseded history', () => {
  const path = storePath();
  createCreatorAttestation({ storePath: path, privateKey, subject, roots, now: Date.now() - 1000 });
  createCreatorAttestation({ storePath: path, privateKey, subject, roots });
  const records = loadCreatorState(path).records;
  assert.deepEqual(records.map((record) => record.status), ['superseded', 'active']);
  revokeCreatorAttestation({ storePath: path, privateKey, subject });
  assert.deepEqual(loadCreatorState(path).records.map((record) => record.status), ['superseded', 'revoked']);
});

test('store lock times out while held and recovers a stale lock', () => {
  const path = storePath();
  withCreatorStoreLock(path, () => {
    assert.ok(existsSync(`${path}.lock`));
    assert.throws(() => withCreatorStoreLock(path, () => 1, { timeoutMs: 50 }), /locked by another writer/);
  });
  assert.equal(existsSync(`${path}.lock`), false, 'lock is released after use');

  writeFileSync(`${path}.lock`, '99999\n');
  const old = new Date(Date.now() - 60_000);
  utimesSync(`${path}.lock`, old, old);
  assert.equal(withCreatorStoreLock(path, () => 'ok', { timeoutMs: 50 }), 'ok');
});

test('concurrent writers in separate processes never lose a revocation', async () => {
  const path = storePath();
  const subjects = Array.from({ length: 12 }, (_, index) => String(500000 + index));
  for (const userId of subjects) {
    createCreatorAttestation({ storePath: path, privateKey, subject: { platform: 'telegram', user_id: userId }, roots: roots.map((root) => ({ ...root, id: `${root.id}:${userId}`, user_id: userId })) });
  }
  const keyPath = join(mkdtempSync(join(tmpdir(), 'tracabot-key-')), 'key.pem');
  writeFileSync(keyPath, privateKey, { mode: 0o600 });
  const moduleUrl = new URL('../src/creator-curator.js', import.meta.url).href;
  const script = `
    import { readFileSync } from 'node:fs';
    const { revokeCreatorAttestation } = await import(${JSON.stringify(moduleUrl)});
    const [path, keyPath, ...ids] = process.argv.slice(1);
    const privateKey = readFileSync(keyPath, 'utf8');
    for (const id of ids) revokeCreatorAttestation({ storePath: path, privateKey, subject: { platform: 'telegram', user_id: id } });
  `;
  const run = (ids) => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, path, keyPath, ...ids], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(stderr))));
  });
  await Promise.all([
    run(subjects.filter((_, index) => index % 3 === 0)),
    run(subjects.filter((_, index) => index % 3 === 1)),
    run(subjects.filter((_, index) => index % 3 === 2))
  ]);
  const statuses = loadCreatorState(path).records.map((record) => record.status);
  assert.equal(statuses.length, subjects.length);
  assert.ok(statuses.every((status) => status === 'revoked'), `every revocation persisted: ${statuses.join(',')}`);
  assert.equal(existsSync(`${path}.lock`), false);
});
