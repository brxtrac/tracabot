import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventStore } from '../src/store.js';
import { clientAddress, createPublicServer, rateLimiter } from '../src/public-server.js';
import { loadConfig } from '../src/config.js';

function req(remoteAddress, forwarded) {
  return { socket: { remoteAddress }, headers: forwarded === undefined ? {} : { 'x-forwarded-for': forwarded } };
}

test('X-Forwarded-For is ignored unless the direct peer is a configured trusted proxy', () => {
  assert.equal(clientAddress(req('127.0.0.1', '203.0.113.9'), {}), '127.0.0.1');
  assert.equal(clientAddress(req('198.51.100.7', '203.0.113.9'), { publicTrustedProxies: ['127.0.0.1'] }), '198.51.100.7');
  assert.equal(clientAddress(req('127.0.0.1', '203.0.113.9'), { publicTrustedProxies: ['127.0.0.1'] }), '203.0.113.9');
  assert.equal(clientAddress(req('::ffff:127.0.0.1', '203.0.113.9'), { publicTrustedProxies: ['127.0.0.1'] }), '203.0.113.9');
  // A client-supplied left-most value cannot spoof past the proxy-appended entry.
  assert.equal(clientAddress(req('127.0.0.1', '1.1.1.1, 203.0.113.9'), { publicTrustedProxies: ['127.0.0.1'] }), '203.0.113.9');
  // Chained trusted proxies are skipped from the right.
  assert.equal(clientAddress(req('127.0.0.1', '203.0.113.9, 10.0.0.2'), { publicTrustedProxies: ['127.0.0.1', '10.0.0.2'] }), '203.0.113.9');
  assert.equal(clientAddress(req('127.0.0.1', ''), { publicTrustedProxies: ['127.0.0.1'] }), '127.0.0.1');
});

test('trusted proxy list is validated as exact IPs', () => {
  assert.deepEqual(loadConfig({ TRACABOT_PUBLIC_TRUSTED_PROXIES: '127.0.0.1, [::1]' }).publicTrustedProxies, ['127.0.0.1', '::1']);
  assert.throws(() => loadConfig({ TRACABOT_PUBLIC_TRUSTED_PROXIES: '10.0.0.0/8' }), /exact IP addresses/);
});

test('rate limiter key count stays bounded', () => {
  const limiter = rateLimiter(1, 1000, { maxKeys: 50 });
  for (let index = 0; index < 500; index += 1) assert.equal(limiter.allow(`ip-${index}`, 10_000), true);
  assert.ok(limiter.size() <= 50, `size ${limiter.size()}`);
  assert.equal(limiter.allow('ip-499', 10_001), false, 'recent keys are still limited');
  for (let index = 0; index < 500; index += 1) limiter.allow(`later-${index}`, 20_000);
  assert.ok(limiter.size() <= 50);
});

test('behind a trusted proxy, one client exhausting the join limit does not block another', async () => {
  const store = new EventStore(join(mkdtempSync(join(tmpdir(), 'tracabot-rl-')), 'events.sqlite'));
  const server = createPublicServer({ store, config: { publicJoinRateLimitPerHour: 1, publicTrustedProxies: ['127.0.0.1', '::1'] } });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (ip, name) => fetch(`${base}/api/public/join-requests`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip },
    body: JSON.stringify({ consent: true, communityName: name, contact: `${name}@example.com` })
  });
  try {
    assert.equal((await post('203.0.113.1', 'alpha')).status, 202);
    assert.equal((await post('203.0.113.1', 'beta')).status, 429);
    assert.equal((await post('203.0.113.2', 'gamma')).status, 202);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
