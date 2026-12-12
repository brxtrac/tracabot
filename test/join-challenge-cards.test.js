// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  STATIC_MEMORY_CARD_CHALLENGES,
  SCAM_SCENARIO_CATALOG,
  BENIGN_COMMUNITY_SNIPPETS,
  reshuffleJoinCard,
  buildLiveMemoryCardFromRecord,
  buildSpotTheScamCardFromRecord,
  formatJoinCardText,
  createLiveJoinCardProvider,
} from '../src/join-challenge-cards.js';

const CALLBACK_PREFIX = 'tc:v1:join-answer:-1001234567890123:987654321012:';

const RECORD = {
  ual: 'did:dkg:example?secret=1#frag',
  publicId: 'pub-1',
  scamType: 'phishing',
  patterns: ['wallet_drain'],
  indicators: ['bad.example.com', '0xdeadbeef', '@eviluser'],
  confidence: 0.9,
  communityCount: 5,
  eventCount: 2,
  text: 'raw message with 0xwallet and evil.example',
  username: 'evil',
  domains: ['evil.example'],
  wallets: ['0xabc'],
};

function callbackFor(id) {
  return `${CALLBACK_PREFIX}${id}:2`;
}

function assertCallbackFits(id) {
  assert.ok(id.length <= 14, `card id too long: ${id}`);
  assert.match(id, /^[a-z0-9-]+$/);
  assert.ok(
    Buffer.byteLength(callbackFor(id), 'utf8') <= 64,
    `callback data too long for ${id}`,
  );
}

test('live DKG records generate sanitized memory and spot-the-scam cards', () => {
  const memory = buildLiveMemoryCardFromRecord({ ...RECORD });
  const spot = buildSpotTheScamCardFromRecord({ ...RECORD });

  assert.strictEqual(memory.cardKind, 'memory-card');
  assert.strictEqual(spot.cardKind, 'spot-the-scam');
  assert.strictEqual(memory.source, 'dkg-live');
  assert.strictEqual(spot.source, 'dkg-live');

  assert.match(formatJoinCardText(memory), /Memory card:/);
  assert.match(formatJoinCardText(spot), /Memory card:/);
  assert.match(memory.memoryId, /^did:dkg:/);

  const serialized = JSON.stringify({ memory, spot });
  for (const marker of [
    'evil.example',
    '0xdeadbeef',
    '0xabc',
    '@eviluser',
    'raw message',
    'username',
  ]) {
    assert.ok(!serialized.includes(marker), `sanitized cards leaked: ${marker}`);
  }
});

test('every generated card id fits Telegram callback limits', () => {
  assert.ok(SCAM_SCENARIO_CATALOG);
  assert.ok(BENIGN_COMMUNITY_SNIPPETS);

  const memory = buildLiveMemoryCardFromRecord({ ...RECORD });
  const spot = buildSpotTheScamCardFromRecord({ ...RECORD });
  for (const card of [memory, spot]) assertCallbackFits(card.id);

  assert.ok(STATIC_MEMORY_CARD_CHALLENGES.length > 0);
  for (const challenge of STATIC_MEMORY_CARD_CHALLENGES) {
    assertCallbackFits(challenge.id);
  }
});

test('reshuffleJoinCard preserves the correct choice across shuffles', () => {
  const card = buildSpotTheScamCardFromRecord({ ...RECORD });
  const originalAnswer = card.answerIndex;
  const originalOptions = [...card.options];
  const seen = new Set();

  for (let i = 0; i < 100; i += 1) {
    const shuffled = reshuffleJoinCard(card);
    assert.strictEqual(shuffled.choices[shuffled.answerIndex].isScam, true);
    seen.add(shuffled.answerIndex);
  }

  assert.deepStrictEqual([...seen].sort(), [0, 1, 2]);
  assert.strictEqual(card.answerIndex, originalAnswer);
  assert.deepStrictEqual(card.options, originalOptions);
});

function liveCampaign() {
  return { ual: 'did:dkg:campaign:1', scam_type: 'phishing', patterns: ['phishing'] };
}

test('provider honors cache TTL, force refresh, and static fallback', async () => {
  const cacheDkg = {
    config: { dkgReads: true },
    calls: 0,
    async queryPublicCampaigns() {
      cacheDkg.calls += 1;
      return { campaigns: [liveCampaign()] };
    },
  };
  const cached = createLiveJoinCardProvider({ dkg: cacheDkg, cacheTtlMs: 60_000 });
  await cached.refresh();
  assert.strictEqual(cacheDkg.calls, 1);
  await cached.refresh();
  assert.strictEqual(cacheDkg.calls, 1);
  await cached.refresh({ force: true });
  assert.strictEqual(cacheDkg.calls, 2);
  assert.strictEqual(cached.selectCard().source, 'dkg-live');

  const empty = createLiveJoinCardProvider({
    dkg: {
      config: { dkgReads: true },
      async queryPublicCampaigns() {
        return [];
      },
    },
    store: null,
  });
  await empty.refresh({ force: true });
  assert.strictEqual(empty.selectCard().source, 'static-fallback');

  const failing = createLiveJoinCardProvider({
    dkg: {
      config: { dkgReads: true },
      async queryPublicCampaigns() {
        throw new Error('boom');
      },
    },
  });
  await failing.refresh({ force: true });
  assert.strictEqual(failing.selectCard().source, 'static-fallback');

  let payload = { campaigns: [liveCampaign()] };
  const mutableDkg = {
    config: { dkgReads: true },
    async queryPublicCampaigns() {
      return payload;
    },
  };
  const mutable = createLiveJoinCardProvider({ dkg: mutableDkg, cacheTtlMs: 60_000 });
  await mutable.refresh({ force: true });
  assert.strictEqual(mutable.selectCard().source, 'dkg-live');
  payload = [];
  await mutable.refresh({ force: true });
  assert.strictEqual(mutable.selectCard().source, 'static-fallback');
});
