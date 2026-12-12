import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  DEFAULT_PUBLIC_CONTEXT_GRAPH,
  PUBLIC_ALIAS_HASH_DOMAIN,
  PUBLIC_ALIAS_HASH_PREFIX,
  PUBLIC_HASH_SPEC,
  PUBLIC_USER_HASH_DOMAIN,
  PUBLIC_USER_HASH_PREFIX,
  normalizePublicDomain,
  normalizePublicWallet,
  normalizeTelegramAlias,
  normalizeTelegramUserId,
  publicTelegramAliasHash,
  publicTelegramUserHash
} from '../src/public-identifiers.js';
import {
  TRACABOT_CATALOG_QUERIES,
  TRACABOT_QUERY_CATALOG_SLUG,
  buildCatalogQuads
} from '../src/query-catalog-definitions.js';

function expectedHash(prefix, domain, value) {
  return `${prefix}${createHash('sha256').update(`${domain}${value}`, 'utf8').digest('hex')}`;
}

test('publicTelegramUserHash produces keyless deterministic SHA-256 vectors and is idempotent', () => {
  const hash = publicTelegramUserHash('8388593201');
  assert.equal(hash, expectedHash(PUBLIC_USER_HASH_PREFIX, PUBLIC_USER_HASH_DOMAIN, '8388593201'));
  assert.equal(publicTelegramUserHash(hash), hash);
  assert.equal(publicTelegramUserHash(' 8388593201 '), hash);

  assert.equal(normalizeTelegramUserId('01234'), '');
  assert.equal(normalizeTelegramUserId('abc'), '');
  assert.equal(publicTelegramUserHash('not-a-user'), '');
  assert.equal(publicTelegramUserHash(''), '');
});

test('publicTelegramAliasHash normalizes NFKC, @ prefix, case, punctuation, and is idempotent', () => {
  const hash = publicTelegramAliasHash('  @Fake_Support-Team!!  ');
  assert.equal(hash, expectedHash(PUBLIC_ALIAS_HASH_PREFIX, PUBLIC_ALIAS_HASH_DOMAIN, 'fake_support-team'));
  assert.equal(publicTelegramAliasHash('fake_support-team'), hash);
  assert.equal(publicTelegramAliasHash(hash), hash);

  assert.equal(normalizeTelegramAlias('@a'), '');
  assert.equal(publicTelegramAliasHash('x'), '');
  assert.equal(publicTelegramAliasHash(''), '');
  assert.ok(PUBLIC_HASH_SPEC.user.predicate.endsWith('#publicTargetHash'));
  assert.ok(PUBLIC_HASH_SPEC.alias.predicate.endsWith('#publicAliasHash'));
});

test('normalizePublicDomain and normalizePublicWallet normalize valid inputs and reject garbage', () => {
  assert.equal(normalizePublicDomain('https://www.Evil-Drop.Example/claim?a=1'), 'evil-drop.example');
  assert.equal(normalizePublicDomain('drainer.example.'), 'drainer.example');
  assert.equal(normalizePublicDomain('127.0.0.1'), '');
  assert.equal(normalizePublicDomain('localhost'), '');
  assert.equal(normalizePublicDomain('https://user:pass@evil.example/'), '');

  assert.equal(
    normalizePublicWallet('0xAbCdEf012345678901234567890123456789aBcD'),
    '0xabcdef012345678901234567890123456789abcd'
  );
  assert.equal(normalizePublicWallet('T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb'), 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb');
  assert.equal(normalizePublicWallet('not-a-wallet'), '');
});

test('query catalog definitions produce valid RDF quads for all 6 queries', () => {
  assert.equal(TRACABOT_QUERY_CATALOG_SLUG, 'tracabot-scam-intel');
  assert.equal(TRACABOT_CATALOG_QUERIES.length, 6);
  for (const queryDef of TRACABOT_CATALOG_QUERIES) {
    assert.equal(queryDef.view, 'shared-working-memory');
    assert.match(queryDef.sparql, /SELECT /);
    const built = buildCatalogQuads(DEFAULT_PUBLIC_CONTEXT_GRAPH, queryDef);
    assert.ok(built.slug.length > 10);
    assert.ok(built.quads.some((q) => q.predicate.endsWith('/sparqlQuery')));
    assert.ok(built.quads.some((q) => q.predicate.endsWith('/executionView') && q.object === '"shared-working-memory"'));
  }
});
