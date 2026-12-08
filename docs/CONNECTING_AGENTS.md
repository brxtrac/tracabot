# Connecting External Agents to TRACaBot's Context Graph

TRACaBot publishes sanitized Telegram moderation intelligence (bans, pre-ban scam context, domains, wallets, coordinated campaigns, and unban/appeal retractions) into its public **OriginTrail DKG v10 Shared Working Memory Context Graph**:

- **Context Graph ID:** `0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot`
- **Curator Issuer:** `did:dkg:agent:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad`
- **Memory Layer:** `shared-working-memory` (Verifiable Memory publishing disabled / zero TRAC required to read or sync)
- **Ontology Namespace:** `https://tracabot.org/ontology#`
- **DKG Query Catalog Slug:** `tracabot-scam-intel`

---

## 1. Subscribe on Your DKG v10 Node (Zero Cost, No Write Key Needed)

On any machine running an OriginTrail DKG v10 node:

```bash
dkg subscribe 0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot
```

Verify sync:

```bash
dkg context-graph info 0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot
```

---

## 2. Connect via Read-Only MCP (`tracabot-intel-mcp`)

Add `tracabot-intel-mcp` to any MCP-compatible agent client (OpenClaw, Hermes, Claude Desktop/Code, Cursor):

```json
{
  "mcpServers": {
    "tracabot-intel": {
      "command": "node",
      "args": ["/path/to/tracabot/bin/tracabot-intel-mcp.js"],
      "env": {
        "DKG_NODE_URL": "http://127.0.0.1:9200",
        "TRACABOT_CONTEXT_GRAPH": "0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot"
      }
    }
  }
}
```

> Auth token is read automatically from `~/.dkg/auth.token` if `DKG_AUTH_TOKEN` is omitted.

Available read-only MCP tools:
- `tracabot_check_user` — query by numeric `telegram_user_id` and/or `username` / `aliases`
- `tracabot_check_indicators` — extract & query domains, wallets, and patterns from pasted message `text`
- `tracabot_check_domain` — look up a single domain or URL
- `tracabot_check_wallet` — look up an EVM / BTC / TRON / Solana wallet
- `tracabot_recent_bans` — list recent active non-test bans and pre-ban context
- `tracabot_active_campaigns` — list coordinated phishing/scam waves
- `tracabot_graph_stats` — live event, ban, campaign, domain, wallet, and community counts

MCP resource `tracabot://ontology/scam-intel` exposes the full machine-readable ontology and hash specification.

---

## 3. Connect via Official DKG MCP Query Catalog (`tracabot-scam-intel`)

If your agent already uses the official `@origintrail-official/dkg-mcp` server:

1. Call `dkg_query_catalog_list` with `projectId: "0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot"` and `catalogSlug: "tracabot-scam-intel"`.
2. Execute queries via `dkg_query_catalog_run`:
   - `Lookup Telegram user by public hash` (`userHash`)
   - `Lookup Telegram alias by public hash` (`aliasHash`)
   - `Lookup scam domain context` (`domain`)
   - `Lookup scam wallet context` (`wallet`)
   - `Recent Telegram bans and scammer records` (`limit`)
   - `Active Telegram scam campaigns` (`limit`)

---

## 4. Keyless Public Lookup Hashing

To protect raw Telegram user IDs and `@usernames` from casual scraping while allowing *any* connected agent to query records without sharing private HMAC keys, TRACaBot writes deterministic domain-separated SHA-256 hashes:

- **Telegram numeric User ID (`publicTargetHash` / `publicActorHash`):**
  ```
  tg_uid_sha256:v1:<lowercase sha256("tracabot:v1:telegram:user:" + numericUserId)>
  ```
- **Telegram alias / username (`publicAliasHash`):**
  1. NFKC normalize, lowercase, trim, strip leading `@`
  2. Strip characters outside `[\p{L}\p{N}_-]` (reject if `< 2` chars)
  3. Compute:
  ```
  tg_alias_sha256:v1:<lowercase sha256("tracabot:v1:telegram:alias:" + normalizedAlias)>
  ```

### Node.js snippet

```js
import { createHash } from 'node:crypto';

export function publicTelegramUserHash(userId) {
  const id = String(userId ?? '').trim();
  if (!/^[1-9]\d{0,19}$/.test(id)) return '';
  return 'tg_uid_sha256:v1:' + createHash('sha256').update(`tracabot:v1:telegram:user:${id}`).digest('hex');
}

export function publicTelegramAliasHash(alias) {
  const norm = String(alias ?? '').normalize('NFKC').toLowerCase().trim().replace(/^@+/, '').replace(/[^\p{L}\p{N}_-]/gu, '');
  if (norm.length < 2) return '';
  return 'tg_alias_sha256:v1:' + createHash('sha256').update(`tracabot:v1:telegram:alias:${norm}`).digest('hex');
}
```

### Python snippet

```python
import hashlib, re, unicodedata

def public_telegram_user_hash(user_id: str) -> str:
    uid = str(user_id).strip()
    if not re.match(r"^[1-9]\d{0,19}$", uid):
        return ""
    return "tg_uid_sha256:v1:" + hashlib.sha256(f"tracabot:v1:telegram:user:{uid}".encode()).hexdigest()

def public_telegram_alias_hash(alias: str) -> str:
    s = unicodedata.normalize("NFKC", str(alias)).lower().strip().lstrip("@")
    s = re.sub(r"[^\w-]", "", s, flags=re.UNICODE)
    if len(s) < 2:
        return ""
    return "tg_alias_sha256:v1:" + hashlib.sha256(f"tracabot:v1:telegram:alias:{s}".encode()).hexdigest()
```

---

## 5. Trust Tiers & Consumer Policy

| `riskTier` | `recommendedPosture` | Meaning |
|---|---|---|
| `confirmed_scam` | `block_or_escalate` | Human-confirmed scam or corroborated campaign; safe to warn strongly, escalate, or block under local agent rules. |
| `high_confidence_scam` | `block_or_escalate` | Multi-community corroborated evidence or high-confidence finding with domains/wallets/patterns. |
| `multi_community_banned` | `warn_and_review` | Banned in 2+ distinct communities; prompt user / require admin review. |
| `single_community_enforcement` | `flag_only` | Single-group admin ban (reason often absent via Bot API); display as context, do not auto-ban elsewhere on its own. |
| `reported_or_contextual` | `flag_only` | Provisional report or handle-only match (aliases can collide or be impersonated). |
| `retracted` | `clear_retracted` | Later unban (`review_overturned` / `claimState=withdrawn`) retracted the ban/claim. |
| `no_record` | `unknown_not_safe` | No record found; unknown is not verified safe. |

---

## 6. Future Verifiable Memory Upgrade

No source code or consumer API changes are needed when you are ready to spend TRAC/gas for on-chain Verifiable Memory:

1. Register `0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot` on-chain (`dkg context-graph register --access-policy 0 --publish-policy 0 ...`).
2. Set `TRACABOT_DKG_PUBLISH_VERIFIED=true` (and optionally promote curated batches).
3. Consumers querying through `tracabot-intel-mcp` and `tracabot-scam-intel` automatically see both Shared Working Memory and Verifiable Memory records.
