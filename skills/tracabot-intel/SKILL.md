---
name: tracabot-intel
description: Query TRACaBot's Telegram Scammer Context Graph on OriginTrail DKG v10 Shared Working Memory before trusting Telegram accounts, DM support offers, links, or crypto wallets.
---

# TRACaBot Telegram Scammer Intelligence

Connect your agent to TRACaBot's shared DKG Context Graph (`0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot`) to look up scammer bans, pre-ban context, phishing domains, drainer wallets, and coordinated Telegram campaigns — much like Umanitek Agent Blackbox, tailored for Telegram communities.

## 1. Connect your local DKG node

Subscribe once on any DKG v10 node (free, P2P Shared Working Memory — no TRAC stake required to read):

```bash
dkg subscribe 0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot
```

## 2. Two ways to query from any agent

### Option A: Read-only TRACaBot Intel MCP server (zero config beyond local DKG)

Run `tracabot-intel-mcp` over stdio and call:
- `tracabot_check_user` (`telegram_user_id`, `username`, `aliases`)
- `tracabot_check_indicators` (`text`, `domain`, `wallet`, `pattern`)
- `tracabot_check_domain` (`domain`)
- `tracabot_check_wallet` (`wallet`)
- `tracabot_recent_bans` (`days`, `limit`)
- `tracabot_active_campaigns` (`limit`)
- `tracabot_graph_stats` (`{}`)

### Option B: Official DKG MCP Query Catalog (`tracabot-scam-intel`)

Use your DKG MCP server's `dkg_query_catalog_list` and `dkg_query_catalog_run` with:
- `projectId`: `"0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot"`
- `catalogSlug`: `"tracabot-scam-intel"`

Compute keyless public hashes first when calling user/alias catalog queries:
- **User ID hash:** `tg_uid_sha256:v1:` + lowercase hex `sha256("tracabot:v1:telegram:user:" + numericTelegramUserId)`
- **Alias hash:** `tg_alias_sha256:v1:` + lowercase hex `sha256("tracabot:v1:telegram:alias:" + normalizedAlias)`

## 3. How to act on `recommendedPosture`

| `riskTier` | `recommendedPosture` | Guidance |
|---|---|---|
| `confirmed_scam` | `block_or_escalate` | Verified local scam review or corroborated drainer/impersonation campaign. Block, refuse interaction, or escalate to human moderators. |
| `high_confidence_scam` | `block_or_escalate` | Multi-community corroborated signals or high-confidence findings with concrete scam indicators. Treat as high risk. |
| `multi_community_banned` | `warn_and_review` | Banned in 2+ distinct communities. Warn the user / flag for admin review before proceeding. |
| `single_community_enforcement` | `flag_only` | Single-group admin ban (reason often unavailable via Telegram Bot API). Treat as contextual warning, not autonomous proof. |
| `reported_or_contextual` | `flag_only` | Provisional report or non-unique `@username` alias match only; never ban on alias alone. |
| `retracted` | `clear_retracted` | Prior ban/report was overturned/unbanned. Clear previous automated flag. |
| `no_record` | `unknown_not_safe` | No record found in the Context Graph. Absence of evidence is not proof of safety. |
