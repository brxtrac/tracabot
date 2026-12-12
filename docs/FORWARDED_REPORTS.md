# Provisional reports: intake, automated assessment, and optional review

Status: report intake deployed on `main` on 2026-11-15. Report-scoped curator
publication is added in the 2026-11-16 revision. The original private
forwarded-DM intake was implemented in `feat/forwarded-dm-reporting-20261114`
at `73780c4` and integrated as `d21591f`. The unified group-mention intake and
bounded local automated curation were added in the 2026-11-15 `main` revision.
This is not a public collective-knowledge release or a confirmed-scammer list.

## What it does

A non-bot user can submit a suspicious message in two ways:

1. forward a suspicious DM to the bot in a private chat; or
2. reply to a suspicious message in a group and mention the bot.

No command is required. Either route works from a community that is not on the
automatic source-sharing allowlist. Submission admission does not require a
group admin, the bot owner, a curator, or manual operator review. A bare mention
asks the user to reply instead of collecting group history. A supplied text
report without a reply is stored as content-only and never infers an accused
account from a named `@username`.

For an accepted report the bot:

1. parses the Telegram origin or replied-message identity;
2. keeps the outer reporter, the original sender, and the bot mention separate;
3. assesses bounded text/caption content deterministically;
4. checks exact-identity previously reviewed evidence when a user ID is
   attributable, with an explicit outage state;
5. stores a private provisional report under atomic abuse bounds;
6. returns a short, grateful receipt; and
7. queues the report for bounded local automated curation.

It does **not** confirm a scammer, add a global blacklist entry, ban, restrict,
delete, notify the accused, download media, fetch links, queue federation,
expose a skill record, or grant creator/publication authority. Intake itself
does not write DKG. A separate report-scoped curator path can project a
sanitized derived finding only when the report-specific eligibility rules below
are met.

“Report saved” means the private local row exists. It is not a confirmed scam.

## Receipts

A normal private receipt is two or three short sentences:

```text
Thanks for flagging this. Report saved as fwd_c2fda40808c31a75; this is a suspected report, not a confirmed scam. Raw content and your identity stay private; I’ll assess it automatically and may share only a sanitized finding if evidence is sufficient.
```

A hidden-sender report adds one identity sentence:

```text
Telegram hid the sender, so this is a message report—not an identified account.
```

A duplicate returns the existing reference and says it was not counted again.
A group receipt is short and never repeats the reported content, reporter
history, or an accused verdict:

```text
Thanks for flagging this—report saved for automated assessment. Raw content stays private; only a sanitized finding may be shared if evidence is sufficient.
```

Receipts never include a score, factor inventory, reporter reliability, a
promise of human review, or “no operator configured” language. Help and this
document explain privacy, retention, and automation limits. A rejected or
failed admission never says “saved”.

## Telegram identity rules

Verified against the official Bot API (`MessageOrigin` types, `MessageEntity`,
`getMe`, and the Bot API 7.0 changelog):

| Source | User-ID target? | Behavior |
| --- | --- | --- |
| Private forward from `MessageOriginUser` with a positive numeric `sender_user.id` | Yes | The original author is the target. Username is display convenience only. |
| Private forward from a bot account | No | Bot origin; no target or reporter credit. |
| `hidden_user` | No | Only a display name is supplied. It is never resolved or treated as identity. |
| `chat` or `channel` forward origin | No | Chat/channel identity is not an individual user claim. |
| Group reply to a normal user message | Yes, only for that platform user | The replied message author is the target; anonymous admins and channel identities are excluded. |
| Group reply to a forwarded message | Per its `MessageOrigin` | A user origin can target that user; hidden/chat/channel origins stay content-only. |
| Group reply to a bot or the bot itself | No | The bot asks the user to reply to the suspicious message itself. |
| Missing, unknown, or conflicting metadata | No | Informational content assessment only; the reporter is never substituted as the author. |

The bot username is taken from the configured/cached `getMe` identity and
Telegram mention entities, with a conservative exact-token fallback. It does
not use a bare substring match, an email address, or a hardcoded alias for the
new report route. Messages from bots and the bot itself are ignored for report
intake, preventing bot loops.

A forward or reply proves only the platform-attributed origin. It does not prove
that the message was unsolicited, that the reporter received it as claimed, that
the whole conversation is represented, or that the author intended fraud. A
group reply attributes the message to the platform user who sent it, not to a
display name or an `@username` written in text.

Self-reports, bot origins, media-only reports, and reports without text/caption
do not create queue entries. Embedded commands such as `/appeal` or `/ban` are
treated as reported content and are never executed. Group and channel forwards
that are not part of the reply-and-mention flow keep their existing behavior.

## Deterministic assessment

No LLM is called. Inputs are:

- bounded reported text/caption (4,096 characters; caption 1,024);
- deterministic analyzer/indicator helpers already used by TRACaBot;
- newline/entity URL text only as local content (never fetched);
- a warning/quotation guard that caps a content score at 35 for explicit
  warnings or quoted examples;
- a conservative trading-solicitation indicator: forex/FX/expert-advisor/
  trading-automation/EA context plus a direct offer or reply request, ignored
  in warning or quotation context. An investor (read-only) password offered
  for checking is noted as an offer, never as a request for the recipient's
  credentials, and never as proof of fraud;
- exact-identity prior reviewed evidence, only for an attributable user ID;
- prior locally **human-substantiated** reports for the same target, capped,
  with an explicit “independence unverified” caveat;
- a bounded reporter history derived from final authorized human outcomes.

Prior reviewed evidence is read through the existing strict
`queryProtectionEvidence` path. On read failure, missing key, or DKG outage,
the assessment says “lookup unavailable” and does not claim “no match”.
Withdrawn/overturned evidence is excluded; stale evidence beyond 365 days is
ignored. No mixed `queryRiskIndicators` result is treated as a verified fact.

Labels:

- `suspicious` — bounded score >= 70 with content or reviewed-evidence support;
- `needs-review` — score >= 40 or prior reviewed evidence;
- `insufficient-evidence` — otherwise.

The labels never include `confirmed`, `safe`, `scammer`, or an enforcement
recommendation. Every stored assessment has `confirmed: false`,
`sanction: false`, `publication: 'none'`, and `recommended_action:
'local_review'`.

A link alone, a low-trust submitter alone, copied text alone, account age
inferred from an ID, or many distinct submitter IDs does not create a scam
verdict. A trusted reporter cannot singlehandedly move an empty report to
`suspicious`.

## Automated curation

Automated curation is a separate, local, deterministic job. It is not human
review and does not require a bot owner, operator ID, LLM, external fetch, or
DKG write.

- It processes a bounded batch of due reports (default 10) on a 15-minute
  in-process schedule, with a startup cycle and a one-shot function for tests and
  operations.
- It re-runs the existing deterministic analyzer against the retained content,
  refreshes the supported exact-identity query for attributable targets, and
  recomputes the bounded assessment. It does not scan all history per report.
- It stores status, category, ruleset version, time, bounded reasons, and safe
  evidence references. It never stores raw content in the curation record.
- It uses at most three attempts with bounded backoff. A second run before the
  next due time has no effect; expired or corrected reports are invalidated.
- A genuinely new distinct report for the same target marks a bounded number of
  existing curations for reassessment.

Categories:

- `possible_impersonation` — the content contains a specific authority/identity
  claim **and** a concrete credential, payment, or off-platform ask. Display-name
  similarity alone is not enough.
- `possible_scam_attempt` — deterministic content indicators cross the bounded
  possible-scam threshold. This is a suspected local classification, not a
  confirmed fraud finding.
- `insufficient_evidence` — not enough deterministic support, a hidden or
  anonymous sender, or a warning/quotation context. The case is retained, not
  discarded.
- `contradicted_or_withdrawn` — a human reversal/false-report correction or
  content expiry invalidated the automated category.

Automation never sets `admin_verified`, `confirmed`, `substantiated`, a
sanction, or a public/global label. Its record is explicitly
`provenance: automated_local` and `human_verified: false`. Human decisions are
separate. The classifier alone is never proof of an accusation.

## Reporter reliability

Reliability is derived only from the final local **human** review outcome of
this submitter’s prior reports:

- `substantiated`: positive, capped at +4 total influence;
- `unsubstantiated`: neutral, never treated as dishonest;
- `false_report`: explicitly reviewed false report, bounded to -2/-5;
- `pending`, `expired`, `reversed`, and all automated curation states: no
  outcome;
- raw submission count, likes, joins, usernames, account status, payment,
  Premium, supplied payload fields, graph flags, or automated guesses: no
  influence.

New reporters are neutral. Reversing a review immediately removes its outcome
from reliability and local corroboration. Automation never trains reputation on
its own outputs. There is no universal personal score, public reporter ranking,
or global reputation write. Many reports, many submitters, or copied text do
not prove independent corroboration.

## Abuse bounds

Defaults, enforced atomically in SQLite and shared by private and group routes:

| Bound | Default |
| --- | --- |
| Burst per submitter | 3 accepted / 10 minutes |
| Accepted per submitter | 10 / rolling 24 h |
| Accepted per target | 5 / rolling 24 h |
| Global accepted | 100 / rolling 24 h |
| Pending queue | 200 |
| Raw content | 4,096 chars |
| Caption | 1,024 chars |
| Raw content retention | 30 days |
| Metadata and curation summary retention | 180 days |
| Duplicate/denial notice | once per submitter / 10 minutes |

A cheap precheck runs before content analysis and the DKG read. Final admission
repeats every check and inserts inside one `BEGIN IMMEDIATE` transaction, so
concurrent duplicates produce one row. Duplicate source/content submissions
return the existing reference without a new row. Group and DM intake cannot
bypass each other's budgets. Storage failure fails intake closed with an honest
“not queued” response; existing group moderation is not blocked. Rejected flood
attempts do not create durable events or unbounded responses.

## Data stored

`forwarded_reports` contains:

- report ID and fingerprint;
- submitter numeric ID (private, for quotas/reliability);
- target numeric ID only for a trusted user origin;
- origin type and a hashed origin reference; the source group chat ID is retained
  locally only to check explicit consent/opt-out, and private-DM reports have no
  community source scope;
- a server-set report publication policy marker; rows admitted before the marker
  existed keep an empty value and stay local-only;
- bounded raw text/caption, expiring;
- assessment JSON with codes/counts/bounded reasons, no raw content;
- status, reviewer ID, bounded review reason, timestamps, retention times.

`forwarded_report_admissions` contains a rolling 24-hour ledger of accepted
report IDs with submitter, target, and admission time. It is pruned with normal
intake and bounds all quota scans.

`forwarded_report_curations` contains one bounded automated record per report:
status, category, ruleset version, provenance, human-verified flag, bounded
reasons, safe evidence references, attempts, next-due time, assessment time,
and invalidation time/reason. It never contains raw content, URLs, reporter
names, or target display names.

`community_evidence_outbox` contains only the sanitized structured projection and
its claim/revision/state, an opaque scope reference, the admission basis, the local
source report reference, status, attempts, next-due time, error state and DKG
reference. `community_settings` contains the local per-chat affirmative consent
flag. `forwarded_report_supplement` events contain the bounded reporter/owner note and
stay local; they are never copied into a projection.

Events (`forwarded_report_submitted`, `forwarded_report_reviewed`,
`forwarded_report_review_reversed`) are local-only and contain no raw reported
content, URLs, or query strings. Reporter and chat identifiers remain local
audit metadata and are never returned by the public server, skill, DKG, or
federation paths. Audit events are useful for local review but are not the
source of truth for current status; the row is.

Retention is actual SQL behavior, run at startup and before each admission:

- raw content is blanked after 30 days;
- pending reports become `expired` when content retention elapses, and their
  automated category is invalidated;
- metadata rows, curation summaries, and their local `forwarded_report_*`
  audit events are deleted after 180 days;
- stale limiter rows are deleted;
- Telegram update bodies are never retained (only update IDs/status are stored),
  and completed/failed update records are pruned after 7 days.

This is not a claim of a hard regulatory erasure scheduler. Backups and SQLite
WAL files may retain old pages until normal checkpoint/rotation; operators must
handle backups under their own policy.

## Optional review and corrections

Intake and automated curation do not require an owner ID. A user in
`TRACABOT_BOT_OWNER_IDS` / `TRACABOT_BOT_OWNER_ID` may optionally use the
private `/forwarded` override for accountability:

```text
/forwarded
/forwarded <id>
/forwarded <id> substantiated [reason]
/forwarded <id> unsubstantiated [reason]
/forwarded <id> false [reason]
/forwarded <id> reverse [reason]
```

Owner authority is rechecked on every command. Decisions are exactly once via
SQLite status guards and effect keys; double/concurrent actions fail closed.
`reverse` is the only correction path and is also exactly once. A reversal or
false-report decision invalidates the automated category and removes the
outcome from reliability/corroboration. No decision grants export, federation,
skill, creator, global-review, or arbitrary graph-write authority, and no
decision messages the target or a group. A `substantiated` decision can append
only that report's sanitized report-scoped revision under the policy above; a
`false` or `reverse` decision can append a withdrawal revision when a sent
revision exists. Group admins, random DM senders, creator-curator credentials,
skill tokens, and global publication flags do not inherit this authority.

Existing ban appeals, review, and correction flows are unchanged. Because a
provisional report creates no ban, there is no new subject notification or
appeal queue. A subject can continue to use existing appeal/correction routes
for any actual local enforcement that exists separately.

## Fail-closed integration

- The event types are not promotable, public, allegation, or DKG event types.
- `evaluateEvidence` returns a `local_only_provisional_report` reason even if
  payload fields forge confidence, admin verification, consent, or publication
  status.
- `promoteEligibleEvidence` skips the `forwarded_report_` prefix.
- `DkgClient.writeEvent` rejects the types with a local-only skipped result.
- Public sanitization returns `null`; skill/digest/watchlist do not include
  them; federation is not queued; no raw text is logged.
- Automated curation writes only the local curation table and metrics. It
  cannot write DKG, publish, sanction, notify, or change a human outcome. The
  separate structured outbox is off by default and requires operator enablement
  before any sanitized projection. New report rows additionally require the
  report-scoped policy and current eligibility; old rows are never backfilled.

## Report-scoped curator projection (public SWM)

Reports remain local by default. Two different policies must not be conflated:

1. **Source-wide automatic sharing** applies to passive messages and native
   admin bans. It requires the source group explicitly listed in
   `TRACABOT_SHARE_CONSENT_CHATS`, or in `TRACABOT_HOSTED_GROUP_ALLOWLIST` with
   a current-admin `/setup consent on`. This policy is unchanged.
2. **Report-scoped publication** applies only to explicit reports admitted
   after this revision. It does not require the source group to be enabled for
   automatic sharing, and a single report cannot enable passive collection,
   admin-ban sharing, group settings, private-record queries, or background
   bulk publication. The bot stores a server-set publication-policy marker with
   the report; no Telegram field, payload flag, `share_consent`,
   `admin_verified`, or `published` field can create it.

`TRACABOT_GRAPH_PROJECTION=true` enables the outbox. It does not authorize any
chat. `TRACABOT_GRAPH_PROJECTION_GRAPH` must name the explicit public Context
Graph, and `TRACABOT_GRAPH_PROJECTION_ISSUER` plus
`TRACABOT_GRAPH_PROJECTION_AUTH_TOKEN` bind writes to one agent-scoped DKG
identity. The bot verifies the exact id, subscription, `accessPolicy: public`,
reported curator, and writer identity before a drain; it never falls back to
another graph, Verified Memory, or an on-chain write. Public SWM is not
curator-only: other otherwise-valid authors can write to the same graph, so
promotion is application policy plus consumer filtering by curator author and
the promoted record shape. Presence and an `issuer` field are not approval.

Report-scoped active eligibility requires all of:

- the current report-publication policy marker on the stored report;
- the report still active;
- automated category `possible_impersonation` or `possible_scam_attempt` with
  bounded deterministic supporting indicators; `insufficient_evidence` stays
  local;
- exact subject only from a Telegram-verified user origin/replied user; hidden,
  channel, anonymous-admin, chat, missing or conflicting origins produce a
  content-only record and never an invented account;
- no source-chat entry in `TRACABOT_ARTIFACT_OPT_OUT_CHATS` and no explicit
  local `share_consent=false`. Absence from an allowlist is not an opt-out.

Reports admitted before this revision have no marker and are never projected,
even if the same source group later gains consent. There is no historical
backfill or retroactive reinterpretation of the earlier “no external sharing”
promise. An optional owner `/forwarded` review remains authenticated; a
`substantiated` decision can publish a later human-review revision, while a
`false`/`reverse` decision suppresses a pending projection or appends a
revisioned withdrawal after a sent one. A category change from reassessment
creates a superseding revision rather than rewriting history. Automated
categories remain `automated_local`; they never become human-verified or
`admin_verified`, and automation never creates a ban, sanction, or global
confirmed-scammer label.

The report-scoped projection contains a stable claim ID/revision/state, curator
issuer and `curator_promotion` authority class, identity certainty, typed exact
subject or content-only marker, normalized indicators, bounded reasons, observed
action vs inferred finding, lineage roots, verification method,
audience/consent basis, confidence dimensions, coverage limits, expiry,
correction reference, and content digest. It never contains raw text, reporter
identity, usernames, chat titles, source group IDs/titles, filenames,
screenshots, credentials, tokens, or URL paths/query strings. The source
community reference is opaque (`report:<hash>`), not the Telegram chat ID. A
private forward has no known source group, so a source-group opt-out cannot be
evaluated from a forward wrapper; the record is still report-scoped and never
publishes raw DM text. A failed or withheld write stays visible locally and is
never reported as synced.

`/check` is an exact-subject read: a current group admin (private reply) or
configured owner in private chat. `/supplement <id> <note>` lets the original
reporter or a configured owner attach a bounded local note. For a pending
report, saving the note marks an eligible curation row (assessed, insufficient
evidence, or a retryable error) due so reassessment can run. Deferred, missing,
or already-final curation is not forced, and the receipt states whether
reassessment was scheduled. Neither command grants publication or sanction
authority.

## Known limitations

- Telegram supplies no way for the bot to know whether the DM was actually
  sent to the reporter or was unsolicited. The receipt labels this as a user
  assertion.
- Hidden users, channels, anonymous admins, and chat origins cannot be
  converted into a stable user-ID claim. They remain informational content
  reports.
- The bot cannot fetch the original private conversation or verify that a
  forward is complete or unedited beyond Telegram’s attributed origin.
- A Telegram user ID is not an account-age, reputation, or intent signal.
- Media-only evidence is unsupported; no file is downloaded or stored.
- Human review is optional and manual. There is no dashboard, assignment, SLA,
  or promise that a human will review a report. Automated assessment is a local
  suspicion aid with bounded refresh, not proof.
- A private forward carries no source community identifier, so an opt-out of an
  unknown source group cannot be enforced on that wrapper. The publication
  record is still report-scoped and excludes raw DM text.
- The queue is local. Report-scoped publication is bounded and sanitized; it is
  not a global verified-scammer database or an enforcement instruction.
- Raw SQLite pages may persist in backups/WAL until normal maintenance.
- Current clients send `forward_origin`; legacy `forward_from` fallback is
  compatibility only and conflicts are unattributable.

## Test evidence

Focused suites:

- `test/forwarded-report.test.js` — private intake, origin attribution,
  hidden/channel/chat/conflict cases, group isolation, duplicate idempotence,
  restart persistence, burst/target/global/queue bounds, storage failure,
  deterministic assessment, the trading-solicitation and investor-password
  offer/request cases, concise receipts, Help privacy/retention, bounded human
  reliability and reversal, optional owner authority/exact-once/expiry,
  fail-closed promotion/public/DKG behavior, and retention.
- `test/forwarded-collection.test.js` — group reply-and-mention intake,
  caption-only reports, bare-mention prompt, spoof/command/bot-loop rejection,
  cross-reporter dedupe, anonymous/channel no-target handling, owner-free
  automated curation, impersonation specificity, batch bounds, error backoff,
  attempt cap, reversal/expiry invalidation, and no human-verification/global
  writes from automation.
- `test/report-publication-policy.test.js` — non-allowlisted group and hidden
  private report-scoped projection, source opt-out veto, delivery recheck,
  legacy no-retroactivity, forged-record rejection, weak-report withholding,
  and revisioned withdrawal.

Fixtures are synthetic; no real victim, scammer, ban, live message, or graph
write is used. Test counts are evidence snapshots; they do not prove a real
Telegram forward, group mention, or live reviewer decision.

The full suite and command smoke test are run on the exact integrated commit
before deployment.

## Deployment

The feature is loaded by the existing `tracabot.service` from the canonical
checkout. The schema change is additive (`CREATE TABLE IF NOT EXISTS`), so a
rollback to the prior source revision leaves the new optional tables unused.
A consistent SQLite backup is taken before the source update.

No environment variable, owner ID, or additional systemd unit is required for
intake or automated curation. The scheduler is in-process and single-flight
inside the single poller, so no duplicate curation worker or timer is added.
`/forwarded` remains an optional owner-only override and fails closed when no
owner is configured; intake and curation keep working.

Deployed from code commit `aa9addd` on 2026-11-16 after a consistent SQLite
backup, the full test suite, the command smoke test, and package/audit checks.
The pre-deploy revision was `a7b44ed`. The schema change is additive: the new
`publication_policy`, `publication_basis`, and `source_report_id` columns are
added with empty defaults, so a rollback leaves them unused. The one existing
local report has an empty policy marker and remains local-only; the outbox is
empty and no historical report was enqueued. The startup curation cycle ran
without errors, the public SWM graph identity check passed read-only, and the
bot identity remained `@tracethembot` (id `8788613669`). No new live report was
submitted, no public graph write was performed for this deployment, and no
owner ID was configured or needed.

Deployment verification does not submit a synthetic or real report to the live
inbox, does not message or accuse any user, and does not enable any ban worker
or widen moderation. Real Telegram forwarding is reported separately from unit,
command, and runtime-readiness checks.
