# Forwarded DM reports

Status: deployed on `main` on 2026-11-15. The reviewed feature was implemented
in `feat/forwarded-dm-reporting-20261114` at `73780c4` on base
`8c476b21521cd718f5b2c8af6220f962c6edcde3` and integrated for deployment as
`d21591f`. A follow-up receipt and assessment refinement on
`feat/forwarded-report-receipts-20261115` is local-only and **not deployed**. It
is not a public or collective-knowledge release.

## What it does

A non-bot user can forward a suspicious received DM to the bot in a private
chat. The bot:

1. parses the current Telegram `MessageOrigin`;
2. distinguishes the outer submitter from the original forwarded author;
3. assesses bounded text/caption content deterministically;
4. checks exact-identity previously reviewed evidence when a user ID is
   attributable, with an explicit outage state;
5. returns a short private receipt with a reference;
6. stores a private provisional suspected-report queue entry, subject to
   atomic abuse bounds.

It does **not** confirm a scammer, add a global blacklist entry, ban, restrict,
delete, notify the accused, call an LLM, download media, fetch links, write DKG,
queue federation, publish a public record, expose a skill record, or grant
creator/publication authority.

“Added to the list” means the private provisional queue described here. The
report is remembered locally under the retention limits below, not in an
indefinite global profile.

## Receipt

The submitter gets a short, friendly receipt: thanks, the saved reference, one
plain-language assessment, a short identity limitation when Telegram did not
provide a verifiable account, the current review status, and a pointer to Help
for privacy and limits. It does not include a score, factor inventory, reporter
history, a legal paragraph, or a promise that a human will review it.

Typical hidden-sender receipt for a trading solicitation:

```text
Thanks for flagging this. Your report is saved as fwd_c2fda40808c31a75. This looks like a trading solicitation worth checking, though it is not confirmed fraud. Telegram hid the sender's identity, so this report is linked to the message, not an account. No reviewer is configured yet, so it may not be reviewed. Privacy and limits are in the bot Help menu.
```

“Saved” means the private row exists. It is distinct from “confirmed scam”.
When a trusted user origin exists, the receipt says Telegram linked the forward
to that numeric user ID and that intent is not proven. Hidden senders remain
content-only; the bot never turns the display name into an account claim.

## Telegram identity rules

Verified against the official Bot API (current `MessageOrigin` types and the
Bot API 7.0 changelog; Bot API 10.4 at the time of writing):

| Origin | User ID target? | Behavior |
| --- | --- | --- |
| `user` with a positive numeric `sender_user.id` | Yes | The original author is the target. Username is display convenience only. |
| `user` where `sender_user.is_bot` is true | No | Classified as bot origin; no target or reporter credit. |
| `hidden_user` | No | Only a display name is supplied. It is never resolved or treated as identity. |
| `chat` | No | Group/chat identity is not an individual user claim. |
| `channel` | No | Channel post identity is not an individual user claim. |
| missing/unknown | No | Informational content assessment only; the submitter is never substituted as the author. |
| current and legacy metadata conflict | No | Unattributable. |

Legacy `forward_from` is used only when `forward_origin` is absent. Current
clients send `forward_origin`; legacy support is conservative compatibility.

A forwarded message proves only the attributed forward origin. It does not
prove that the message was unsolicited, that the reporter received it as
claimed, that the whole conversation is represented, or that the author
intended fraud. The short receipt gives a one-line identity limitation; Help
and this document explain why the forward is evidence rather than proof.

Self-forwards, bot origins, media-only forwards, and forwards without
text/caption do not create queue entries. Embedded commands such as `/appeal`
or `/ban` are treated as forwarded content and are never executed. Forwarded
messages are routed before slash-command, join-challenge, DM-report mention,
risk-query, and natural-language handling.

Group and channel forwards keep their existing behavior and never trigger this
private intake.

## Deterministic assessment

No LLM is called. Inputs are:

- bounded forwarded text/caption (4,096 characters);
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
- prior locally **substantiated** forwarded reports for the same target,
  capped, with an explicit “independence unverified” caveat;
- a bounded submitter history derived from final authorized outcomes.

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

## Reporter reliability

Reliability is derived only from the final local review outcome of this
submitter’s prior forwarded reports:

- `substantiated`: positive, capped at +4 total influence;
- `unsubstantiated`: neutral, never treated as dishonest;
- `false_report`: explicitly reviewed false report, bounded to -2/-5;
- `pending`, `expired`, and `reversed`: no outcome;
- raw submission count, likes, joins, usernames, account status, payment,
  Premium, supplied payload fields, or graph flags: no influence.

New reporters are neutral. Reversing a review immediately removes its outcome
from reliability and local corroboration. There is no universal personal
score, public reporter ranking, or global reputation write.

## Abuse bounds

Defaults, enforced atomically in SQLite:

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
| Metadata retention | 180 days |
| Duplicate/denial notice | once per submitter / 10 minutes |

A cheap precheck runs before content analysis and the DKG read. Final
admission repeats every check and inserts inside one `BEGIN IMMEDIATE`
transaction, so concurrent duplicates produce one row. Duplicate
source/content submissions return the existing reference without a new row.
Storage failure fails intake closed with an honest “not queued” response;
existing group moderation is not blocked. Rejected flood attempts do not
create durable events or unbounded responses.

## Data stored

`forwarded_reports` contains:

- report ID and fingerprint;
- submitter numeric ID (private, for quotas/reliability);
- target numeric ID only for a trusted `user` origin;
- origin type and a hashed origin reference (no raw channel/chat IDs);
- bounded raw text/caption, expiring;
- assessment JSON with codes/counts/bounded reasons, no raw content;
- status, reviewer ID, bounded review reason, timestamps, retention times.

This is local, bounded memory of the submitted message, not a global actor
profile. Hidden or unverifiable senders have no target row and never become a
watchlist entry. Duplicate forwarding of the same source and content returns
the original reference instead of adding another independent report.

`forwarded_report_admissions` contains a rolling 24-hour ledger of accepted
report IDs with submitter, target, and admission time. It is pruned with normal
intake and bounds all quota scans.

Events (`forwarded_report_submitted`, `forwarded_report_reviewed`,
`forwarded_report_review_reversed`) are local-only and contain no raw forwarded
content, URLs, or query strings. Reporter and chat identifiers remain local
audit metadata and are never returned by the public server, skill, DKG, or
federation paths. Audit events are useful for local review but are not the
source of truth for the current decision status; the row is.

Retention is actual SQL behavior, run at startup and before each admission:

- raw content is blanked after 30 days;
- pending entries become `expired` when content retention elapses;
- metadata rows are deleted after 180 days;
- stale limiter rows are deleted.

This is not a claim of a hard regulatory erasure scheduler. Backups and SQLite
WAL files may retain old pages until normal checkpoint/rotation; operators must
handle backups under their own policy.

## Review and corrections

Reviewer scope is deliberately narrow: a user in `TRACABOT_BOT_OWNER_IDS` /
`TRACABOT_BOT_OWNER_ID`, acting in a private chat with the bot. Group admins,
random DM senders, creator-curator credentials, skill tokens, and global
publication flags do not inherit authority over a forwarded DM with no group
subject. If no bot owner is configured, no one can review. At the time of this
receipt refinement the running deployment has no configured operator ID, so the
receipt says review may not happen. This source change does not invent one;
configure `TRACABOT_BOT_OWNER_IDS` before advertising operator review.

Commands:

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
`reverse` is the only correction path and is also exactly once. A reversal
removes the outcome from reliability/corroboration. No decision grants export,
DKG, federation, public, skill, creator, or global-review authority, and no
decision messages the target or a group.

Existing ban appeals, review, and correction flows are unchanged. Because a
forwarded report creates no ban, there is no new subject notification or
appeal queue. A subject can continue to use existing appeal/correction routes
for any actual local enforcement that exists separately.

## Fail-closed integration

- The new event types are not promotable, public, allegation, or DKG event
  types.
- `evaluateEvidence` returns a `local_only_provisional_report` reason even if
  payload fields forge confidence, admin verification, consent, or publication
  status.
- `promoteEligibleEvidence` skips the `forwarded_report_` prefix.
- `DkgClient.writeEvent` rejects the types with a local-only skipped result.
- Public sanitization returns `null`; skill/digest/watchlist do not include
  them; federation is not queued; no raw text is logged.

## Known limitations

- Telegram supplies no way for the bot to know whether the DM was actually
  sent to the reporter or was unsolicited. The receipt labels this as a user
  assertion.
- Hidden users, channels, and chat origins cannot be converted into a stable
  user-ID claim. They remain informational content reports.
- The bot cannot fetch the original private conversation or verify that a
  forward is complete or unedited beyond Telegram’s attributed origin.
- A Telegram user ID is not an account-age, reputation, or intent signal.
- Media-only evidence is unsupported in v1; no file is downloaded or stored.
- Review is operator-only and manual. There is no dashboard, assignment,
  SLA, or automatic review.
- The queue is local. It does not create or consume collective knowledge.
- Raw SQLite pages may persist in backups/WAL until normal maintenance.
- Current clients send `forward_origin`; legacy `forward_from` fallback is
  compatibility only and conflicts are unattributable.

## Test evidence

Focused suite: `test/forwarded-report.test.js` (19 tests) covers origin
attribution, hidden/channel/chat/conflict cases, hidden-origin durable
persistence, legacy fallback, embedded commands, self/bot/media-only handling,
group isolation, duplicate idempotence, restart persistence, burst/target/
global/queue bounds, storage failure, deterministic malicious/benign/link-only/
outage/withdrawn assessment, the trading-solicitation and investor-password
offer/request cases, concise grateful receipts, honest reviewer-unavailable
copy, Help privacy/retention, bounded reliability and reversal, reviewer
authority/exact-once/expiry, fail-closed promotion/public/DKG behavior,
retention, and existing private-report restriction.

The full suite and command smoke test are run on the exact integrated commit
before deployment. Test counts are evidence snapshots; they do not prove a real
Telegram forward or a live reviewer decision.

Verified on the refinement branch tree on 2026-11-15 (baseline deployment
snapshot was 15 focused / 644 full):

```text
node --test test/forwarded-report.test.js   # 19 pass, 0 fail
node --test test/scam-analyzer.test.js      # 14 pass, 0 fail
npm test                                    # 649 pass, 0 fail
npm run test:commands                       # exit 0, synthetic forwarded flow
npm run audit:production                    # 0 vulnerabilities
npm pack --dry-run                          # 77 files, includes this document
node --check <changed JS>                   # pass
git diff --check                            # pass
```

## Deployment

The feature is loaded by the existing `tracabot.service` from the canonical
checkout. The schema change is additive (`CREATE TABLE IF NOT EXISTS`), so a
rollback to the prior source revision leaves the new optional tables unused.
A consistent SQLite backup was taken before the source update.

The `feat/forwarded-report-receipts-20261115` refinement is **not deployed**.
It changes receipt wording, adds the bounded trading-solicitation indicator and
word-boundary urgency matching, and updates Help/docs. Do not restart the live
service or present it as active until a separate deployment decision.

Intake and private receipts need no new environment variable. The `/forwarded`
review command additionally needs at least one Telegram operator ID in
`TRACABOT_BOT_OWNER_IDS`; without it the command fails closed with a
“restricted to the configured bot operator” reply and intake keeps working.
Confirm that value before advertising operator review.

Deployment verification did not submit a synthetic or real report to the live
inbox, did not message or accuse any user, and did not enable any ban worker or
widen moderation. Real Telegram forwarding is reported separately from unit,
command, and runtime-readiness checks.
