# TRACaBot development plan and handoff

Status: **proposed implementation specification, revision 3** (2026-11-13). This is the canonical team-facing plan in this repository. It supersedes the Axiom-first sequencing in earlier plans and summaries. It authorizes no implementation, deployment, publication of threat evidence, source release, spending, or organizational transfer.

The internal wiki strategy page still describes revision 2. Where this document and the wiki disagree about product priorities or worker order, this document is current.

## 1. Purpose

TRACaBot is a standalone community-safety application for unrelated communities. Its protection improves through shared, evidence-backed knowledge of scams and abusive infrastructure without exposing private conversations or blindly inheriting another community's ban decisions.

> An incident investigated by one community can help another recognize the same threat, without exposing private conversations or blindly inheriting another community's ban decisions.

A newly onboarded community gets local detection, explanations, moderator review, appeals, and configurable protection without first accumulating its own threat history. With optional collective-knowledge access enabled, it can benefit from permitted, current evidence contributed elsewhere. Receiving knowledge and contributing evidence are separate choices.

TRACaBot is independently deployable on supported platforms, initially Telegram only. Local operation requires no Axiom, RepNet, LLM, token holdings, or operator-run DKG node. Without shared lookup, local protection and review continue with explicit reduced coverage. Axiom remains the product-family flagship and a complementary read-only consumer; neither Axiom nor RepNet readiness gates this release.

## 2. Current state at this baseline

Implemented in this repository:

- Telegram observation, capability-aware admin/observer modes, and live `chat_member` join and native admin-ban capture.
- Private forwarded-DM and group reply-and-mention report intake with bounded local automated curation. No operator, bot-owner ID, LLM, or extra service is required for intake or automated assessment; `/forwarded` remains an optional owner-only correction override.
- Deterministic local risk analysis and evidence handling; core protection does not require an LLM.
- Local SQLite events, review, appeals, corrections, explanation, and protected/admin override paths.
- Bounded pre-ban context for the same numeric Telegram identity, with raw text and per-chat provenance kept local.
- Optional DKG adapter integration, sanitized shared projections, evidence promotion, and provenance.
- Separate creator-curator attestation authority with signed status checks.
- OpenClaw skill surface and a dependency-free public reader with closed-by-default community writes.
- Observer/admin behavior, consent/lineage filtering, and correction retraction in existing shared outputs.
- A structured community-evidence contract with a disabled-by-default outbox, final projection validation, affirmative per-source consent for automatic source-wide sharing, a separate versioned report-scoped policy for explicit reports, exact-subject `/check`, reporter/owner `/supplement`, and hosted-group `/setup` consent status. Projection targets an explicitly configured public Context Graph's Shared Working Memory (the original `<curator>/tracabot` by default in the reference deployment) with a curator-bound agent token. The bot verifies the exact graph id, public access policy, subscription, reported curator, and writer identity before writing. Projection remains off by default, and public SWM does not enforce curator-only writes, so consumer filtering and clear provenance labels are required.

Not implemented, and not to be described as implemented:

- A reviewed exact-hostname advisory workflow or any TRACaBot-to-TRACaBot collective lookup.
- Official community-resource claims.
- Axiom and RepNet integration.
- Discord or any non-Telegram adapter.
- A case-management dashboard, hosted multi-tenancy, account reputation, or automatic shared-advisory enforcement.

Supported platform scope is Telegram. The Bot API cannot fetch arbitrary history or admin ban reasons. Coverage is limited to messages and membership events actually delivered to a running bot, and cross-chat context uses the existing opt-out mechanism, not explicit per-community opt-in consent.

## 3. First milestone: reviewed hostname advisory

The first shared-evidence deliverable is deliberately narrow:

> A moderator in community A reviews a phishing-host incident and permits a sanitized advisory. TRACaBot in unrelated community B retrieves it for the exact hostname, explains provenance and limitations to an authorized moderator, and reflects a later withdrawal. Community B retains its own response policy. Axiom may later consume the same advisory read-only.

Included: one normalized exact DNS hostname as subject; local evidence and authorized moderator review; explicit export permission and audience; a versioned authenticated projection with effective-status checks; a TRACaBot recipient lookup independent of Axiom/RepNet; standalone onboarding, isolation, and separate consume/contribute controls; correction, expiry, duplicate, outage, and privacy tests.

Excluded: cross-platform account reputation; automatic conversion of native bans into malicious-host advisories; raw message or history exports; IP or resolved-address matching; registrable-domain, wildcard, URL-path, or shared-hosting attribution; live site fetching; new enforcement hooks; escrow or marketplace work; an LLM requirement; public graph publication or migration without separate authorization.

An imported finding is context, not a remote ban command. Unknown is not safe. A native ban alone cannot issue an advisory.

## 4. Unknown capability gates

Resolve these before the affected build starts; do not infer them from names or existing graph data:

- **DKG:** installed versions, supported operations, graph identities, writer controls, reader visibility, authenticated issuer/provenance binding, result completeness, correction retrieval, outage behavior, and cost exposure. Graph presence and a literal issuer field are not authentication. Do not infer access isolation from a graph name, namespace, subgraph, or predicate. The 2026-11-15 audit found DKG 10.0.23 with query/WM/SWM/Verified-Memory capabilities. The original `tracabot` graph reports `accessPolicy: public`; public SWM admits other otherwise-valid writers, so curator promotion is application policy plus consumer-side author/shape filtering, not a platform write lock. The writer must still be a curator-bound agent token, never the node-operator token. The separate private `tracabot-community-evidence-v1` graph remains intact but unused as a restricted alternative; it does not gate the public path.
- **Axiom:** actual repository access, supported display/read path, and whether it can attribute an exact hostname without guessing from an IP. Axiom cannot block the standalone release.
- **RepNet:** actual repository location, implementation state, canonical schema, signing and verifier behavior. Its Phase 0 audit and independent verifier remain prerequisites. RepNet's own transaction manifest and verifier stay authoritative for transaction state; shared evidence cannot rewrite it.

If the installed DKG cannot enforce the intended audience, restricted payloads stay local or use a separately authenticated private service. Do not label a partition as access control.

## 5. Worker sequence

Each task starts by inspecting actual code and callers, ends with tests, an exact diff, and stated limitations, and may not broaden scope to bypass a blocked dependency. Default to one active slice; two builders are justified only after the contract is frozen and file scopes are independent.

### W0 — Baseline and capability audit

Owner: integration lead. No dependencies.

Scope: repository and ref inventory; existing event/review/export/read seams; DKG capability report; Axiom display and hostname-input audit; RepNet repository audit handoff; dirty-worktree exclusions; permission matrix; gap list separating missing code from unsupported assumptions.

Acceptance: every unknown required by W1 has a concrete answer or a named blocking decision. No production change, live data export, or publication during discovery.

### W1 — Contract and executable fixtures

Owner: contract maintainer with producer and consumer review. Depends on W0.

Scope: exact v0.1 envelope, status, and lookup schema; canonical hostname vectors; authentication path and test vectors; issuer trust configuration; correction and replay rules; DKG projection mapping; synthetic happy-path and failure fixtures; query and transport limits.

Acceptance: producer and consumer independently validate the same fixtures; every trust-bearing field is authenticated; unsupported major versions, wrong audiences, and wrong subjects fail; permission is enforced, not just labeled. Freeze the contract before parallel builds.

### W2 — TRACaBot reviewed producer

Owner: TRACaBot builder. Depends on W1.

Scope: reuse existing evidence, review, and export callers; minimal review and outbound preview; exact-host claim; source authorization rechecked at submission; final safe projection; idempotent write; correction and status exposure. No dashboard rebuild.

Acceptance: a native ban alone cannot issue the advisory; current admin role is revalidated; opt-outs and lineage survive projection; adapter, public, skill, and log outputs omit private data; corrections are effective locally even when the graph write fails; Telegram regression gates pass.

### W2b — Standalone onboarding and collective consumer

Owner: TRACaBot builder. Depends on W0 for onboarding audit and W1/W2 for contract and producer round trip. Axiom and RepNet are not dependencies.

Scope: documented supported install, update, and recovery; remove original-community assumptions from config, commands, permissions, fixtures, and issuer selection; minimal private lookup and explanation surface; independent consume and contribute controls; recipient authorization and isolation; the same strict validation, status, privacy, and safe-failure semantics as other consumers. Reuse installed dependencies and existing service surfaces.

Acceptance:

- A fresh unrelated Telegram community can follow setup without editing source or obtaining original-community credentials. Required platform permissions and any operator-managed lookup costs are explicit.
- With Axiom/RepNet absent and DKG disabled, local detection, explanation, review, appeals, and observer/admin behavior still work, with no LLM, token holdings, or operator-run node.
- With permitted lookup enabled, community B can inspect community A's reviewed exact-host advisory and later withdrawal using only authorized minimal data. Read-only participation requires no contribution.
- Settings, admin roles, incident access, appeals, and export permissions are scoped to the correct community. A shared process or store is not permission to read another community's private records.
- Forged, untrusted, stale, withdrawn, conflicting, denied, and unavailable evidence cannot become an unexplained verdict or automatic sanction. Existing enforcement policy is unchanged.
- Fresh-install, upgrade/recovery, isolation, consume-only, export-disabled, correction, outage, and no-ecosystem-dependency tests exist.

### W3 — Complementary Axiom read-only consumer

Owner: authorized Axiom builder. Depends on W1; may build against fixtures while W2 proceeds.

Scope: actual supported details/advisory surface; explicit source opt-in; exact-host input; authenticated lookup and current status; safe display and cache states; no policy-engine or firewall coupling.

Acceptance: no new block or allow behavior; offline Axiom protection unchanged; no automatic per-connection remote query; no unsupported hostname attribution; expiry, replay, outage, and contradiction tests pass. If access is absent, a conformance harness marks the Axiom milestone incomplete; it does not ship a user experience.

### W4 — Integrated lifecycle and independent review

Owner: separately authorized integrator and fresh-context reviewer. Depends on accepted W2/W2b for standalone release; accepted W3 only for the Axiom release.

Scope: exact accepted commits; synthetic graph-backed round trip from community A to community B through TRACaBot; correction after caching; issuer outage; isolation; permissions; package compatibility; combined tests.

Acceptance: the demonstration covers independent setup, local-only operation, consume-only participation, active claim, wrong or unknown host, withdrawal, expired claim, unavailable status, duplicate or replayed record, and denied source. No live moderation or public threat publication. Privacy and security findings are resolved before pilot. A producer-only API or Axiom harness is insufficient.

### W5 — Limited pilot and operationalization

Owner: operator/product lead. Depends on W4 and explicit pilot consent.

Scope: consenting producer and recipient communities, including at least one unrelated community; optional Axiom participants do not gate the pilot. Verify independent onboarding, opt-in exchange, coverage and status visibility, operator pause, review load and cost, update, and restore.

Acceptance: an external administrator operates the documented setup without source changes; the recipient benefits from a reviewed incident it did not investigate; participants understand audience and unknown states; local-only and consume-only choices work; corrections propagate within declared bounds; cost and support load are documented; existing installs do not silently activate exchange.

### W6 — Official-resource second slice

Owner: same product maintainers. Depends on W4; priority follows pilot feedback.

Scope: distinct official-resource claim with issuance and revocation, exact-host reuse, and conflict presentation.

Acceptance: wrong-community or wrong-role, stale claim, lookalike host, revoked resource, and phishing/resource conflict tests pass. No safety badge beyond the issuer's scope.

### W7 — RepNet mapping and later consumer

Owner: RepNet protocol maintainer plus Axiom consumer maintainer. Depends on RepNet Phase 0, its independent verifier, and W1 semantics.

Scope: mapping specification and fixtures first; optional read-only consumer only after separate build approval.

Acceptance: third-party verification unchanged; transaction dimensions preserved; no preference for related applications; no new custody or payment work. W2–W5 do not wait for RepNet.

## 6. Contract and safety requirements

- Exact-host matching only. Lowercase, canonical ASCII, one trailing dot removed; reject credentials, paths, ports, schemes, IP literals, wildcards, malformed or overlong input. Never remove `www`, expand parents, match subdomains, or resolve DNS.
- Every actionable field is authenticated, including issuer, audience, state, times, and evidence digest. A self-asserted `public` flag is not permission.
- Advisories have finite validity, mandatory revision ordering, and an issuer-pinned status reference. A missing row is not a withdrawal; an authenticated state is. Active display revalidates within a bounded window (60 seconds by default in the proposal) and otherwise shows stale/unavailable.
- Required consumer states: active advisory, no active advisory (unknown safety), withdrawn or expired, unavailable, invalid. Multiple issuers stay separately attributed; contradictions are shown, not adjudicated.
- Do not fetch a status URL supplied by untrusted graph text, log full queried URLs or browsing streams, or let a query result trigger site fetching, shell execution, or policy changes.
- Share the minimum semantics: subject type and exact identifier, issuer and authority scope, claim class, times and revision, safe evidence references, verification result, audience. No universal confidence score, global person identifier, or sanction instruction.
- Receiving and contributing are separate. Export defaults off. Consume-only participation must remain possible.
- No username merging: any future cross-platform identity claim requires a verified platform binding and declared authority, and a username or display name never establishes identity. No universal reputation, no remote ban as proof, no automatic enforcement from shared claims, no LLM requirement, no raw-message pool, no forced contribution.

## 7. Release gates and stop conditions

Standalone release requires W2b and the TRACaBot-to-TRACaBot W4 demonstration, plus an unrelated-community pilot. An Axiom or RepNet demonstration cannot substitute for either.

Also required:

- Fresh-community setup, isolation, local-only operation, consume-only participation, explicit export consent, and correction/outage tests pass.
- Contract, issuer, authentication, and permission decisions are resolved for shared exchange. Unresolved capabilities may narrow a local-only release but cannot be presented as completed collective protection.
- Focused and combined tests pass; independent privacy and security review clears the integrated diff.
- Runtime and release isolation, one-poller safeguards, and backup/restore are verified before production deployment.
- Existing configuration is unchanged unless separately approved; advisory exchange defaults off.
- Current source licensing is settled as GPL-3.0-or-later, with prior MIT releases and contributions recorded in `NOTICE`. The repository remains private; public source release, package publication, and any visibility change still require separate authorization plus third-party and provenance checks.
- Pilot audience, data use, retention, and shutdown/correction procedures are explicit.

Stop or narrow the work when actual DKG visibility cannot enforce the intended audience, issuer status cannot be independently validated, an unrelated community cannot operate the bot without original-community configuration or developer intervention, review effort exceeds value, participants do not understand the data flow, or the integration only duplicates a simpler local workflow. Narrow only the affected scope, never authentication or consent.

## 8. Deferred and rejected work

Deferred until separately justified by users: Discord and other transports, a broad case-management dashboard, hosted multi-tenancy, general campaign analytics, MCP transport, payment or escrow features.

Rejected as shortcuts: merging the rejected Discord branches; automatic enforcement from shared claims; username-based cross-platform identity; treating a native ban as a host finding; publishing raw messages or private appeal text; universal reputation scores; a public graph publication or repository visibility change implied by an integration.

The offline Telegram Desktop export importer is not part of this baseline. It remains local and unvalidated, with known ambiguity and age-bound documentation defects; it must not be run against production or published as evidence without a separate review.

## 9. Testing

Use synthetic stores, fake clocks, mocked transport, tamper vectors, and a dedicated authorized test graph. Never validate by banning a real member or publishing a test accusation.

```bash
npm test
npm run test:commands
npm run audit:production
npm pack --dry-run
git diff --check
```

Run `node --check` on changed JavaScript. Test counts are evidence snapshots, not a completion criterion. Cover at minimum: evidence class, identity collisions, host normalization, independence and duplicate roots, permission and lineage denial, integrity tampering, time and revision state, transport limits, privacy at every output boundary, consumer unknown/unavailable states, isolation between communities, consume-only and export-disabled behavior, correction after caching, and existing Telegram/admin/appeal regressions.

## 10. Handoff notes

Read, in order: this document, [`README.md`](../README.md), [`AGENT_INSTALL.md`](../AGENT_INSTALL.md), [`docs/DESIGN_BRIEF.md`](./DESIGN_BRIEF.md), [`docs/PUBLIC_GRAPH.md`](./PUBLIC_GRAPH.md), [`docs/TESTING.md`](./TESTING.md).

Then inspect the actual source and tests around `src/{telegram,store,evidence-policy,evidence-promoter,protection-policy,review-target,review-evidence,dkg-client,public-server,skill-service}.js` before changing behavior.

Current integration seams are listed in the internal plan; the important ones are append-oriented events, bounded review-target resolution, sanitized final serializers, the public server, the DKG client's strict query path, and Telegram's live-admin checks. Existing promotion is idempotent but does not implement advisory withdrawal or expiry.

Do not assume the wiki license, deployment, or repository details are current. Do not merge rejected branches, run the importer, start a second poller, publish evidence, change consent settings, deploy, or change repository visibility without the applicable authorization.

Open decisions: public source and package release authorization (the current source license is GPL-3.0-or-later and the repository remains private; this document does not authorize publication); curator key/agent token rotation; claim status and tombstone retention; Axiom UI seam; RepNet canonical mapping; named staffing, dates, budget, and support ownership.

## 11. Public SWM curator-promotion deployment (2026-11-15)

Commit `8edd593` on private `OpenDKG/tracabot` `main` (pushed non-force) switches
community-evidence projection from a private allowlist requirement to an explicitly
configured public Context Graph. Final documentation/gating commit `a5a57b3`; clean-tree checks: `npm test` 698 pass, 0 fail;
`test:commands` exit 0; production audit 0 vulnerabilities; pack 82 files; syntax and
`git diff --check` clean.

Live target is the original public graph
`0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad/tracabot` with
`did:dkg:agent:0x6c6ad1453153ea0dc5e0c86524e1756aa279C1Ad` as curator. The daemon
reports `accessPolicy: public`, subscribed, and the curator metadata matches. The
projection token is agent-scoped (the node-admin subscription route returns 403), not
the node-operator token. The old private
`<curator>/tracabot-community-evidence-v1` graph remains intact and unused; no old
graph data was migrated and no old public records were rewritten.

Public SWM is **not** curator-only. Promotion is application policy plus consumer
filtering by curator author, `authorityClass=curator_promotion`, and the promoted
record shape. An issuer string is not platform-verified approval and cannot authorize
join removal. The 31 legacy `ban_executed` records remain historical context; the
production selector ignores them and any test-scoped records.

One synthetic public transport probe was written through the real outbox after tests:
claim `claim_a14f3aba74600cd03d8f28b9`, content-only, `testMode=true`, revisions 1
(active) and 3 (withdrawn), authored by the curator. MCP `dkg_query` with
`view: "shared-working-memory"` returned both revisions with `curator_promotion`,
`content_only`, and the configured issuer; the same query with
`view: "working-memory"` returned no rows. Production trust selectors exclude
`testMode=true`, so the probe is not a finding and is not counted as curator-attributed
production context. Public writes are irreversible in practice: the probe is retained
as withdrawn history rather than deleted. No live user report, ban, message, or raw
private data was written.

Deployment backup: `data/state-backups/tracabot-events-pre-public-graph-20261116T011646Z.sqlite`,
`integrity_check=ok`, 24,467 events, sha256
`d2cb4abb335955f1a5ed24d192a2555eddafd079c2b2d9d0c9b385a6b469f7e7`. The single bot was
stopped, `.env` target switched atomically, and restarted once. `.env` is 0600;
`shareConsentChats` and `hostedGroupAllowlist` remain empty, so live report/ban
projection remains source-consent-gated and the live outbox is empty. Verifiable
Memory, on-chain registration, gas, and TRAC are unused.

## 12. Any-community reports with report-scoped curator publication (2026-11-16)

Code commit `aa9addd` on private `OpenDKG/tracabot` `main`, based on `a7b44ed`.
It separates report submission admission from source-wide automatic sharing. A
private forward or any-group reply/mention is admitted and curated without
requiring the source group in `TRACABOT_SHARE_CONSENT_CHATS`; an eligible new
report can project a sanitized derived finding under the server-set
`tracabot-report-publication-v1` marker. Passive messages and native admin bans
still require the existing source consent. Explicit source opt-outs still veto
report-scoped publication, and old reports have no marker and remain local-only.

Verification on the isolated tree: `npm test` 709 pass, 0 fail;
`npm run test:commands` exit 0; production audit 0 vulnerabilities;
`npm pack --dry-run` 82 files; syntax, diff, and docs-link checks clean.
Verification on the integrated live checkout: `npm test` 719 pass, 0 fail,
including the unrelated local importer test; command smoke exit 0.

Pre-deploy backup:
`data/state-backups/tracabot-events-pre-report-publication-20261116T021219Z.sqlite`,
`integrity_check=ok`, 1 existing report, sha256
`54d2504ad8117584aab9048c698b5098e5861edf78487eb3bc404b609b3ee520`, mode 0600.
Rollback ref `a7b44ed`. The single bot was stopped, the tested commit
fast-forwarded, and one poller restarted. Additive columns are
`forwarded_reports.publication_policy` and
`community_evidence_outbox.publication_basis/source_report_id`. The existing
report `fwd_40873d329f455dfb` kept an empty policy marker, the outbox stayed
empty, and no retrospective enqueue occurred. SQLite integrity remained `ok`;
the public graph verification returned public/subscribed/curator-bound with
`curatorOnlyWrites: false`; the bot identity is `@tracethembot`
(id `8788613669`). `tracabot-curator.timer` stayed active and its service
inactive. No live report, public graph write, ban, VM/on-chain spend, or raw
private backfill was performed.

Residual caveat: public SWM admits other otherwise-valid authors, so curator
attribution is application policy plus consumer filtering, not a platform write
lock. A private forward does not expose the source group, so a source-group
opt-out cannot be evaluated from that wrapper.
