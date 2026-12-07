import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const OBSERVED_MESSAGE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const OBSERVED_MESSAGE_MAX_PER_USER = 100;
const OBSERVED_MESSAGE_TEXT_MAX = 2000;
const BAN_CONTEXT_PRUNE_INTERVAL_MS = 60 * 60 * 1000;
const CLAIM_TTL_MS = 5 * 60 * 1000;
const RISK_CHECK_ZERO_TTL_MS = 24 * 60 * 60 * 1000;
const RISK_CHECK_LOW_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const RISK_CHECK_MAX_ROWS = 2000;

function boundedMessageText(value = '') {
  return String(value || '').slice(0, OBSERVED_MESSAGE_TEXT_MAX);
}

function sqlitePath(path) {
  return path.endsWith('.jsonl') ? path.replace(/\.jsonl$/i, '.sqlite') : path;
}

function legacyEventId(path, index, line) {
  return `legacy:${createHash('sha256').update(`${path}:${index}:${line}`).digest('hex')}`;
}

export class EventStore {
  constructor(path, options = {}) {
    if (!path || path === '.' || path === '..' || /[\\/]$/.test(path)) throw new Error('EventStore path must be a file path');
    const requestedPath = resolve(path);
    this.legacyPath = options.legacyPath ? resolve(options.legacyPath) : requestedPath.endsWith('.jsonl') ? requestedPath : '';
    this.path = resolve(sqlitePath(requestedPath));
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(this.path);
    this.transactionDepth = 0;
    this.eventsCache = null;
    this.eventsDataVersion = null;
    this.lastContextPruneAt = 0;
    this.lastTelegramUpdatePruneAt = 0;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        event_type TEXT,
        timestamp TEXT,
        dedupe_key TEXT UNIQUE,
        source_update_id INTEGER,
        body TEXT NOT NULL CHECK (json_valid(body))
      ) STRICT;
      CREATE INDEX IF NOT EXISTS events_type_timestamp ON events(event_type, timestamp);
      CREATE TABLE IF NOT EXISTS imports (
        source_path TEXT PRIMARY KEY,
        source_hash TEXT NOT NULL,
        imported_rows INTEGER NOT NULL,
        malformed_rows INTEGER NOT NULL,
        imported_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS polling_state (
        bot_key TEXT PRIMARY KEY,
        next_offset INTEGER NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS telegram_updates (
        bot_key TEXT NOT NULL,
        update_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        body TEXT NOT NULL CHECK (json_valid(body)),
        error TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (bot_key, update_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS effects (
        effect_key TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        request TEXT NOT NULL CHECK (json_valid(request)),
        response TEXT CHECK (response IS NULL OR json_valid(response)),
        attempts INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS metrics (
        name TEXT PRIMARY KEY,
        value INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE IF NOT EXISTS observed_messages (
        chat_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        message_id INTEGER NOT NULL,
        observed_at TEXT NOT NULL,
        text TEXT,
        caption TEXT,
        has_media INTEGER NOT NULL DEFAULT 0,
        message_date INTEGER,
        PRIMARY KEY (chat_id, user_id, message_id)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS observed_messages_chat_date ON observed_messages(chat_id, message_date);
      CREATE INDEX IF NOT EXISTS observed_messages_observed_at ON observed_messages(observed_at);
      CREATE INDEX IF NOT EXISTS observed_messages_user_date ON observed_messages(user_id, observed_at);
      CREATE TABLE IF NOT EXISTS cooldowns (
        cooldown_key TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS ban_candidates (
        candidate_key TEXT PRIMARY KEY, body TEXT NOT NULL CHECK (json_valid(body)),
        status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL, review_started_at TEXT, error TEXT
      ) STRICT;
      CREATE TABLE IF NOT EXISTS forwarded_reports (
        report_id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL UNIQUE,
        submitter_id TEXT NOT NULL,
        target_user_id TEXT NOT NULL DEFAULT '',
        origin_type TEXT NOT NULL,
        origin_ref TEXT NOT NULL DEFAULT '',
        origin_date INTEGER NOT NULL DEFAULT 0,
        content_fingerprint TEXT NOT NULL,
        content_text TEXT NOT NULL DEFAULT '',
        content_truncated INTEGER NOT NULL DEFAULT 0,
        source_chat_id TEXT NOT NULL DEFAULT '',
        publication_policy TEXT NOT NULL DEFAULT '',
        assessment_json TEXT NOT NULL CHECK (json_valid(assessment_json)),
        status TEXT NOT NULL,
        reviewer_id TEXT NOT NULL DEFAULT '',
        review_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        content_expires_at TEXT NOT NULL,
        metadata_expires_at TEXT NOT NULL,
        reviewed_at TEXT,
        reversed_at TEXT
      ) STRICT;
      CREATE INDEX IF NOT EXISTS forwarded_reports_status_created ON forwarded_reports(status, created_at);
      CREATE INDEX IF NOT EXISTS forwarded_reports_submitter_status ON forwarded_reports(submitter_id, status);
      CREATE INDEX IF NOT EXISTS forwarded_reports_target_status ON forwarded_reports(target_user_id, status);
      CREATE TABLE IF NOT EXISTS forwarded_report_admissions (
        report_id TEXT PRIMARY KEY,
        submitter_id TEXT NOT NULL,
        target_user_id TEXT NOT NULL DEFAULT '',
        admitted_at TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS forwarded_report_admissions_submitter ON forwarded_report_admissions(submitter_id, admitted_at);
      CREATE INDEX IF NOT EXISTS forwarded_report_admissions_target ON forwarded_report_admissions(target_user_id, admitted_at);
      CREATE INDEX IF NOT EXISTS forwarded_report_admissions_time ON forwarded_report_admissions(admitted_at);
      CREATE TABLE IF NOT EXISTS forwarded_report_curations (
        report_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        category TEXT NOT NULL,
        ruleset_version TEXT NOT NULL,
        provenance TEXT NOT NULL,
        human_verified INTEGER NOT NULL DEFAULT 0,
        reasons_json TEXT NOT NULL CHECK (json_valid(reasons_json)),
        evidence_refs_json TEXT NOT NULL CHECK (json_valid(evidence_refs_json)),
        attempts INTEGER NOT NULL DEFAULT 0,
        next_at TEXT,
        assessed_at TEXT NOT NULL,
        invalidated_at TEXT,
        invalidated_reason TEXT NOT NULL DEFAULT ''
      ) STRICT;
      CREATE INDEX IF NOT EXISTS forwarded_report_curations_due
        ON forwarded_report_curations(status, next_at);
      CREATE TABLE IF NOT EXISTS community_settings (
        chat_id TEXT PRIMARY KEY,
        share_consent INTEGER NOT NULL DEFAULT 0,
        updated_by TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS community_evidence_outbox (
        outbox_id TEXT PRIMARY KEY,
        claim_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        state TEXT NOT NULL,
        scope_chat_id TEXT NOT NULL DEFAULT '',
        publication_basis TEXT NOT NULL DEFAULT '',
        source_report_id TEXT NOT NULL DEFAULT '',
        record_json TEXT NOT NULL CHECK (json_valid(record_json)),
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_at TEXT NOT NULL,
        last_error TEXT NOT NULL DEFAULT '',
        dkg_ref TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        sent_at TEXT,
        withheld_at TEXT
      ) STRICT;
      CREATE INDEX IF NOT EXISTS community_evidence_outbox_due
        ON community_evidence_outbox(status, next_at);
      CREATE INDEX IF NOT EXISTS community_evidence_outbox_claim
        ON community_evidence_outbox(claim_id, revision);
    `);
    this.migrateSchema();
    this.insertEvent = this.db.prepare('INSERT OR IGNORE INTO events (id, event_type, timestamp, dedupe_key, source_update_id, body) VALUES (?, ?, ?, ?, ?, ?)');
    this.importLegacy();
    this.maybePruneExpiredContext({ force: true });
    this.pruneForwardedReports();
    this.pruneTelegramUpdates();
    this.lastTelegramUpdatePruneAt = Date.now();
  }

  migrateSchema() {
    const schemaVersion = Number(this.db.prepare('PRAGMA user_version').get()?.user_version || 0);
    const eventColumns = new Set(this.db.prepare('PRAGMA table_info(events)').all().map((column) => column.name));
    if (!eventColumns.has('dedupe_key')) this.db.exec('ALTER TABLE events ADD COLUMN dedupe_key TEXT');
    if (!eventColumns.has('source_update_id')) this.db.exec('ALTER TABLE events ADD COLUMN source_update_id INTEGER');
    const candidateColumns = new Set(this.db.prepare('PRAGMA table_info(ban_candidates)').all().map((column) => column.name));
    if (!candidateColumns.has('review_started_at')) this.db.exec('ALTER TABLE ban_candidates ADD COLUMN review_started_at TEXT');
    const observedColumns = new Set(this.db.prepare('PRAGMA table_info(observed_messages)').all().map((column) => column.name));
    if (!observedColumns.has('text')) this.db.exec('ALTER TABLE observed_messages ADD COLUMN text TEXT');
    if (!observedColumns.has('caption')) this.db.exec('ALTER TABLE observed_messages ADD COLUMN caption TEXT');
    if (!observedColumns.has('has_media')) this.db.exec('ALTER TABLE observed_messages ADD COLUMN has_media INTEGER NOT NULL DEFAULT 0');
    if (!observedColumns.has('message_date')) this.db.exec('ALTER TABLE observed_messages ADD COLUMN message_date INTEGER');
    const forwardedColumns = new Set(this.db.prepare('PRAGMA table_info(forwarded_reports)').all().map((column) => column.name));
    if (!forwardedColumns.has('source_chat_id')) this.db.exec("ALTER TABLE forwarded_reports ADD COLUMN source_chat_id TEXT NOT NULL DEFAULT ''");
    if (!forwardedColumns.has('publication_policy')) this.db.exec("ALTER TABLE forwarded_reports ADD COLUMN publication_policy TEXT NOT NULL DEFAULT ''");
    const outboxColumns = new Set(this.db.prepare('PRAGMA table_info(community_evidence_outbox)').all().map((column) => column.name));
    if (!outboxColumns.has('publication_basis')) this.db.exec("ALTER TABLE community_evidence_outbox ADD COLUMN publication_basis TEXT NOT NULL DEFAULT ''");
    if (!outboxColumns.has('source_report_id')) this.db.exec("ALTER TABLE community_evidence_outbox ADD COLUMN source_report_id TEXT NOT NULL DEFAULT ''");
    // Older rows kept the full Telegram update (including private message text).
    // The body was never read back; redact it once and keep only update state.
    if (schemaVersion < 3) this.db.exec("UPDATE telegram_updates SET body = '{}' WHERE body <> '{}'");
    this.db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS events_dedupe_key ON events(dedupe_key) WHERE dedupe_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS events_id_idx ON events(id);
      CREATE INDEX IF NOT EXISTS events_type_ts_seq ON events(event_type, timestamp, sequence);
      CREATE INDEX IF NOT EXISTS observed_messages_observed_at ON observed_messages(observed_at);
      CREATE INDEX IF NOT EXISTS observed_messages_user_date ON observed_messages(user_id, observed_at);
      PRAGMA user_version = 3;
    `);
  }

  importLegacy() {
    if (!this.legacyPath || !existsSync(this.legacyPath)) return;
    if (this.db.prepare('SELECT 1 FROM imports WHERE source_path = ?').get(this.legacyPath)) return;
    const contents = readFileSync(this.legacyPath, 'utf8');
    const hash = createHash('sha256').update(contents).digest('hex');
    let imported = 0;
    let malformed = 0;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (this.db.prepare('SELECT 1 FROM imports WHERE source_path = ?').get(this.legacyPath)) {
        this.db.exec('COMMIT');
        return;
      }
      for (const [index, line] of contents.split('\n').entries()) {
        if (!line) continue;
        try {
          const event = JSON.parse(line);
          event.id ||= legacyEventId(this.legacyPath, index + 1, line);
          const result = this.insertEvent.run(event.id, event.event_type || '', event.timestamp || '', null, null, JSON.stringify(event));
          imported += Number(result.changes || 0);
        } catch {
          malformed += 1;
        }
      }
      this.db.prepare('INSERT INTO imports (source_path, source_hash, imported_rows, malformed_rows, imported_at) VALUES (?, ?, ?, ?, ?)')
        .run(this.legacyPath, hash, imported, malformed, new Date().toISOString());
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  append(event, options = {}) {
    if (!event?.id) event.id = randomUUID();
    const serialized = JSON.stringify(event);
    const result = this.insertEvent.run(
      event.id,
      event.event_type || '',
      event.timestamp || '',
      options.dedupeKey || null,
      options.sourceUpdateId ?? null,
      serialized
    );
    if (Number(result.changes || 0) > 0) {
      const dataVersion = Number(this.db.prepare('PRAGMA data_version').get().data_version);
      if (this.eventsCache && this.eventsDataVersion === dataVersion) {
        this.eventsCache.push(JSON.parse(serialized));
      } else {
        this.eventsCache = null;
        this.eventsDataVersion = null;
      }
    }
    this.maybePruneExpiredContext();
    return { event, inserted: Number(result.changes || 0) > 0 };
  }

  all() {
    const dataVersion = Number(this.db.prepare('PRAGMA data_version').get().data_version);
    if (this.eventsCache && this.eventsDataVersion === dataVersion) return this.eventsCache;
    this.eventsCache = this.db.prepare('SELECT body FROM events ORDER BY sequence').all().map((row) => JSON.parse(row.body));
    this.eventsDataVersion = dataVersion;
    return this.eventsCache;
  }

  pollingOffset(botKey) {
    const row = this.db.prepare('SELECT next_offset FROM polling_state WHERE bot_key = ?').get(botKey);
    return row ? Number(row.next_offset) : null;
  }

  initializePollingOffset(botKey, nextOffset) {
    this.db.prepare('INSERT OR IGNORE INTO polling_state (bot_key, next_offset, updated_at) VALUES (?, ?, ?)')
      .run(botKey, Number(nextOffset), new Date().toISOString());
    return this.pollingOffset(botKey);
  }

  claimUpdate(botKey, update) {
    const now = new Date().toISOString();
    if (Date.now() - this.lastTelegramUpdatePruneAt > 60 * 60 * 1000) {
      this.lastTelegramUpdatePruneAt = Date.now();
      try { this.pruneTelegramUpdates(); } catch {}
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.db.prepare('SELECT status FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(botKey, update.update_id);
      if (existing?.status === 'completed' || existing?.status === 'dead_letter') {
        this.db.exec('COMMIT');
        return 'completed';
      }
      const processing = this.db.prepare('SELECT status, updated_at FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(botKey, update.update_id);
      if (processing?.status === 'processing' && Date.now() - Date.parse(processing.updated_at || '') < 5 * 60 * 1000) {
        this.db.exec('COMMIT');
        return 'processing';
      }
      this.db.prepare(`
        INSERT INTO telegram_updates (bot_key, update_id, status, attempts, body, updated_at)
        VALUES (?, ?, 'processing', 1, '{}', ?)
        ON CONFLICT(bot_key, update_id) DO UPDATE SET status='processing', attempts=attempts+1, body='{}', error=NULL, updated_at=excluded.updated_at
      `).run(botKey, update.update_id, now);
      this.db.exec('COMMIT');
      return 'claimed';
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  completeUpdate(botKey, updateId, nextOffset) {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const completed = this.db.prepare("UPDATE telegram_updates SET status='completed', error=NULL, updated_at=? WHERE bot_key=? AND update_id=? AND status='processing'").run(now, botKey, updateId);
      if (Number(completed.changes || 0) !== 1) throw new Error(`Telegram update ${updateId} is not processing`);
      this.db.prepare(`
        INSERT INTO polling_state (bot_key, next_offset, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(bot_key) DO UPDATE SET next_offset=MAX(next_offset, excluded.next_offset), updated_at=excluded.updated_at
      `).run(botKey, Number(nextOffset), now);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  updateAttempts(botKey, updateId) {
    const row = this.db.prepare('SELECT attempts FROM telegram_updates WHERE bot_key = ? AND update_id = ?').get(botKey, updateId);
    return Number(row?.attempts || 0);
  }

  deadLetterUpdate(botKey, updateId, nextOffset, error) {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const updated = this.db.prepare("UPDATE telegram_updates SET status='dead_letter', error=?, updated_at=? WHERE bot_key=? AND update_id=? AND status='processing'")
        .run(String(error || '').slice(0, 500), now, botKey, updateId);
      if (Number(updated.changes || 0) !== 1) throw new Error(`Telegram update ${updateId} is not processing`);
      this.db.prepare(`
        INSERT INTO polling_state (bot_key, next_offset, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(bot_key) DO UPDATE SET next_offset=MAX(next_offset, excluded.next_offset), updated_at=excluded.updated_at
      `).run(botKey, Number(nextOffset), now);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  failUpdate(botKey, updateId, error) {
    this.db.prepare("UPDATE telegram_updates SET status='failed', error=?, updated_at=? WHERE bot_key=? AND update_id=? AND status='processing'")
      .run(String(error || '').slice(0, 500), new Date().toISOString(), botKey, updateId);
  }

  pruneTelegramUpdates({ now = Date.now(), maxAgeMs = 7 * 24 * 60 * 60 * 1000 } = {}) {
    const result = this.db.prepare('DELETE FROM telegram_updates WHERE updated_at < ?')
      .run(new Date(now - maxAgeMs).toISOString());
    return Number(result.changes || 0);
  }

  enqueueBanCandidate(message) {
    const key = `${message.chat.id}:${message.from.id}:${message.message_id}`;
    const body = JSON.stringify({ chat: { id: message.chat.id, type: message.chat.type },
      from: { id: message.from.id }, message_id: message.message_id,
      text: String(message.text || message.caption || '').slice(0, 700), date: message.date });
    this.db.prepare("INSERT OR IGNORE INTO ban_candidates(candidate_key,body,status,updated_at) VALUES (?,?,'pending',?)")
      .run(key, body, new Date().toISOString());
  }

  nextBanCandidate() {
    return this.withTransaction(() => {
      const nowIso = new Date().toISOString();
      this.db.prepare("UPDATE ban_candidates SET status='failed',error='Worker exited during review; manual check required' WHERE status='processing' AND updated_at<?")
        .run(new Date(Date.now() - 5 * 60000).toISOString());
      const row = this.db.prepare("SELECT candidate_key,body FROM ban_candidates WHERE status='pending' ORDER BY updated_at LIMIT 1").get();
      if (!row) return null;
      const updated = this.db.prepare("UPDATE ban_candidates SET status='processing',attempts=attempts+1,updated_at=?,review_started_at=? WHERE candidate_key=? AND status='pending'")
        .run(nowIso, nowIso, row.candidate_key);
      if (Number(updated.changes || 0) === 0) return null;
      return { key: row.candidate_key, message: JSON.parse(row.body) };
    });
  }

  finishBanCandidate(key, error = '') {
    this.db.prepare('UPDATE ban_candidates SET status=?,error=?,updated_at=? WHERE candidate_key=?')
      .run(error ? 'failed' : 'done', error.slice(0, 500), new Date().toISOString(), key);
  }

  banReviewBudget(limit = 5) {
    const count = this.db.prepare('SELECT count(*) AS n FROM ban_candidates WHERE review_started_at>=?')
      .get(new Date(Date.now() - 24 * 3600000).toISOString()).n;
    return count < limit;
  }

  beginEffect(key, kind, request, { staleAction = 'retry' } = {}) {
    if (!['retry', 'block', 'uncertain'].includes(staleAction)) throw new Error(`Invalid stale effect action: ${staleAction}`);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const serializedRequest = JSON.stringify(request);
      const row = this.db.prepare('SELECT kind, status, request, response, updated_at FROM effects WHERE effect_key = ?').get(key);
      if (row && (row.kind !== kind || row.request !== serializedRequest)) {
        throw new Error(`Effect key reuse with different request: ${key}`);
      }
      if (row?.status === 'completed') {
        this.db.exec('COMMIT');
        return { completed: true, response: row.response ? JSON.parse(row.response) : null };
      }
      if (row?.status === 'uncertain') {
        this.db.exec('COMMIT');
        return { completed: false, inProgress: false, uncertain: true };
      }
      if (row?.status === 'running') {
        const stale = Date.now() - Date.parse(row.updated_at || '') >= CLAIM_TTL_MS;
        if (!stale || staleAction === 'block') {
          this.db.exec('COMMIT');
          return { completed: false, inProgress: true };
        }
        if (staleAction === 'uncertain') {
          this.db.prepare("UPDATE effects SET status='uncertain', error=?, updated_at=? WHERE effect_key=? AND status='running'")
            .run('Effect owner disappeared before outcome was recorded', new Date().toISOString(), key);
          this.db.exec('COMMIT');
          return { completed: false, inProgress: false, uncertain: true };
        }
      }
      const now = new Date().toISOString();
      this.db.prepare(`
        INSERT INTO effects (effect_key, kind, status, request, attempts, updated_at) VALUES (?, ?, 'running', ?, 1, ?)
        ON CONFLICT(effect_key) DO UPDATE SET status='running', request=excluded.request, attempts=attempts+1, error=NULL, updated_at=excluded.updated_at
      `).run(key, kind, serializedRequest, now);
      this.db.exec('COMMIT');
      return { completed: false, inProgress: false };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  completeEffect(key, response, { allowUncertain = false } = {}) {
    const statuses = allowUncertain ? "status IN ('running', 'uncertain')" : "status='running'";
    return Number(this.db.prepare(`UPDATE effects SET status='completed', response=?, error=NULL, updated_at=? WHERE effect_key=? AND ${statuses}`)
      .run(JSON.stringify(response ?? null), new Date().toISOString(), key).changes || 0) === 1;
  }

  failEffect(key, error) {
    this.db.prepare("UPDATE effects SET status='failed', error=?, updated_at=? WHERE effect_key=? AND status='running'")
      .run(String(error || '').slice(0, 500), new Date().toISOString(), key);
  }

  markEffectUncertain(key, error) {
    this.db.prepare("UPDATE effects SET status='uncertain', error=?, updated_at=? WHERE effect_key=? AND status='running'")
      .run(String(error || '').slice(0, 500), new Date().toISOString(), key);
  }

  claimCooldown(key, intervalMs) {
    const now = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare('SELECT status, updated_at FROM cooldowns WHERE cooldown_key = ?').get(key);
      const age = now - Date.parse(row?.updated_at || '');
      if ((row?.status === 'completed' && age < intervalMs) || (row?.status === 'reserved' && age < CLAIM_TTL_MS)) {
        this.db.exec('COMMIT');
        return false;
      }
      this.db.prepare(`
        INSERT INTO cooldowns (cooldown_key, status, updated_at) VALUES (?, 'reserved', ?)
        ON CONFLICT(cooldown_key) DO UPDATE SET status='reserved', updated_at=excluded.updated_at
      `).run(key, new Date(now).toISOString());
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  completeCooldown(key) {
    this.db.prepare("UPDATE cooldowns SET status='completed', updated_at=? WHERE cooldown_key=? AND status='reserved'")
      .run(new Date().toISOString(), key);
  }

  releaseCooldown(key) {
    this.db.prepare("DELETE FROM cooldowns WHERE cooldown_key=? AND status='reserved'").run(key);
  }

  forwardReportRow(row = null) {
    if (!row) return null;
    return {
      report_id: row.report_id,
      fingerprint: row.fingerprint,
      submitter_id: row.submitter_id,
      target_user_id: row.target_user_id,
      origin_type: row.origin_type,
      origin_ref: row.origin_ref,
      origin_date: Number(row.origin_date || 0),
      content_fingerprint: row.content_fingerprint,
      content_text: row.content_text,
      content_truncated: row.content_truncated === 1,
      source_chat_id: row.source_chat_id || '',
      publication_policy: row.publication_policy || '',
      assessment: row.assessment_json ? JSON.parse(row.assessment_json) : {},
      status: row.status,
      reviewer_id: row.reviewer_id,
      review_reason: row.review_reason,
      created_at: row.created_at,
      content_expires_at: row.content_expires_at,
      metadata_expires_at: row.metadata_expires_at,
      reviewed_at: row.reviewed_at || '',
      reversed_at: row.reversed_at || '',
      curation_status: row.curation_status || '',
      curation_attempts: Number(row.curation_attempts || 0),
      curation: null
    };
  }

  forwardCurationRow(row = null) {
    if (!row) return null;
    return {
      report_id: row.report_id,
      status: row.status,
      category: row.category,
      ruleset_version: row.ruleset_version,
      provenance: row.provenance,
      human_verified: row.human_verified === 1,
      reasons: row.reasons_json ? JSON.parse(row.reasons_json) : [],
      evidence_refs: row.evidence_refs_json ? JSON.parse(row.evidence_refs_json) : {},
      attempts: Number(row.attempts || 0),
      next_at: row.next_at || '',
      assessed_at: row.assessed_at,
      invalidated_at: row.invalidated_at || '',
      invalidated_reason: row.invalidated_reason || ''
    };
  }

  getForwardedCuration(reportId = '') {
    return this.forwardCurationRow(this.db.prepare('SELECT * FROM forwarded_report_curations WHERE report_id = ?')
      .get(String(reportId)));
  }

  saveForwardedCuration({
    reportId = '',
    status = 'assessed',
    category = 'insufficient_evidence',
    rulesetVersion = '',
    reasons = [],
    evidenceRefs = {},
    attempts = 1,
    nextAt = '',
    assessedAt = new Date().toISOString(),
    invalidatedReason = ''
  } = {}) {
    if (!reportId) return { saved: false, error: 'missing_report_id' };
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare(`
        INSERT INTO forwarded_report_curations (
          report_id, status, category, ruleset_version, provenance, human_verified,
          reasons_json, evidence_refs_json, attempts, next_at, assessed_at, invalidated_at, invalidated_reason
        ) VALUES (?, ?, ?, ?, 'automated_local', 0, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(report_id) DO UPDATE SET
          status=excluded.status, category=excluded.category, ruleset_version=excluded.ruleset_version,
          provenance='automated_local', human_verified=0, reasons_json=excluded.reasons_json,
          evidence_refs_json=excluded.evidence_refs_json, attempts=excluded.attempts,
          next_at=excluded.next_at, assessed_at=excluded.assessed_at,
          invalidated_at=excluded.invalidated_at, invalidated_reason=excluded.invalidated_reason
      `).run(
        String(reportId),
        String(status),
        String(category),
        String(rulesetVersion || ''),
        JSON.stringify(Array.isArray(reasons) ? reasons.slice(0, 6) : []),
        JSON.stringify(evidenceRefs && typeof evidenceRefs === 'object' ? evidenceRefs : {}),
        Number(attempts || 0),
        nextAt ? String(nextAt) : null,
        String(assessedAt),
        status === 'invalidated' ? String(assessedAt) : null,
        String(invalidatedReason || '')
      );
      this.db.exec('COMMIT');
      return { saved: true };
    } catch (error) {
      this.db.exec('ROLLBACK');
      return { saved: false, error: error instanceof Error ? error.message : String(error) };
    }
  }

  listForwardedReportsDueForCuration({ now = Date.now(), limit = 10 } = {}) {
    const nowIso = new Date(now).toISOString();
    const rows = this.db.prepare(`
      SELECT r.*, c.status AS curation_status, c.attempts AS curation_attempts
      FROM forwarded_reports r
      LEFT JOIN forwarded_report_curations c ON c.report_id = r.report_id
      WHERE r.status = 'pending' AND r.content_expires_at > ?
        AND (c.report_id IS NULL OR (c.status IN ('assessed', 'insufficient_evidence', 'error')
          AND c.next_at IS NOT NULL AND c.next_at <= ?))
      ORDER BY COALESCE(c.next_at, r.created_at) ASC
      LIMIT ?
    `).all(nowIso, nowIso, Math.max(1, Math.min(50, Number(limit) || 10)));
    return rows.map((row) => this.forwardReportRow(row));
  }

  markForwardedReportForReassessment({ reportId = '', now = Date.now() } = {}) {
    if (!reportId) return 0;
    return Number(this.db.prepare(`
      UPDATE forwarded_report_curations
      SET next_at = ?, attempts = MIN(attempts, 2)
      WHERE report_id = ? AND status IN ('assessed', 'insufficient_evidence', 'error')
    `).run(new Date(now).toISOString(), String(reportId)).changes || 0);
  }

  markForwardedReportsForReassessment({ targetUserId = '', exceptReportId = '', now = Date.now(), limit = 10 } = {}) {
    if (!targetUserId) return 0;
    const nowIso = new Date(now).toISOString();
    return Number(this.db.prepare(`
      UPDATE forwarded_report_curations SET next_at = ?
      WHERE report_id IN (
        SELECT report_id FROM forwarded_reports
        WHERE target_user_id = ? AND report_id <> ? AND status = 'pending'
        LIMIT ?
      ) AND status IN ('assessed', 'insufficient_evidence', 'error') AND attempts < 3
    `).run(nowIso, String(targetUserId), String(exceptReportId || ''), Math.max(1, Math.min(25, Number(limit) || 10))).changes || 0);
  }

  forwardedCurationStats() {
    const rows = this.db.prepare('SELECT status, category, count(*) AS n FROM forwarded_report_curations GROUP BY status, category').all();
    return rows.map((row) => ({ status: row.status, category: row.category, count: Number(row.n || 0) }));
  }

  invalidateForwardedCuration(reportId = '', { reason = '', category = 'contradicted_or_withdrawn', now = new Date().toISOString() } = {}) {
    if (!reportId) return 0;
    return Number(this.db.prepare(`
      INSERT INTO forwarded_report_curations (
        report_id, status, category, ruleset_version, provenance, human_verified,
        reasons_json, evidence_refs_json, attempts, next_at, assessed_at, invalidated_at, invalidated_reason
      ) VALUES (?, 'invalidated', ?, '', 'automated_local', 0, ?, ?, 0, NULL, ?, ?, ?)
      ON CONFLICT(report_id) DO UPDATE SET status='invalidated', category=excluded.category,
        next_at=NULL, invalidated_at=excluded.invalidated_at, invalidated_reason=excluded.invalidated_reason
    `).run(
      String(reportId),
      String(category),
      JSON.stringify([String(reason || 'Automated category invalidated.')]),
      JSON.stringify({ report_id: String(reportId) }),
      String(now),
      String(now),
      String(reason || '')
    ).changes || 0);
  }

  pruneForwardedReports({ now = Date.now(), inTransaction = false } = {}) {
    const run = () => {
      const nowIso = new Date(now).toISOString();
      const expired = this.db.prepare("UPDATE forwarded_reports SET status='expired' WHERE status='pending' AND content_expires_at <= ?").run(nowIso);
      const redacted = this.db.prepare("UPDATE forwarded_reports SET content_text='', content_truncated=0 WHERE content_text <> '' AND content_expires_at <= ?").run(nowIso);
      const invalidated = this.db.prepare(`
        UPDATE forwarded_report_curations SET status='invalidated', next_at=NULL, invalidated_at=?, invalidated_reason='content retention expired'
        WHERE report_id IN (SELECT report_id FROM forwarded_reports WHERE content_expires_at <= ?)
          AND status <> 'invalidated'
      `).run(nowIso, nowIso);
      const removed = this.db.prepare('DELETE FROM forwarded_reports WHERE metadata_expires_at <= ?').run(nowIso);
      this.db.prepare('DELETE FROM forwarded_report_curations WHERE report_id NOT IN (SELECT report_id FROM forwarded_reports)').run();
      const admissions = this.db.prepare('DELETE FROM forwarded_report_admissions WHERE admitted_at < ?')
        .run(new Date(now - 24 * 60 * 60 * 1000).toISOString());
      const outbox = this.db.prepare("DELETE FROM community_evidence_outbox WHERE status IN ('sent', 'withheld', 'error_terminal') AND created_at < ?")
        .run(new Date(now - 180 * 24 * 60 * 60 * 1000).toISOString());
      const reportEvents = this.db.prepare(`
        DELETE FROM events
        WHERE event_type IN ('forwarded_report_submitted', 'forwarded_report_reviewed',
          'forwarded_report_review_reversed', 'forwarded_report_supplement')
          AND json_extract(body, '$.payload.report_id') IS NOT NULL
          AND json_extract(body, '$.payload.report_id') NOT IN (SELECT report_id FROM forwarded_reports)
      `).run();
      if (Number(reportEvents.changes || 0) > 0) this.eventsCache = null;
      return {
        expired: Number(expired.changes || 0),
        redacted: Number(redacted.changes || 0),
        invalidatedCurations: Number(invalidated.changes || 0),
        removed: Number(removed.changes || 0),
        admissionsRemoved: Number(admissions.changes || 0),
        outboxRemoved: Number(outbox.changes || 0),
        reportEventsRemoved: Number(reportEvents.changes || 0)
      };
    };
    if (inTransaction) return run();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = run();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  precheckForwardedReport({ fingerprint = '', submitterId = '', targetUserId = '', limits = {}, now = Date.now() } = {}) {
    const settings = {
      burstWindowMs: 10 * 60 * 1000,
      burstMax: 3,
      submitterDailyMax: 10,
      targetDailyMax: 5,
      globalDailyMax: 100,
      pendingMax: 200,
      ...limits
    };
    const dayMs = 24 * 60 * 60 * 1000;
    const existing = fingerprint
      ? this.db.prepare('SELECT * FROM forwarded_reports WHERE fingerprint = ?').get(fingerprint)
      : null;
    if (existing) {
      return { allowed: false, duplicate: true, reason: 'duplicate', reportId: existing.report_id, report: this.forwardReportRow(existing) };
    }
    const pending = Number(this.db.prepare("SELECT count(*) AS n FROM forwarded_reports WHERE status='pending' AND content_expires_at > ?")
      .get(new Date(now).toISOString()).n || 0);
    if (pending >= settings.pendingMax) {
      return { allowed: false, duplicate: false, reason: 'queue_full', retryAfterMs: 60 * 60 * 1000 };
    }
    const buckets = [
      {
        reason: 'submitter_burst',
        windowMs: settings.burstWindowMs,
        max: settings.burstMax,
        count: () => Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
          .get(String(submitterId), new Date(now - settings.burstWindowMs).toISOString()).n || 0),
        earliest: () => this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
          .get(String(submitterId), new Date(now - settings.burstWindowMs).toISOString())?.first
      },
      {
        reason: 'submitter_daily',
        windowMs: dayMs,
        max: settings.submitterDailyMax,
        count: () => Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
          .get(String(submitterId), new Date(now - dayMs).toISOString()).n || 0),
        earliest: () => this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
          .get(String(submitterId), new Date(now - dayMs).toISOString())?.first
      },
      {
        reason: 'global_daily',
        windowMs: dayMs,
        max: settings.globalDailyMax,
        count: () => Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE admitted_at > ?')
          .get(new Date(now - dayMs).toISOString()).n || 0),
        earliest: () => this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE admitted_at > ?')
          .get(new Date(now - dayMs).toISOString())?.first
      }
    ];
    if (targetUserId) {
      buckets.push({
        reason: 'target_daily',
        windowMs: dayMs,
        max: settings.targetDailyMax,
        count: () => Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE target_user_id = ? AND admitted_at > ?')
          .get(String(targetUserId), new Date(now - dayMs).toISOString()).n || 0),
        earliest: () => this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE target_user_id = ? AND admitted_at > ?')
          .get(String(targetUserId), new Date(now - dayMs).toISOString())?.first
      });
    }
    for (const bucket of buckets) {
      if (bucket.count() < bucket.max) continue;
      const first = Date.parse(bucket.earliest() || '');
      return {
        allowed: false,
        duplicate: false,
        reason: bucket.reason,
        retryAfterMs: Number.isFinite(first) ? Math.max(1000, first + bucket.windowMs - now) : bucket.windowMs
      };
    }
    return { allowed: true, duplicate: false, reason: '', retryAfterMs: 0 };
  }

  admitForwardedReport({ report = {}, limits = {}, now = Date.now() } = {}) {
    const settings = {
      burstWindowMs: 10 * 60 * 1000,
      burstMax: 3,
      submitterDailyMax: 10,
      targetDailyMax: 5,
      globalDailyMax: 100,
      pendingMax: 200,
      maxContentChars: 4096,
      rawContentTtlMs: 30 * 24 * 60 * 60 * 1000,
      metadataTtlMs: 180 * 24 * 60 * 60 * 1000,
      ...limits
    };
    const nowIso = new Date(now).toISOString();
    const dayMs = 24 * 60 * 60 * 1000;
    this.db.exec('BEGIN IMMEDIATE');
    let committed = false;
    try {
      this.pruneForwardedReports({ now, inTransaction: true });
      const existing = this.db.prepare('SELECT * FROM forwarded_reports WHERE fingerprint = ?').get(report.fingerprint);
      if (existing) {
        this.db.exec('COMMIT');
        committed = true;
        return { accepted: false, duplicate: true, reason: 'duplicate', reportId: existing.report_id, report: this.forwardReportRow(existing) };
      }
      const pending = Number(this.db.prepare("SELECT count(*) AS n FROM forwarded_reports WHERE status='pending'").get().n || 0);
      if (pending >= settings.pendingMax) {
        this.db.exec('COMMIT');
        committed = true;
        return { accepted: false, duplicate: false, reason: 'queue_full', retryAfterMs: 60 * 60 * 1000 };
      }
      const burstSince = new Date(now - settings.burstWindowMs).toISOString();
      const daySince = new Date(now - dayMs).toISOString();
      const buckets = [
        {
          reason: 'submitter_burst',
          windowMs: settings.burstWindowMs,
          max: settings.burstMax,
          count: Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
            .get(String(report.submitterId), burstSince).n || 0),
          first: this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
            .get(String(report.submitterId), burstSince)?.first
        },
        {
          reason: 'submitter_daily',
          windowMs: dayMs,
          max: settings.submitterDailyMax,
          count: Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
            .get(String(report.submitterId), daySince).n || 0),
          first: this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE submitter_id = ? AND admitted_at > ?')
            .get(String(report.submitterId), daySince)?.first
        },
        {
          reason: 'global_daily',
          windowMs: dayMs,
          max: settings.globalDailyMax,
          count: Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE admitted_at > ?').get(daySince).n || 0),
          first: this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE admitted_at > ?').get(daySince)?.first
        }
      ];
      if (report.targetUserId) {
        buckets.push({
          reason: 'target_daily',
          windowMs: dayMs,
          max: settings.targetDailyMax,
          count: Number(this.db.prepare('SELECT count(*) AS n FROM forwarded_report_admissions WHERE target_user_id = ? AND admitted_at > ?')
            .get(String(report.targetUserId), daySince).n || 0),
          first: this.db.prepare('SELECT MIN(admitted_at) AS first FROM forwarded_report_admissions WHERE target_user_id = ? AND admitted_at > ?')
            .get(String(report.targetUserId), daySince)?.first
        });
      }
      for (const bucket of buckets) {
        if (bucket.count < bucket.max) continue;
        const first = Date.parse(bucket.first || '');
        this.db.exec('COMMIT');
        committed = true;
        return {
          accepted: false,
          duplicate: false,
          reason: bucket.reason,
          retryAfterMs: Number.isFinite(first) ? Math.max(1000, first + bucket.windowMs - now) : bucket.windowMs
        };
      }
      const contentExpiresAt = new Date(now + settings.rawContentTtlMs).toISOString();
      const metadataExpiresAt = new Date(now + settings.metadataTtlMs).toISOString();
      const inserted = this.db.prepare(`
        INSERT INTO forwarded_reports (
          report_id, fingerprint, submitter_id, target_user_id, origin_type, origin_ref, origin_date,
          content_fingerprint, content_text, content_truncated, source_chat_id, publication_policy, assessment_json, status,
          created_at, content_expires_at, metadata_expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
      `).run(
        report.reportId,
        report.fingerprint,
        String(report.submitterId),
        String(report.targetUserId || ''),
        String(report.originType || 'missing'),
        String(report.originRef || ''),
        Number(report.originDate || 0),
        String(report.contentFingerprint || ''),
        String(report.contentText || '').slice(0, settings.maxContentChars),
        report.contentTruncated === true ? 1 : 0,
        String(report.sourceChatId || ''),
        String(report.publicationPolicy || ''),
        JSON.stringify(report.assessment || {}),
        nowIso,
        contentExpiresAt,
        metadataExpiresAt
      );
      if (Number(inserted.changes || 0) !== 1) throw new Error('forwarded report insert was ignored');
      this.db.prepare('INSERT INTO forwarded_report_admissions (report_id, submitter_id, target_user_id, admitted_at) VALUES (?, ?, ?, ?)')
        .run(report.reportId, String(report.submitterId), String(report.targetUserId || ''), nowIso);
      this.db.exec('COMMIT');
      committed = true;
      return {
        accepted: true,
        duplicate: false,
        reason: '',
        reportId: report.reportId,
        status: 'pending',
        contentExpiresAt,
        metadataExpiresAt
      };
    } catch (error) {
      if (!committed) this.db.exec('ROLLBACK');
      return { accepted: false, duplicate: false, reason: 'storage_error', error: error instanceof Error ? error.message : String(error) };
    }
  }

  getForwardedReport(reference = '') {
    const value = String(reference || '').trim();
    if (!value) return { found: false, ambiguous: false, report: null };
    const exact = this.db.prepare('SELECT * FROM forwarded_reports WHERE report_id = ?').get(value);
    if (exact) return { found: true, ambiguous: false, report: this.withForwardedCuration(this.forwardReportRow(exact)) };
    if (!/^fwd_[a-f0-9]{4,}$/i.test(value)) return { found: false, ambiguous: false, report: null };
    const rows = this.db.prepare('SELECT * FROM forwarded_reports WHERE report_id LIKE ? LIMIT 2').all(`${value}%`);
    if (rows.length > 1) return { found: false, ambiguous: true, report: null };
    return rows.length === 1
      ? { found: true, ambiguous: false, report: this.withForwardedCuration(this.forwardReportRow(rows[0])) }
      : { found: false, ambiguous: false, report: null };
  }

  withForwardedCuration(report = null) {
    if (!report) return report;
    return { ...report, curation: this.getForwardedCuration(report.report_id) };
  }

  listForwardedReports({ status = 'pending', limit = 10 } = {}) {
    const rows = this.db.prepare('SELECT * FROM forwarded_reports WHERE status = ? ORDER BY created_at DESC LIMIT ?')
      .all(String(status), Math.max(1, Math.min(50, Number(limit) || 10)));
    return rows.map((row) => this.withForwardedCuration(this.forwardReportRow(row)));
  }

  reviewedOutcomesForSubmitter(submitterId = '') {
    const rows = this.db.prepare(`
      SELECT status, count(*) AS n FROM forwarded_reports
      WHERE submitter_id = ? AND status IN ('substantiated', 'unsubstantiated', 'false_report')
      GROUP BY status
    `).all(String(submitterId));
    const counts = { substantiated: 0, unsubstantiated: 0, falseReports: 0 };
    for (const row of rows) {
      if (row.status === 'substantiated') counts.substantiated = Number(row.n || 0);
      if (row.status === 'unsubstantiated') counts.unsubstantiated = Number(row.n || 0);
      if (row.status === 'false_report') counts.falseReports = Number(row.n || 0);
    }
    return counts;
  }

  substantiatedReportsForTarget(targetUserId = '') {
    if (!targetUserId) return 0;
    return Number(this.db.prepare("SELECT count(*) AS n FROM forwarded_reports WHERE target_user_id = ? AND status = 'substantiated'")
      .get(String(targetUserId)).n || 0);
  }

  listForwardedReportsForTarget(targetUserId = '', { limit = 20 } = {}) {
    if (!targetUserId) return [];
    const rows = this.db.prepare('SELECT * FROM forwarded_reports WHERE target_user_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(String(targetUserId), Math.max(1, Math.min(50, Number(limit) || 20)));
    return rows.map((row) => this.withForwardedCuration(this.forwardReportRow(row)));
  }

  getCommunityShareConsent(chatId = '') {
    const row = this.db.prepare('SELECT share_consent FROM community_settings WHERE chat_id = ?').get(String(chatId || ''));
    return row ? row.share_consent === 1 : null;
  }

  setCommunityShareConsent({ chatId = '', consent = false, updatedBy = '', now = Date.now() } = {}) {
    const id = String(chatId || '');
    if (!id) return { ok: false, error: 'missing_chat' };
    this.db.prepare(`
      INSERT INTO community_settings (chat_id, share_consent, updated_by, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(chat_id) DO UPDATE SET share_consent=excluded.share_consent, updated_by=excluded.updated_by, updated_at=excluded.updated_at
    `).run(id, consent === true ? 1 : 0, String(updatedBy || '').slice(0, 64), new Date(now).toISOString());
    return { ok: true, chatId: id, consent: consent === true };
  }

  enqueueCommunityEvidence({ outboxId = '', record = {}, scopeChatId = '', publicationBasis = '', sourceReportId = '', now = Date.now() } = {}) {
    const id = String(outboxId || '');
    if (!id) return { inserted: false, error: 'missing_outbox_id' };
    const nowIso = new Date(now).toISOString();
    const result = this.db.prepare(`
      INSERT OR IGNORE INTO community_evidence_outbox (
        outbox_id, claim_id, revision, state, scope_chat_id, publication_basis, source_report_id,
        record_json, status, attempts, next_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)
    `).run(
      id,
      String(record.claim_id || ''),
      Number(record.revision || 1),
      String(record.state || 'active'),
      String(scopeChatId || ''),
      String(publicationBasis || ''),
      String(sourceReportId || ''),
      JSON.stringify(record),
      nowIso,
      nowIso,
      nowIso
    );
    return { inserted: Number(result.changes || 0) === 1 };
  }

  communityEvidenceRow(row = null) {
    if (!row) return null;
    return {
      outbox_id: row.outbox_id,
      claim_id: row.claim_id,
      revision: Number(row.revision || 0),
      state: row.state,
      scope_chat_id: row.scope_chat_id,
      publication_basis: row.publication_basis || '',
      source_report_id: row.source_report_id || '',
      record: row.record_json ? JSON.parse(row.record_json) : {},
      status: row.status,
      attempts: Number(row.attempts || 0),
      next_at: row.next_at || '',
      last_error: row.last_error || '',
      dkg_ref: row.dkg_ref || '',
      created_at: row.created_at,
      updated_at: row.updated_at,
      sent_at: row.sent_at || '',
      withheld_at: row.withheld_at || ''
    };
  }

  latestCommunityEvidenceForClaim(claimId = '') {
    if (!claimId) return null;
    return this.communityEvidenceRow(this.db.prepare(
      'SELECT * FROM community_evidence_outbox WHERE claim_id = ? ORDER BY revision DESC, created_at DESC LIMIT 1'
    ).get(String(claimId)));
  }

  latestSentCommunityEvidenceForClaim(claimId = '', exceptOutboxId = '') {
    if (!claimId) return null;
    return this.communityEvidenceRow(this.db.prepare(`
      SELECT * FROM community_evidence_outbox
      WHERE claim_id = ? AND status = 'sent' AND outbox_id <> ?
      ORDER BY revision DESC, sent_at DESC LIMIT 1
    `).get(String(claimId), String(exceptOutboxId || '')));
  }

  listCommunityEvidenceDue({ now = Date.now(), limit = 5 } = {}) {
    const nowIso = new Date(now).toISOString();
    const rows = this.db.prepare(`
      SELECT * FROM community_evidence_outbox
      WHERE ((status IN ('pending', 'error') AND next_at <> '' AND next_at <= ?)
        OR (status = 'sending' AND updated_at <= ?))
      ORDER BY created_at ASC LIMIT ?
    `).all(nowIso, new Date(now - 10 * 60 * 1000).toISOString(), Math.max(1, Math.min(20, Number(limit) || 5)));
    return rows.map((row) => this.communityEvidenceRow(row));
  }

  claimCommunityEvidence({ outboxId = '', now = Date.now() } = {}) {
    const nowIso = new Date(now).toISOString();
    const staleIso = new Date(now - 10 * 60 * 1000).toISOString();
    const result = this.db.prepare(`
      UPDATE community_evidence_outbox SET status='sending', updated_at=?
      WHERE outbox_id=? AND (status IN ('pending', 'error')
        OR (status='sending' AND updated_at <= ?))
    `).run(nowIso, String(outboxId), staleIso);
    return Number(result.changes || 0) === 1;
  }

  completeCommunityEvidence({ outboxId = '', reference = '', note = '', now = Date.now() } = {}) {
    const nowIso = new Date(now).toISOString();
    this.db.prepare(`
      UPDATE community_evidence_outbox
      SET status='sent', sent_at=?, updated_at=?, dkg_ref=?, last_error=?
      WHERE outbox_id=? AND status='sending'
    `).run(nowIso, nowIso, String(reference || '').slice(0, 500), String(note || '').slice(0, 500), String(outboxId));
  }

  markCommunityEvidenceWithheld({ outboxId = '', reason = '', now = Date.now() } = {}) {
    const nowIso = new Date(now).toISOString();
    this.db.prepare(`
      UPDATE community_evidence_outbox
      SET status='withheld', withheld_at=?, updated_at=?, last_error=?
      WHERE outbox_id=? AND status IN ('pending', 'error', 'sending')
    `).run(nowIso, nowIso, String(reason || '').slice(0, 500), String(outboxId));
  }

  failCommunityEvidence({ outboxId = '', error = '', terminal = false, nextAt = '', now = Date.now() } = {}) {
    const nowIso = new Date(now).toISOString();
    this.db.prepare(`
      UPDATE community_evidence_outbox
      SET status=?, attempts=attempts+1, last_error=?, next_at=?, updated_at=?
      WHERE outbox_id=? AND status IN ('pending', 'error', 'sending')
    `).run(terminal ? 'error_terminal' : 'error', String(error || '').slice(0, 500), terminal ? '' : String(nextAt || nowIso), nowIso, String(outboxId));
  }

  communityEvidenceStats() {
    const rows = this.db.prepare('SELECT status, count(*) AS n FROM community_evidence_outbox GROUP BY status').all();
    return Object.fromEntries(rows.map((row) => [row.status, Number(row.n || 0)]));
  }

  decideForwardedReport({ reportId = '', decision = '', reviewerId = '', reason = '', now = Date.now() } = {}) {
    const statuses = { substantiated: 'substantiated', unsubstantiated: 'unsubstantiated', false: 'false_report' };
    const nextStatus = statuses[decision];
    if (!nextStatus) return { ok: false, error: 'invalid_decision' };
    const nowIso = new Date(now).toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare('SELECT * FROM forwarded_reports WHERE report_id = ?').get(String(reportId));
      if (!row) {
        this.db.exec('COMMIT');
        return { ok: false, error: 'not_found' };
      }
      if (row.status !== 'pending') {
        this.db.exec('COMMIT');
        return { ok: false, error: row.status === 'expired' ? 'expired' : 'already_reviewed', report: this.forwardReportRow(row) };
      }
      if (Date.parse(row.content_expires_at || '') <= now) {
        this.db.prepare("UPDATE forwarded_reports SET status='expired', content_text='' WHERE report_id = ? AND status='pending'").run(String(reportId));
        this.db.exec('COMMIT');
        return { ok: false, error: 'expired' };
      }
      const update = this.db.prepare(`
        UPDATE forwarded_reports SET status = ?, reviewer_id = ?, review_reason = ?, reviewed_at = ?
        WHERE report_id = ? AND status = 'pending'
      `).run(nextStatus, String(reviewerId), String(reason || '').slice(0, 500), nowIso, String(reportId));
      if (Number(update.changes || 0) !== 1) throw new Error('forwarded report decision lost a race');
      if (nextStatus === 'false_report') {
        this.invalidateForwardedCuration(reportId, {
          reason: 'Human review marked the report false; automated category invalidated.',
          category: 'contradicted_or_withdrawn',
          now: nowIso
        });
      }
      this.db.exec('COMMIT');
      return { ok: true, priorStatus: 'pending', status: nextStatus, reportId: String(reportId) };
    } catch (error) {
      this.db.exec('ROLLBACK');
      return { ok: false, error: 'storage_error', detail: error instanceof Error ? error.message : String(error) };
    }
  }

  reverseForwardedReport({ reportId = '', reviewerId = '', reason = '', now = Date.now() } = {}) {
    const nowIso = new Date(now).toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare('SELECT * FROM forwarded_reports WHERE report_id = ?').get(String(reportId));
      if (!row) {
        this.db.exec('COMMIT');
        return { ok: false, error: 'not_found' };
      }
      if (!['substantiated', 'unsubstantiated', 'false_report'].includes(row.status)) {
        this.db.exec('COMMIT');
        return { ok: false, error: row.status === 'reversed' ? 'already_reversed' : 'not_reviewed', report: this.forwardReportRow(row) };
      }
      const update = this.db.prepare(`
        UPDATE forwarded_reports SET status = 'reversed', reviewer_id = ?, review_reason = ?, reversed_at = ?
        WHERE report_id = ? AND status = ?
      `).run(String(reviewerId), String(reason || '').slice(0, 500), nowIso, String(reportId), row.status);
      if (Number(update.changes || 0) !== 1) throw new Error('forwarded report reversal lost a race');
      this.invalidateForwardedCuration(reportId, {
        reason: 'Human review reversed the prior decision; automated category invalidated.',
        category: 'contradicted_or_withdrawn',
        now: nowIso
      });
      this.db.exec('COMMIT');
      return { ok: true, priorStatus: row.status, status: 'reversed', reportId: String(reportId) };
    } catch (error) {
      this.db.exec('ROLLBACK');
      return { ok: false, error: 'storage_error', detail: error instanceof Error ? error.message : String(error) };
    }
  }

  incrementMetric(name, amount = 1) {
    this.db.prepare('INSERT INTO metrics (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value').run(name, Number(amount));
  }

  rememberMessage(chatId, userId, messageId, details = {}) {
    const normalizedChatId = String(chatId);
    const normalizedUserId = String(userId);
    const now = new Date();
    const messageDate = Number(details.date);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare(`
        INSERT INTO observed_messages (chat_id, user_id, message_id, observed_at, text, caption, has_media, message_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(chat_id, user_id, message_id) DO UPDATE SET
          text = COALESCE(NULLIF(excluded.text, ''), observed_messages.text),
          caption = COALESCE(NULLIF(excluded.caption, ''), observed_messages.caption),
          has_media = MAX(observed_messages.has_media, excluded.has_media),
          message_date = COALESCE(excluded.message_date, observed_messages.message_date)
      `).run(
        normalizedChatId,
        normalizedUserId,
        Number(messageId),
        now.toISOString(),
        boundedMessageText(details.text),
        boundedMessageText(details.caption),
        details.hasMedia === true ? 1 : 0,
        Number.isFinite(messageDate) && messageDate > 0 ? messageDate : null
      );
      this.db.prepare(`
        DELETE FROM observed_messages
        WHERE chat_id = ? AND user_id = ? AND message_id NOT IN (
          SELECT message_id FROM observed_messages
          WHERE chat_id = ? AND user_id = ?
          ORDER BY observed_at DESC, message_id DESC
          LIMIT ?
        )
      `).run(normalizedChatId, normalizedUserId, normalizedChatId, normalizedUserId, OBSERVED_MESSAGE_MAX_PER_USER);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    this.maybePruneExpiredContext();
  }

  maybePruneExpiredContext({ now = Date.now(), force = false } = {}) {
    if (!force && now - this.lastContextPruneAt < BAN_CONTEXT_PRUNE_INTERVAL_MS) return { observedMessages: 0, banContexts: 0 };
    this.lastContextPruneAt = now;
    return {
      observedMessages: this.pruneExpiredObservedMessages(),
      banContexts: this.pruneBanContextText(),
      riskChecks: this.pruneRiskChecks({ now })
    };
  }

  pruneExpiredObservedMessages(maxAgeMs = OBSERVED_MESSAGE_TTL_MS) {
    const result = this.db.prepare('DELETE FROM observed_messages WHERE observed_at < ?')
      .run(new Date(Date.now() - maxAgeMs).toISOString());
    return Number(result.changes || 0);
  }

  recentMessages(chatId, userId, { before, since, limit = 8 } = {}) {
    const beforeSeconds = Number(before);
    const sinceSeconds = Number(since);
    if (!Number.isFinite(beforeSeconds)) return [];
    return this.db.prepare(`
      SELECT chat_id, message_id, text, caption, has_media, message_date, observed_at
      FROM observed_messages
      WHERE chat_id = ? AND user_id = ? AND message_date IS NOT NULL
        AND message_date <= ? AND message_date >= ? AND observed_at >= ?
      ORDER BY message_date DESC, message_id DESC
      LIMIT ?
    `).all(
      String(chatId),
      String(userId),
      beforeSeconds,
      Number.isFinite(sinceSeconds) ? sinceSeconds : beforeSeconds,
      new Date(Date.now() - OBSERVED_MESSAGE_TTL_MS).toISOString(),
      Math.min(OBSERVED_MESSAGE_MAX_PER_USER, Math.max(1, Number(limit) || 8))
    ).map((row) => ({
      chat_id: String(row.chat_id),
      message_id: Number(row.message_id),
      text: String(row.text || ''),
      caption: String(row.caption || ''),
      has_media: Number(row.has_media) === 1,
      message_date: Number(row.message_date),
      observed_at: row.observed_at
    }));
  }

  // Same retention and bounds as recentMessages, but across every chat this bot
  // observed. A banned user's posts in other watched groups are the main clue
  // for cross-group campaigns. Opted-out source chats are excluded before the
  // limit is applied so they cannot crowd out permitted context.
  recentMessagesAcrossChats(userId, { before, since, limit = 8, excludeChatIds = [] } = {}) {
    const beforeSeconds = Number(before);
    const sinceSeconds = Number(since);
    if (!Number.isFinite(beforeSeconds)) return [];
    const excluded = [...new Set((Array.isArray(excludeChatIds) ? excludeChatIds : []).map((value) => String(value)))];
    const exclusion = excluded.length ? `AND chat_id NOT IN (${excluded.map(() => '?').join(', ')})` : '';
    return this.db.prepare(`
      SELECT chat_id, message_id, text, caption, has_media, message_date, observed_at
      FROM observed_messages
      WHERE user_id = ? AND message_date IS NOT NULL
        AND message_date <= ? AND message_date >= ? AND observed_at >= ?
        ${exclusion}
      ORDER BY message_date DESC, message_id DESC
      LIMIT ?
    `).all(
      String(userId),
      beforeSeconds,
      Number.isFinite(sinceSeconds) ? sinceSeconds : beforeSeconds,
      new Date(Date.now() - OBSERVED_MESSAGE_TTL_MS).toISOString(),
      ...excluded,
      Math.min(OBSERVED_MESSAGE_MAX_PER_USER, Math.max(1, Number(limit) || 8))
    ).map((row) => ({
      chat_id: String(row.chat_id),
      message_id: Number(row.message_id),
      text: String(row.text || ''),
      caption: String(row.caption || ''),
      has_media: Number(row.has_media) === 1,
      message_date: Number(row.message_date),
      observed_at: row.observed_at
    }));
  }

  recentObservedMessages({ chatId = '', since = 0, limit = 500, excludeChatIds = [] } = {}) {
    this.maybePruneExpiredContext?.();
    const boundedLimit = Math.min(1000, Math.max(1, Number(limit) || 500));
    const sinceNum = Number(since) || 0;
    const sinceSeconds = sinceNum > 1e12 ? Math.floor(sinceNum / 1000) : sinceNum;
    const retentionCutoffIso = new Date(Date.now() - OBSERVED_MESSAGE_TTL_MS).toISOString();
    const sinceIso = sinceSeconds > 0 ? new Date(sinceSeconds * 1000).toISOString() : '';
    const effectiveObservedCutoff = sinceIso && sinceIso > retentionCutoffIso ? sinceIso : retentionCutoffIso;
    const excluded = [...new Set((Array.isArray(excludeChatIds) ? excludeChatIds : []).map((value) => String(value)).filter(Boolean))];
    const clauses = ['(observed_at >= ? OR (message_date IS NOT NULL AND message_date >= ?))', 'observed_at >= ?'];
    const params = [effectiveObservedCutoff, sinceSeconds > 0 ? sinceSeconds : 0, retentionCutoffIso];
    if (chatId) {
      clauses.push('chat_id = ?');
      params.push(String(chatId));
    }
    if (excluded.length) {
      clauses.push(`chat_id NOT IN (${excluded.map(() => '?').join(', ')})`);
      params.push(...excluded);
    }
    params.push(boundedLimit);
    return this.db.prepare(`
      SELECT chat_id, user_id, message_id, text, caption, has_media, message_date, observed_at
      FROM observed_messages
      WHERE ${clauses.join(' AND ')}
      ORDER BY COALESCE(message_date, 0) DESC, observed_at DESC, message_id DESC
      LIMIT ?
    `).all(...params).map((row) => ({
      chat_id: String(row.chat_id),
      user_id: String(row.user_id),
      message_id: Number(row.message_id),
      text: String(row.text || ''),
      caption: String(row.caption || ''),
      has_media: Number(row.has_media) === 1,
      message_date: row.message_date ? Number(row.message_date) : 0,
      observed_at: row.observed_at
    }));
  }

  pruneBanContextText(maxAgeMs = OBSERVED_MESSAGE_TTL_MS) {
    const cutoff = new Date(Date.now() - maxAgeMs).toISOString();
    const rows = this.db.prepare(`
      SELECT sequence, body FROM events
      WHERE event_type = 'ban_executed'
        AND timestamp < ?
        AND body LIKE '%"ban_context"%'
        AND body NOT LIKE '%"text_redacted":true%'
    `).all(cutoff);
    if (!rows.length) return 0;
    const updateStmt = this.db.prepare('UPDATE events SET body = ? WHERE sequence = ?');
    const changed = this.withTransaction(() => {
      let count = 0;
      for (const row of rows) {
        const event = JSON.parse(row.body);
        const messages = event.payload?.ban_context?.messages;
        if (!Array.isArray(messages)) continue;
        const needsRedaction = messages.some(
          (message) => message.text || message.caption || message.entities?.length || message.caption_entities?.length
        );
        if (!needsRedaction) continue;
        event.payload.ban_context.messages = messages.map((message) => {
          const next = {
            ...message,
            text: '',
            caption: '',
            text_redacted: true
          };
          if (Array.isArray(message.entities)) next.entities = [];
          if (Array.isArray(message.caption_entities)) next.caption_entities = [];
          return next;
        });
        event.payload.ban_context.text_redacted = true;
        updateStmt.run(JSON.stringify(event), row.sequence);
        count += 1;
      }
      return count;
    });
    if (changed) this.eventsCache = null;
    return changed;
  }

  knownMessageIds(chatId, userId) {
    const cutoff = new Date(Date.now() - OBSERVED_MESSAGE_TTL_MS).toISOString();
    return this.db.prepare('SELECT message_id FROM observed_messages WHERE chat_id = ? AND user_id = ? AND observed_at >= ? ORDER BY message_id')
      .all(String(chatId), String(userId), cutoff).map((row) => Number(row.message_id));
  }

  withTransaction(fn) {
    if (this.transactionDepth > 0) return fn();
    this.db.exec('BEGIN IMMEDIATE');
    this.transactionDepth = (this.transactionDepth || 0) + 1;
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback errors so the underlying error propagates.
      }
      throw error;
    } finally {
      this.transactionDepth = Math.max(0, (this.transactionDepth || 1) - 1);
    }
  }

  findById(id) {
    if (!id) return null;
    const row = this.db.prepare('SELECT body FROM events WHERE id = ? LIMIT 1').get(String(id));
    return row ? JSON.parse(row.body) : null;
  }

  latestByType(eventType, predicate = null) {
    if (!eventType) return null;
    if (!predicate) {
      const row = this.db.prepare('SELECT body FROM events WHERE event_type = ? ORDER BY sequence DESC LIMIT 1').get(String(eventType));
      return row ? JSON.parse(row.body) : null;
    }
    const rows = this.db.prepare('SELECT body FROM events WHERE event_type = ? ORDER BY sequence DESC').all(String(eventType));
    for (const row of rows) {
      const event = JSON.parse(row.body);
      if (predicate(event)) return event;
    }
    return null;
  }

  byTypes(eventTypes = [], { since = '', limit = 0, order = 'asc' } = {}) {
    const types = (Array.isArray(eventTypes) ? eventTypes : [eventTypes]).map((value) => String(value || '')).filter(Boolean);
    if (!types.length) return [];
    const placeholders = types.map(() => '?').join(', ');
    const params = [...types];
    let sql = `SELECT body FROM events WHERE event_type IN (${placeholders})`;
    if (since) {
      sql += ' AND timestamp >= ?';
      params.push(String(since));
    }
    sql += String(order).toLowerCase() === 'desc' ? ' ORDER BY sequence DESC' : ' ORDER BY sequence ASC';
    if (Number(limit) > 0) {
      sql += ' LIMIT ?';
      params.push(Math.floor(Number(limit)));
    }
    return this.db.prepare(sql).all(...params).map((row) => JSON.parse(row.body));
  }

  eventsByTypes(types = [], { since = '', limit = 0 } = {}) {
    const list = [...new Set((Array.isArray(types) ? types : []).map((t) => String(t || '').trim()).filter(Boolean))];
    if (!list.length) return [];
    const placeholders = list.map(() => '?').join(', ');
    let sql = `SELECT body FROM events WHERE event_type IN (${placeholders})`;
    if (since) sql += ' AND timestamp >= ?';
    sql += ' ORDER BY sequence';
    if (Number(limit) > 0) sql += ' LIMIT ?';
    const params = [...list, ...(since ? [since] : []), ...(Number(limit) > 0 ? [Number(limit)] : [])];
    return this.db.prepare(sql).all(...params).map((row) => JSON.parse(row.body));
  }

  countByType() {
    const rows = this.db.prepare('SELECT event_type, COUNT(*) AS count FROM events GROUP BY event_type').all();
    return Object.fromEntries(rows.map((r) => [r.event_type || 'unknown', Number(r.count || 0)]));
  }

  storageStats() {
    let dbBytes = 0;
    try { dbBytes = statSync(this.path).size; } catch { dbBytes = 0; }
    let walBytes = 0;
    try { walBytes = statSync(`${this.path}-wal`).size; } catch { walBytes = 0; }
    const countsByType = this.countByType();
    const totalEvents = Object.values(countsByType).reduce((sum, n) => sum + Number(n || 0), 0);
    const observedMessages = Number(this.db.prepare('SELECT COUNT(*) AS c FROM observed_messages').get()?.c || 0);
    const outboxRows = this.db.prepare('SELECT status, COUNT(*) AS c FROM community_evidence_outbox GROUP BY status').all();
    const outboxByStatus = Object.fromEntries(outboxRows.map((r) => [r.status || 'unknown', Number(r.c || 0)]));
    return { dbBytes, walBytes, totalEvents, countsByType, observedMessages, outboxByStatus };
  }

  pruneRiskChecks({ now = Date.now(), zeroConfidenceMaxAgeMs = RISK_CHECK_ZERO_TTL_MS, lowConfidenceMaxAgeMs = RISK_CHECK_LOW_TTL_MS, maxKeep = RISK_CHECK_MAX_ROWS } = {}) {
    return this.withTransaction(() => {
      const zeroCutoff = new Date(now - zeroConfidenceMaxAgeMs).toISOString();
      const lowCutoff = new Date(now - lowConfidenceMaxAgeMs).toISOString();
      const r1 = this.db.prepare("DELETE FROM events WHERE event_type = 'risk_check' AND timestamp < ? AND CAST(COALESCE(json_extract(body, '$.payload.confidence'), 0) AS INTEGER) <= 0").run(zeroCutoff);
      const r2 = this.db.prepare("DELETE FROM events WHERE event_type = 'risk_check' AND timestamp < ? AND CAST(COALESCE(json_extract(body, '$.payload.confidence'), 0) AS INTEGER) < 60").run(lowCutoff);
      const keepLimit = Math.max(0, Math.floor(Number(maxKeep)));
      const r3 = this.db.prepare("DELETE FROM events WHERE event_type = 'risk_check' AND sequence NOT IN (SELECT sequence FROM events WHERE event_type = 'risk_check' ORDER BY sequence DESC LIMIT ?)").run(keepLimit);
      const capDeleted = Number(r3.changes || 0);
      const totalDeleted = Number(r1.changes || 0) + Number(r2.changes || 0) + capDeleted;
      if (totalDeleted > 0) {
        this.eventsCache = null;
        this.eventsDataVersion = null;
        this.incrementMetric('risk_checks_pruned', totalDeleted);
      }
      return totalDeleted;
    });
  }

  pruneOldRiskChecks(maxAgeMs = 30 * 24 * 60 * 60 * 1000) {
    const ttl = Number(maxAgeMs);
    if (!Number.isFinite(ttl) || ttl <= 0) return 0;
    const cutoff = new Date(Date.now() - ttl).toISOString();
    const result = this.db.prepare("DELETE FROM events WHERE event_type = 'risk_check' AND timestamp < ?").run(cutoff);
    const changes = Number(result.changes || 0);
    if (changes > 0) {
      this.eventsCache = null;
      this.eventsDataVersion = null;
    }
    return changes;
  }

  close() {
    this.eventsCache = null;
    this.eventsDataVersion = null;
    if (this.db?.isOpen === false) return;
    try {
      this.db?.close?.();
    } catch {
      // Ignore already-closed handle during shutdown cleanup.
    }
  }

  forgetMessage(chatId, userId, messageId) {
    this.db.prepare('DELETE FROM observed_messages WHERE chat_id = ? AND user_id = ? AND message_id = ?')
      .run(String(chatId), String(userId), Number(messageId));
  }

  metrics() {
    return Object.fromEntries(this.db.prepare('SELECT name, value FROM metrics ORDER BY name').all().map((row) => [row.name, Number(row.value)]));
  }

  stats(days = 7) {
    const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    const events = this.all().filter((event) => new Date(event.timestamp).getTime() >= cutoff);
    const byType = {};
    const byEventType = {};
    let highConfidence = 0;
    for (const event of events) {
      const key = event.payload?.scam_type || event.event_type || 'unknown';
      byType[key] = (byType[key] || 0) + 1;
      byEventType[event.event_type || 'unknown'] = (byEventType[event.event_type || 'unknown'] || 0) + 1;
      if (Number(event.payload?.confidence || 0) >= 85) highConfidence += 1;
    }
    return { total: events.length, byType, byEventType, highConfidence };
  }
}
