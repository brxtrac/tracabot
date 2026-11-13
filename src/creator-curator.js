import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, writeSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createPublicKey, randomUUID } from 'node:crypto';
import {
  CREATOR_DEFAULT_ISSUER,
  createAttestation,
  createStatusEnvelope,
  keyIdFor,
  verifyAttestation
} from './creator-attestation.js';

const STORE_VERSION = 1;
const MAX_RECORDS_PER_SUBJECT = 50;
const LOCK_TIMEOUT_MS = 10000;
const LOCK_STALE_MS = 30000;
const LOCK_RETRY_MS = 25;

function emptyState() {
  return { version: STORE_VERSION, records: [] };
}

export function loadCreatorState(path) {
  if (!path) return emptyState();
  if (!existsSync(path)) return emptyState();
  const parsed = JSON.parse(readFileSync(path, 'utf8'));
  if (!parsed || parsed.version !== STORE_VERSION || !Array.isArray(parsed.records)) throw new Error('invalid creator curator store');
  return parsed;
}

function saveCreatorState(path, state) {
  if (!path) throw new Error('creator curator store path is required');
  mkdirSync(dirname(resolve(path)), { recursive: true, mode: 0o700 });
  const temp = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temp, 'w', 0o600);
  try {
    writeSync(fd, `${JSON.stringify(state, null, 2)}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temp, path);
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Serialise read-modify-write of the creator store across processes (the
 * curator CLI and the web API can both write it). Uses an O_EXCL lockfile;
 * a lock older than LOCK_STALE_MS is treated as abandoned by a crashed writer.
 */
export function withCreatorStoreLock(path, fn, { timeoutMs = LOCK_TIMEOUT_MS, staleMs = LOCK_STALE_MS } = {}) {
  if (!path) throw new Error('creator curator store path is required');
  mkdirSync(dirname(resolve(path)), { recursive: true, mode: 0o700 });
  const lockPath = `${path}.lock`;
  const deadline = Date.now() + timeoutMs;
  let fd;
  for (;;) {
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      break;
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > staleMs) {
          rmSync(lockPath, { force: true });
          continue;
        }
      } catch (statError) {
        if (statError?.code === 'ENOENT') continue;
        throw statError;
      }
      if (Date.now() >= deadline) throw new Error('creator curator store is locked by another writer; try again');
      sleepSync(LOCK_RETRY_MS);
    }
  }
  try {
    writeSync(fd, `${process.pid}\n`);
    return fn();
  } finally {
    closeSync(fd);
    rmSync(lockPath, { force: true });
  }
}

function subjectKey(subject = {}) {
  return `${subject.platform}:${subject.user_id}`;
}

function latestRecord(state, subject) {
  const key = subjectKey(subject);
  return [...state.records].reverse().find((record) => subjectKey(record.subject) === key) || null;
}

export function createCreatorAttestation({
  storePath,
  privateKey,
  subject,
  classification = 'fraud',
  confidence = 95,
  roots = [],
  ttlDays = 180,
  issuer = CREATOR_DEFAULT_ISSUER,
  minConfidence = 90,
  supersedeRevocation = false,
  now = Date.now()
} = {}) {
  if (!storePath) throw new Error('creator curator store path is required');
  if (!privateKey) throw new Error('creator curator private key is required');
  const attestation = createAttestation({ subject, classification, confidence, roots, ttlDays, issuer, now, privateKey, minConfidence });
  const normalizedSubject = { platform: 'telegram', user_id: String(subject.user_id || subject.userId || subject.telegramUserId) };
  const key = subjectKey(normalizedSubject);
  return withCreatorStoreLock(storePath, () => {
    const state = loadCreatorState(storePath);
    const current = latestRecord(state, normalizedSubject);
    if (current?.status === 'revoked' && supersedeRevocation !== true) {
      throw new Error('subject has a revoked creator attestation; pass supersede_revocation (API) or --supersede-revocation (CLI) to re-attest');
    }
    // Earlier records (including revocations) are kept for audit; the newest
    // record for a subject is the current one. Only the oldest history beyond
    // MAX_RECORDS_PER_SUBJECT is dropped.
    const history = state.records.filter((record) => subjectKey(record.subject) === key);
    if (history.length >= MAX_RECORDS_PER_SUBJECT) {
      const drop = new Set(history.slice(0, history.length - MAX_RECORDS_PER_SUBJECT + 1));
      state.records = state.records.filter((record) => !drop.has(record));
    }
    if (current && current.status === 'active') {
      current.status = 'superseded';
      current.updated_at = new Date(now).toISOString();
    }
    state.records.push({
      subject: normalizedSubject,
      status: 'active',
      attestation,
      key_id: keyIdFor(createPublicKey(privateKey)),
      updated_at: new Date(now).toISOString(),
      revoked_at: '',
      revocation_reason: '',
      supersedes_revocation: current?.status === 'revoked' ? current.revoked_at || true : undefined
    });
    saveCreatorState(storePath, state);
    return attestation;
  });
}

export function revokeCreatorAttestation({ storePath, privateKey, subject, reason = 'curator revocation', now = Date.now() } = {}) {
  if (!storePath) throw new Error('creator curator store path is required');
  if (!privateKey) throw new Error('creator curator private key is required');
  const normalizedSubject = { platform: 'telegram', user_id: String(subject.user_id || subject.userId || subject.telegramUserId) };
  const record = withCreatorStoreLock(storePath, () => {
    const state = loadCreatorState(storePath);
    const latest = latestRecord(state, normalizedSubject);
    if (!latest) throw new Error('no creator attestation found for subject');
    // The signed attestation is never mutated. Revocation is a separate, signed
    // status read so historical evidence remains auditable.
    latest.status = 'revoked';
    latest.revoked_at = new Date(now).toISOString();
    latest.revocation_reason = String(reason || 'curator revocation').slice(0, 300);
    latest.updated_at = new Date(now).toISOString();
    saveCreatorState(storePath, state);
    return latest;
  });
  return createStatusEnvelope({ record, subject: normalizedSubject, issuer: record.attestation?.payload?.issuer, now, privateKey });
}

export function creatorStatus({ storePath, privateKey, subject, issuer = CREATOR_DEFAULT_ISSUER, now = Date.now() } = {}) {
  if (!storePath) throw new Error('creator curator store path is required');
  if (!privateKey) throw new Error('creator curator private key is required');
  const normalizedSubject = { platform: 'telegram', user_id: String(subject.user_id || subject.userId || subject.telegramUserId) };
  const state = loadCreatorState(storePath);
  const record = latestRecord(state, normalizedSubject);
  return createStatusEnvelope({ record, subject: normalizedSubject, issuer: record?.attestation?.payload?.issuer || issuer, now, privateKey });
}

export function verifyCreatorStateRecord(record = {}, publicKey, options = {}) {
  return verifyAttestation(record.attestation, publicKey, options);
}

export { subjectKey as creatorSubjectKey };
