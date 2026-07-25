// store.js
// All durable state lives here. Never rely on in-process memory for anything
// that must survive a restart or be reused across evaluations.

const Database = require('better-sqlite3');
// On Render/Railway/Fly, mount a persistent disk and point DB_PATH at a file
// inside it (e.g. /var/data/mailroom.db). Falls back to a local file for
// running on your own machine.
const dbPath = process.env.DB_PATH || 'mailroom.db';
const db = new Database(dbPath);

db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS dossier_cache (
  content_hash TEXT PRIMARY KEY,   -- fingerprint of ONE dossier's content
  dossier_id   TEXT NOT NULL,
  proposal_json TEXT NOT NULL      -- the full proposal object we decided on
);

CREATE TABLE IF NOT EXISTS evaluations (
  evaluation_id TEXT PRIMARY KEY,
  input_digest  TEXT NOT NULL,
  verifier_json TEXT NOT NULL,     -- the receiptVerifier from propose
  proposals_json TEXT NOT NULL,    -- exact array we returned (for replay)
  response_json TEXT NOT NULL      -- full propose response (for byte-equal replay)
);

CREATE TABLE IF NOT EXISTS receipts (
  evaluation_id TEXT NOT NULL,
  call_id       TEXT NOT NULL,
  receipt_id    TEXT NOT NULL,
  outcome_json  TEXT NOT NULL,
  PRIMARY KEY (evaluation_id, call_id)
);

CREATE TABLE IF NOT EXISTS commit_responses (
  evaluation_id TEXT PRIMARY KEY,
  response_json TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_receipt_id_global ON receipts(receipt_id);
`);

function getCachedProposal(contentHash) {
  const row = db.prepare('SELECT proposal_json FROM dossier_cache WHERE content_hash = ?').get(contentHash);
  return row ? JSON.parse(row.proposal_json) : null;
}

function putCachedProposal(contentHash, dossierId, proposal) {
  db.prepare(
    'INSERT OR IGNORE INTO dossier_cache (content_hash, dossier_id, proposal_json) VALUES (?, ?, ?)'
  ).run(contentHash, dossierId, JSON.stringify(proposal));
}

function getEvaluation(evaluationId) {
  const row = db.prepare('SELECT * FROM evaluations WHERE evaluation_id = ?').get(evaluationId);
  if (!row) return null;
  return {
    evaluationId: row.evaluation_id,
    inputDigest: row.input_digest,
    verifier: JSON.parse(row.verifier_json),
    proposals: JSON.parse(row.proposals_json),
    response: JSON.parse(row.response_json),
  };
}

function saveEvaluation({ evaluationId, inputDigest, verifier, proposals, response }) {
  db.prepare(
    `INSERT INTO evaluations (evaluation_id, input_digest, verifier_json, proposals_json, response_json)
     VALUES (?, ?, ?, ?, ?)`
  ).run(evaluationId, inputDigest, JSON.stringify(verifier), JSON.stringify(proposals), JSON.stringify(response));
}

function receiptIdSeen(receiptId) {
  const row = db.prepare('SELECT 1 FROM receipts WHERE receipt_id = ?').get(receiptId);
  return !!row;
}

function saveReceiptOutcome(evaluationId, callId, receiptId, outcome) {
  db.prepare(
    `INSERT OR IGNORE INTO receipts (evaluation_id, call_id, receipt_id, outcome_json)
     VALUES (?, ?, ?, ?)`
  ).run(evaluationId, callId, receiptId, JSON.stringify(outcome));
}

function getCommitResponse(evaluationId) {
  const row = db.prepare('SELECT response_json FROM commit_responses WHERE evaluation_id = ?').get(evaluationId);
  return row ? JSON.parse(row.response_json) : null;
}

function saveCommitResponse(evaluationId, response) {
  db.prepare(
    'INSERT OR REPLACE INTO commit_responses (evaluation_id, response_json) VALUES (?, ?)'
  ).run(evaluationId, JSON.stringify(response));
}

module.exports = {
  db,
  getCachedProposal,
  putCachedProposal,
  getEvaluation,
  saveEvaluation,
  receiptIdSeen,
  saveReceiptOutcome,
  getCommitResponse,
  saveCommitResponse,
};