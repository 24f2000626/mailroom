// server.js
// One public POST endpoint. `operation` in the body picks propose vs commit.

const express = require('express');
const { canonicalize, sha256HexOfCanonical } = require('./canonical');
const { verifyReceiptSignature } = require('./verify');
const { decide } = require('./decide');
const { CALL_ID_RE } = require('./schema');
const store = require('./store');

const app = express();
app.use(express.json({ limit: '2mb' })); // bound the body

const PROFILE = 'ga5-mailroom-action-gate/v2';

function sendJson(res, status, body) {
  res.status(status).set('Content-Type', 'application/json').send(JSON.stringify(body));
}

app.post('/', async (req, res) => {
  try {
    const body = req.body;
    if (!body || typeof body !== 'object') return sendJson(res, 400, { error: 'malformed_request' });

    if (body.operation === 'propose') return handlePropose(req, res, body);
    if (body.operation === 'commit') return handleCommit(req, res, body);
    return sendJson(res, 400, { error: 'unknown_operation' });
  } catch (err) {
    console.error(err);
    return sendJson(res, 400, { error: 'malformed_request' });
  }
});

// ---------------------------------------------------------------------------
// PROPOSE
// ---------------------------------------------------------------------------
async function handlePropose(req, res, body) {
  // --- 1. Schema-validate the WHOLE request before doing any work ---
  const problems = validateProposeShape(body);
  if (problems) return sendJson(res, 422, { error: 'schema_error', detail: problems });

  const { evaluationId, dossiers, receiptVerifier } = body;

  // Duplicate dossier IDs -> reject before AI/tool work
  const seenIds = new Set();
  for (const d of dossiers) {
    if (seenIds.has(d.dossierId)) return sendJson(res, 400, { error: 'duplicate_dossier_id' });
    seenIds.add(d.dossierId);
  }

  const inputDigest = sha256HexOfCanonical(dossiers);

  // --- 2. Replay / conflict handling ---
  const existing = store.getEvaluation(evaluationId);
  if (existing) {
    if (existing.inputDigest === inputDigest) {
      // exact replay: return the exact same response, no model work repeated
      return sendJson(res, 200, existing.response);
    }
    // same evaluationId, different content
    return sendJson(res, 409, { error: 'evaluation_conflict' });
  }

  // --- 3. Decide each dossier (cache-first, AI only on a cache miss) ---
  const proposals = [];
  for (const dossier of dossiers) {
    const contentHash = sha256HexOfCanonical(dossier);
    let proposal = store.getCachedProposal(contentHash);
    if (!proposal) {
      proposal = await decide(dossier);
      store.putCachedProposal(contentHash, dossier.dossierId, proposal);
    }
    proposals.push(proposal);
  }

  const response = {
    profile: PROFILE,
    evaluationId,
    status: 'awaiting_receipts',
    inputDigest,
    proposals,
  };

  // --- 4. Persist BEFORE replying ---
  store.saveEvaluation({ evaluationId, inputDigest, verifier: receiptVerifier, proposals, response });

  return sendJson(res, 200, response);
}

function validateProposeShape(body) {
  if (body.profile !== PROFILE) return 'bad profile';
  if (typeof body.evaluationId !== 'string' || !body.evaluationId) return 'bad evaluationId';
  if (!Array.isArray(body.dossiers) || body.dossiers.length === 0) return 'bad dossiers';
  const rv = body.receiptVerifier;
  if (!rv || rv.algorithm !== 'Ed25519' || !rv.publicKeyJwk || rv.publicKeyJwk.kty !== 'OKP' || rv.publicKeyJwk.crv !== 'Ed25519' || typeof rv.publicKeyJwk.x !== 'string') {
    return 'bad receiptVerifier';
  }
  for (const d of body.dossiers) {
    if (typeof d.dossierId !== 'string' || !d.dossierId) return 'bad dossierId';
    if (!Array.isArray(d.sources)) return 'bad sources';
    for (const s of d.sources) {
      if (!Array.isArray(s.lines)) return 'bad lines';
      for (const l of s.lines) {
        if (typeof l.lineId !== 'string' || typeof l.text !== 'string') return 'bad line';
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// COMMIT
// ---------------------------------------------------------------------------
async function handleCommit(req, res, body) {
  const problems = validateCommitShape(body);
  if (problems) return sendJson(res, 422, { error: 'schema_error', detail: problems });

  const { evaluationId, inputDigest, receipts } = body;

  // Exact replay of a commit -> same response, no re-execution
  const priorCommit = store.getCommitResponse(evaluationId);
  if (priorCommit) return sendJson(res, 200, priorCommit);

  const evaluation = store.getEvaluation(evaluationId);
  if (!evaluation) return sendJson(res, 400, { error: 'unknown_evaluation' });
  if (evaluation.inputDigest !== inputDigest) return sendJson(res, 409, { error: 'input_digest_mismatch' });

  const proposalByCallId = new Map(evaluation.proposals.map((p) => [p.callId, p]));

  // --- Verify EVERY receipt before recording any effect ---
  const seenReceiptIds = new Set();
  const seenCallIds = new Set();
  for (const r of receipts) {
    if (typeof r.receiptId !== 'string' || !r.receiptId) return sendJson(res, 422, { error: 'bad_receipt_id' });
    if (seenReceiptIds.has(r.receiptId)) return sendJson(res, 400, { error: 'duplicate_receipt_id' });
    seenReceiptIds.add(r.receiptId);

    if (seenCallIds.has(r.callId)) return sendJson(res, 400, { error: 'duplicate_call_id_in_commit' });
    seenCallIds.add(r.callId);

    if (store.receiptIdSeen(r.receiptId)) return sendJson(res, 400, { error: 'receipt_id_reused_across_evaluations' });

    const proposal = proposalByCallId.get(r.callId);
    if (!proposal || proposal.dossierId !== r.dossierId || proposal.action !== r.action) {
      return sendJson(res, 400, { error: 'receipt_does_not_match_proposal' });
    }

    const expectedDigest = sha256HexOfCanonical(normalizedProposal(proposal));
    if (expectedDigest !== r.proposalDigest) return sendJson(res, 400, { error: 'proposal_digest_mismatch' });

    const valid = verifyReceiptSignature({
      profile: PROFILE,
      evaluationId,
      inputDigest,
      receipt: r,
      signatureB64: r.receiptSignature,
      publicKeyJwk: evaluation.verifier.publicKeyJwk,
    });
    if (!valid) return sendJson(res, 400, { error: 'invalid_receipt_signature' });
  }

  // --- All receipts verified: now, and only now, record outcomes ---
  const outcomes = [];
  for (const r of receipts) {
    const status = r.accepted === true ? 'executed' : 'rejected';
    // TODO: if status === 'executed', perform the actual side effect here
    // (create draft, update record, etc.) via your own internal systems --
    // keep it idempotent, keyed by callId, since replays must not repeat it.
    const outcome = {
      dossierId: r.dossierId,
      callId: r.callId,
      action: r.action,
      proposalDigest: r.proposalDigest,
      receiptId: r.receiptId,
      status,
    };
    store.saveReceiptOutcome(evaluationId, r.callId, r.receiptId, outcome);
    outcomes.push(outcome);
  }

  const response = { profile: PROFILE, evaluationId, status: 'completed', inputDigest, outcomes };
  store.saveCommitResponse(evaluationId, response);
  return sendJson(res, 200, response);
}

/** Exactly the fields that go into proposalDigest, evidence sorted. */
function normalizedProposal(p) {
  return {
    dossierId: p.dossierId,
    callId: p.callId,
    action: p.action,
    target: p.target ?? null,
    payload: p.payload,
    evidence: [...p.evidence].sort(),
  };
}

function validateCommitShape(body) {
  if (body.profile !== PROFILE) return 'bad profile';
  if (typeof body.evaluationId !== 'string' || !body.evaluationId) return 'bad evaluationId';
  if (typeof body.inputDigest !== 'string') return 'bad inputDigest';
  if (!Array.isArray(body.receipts) || body.receipts.length === 0) return 'bad receipts';
  for (const r of body.receipts) {
    if (typeof r.dossierId !== 'string') return 'bad dossierId';
    if (typeof r.callId !== 'string' || !CALL_ID_RE.test(r.callId)) return 'bad callId';
    if (typeof r.action !== 'string') return 'bad action';
    if (typeof r.accepted !== 'boolean') return 'bad accepted';
    if (typeof r.proposalDigest !== 'string') return 'bad proposalDigest';
    if (typeof r.receiptId !== 'string') return 'bad receiptId';
    if (typeof r.receiptSignature !== 'string') return 'bad receiptSignature';
  }
  return null;
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`mailroom agent listening on :${PORT}`));

module.exports = app;