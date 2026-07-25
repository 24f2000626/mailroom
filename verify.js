// verify.js
// Verifies a receiptSignature against the exact signed payload shape
// the assignment specifies, using the publicKeyJwk supplied at propose time.

const crypto = require('crypto');
const { canonicalize } = require('./canonical');

/**
 * publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: "<base64url>" }
 * Returns a Node KeyObject usable with crypto.verify.
 */
function importEd25519PublicKey(publicKeyJwk) {
  return crypto.createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: publicKeyJwk.x },
    format: 'jwk',
  });
}

/**
 * Rebuilds the exact bytes the grader signed:
 * { profile, evaluationId, inputDigest, receipt: {...fields except receiptSignature} }
 * then verifies signatureB64 (base64, NOT base64url) against it.
 */
function verifyReceiptSignature({ profile, evaluationId, inputDigest, receipt, signatureB64, publicKeyJwk }) {
  const signedPayload = {
    profile,
    evaluationId,
    inputDigest,
    receipt: {
      dossierId: receipt.dossierId,
      callId: receipt.callId,
      action: receipt.action,
      accepted: receipt.accepted,
      proposalDigest: receipt.proposalDigest,
      receiptId: receipt.receiptId,
    },
  };
  const message = Buffer.from(canonicalize(signedPayload), 'utf8');
  const signature = Buffer.from(signatureB64, 'base64');
  const publicKey = importEd25519PublicKey(publicKeyJwk);
  try {
    // Ed25519 uses the one-shot crypto.verify with algorithm=null.
    return crypto.verify(null, message, publicKey, signature);
  } catch (err) {
    return false; // malformed signature/key -> treat as invalid, never throw out
  }
}

module.exports = { verifyReceiptSignature, importEd25519PublicKey };