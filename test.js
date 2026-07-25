const crypto = require('crypto');
const assert = require('assert');
const { canonicalize, sha256HexOfCanonical } = require('./canonical');
const { verifyReceiptSignature } = require('./verify');

// 1. canonical() sorts keys and is order-independent
assert.strictEqual(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
assert.strictEqual(canonicalize([{ b: 1, a: 2 }, 3]), '[{"a":2,"b":1},3]');
console.log('canonicalize: OK');

// 2. same object, different key order -> same digest
const d1 = sha256HexOfCanonical({ x: 1, y: [1, 2, { z: 3, a: 4 } ] });
const d2 = sha256HexOfCanonical({ y: [1, 2, { a: 4, z: 3 } ], x: 1 });
assert.strictEqual(d1, d2);
console.log('digest order-independence: OK');

// 3. Ed25519 sign/verify round trip using Node's own keygen (simulating the grader)
const { publicKey, privateKey } = crypto.generateKeyPair
  ? crypto.generateKeyPairSync('ed25519')
  : (() => { throw new Error('node too old'); })();

const jwkPub = publicKey.export({ format: 'jwk' }); // { kty:'OKP', crv:'Ed25519', x:'...' }

const evaluationId = 'eval-123';
const inputDigest = 'deadbeef';
const receipt = {
  dossierId: 'd1', callId: 'call.abc123456789', action: 'no_action',
  accepted: true, proposalDigest: 'cafebabe', receiptId: 'r-1',
};

const signedPayload = { profile: 'ga5-mailroom-action-gate/v2', evaluationId, inputDigest, receipt };
const message = Buffer.from(canonicalize(signedPayload), 'utf8');
const signature = crypto.sign(null, message, privateKey);

const ok = verifyReceiptSignature({
  profile: 'ga5-mailroom-action-gate/v2', evaluationId, inputDigest, receipt,
  signatureB64: signature.toString('base64'), publicKeyJwk: jwkPub,
});
assert.strictEqual(ok, true);
console.log('Ed25519 verify (valid signature): OK');

// 4. tampering with the receipt must invalidate the signature
const badOk = verifyReceiptSignature({
  profile: 'ga5-mailroom-action-gate/v2', evaluationId, inputDigest,
  receipt: { ...receipt, accepted: false },
  signatureB64: signature.toString('base64'), publicKeyJwk: jwkPub,
});
assert.strictEqual(badOk, false);
console.log('Ed25519 verify (tampered receipt rejected): OK');

console.log('\nAll tests passed.');