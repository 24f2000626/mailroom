// canonical.js
// Pure, no-network helpers: canonical (key-sorted, compact) JSON + SHA-256.
// Get this rock solid FIRST -- everything else depends on it being deterministic.

const crypto = require('crypto');

/**
 * Recursively sort object keys and produce compact JSON (no whitespace).
 * Arrays keep their original order. Numbers/strings/booleans/null are
 * passed through using normal JSON spelling.
 */
function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const parts = keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k]));
  return '{' + parts.join(',') + '}';
}

function sha256HexOfCanonical(value) {
  const bytes = Buffer.from(canonicalize(value), 'utf8');
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function sha256HexOfString(str) {
  return crypto.createHash('sha256').update(Buffer.from(str, 'utf8')).digest('hex');
}

module.exports = { canonicalize, sha256HexOfCanonical, sha256HexOfString };