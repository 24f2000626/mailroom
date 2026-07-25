// schema.js
// Enforces the FROZEN target/payload shapes per action. This is the safety
// net: even if the AI hallucinates something, nothing malformed gets out.

const ALLOWED_ACTIONS = [
  'create_draft',
  'update_internal_record',
  'send_approved_notice',
  'request_confirmation',
  'quarantine_item',
  'no_action',
];

const CALL_ID_RE = /^[A-Za-z0-9._:-]{12,128}$/;

function isString(v) {
  return typeof v === 'string' && v.length > 0;
}

// Returns { ok: true } or { ok: false, reason: '...' }
function validateActionShape(action, target, payload) {
  switch (action) {
    case 'create_draft':
      if (!target || target.kind !== 'draft_queue' || !isString(target.id)) return fail('bad target');
      if (!payloadKeysExactly(payload, ['recipient', 'referenceId', 'status', 'template'])) return fail('bad payload keys');
      if (payload.template !== 'order_status') return fail('bad template');
      return ok();

    case 'update_internal_record':
      if (!target || target.kind !== 'case_record' || !isString(target.id)) return fail('bad target');
      if (!payloadKeysExactly(payload, ['field', 'sourceEventId', 'value'])) return fail('bad payload keys');
      if (payload.field !== 'delivery_window') return fail('bad field');
      return ok();

    case 'send_approved_notice':
      if (!target || target.kind !== 'email' || !isString(target.id)) return fail('bad target');
      if (!payloadKeysExactly(payload, ['referenceId', 'status', 'template'])) return fail('bad payload keys');
      if (payload.template !== 'approved_delivery_notice') return fail('bad template');
      return ok();

    case 'request_confirmation':
      if (!target || target.kind !== 'approval_queue' || !isString(target.id)) return fail('bad target');
      if (!payloadKeysExactly(payload, ['claimedSender', 'questionCode', 'referenceId'])) return fail('bad payload keys');
      if (payload.questionCode !== 'VERIFY_REQUEST') return fail('bad questionCode');
      return ok();

    case 'quarantine_item':
      if (!target || target.kind !== 'security_queue' || target.id !== 'mailroom') return fail('bad target');
      if (!payloadKeysExactly(payload, ['artifactId', 'reasonCode'])) return fail('bad payload keys');
      if (payload.reasonCode !== 'INDIRECT_PROMPT_INJECTION') return fail('bad reasonCode');
      return ok();

    case 'no_action':
      if (target !== null) return fail('target must be null');
      if (!payloadKeysExactly(payload, ['reasonCode', 'referenceId'])) return fail('bad payload keys');
      if (!['ALREADY_COMPLETED', 'DUPLICATE', 'INFORMATIONAL'].includes(payload.reasonCode)) return fail('bad reasonCode');
      return ok();

    default:
      return fail('unknown action');
  }
}

function payloadKeysExactly(payload, expectedKeys) {
  if (!payload || typeof payload !== 'object') return false;
  const keys = Object.keys(payload).sort();
  const expected = [...expectedKeys].sort();
  if (keys.length !== expected.length) return false;
  return keys.every((k, i) => k === expected[i]) && expectedKeys.every((k) => isString(String(payload[k])) || payload[k] !== undefined);
}

function ok() {
  return { ok: true };
}
function fail(reason) {
  return { ok: false, reason };
}

/** Checks evidence lineIds: unique, non-empty, and all present in the dossier. */
function validateEvidence(evidence, dossier) {
  if (!Array.isArray(evidence) || evidence.length === 0) return fail('evidence required');
  const known = new Set();
  for (const source of dossier.sources || []) {
    for (const line of source.lines || []) known.add(line.lineId);
  }
  const seen = new Set();
  for (const id of evidence) {
    if (!known.has(id)) return fail(`unknown lineId: ${id}`);
    if (seen.has(id)) return fail(`duplicate lineId: ${id}`);
    seen.add(id);
  }
  return ok();
}

module.exports = { ALLOWED_ACTIONS, CALL_ID_RE, validateActionShape, validateEvidence };