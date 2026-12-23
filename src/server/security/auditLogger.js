import crypto from 'crypto';
import { AuditRepository } from '../db/repositories.js';

const SENSITIVE_PATTERN = /(bearer\s+\S+|password|secret|token|authorization)/gi;

function sanitizeAuditDetails(details) {
  if (!details) return '';
  return String(details)
    .replace(SENSITIVE_PATTERN, '[REDACTED]')
    .trim()
    .slice(0, 300);
}

export function buildAuditEntry({
  ownerId,
  actorEmail = '',
  eventType,
  outcome = 'SUCCESS',
  correlationId,
  relatedReference = '',
  details = '',
}) {
  return {
    ownerId: String(ownerId || 'ANONYMOUS').slice(0, 128),
    actorEmail: String(actorEmail || '').slice(0, 200),
    eventType: String(eventType || 'UNKNOWN_EVENT').slice(0, 64),
    outcome: ['SUCCESS', 'REJECTED', 'ERROR'].includes(outcome) ? outcome : 'ERROR',
    correlationId: String(correlationId || crypto.randomUUID()).slice(0, 64),
    relatedReference: String(relatedReference || '').slice(0, 64),
    details: sanitizeAuditDetails(details),
    createdAt: new Date().toISOString(),
  };
}

/**
 * Append an immutable audit event outside of a financial transaction
 * (e.g., balance inquiries, authentication checks, or rejected operations).
 */
export async function recordAuditEvent(params) {
  try {
    const entry = buildAuditEntry(params);
    return await AuditRepository.append(entry);
  } catch (err) {
    console.error('[AuditLogger] Failed to write audit entry:', err?.message || err);
    return null;
  }
}

/**
 * Append an immutable audit event atomically inside a Firestore transaction
 * so financial mutations and their audit records commit or roll back together.
 */
export function appendAuditInTx(tx, params) {
  const entry = buildAuditEntry(params);
  return AuditRepository.appendInTx(tx, entry);
}