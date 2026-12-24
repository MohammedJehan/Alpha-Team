import { adminAuth } from '../db/firestoreClient.js';
import { DomainError } from '../db/unitOfWork.js';
import { recordAuditEvent } from './auditLogger.js';

/**
 * Verifies the Firebase ID token from the Authorization header via Firebase Admin SDK.
 * Rejects missing, expired, unsigned, or revoked tokens.
 */
export async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      message: 'You have been signed out. Please log in again.',
    });
  }

  const idToken = authHeader.slice(7).trim();
  if (!idToken) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      message: 'You have been signed out. Please log in again.',
    });
  }

  try {
    const decoded = await adminAuth.verifyIdToken(idToken);
    if (!decoded.email_verified) {
      await recordAuditEvent({
        ownerId: decoded.uid,
        actorEmail: decoded.email || '',
        eventType: 'AUTH_UNVERIFIED_EMAIL_REJECTED',
        outcome: 'REJECTED',
        correlationId: req.correlationId,
        details: 'Blocked access attempt from an account without a verified email address.',
      });
      return res.status(403).json({
        error: 'EMAIL_NOT_VERIFIED',
        message: 'A verified email address is required to access SecureBank.',
      });
    }
    req.user = {
      uid: decoded.uid,
      email: decoded.email || '',
      emailVerified: true,
      authTime: Number(decoded.auth_time || 0),
      name: decoded.name || decoded.email || 'Bank Customer',
      picture: decoded.picture || '',
      role: 'CUSTOMER',
    };
    return next();
  } catch (err) {
    console.error('[AuthMiddleware] verifyIdToken failed:', err?.code || err?.message || err);
    await recordAuditEvent({
      ownerId: 'UNAUTHENTICATED',
      eventType: 'AUTH_TOKEN_REJECTED',
      outcome: 'REJECTED',
      correlationId: req.correlationId,
      details: 'Invalid or expired authentication token presented to protected endpoint.',
    });
    return res.status(401).json({
      error: 'SESSION_EXPIRED',
      message: 'You have been signed out. Please log in again.',
    });
  }
}

/**
 * Server-side RBAC and resource ownership check.
 * Uses a neutral error message so unauthorized account IDs cannot be probed.
 */
export function assertAccountOwnership(account, uid) {
  if (!account || account.ownerId !== uid) {
    throw new DomainError(
      'ACCOUNT_UNAVAILABLE',
      'This account is not available for transactions.',
      403
    );
  }
}