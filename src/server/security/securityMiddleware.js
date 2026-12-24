import crypto from 'crypto';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';

/**
 * Assigns a correlation ID to every request for end-to-end audit traceability.
 */
export function correlationIdMiddleware(req, res, next) {
  const incoming = req.headers['x-correlation-id'];
  const correlationId =
    typeof incoming === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(incoming)
      ? incoming
      : crypto.randomUUID();
  req.correlationId = correlationId;
  res.setHeader('X-Correlation-Id', correlationId);
  next();
}

/**
 * Defense-in-depth HTTP security headers compatible with Firebase Auth Google Sign-In popup.
 */
export const securityHeadersMiddleware = helmet({
  contentSecurityPolicy: false,
  crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
});

/**
 * Strict CORS allowlist for local development and Cloud Run hosted origins.
 */
export const corsMiddleware = cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    const allowed =
      /^https?:\/\/localhost(:\d+)?$/.test(origin) ||
      /^https:\/\/([a-z0-9-]+\.)+run\.app$/.test(origin) ||
      /^https:\/\/([a-z0-9-]+\.)+cloud\.run$/.test(origin);
    if (allowed) return callback(null, true);
    return callback(new Error('Origin not allowed by CORS policy'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-Idempotency-Key',
    'X-Correlation-Id',
    'X-MFA-Code',
  ],
});

/**
 * Gateway-level rate limiting for general API traffic.
 */
export const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'RATE_LIMITED',
    message: 'Too many requests. Please wait a moment and try again.',
  },
});

/**
 * Strict gateway-level throttling for MFA verification endpoints (brute-force defense).
 */
export const mfaRateLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'RATE_LIMITED',
    message: 'Too many verification attempts from this network. Please wait a few minutes.',
  },
});

/**
 * Stricter rate limiting for money-moving and sensitive operations.
 */
export const financialRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'RATE_LIMITED',
    message: 'Too many financial requests in a short period. Please wait a moment.',
  },
});

/**
 * Sanitizes and bounds text inputs to protect against XSS and oversized payloads.
 */
export function sanitizeText(value, maxLength = 120) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLength);
}