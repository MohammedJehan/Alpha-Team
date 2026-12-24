import crypto from 'crypto';
import { db, COLLECTIONS, firebaseConfig } from '../db/firestoreClient.js';
import { DomainError, runAtomicTransaction } from '../db/unitOfWork.js';
import { appendAuditInTx, recordAuditEvent } from './auditLogger.js';

export const SECURITY_POLICY = Object.freeze({
  MAX_FAILED_ATTEMPTS: 3,
  FAILURE_WINDOW_MS: 5 * 60 * 1000,
  LOCKOUT_DURATION_MS: 15 * 60 * 1000,
  INACTIVITY_TIMEOUT_MS: 15 * 60 * 1000,
  ABSOLUTE_SESSION_MS: 8 * 60 * 60 * 1000,
  STEP_UP_FRESHNESS_MS: 5 * 60 * 1000,
  PENDING_ENROLLMENT_TTL_MS: 10 * 60 * 1000,
  TOTP_STEP_SECONDS: 30,
  TOTP_DIGITS: 6,
});

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// Derive a 256-bit key for AES-256-GCM encryption at rest of TOTP secrets
const ENCRYPTION_KEY = crypto.scryptSync(
  process.env.MFA_ENCRYPTION_KEY ||
    `${firebaseConfig.projectId}:${firebaseConfig.appId}:securebank-mfa-v1`,
  'securebank-aes256gcm-salt-v1',
  32
);

export function encodeBase32(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(base32) {
  const cleaned = String(base32 || '')
    .toUpperCase()
    .replace(/=+$/, '')
    .replace(/[\s-]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error('Invalid Base32 character');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateBase32Secret() {
  return encodeBase32(crypto.randomBytes(20));
}

/**
 * RFC 6238 / RFC 4226 TOTP generator (HMAC-SHA1, 6 digits, 30s period).
 */
export function generateTotpCode(secretBase32, counter) {
  const key = decodeBase32(secretBase32);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = binary % 10 ** SECURITY_POLICY.TOTP_DIGITS;
  return String(otp).padStart(SECURITY_POLICY.TOTP_DIGITS, '0');
}

/**
 * Verifies a 6-digit TOTP code with +-1 time-step clock skew tolerance,
 * constant-time comparison, and strict anti-replay protection (SR-1.3).
 */
export function verifyTotpCode(secretBase32, rawCode, { nowMs = Date.now(), lastUsedStep = 0 } = {}) {
  const code = String(rawCode || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(code)) {
    return { valid: false, replayed: false, matchedStep: null };
  }

  const currentStep = Math.floor(nowMs / 1000 / SECURITY_POLICY.TOTP_STEP_SECONDS);
  const candidateSteps = [currentStep - 1, currentStep, currentStep + 1];
  const codeBuf = Buffer.from(code, 'utf8');

  for (const step of candidateSteps) {
    const expected = generateTotpCode(secretBase32, step);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (crypto.timingSafeEqual(codeBuf, expectedBuf)) {
      if (step <= Number(lastUsedStep || 0)) {
        return { valid: false, replayed: true, matchedStep: step };
      }
      return { valid: true, replayed: false, matchedStep: step };
    }
  }

  return { valid: false, replayed: false, matchedStep: null };
}

/**
 * AES-256-GCM authenticated encryption at rest for MFA secrets.
 */
export function encryptSecret(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSecret(encoded) {
  const parts = String(encoded || '').split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Malformed encrypted secret payload');
  }
  const [, ivHex, tagHex, dataHex] = parts;
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    ENCRYPTION_KEY,
    Buffer.from(ivHex, 'hex')
  );
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function buildOtpAuthUri(email, secretBase32) {
  const issuer = 'SecureBank';
  const label = encodeURIComponent(`${issuer}:${email || 'customer'}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(
    issuer
  )}&algorithm=SHA1&digits=6&period=30`;
}

export function evaluateLockoutWindow(existingTimestamps = [], nowMs = Date.now()) {
  const cutoff = nowMs - SECURITY_POLICY.FAILURE_WINDOW_MS;
  const recent = existingTimestamps
    .map((ts) => Number(ts))
    .filter((ts) => Number.isFinite(ts) && ts >= cutoff);
  recent.push(nowMs);
  const shouldLock = recent.length >= SECURITY_POLICY.MAX_FAILED_ATTEMPTS;
  return {
    recentFailures: recent,
    shouldLock,
    remainingAttempts: Math.max(0, SECURITY_POLICY.MAX_FAILED_ATTEMPTS - recent.length),
    lockedUntilMs: shouldLock ? nowMs + SECURITY_POLICY.LOCKOUT_DURATION_MS : 0,
  };
}

function profileRef(uid) {
  return db.collection(COLLECTIONS.SECURITY_PROFILES).doc(uid);
}

function formatStatusResponse(user, profile, nowMs = Date.now()) {
  const lockedUntilMs = Number(profile?.lockedUntilMs || 0);
  if (lockedUntilMs > nowMs) {
    return {
      state: 'LOCKED',
      totpEnabled: Boolean(profile?.totpEnabled),
      lockedUntil: new Date(lockedUntilMs).toISOString(),
      lockedUntilMs,
      email: user.email,
      policy: {
        inactivityTimeoutMinutes: 15,
        stepUpFreshnessMinutes: 5,
        maxFailedAttempts: SECURITY_POLICY.MAX_FAILED_ATTEMPTS,
        lockoutMinutes: 15,
      },
    };
  }

  if (!profile || !profile.totpEnabled) {
    return {
      state: 'ENROLLMENT_REQUIRED',
      totpEnabled: false,
      lockedUntil: null,
      lockedUntilMs: 0,
      email: user.email,
      policy: {
        inactivityTimeoutMinutes: 15,
        stepUpFreshnessMinutes: 5,
        maxFailedAttempts: SECURITY_POLICY.MAX_FAILED_ATTEMPTS,
        lockoutMinutes: 15,
      },
    };
  }

  const sessionExpiresAtMs = Number(profile.sessionExpiresAtMs || 0);
  const absoluteExpiresAtMs = Number(profile.absoluteExpiresAtMs || 0);
  const sameAuthSession = Number(profile.mfaVerifiedAuthTime || 0) === Number(user.authTime || 0);
  const isSessionActive =
    sameAuthSession && sessionExpiresAtMs > nowMs && absoluteExpiresAtMs > nowMs;

  if (!isSessionActive) {
    return {
      state: 'MFA_REQUIRED',
      totpEnabled: true,
      lockedUntil: null,
      lockedUntilMs: 0,
      enrolledAt: profile.enrolledAt || null,
      email: user.email,
      policy: {
        inactivityTimeoutMinutes: 15,
        stepUpFreshnessMinutes: 5,
        maxFailedAttempts: SECURITY_POLICY.MAX_FAILED_ATTEMPTS,
        lockoutMinutes: 15,
      },
    };
  }

  const stepUpFreshUntilMs =
    Number(profile.stepUpVerifiedAtMs || 0) + SECURITY_POLICY.STEP_UP_FRESHNESS_MS;

  return {
    state: 'VERIFIED',
    totpEnabled: true,
    lockedUntil: null,
    lockedUntilMs: 0,
    enrolledAt: profile.enrolledAt || null,
    sessionExpiresAt: new Date(sessionExpiresAtMs).toISOString(),
    sessionExpiresAtMs,
    absoluteExpiresAt: new Date(absoluteExpiresAtMs).toISOString(),
    stepUpFreshUntil: new Date(stepUpFreshUntilMs).toISOString(),
    stepUpFreshUntilMs,
    email: user.email,
    policy: {
      inactivityTimeoutMinutes: 15,
      stepUpFreshnessMinutes: 5,
      maxFailedAttempts: SECURITY_POLICY.MAX_FAILED_ATTEMPTS,
      lockoutMinutes: 15,
    },
  };
}

export async function getSecurityStatus(user) {
  const snap = await profileRef(user.uid).get();
  const profile = snap.exists ? snap.data() : null;
  return formatStatusResponse(user, profile, Date.now());
}

export async function startMfaEnrollment(user, correlationId) {
  const nowMs = Date.now();
  const ref = profileRef(user.uid);
  const snap = await ref.get();
  const profile = snap.exists ? snap.data() : null;

  if (Number(profile?.lockedUntilMs || 0) > nowMs) {
    throw new DomainError(
      'ACCOUNT_LOCKED',
      'Your account is temporarily locked for 15 minutes for your security.',
      423
    );
  }

  if (profile?.totpEnabled) {
    throw new DomainError(
      'MFA_ALREADY_ENROLLED',
      'Two-factor authentication is already active on this account.',
      400
    );
  }

  const secretBase32 = generateBase32Secret();
  const pendingTotpSecretEnc = encryptSecret(secretBase32);
  const pendingExpiresAtMs = nowMs + SECURITY_POLICY.PENDING_ENROLLMENT_TTL_MS;

  await ref.set(
    {
      ownerId: user.uid,
      email: user.email,
      totpEnabled: false,
      pendingTotpSecretEnc,
      pendingExpiresAtMs,
      failedAttemptTimestamps: profile?.failedAttemptTimestamps || [],
      lockedUntilMs: 0,
      mfaVerifiedAuthTime: 0,
      sessionExpiresAtMs: 0,
      absoluteExpiresAtMs: 0,
      stepUpVerifiedAtMs: 0,
      lastUsedTotpStep: 0,
      updatedAt: new Date(nowMs).toISOString(),
    },
    { merge: true }
  );

  await recordAuditEvent({
    ownerId: user.uid,
    actorEmail: user.email,
    eventType: 'MFA_ENROLLMENT_STARTED',
    outcome: 'SUCCESS',
    correlationId,
    details: 'Generated encrypted TOTP enrollment challenge for authenticator setup.',
  });

  return {
    secretBase32,
    otpauthUri: buildOtpAuthUri(user.email, secretBase32),
    issuer: 'SecureBank',
    accountName: user.email,
    expiresAt: new Date(pendingExpiresAtMs).toISOString(),
  };
}

async function handleFailedCodeInTx(tx, ref, user, profile, nowMs, correlationId, eventPrefix) {
  const lockout = evaluateLockoutWindow(profile?.failedAttemptTimestamps || [], nowMs);

  tx.set(
    ref,
    {
      failedAttemptTimestamps: lockout.shouldLock ? [] : lockout.recentFailures,
      lockedUntilMs: lockout.lockedUntilMs,
      ...(lockout.shouldLock
        ? { sessionExpiresAtMs: 0, mfaVerifiedAuthTime: 0, stepUpVerifiedAtMs: 0 }
        : {}),
      updatedAt: new Date(nowMs).toISOString(),
    },
    { merge: true }
  );

  appendAuditInTx(tx, {
    ownerId: user.uid,
    actorEmail: user.email,
    eventType: lockout.shouldLock ? 'MFA_ACCOUNT_LOCKED' : `${eventPrefix}_FAILED`,
    outcome: 'REJECTED',
    correlationId,
    details: lockout.shouldLock
      ? 'Account locked for 15 minutes after 3 consecutive failed verification attempts within 5 minutes.'
      : `Invalid 6-digit verification code (${lockout.remainingAttempts} attempt(s) remaining before lockout).`,
  });

  return lockout;
}

export async function confirmMfaEnrollment(user, code, correlationId) {
  const nowMs = Date.now();
  const ref = profileRef(user.uid);

  const outcome = await runAtomicTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const profile = snap.exists ? snap.data() : null;

    if (!profile || !profile.pendingTotpSecretEnc) {
      return { error: new DomainError('ENROLLMENT_NOT_FOUND', 'Please restart 2FA setup.', 400) };
    }
    if (Number(profile.lockedUntilMs || 0) > nowMs) {
      return {
        lockedUntilMs: profile.lockedUntilMs,
        error: new DomainError(
          'ACCOUNT_LOCKED',
          'Your account is temporarily locked for 15 minutes for your security.',
          423
        ),
      };
    }
    if (Number(profile.pendingExpiresAtMs || 0) <= nowMs) {
      return {
        error: new DomainError(
          'ENROLLMENT_EXPIRED',
          'Your 2FA setup code expired. Please generate a fresh QR code.',
          400
        ),
      };
    }

    const secretBase32 = decryptSecret(profile.pendingTotpSecretEnc);
    const check = verifyTotpCode(secretBase32, code, { nowMs, lastUsedStep: 0 });

    if (!check.valid) {
      const lockout = await handleFailedCodeInTx(
        tx,
        ref,
        user,
        profile,
        nowMs,
        correlationId,
        'MFA_ENROLLMENT'
      );
      if (lockout.shouldLock) {
        return {
          lockedUntilMs: lockout.lockedUntilMs,
          error: new DomainError(
            'ACCOUNT_LOCKED',
            'Your account is locked for 15 minutes for your security.',
            423
          ),
        };
      }
      return {
        remainingAttempts: lockout.remainingAttempts,
        error: new DomainError(
          'INVALID_MFA_CODE',
          `That code is not correct. Please check it and try again (${lockout.remainingAttempts} attempt${
            lockout.remainingAttempts === 1 ? '' : 's'
          } left).`,
          401
        ),
      };
    }

    const sessionExpiresAtMs = nowMs + SECURITY_POLICY.INACTIVITY_TIMEOUT_MS;
    const absoluteExpiresAtMs = nowMs + SECURITY_POLICY.ABSOLUTE_SESSION_MS;
    const nowIso = new Date(nowMs).toISOString();

    const updated = {
      ownerId: user.uid,
      email: user.email,
      totpEnabled: true,
      totpSecretEnc: profile.pendingTotpSecretEnc,
      pendingTotpSecretEnc: null,
      pendingExpiresAtMs: 0,
      enrolledAt: nowIso,
      mfaVerifiedAuthTime: Number(user.authTime || 0),
      mfaVerifiedAtMs: nowMs,
      lastActivityAtMs: nowMs,
      sessionExpiresAtMs,
      absoluteExpiresAtMs,
      stepUpVerifiedAtMs: nowMs,
      lastUsedTotpStep: check.matchedStep,
      failedAttemptTimestamps: [],
      lockedUntilMs: 0,
      updatedAt: nowIso,
    };

    tx.set(ref, updated);

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: 'MFA_ENROLLED',
      outcome: 'SUCCESS',
      correlationId,
      details: 'Two-factor authenticator enrolled with AES-256-GCM encrypted secret and session verified.',
    });

    return { profile: updated };
  });

  if (outcome.error) {
    if (outcome.lockedUntilMs) {
      outcome.error.lockedUntil = new Date(outcome.lockedUntilMs).toISOString();
    }
    throw outcome.error;
  }

  return formatStatusResponse(user, outcome.profile, nowMs);
}

export async function verifyMfaChallenge(user, code, correlationId, { isStepUp = false } = {}) {
  const nowMs = Date.now();
  const ref = profileRef(user.uid);

  const outcome = await runAtomicTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const profile = snap.exists ? snap.data() : null;

    if (!profile || !profile.totpEnabled || !profile.totpSecretEnc) {
      return {
        error: new DomainError(
          'MFA_ENROLLMENT_REQUIRED',
          'Set up 2-factor authentication before signing in.',
          403
        ),
      };
    }

    if (Number(profile.lockedUntilMs || 0) > nowMs) {
      return {
        lockedUntilMs: profile.lockedUntilMs,
        error: new DomainError(
          'ACCOUNT_LOCKED',
          'Your account is temporarily locked for 15 minutes for your security.',
          423
        ),
      };
    }

    const secretBase32 = decryptSecret(profile.totpSecretEnc);
    const check = verifyTotpCode(secretBase32, code, {
      nowMs,
      lastUsedStep: profile.lastUsedTotpStep || 0,
    });

    if (check.replayed) {
      appendAuditInTx(tx, {
        ownerId: user.uid,
        actorEmail: user.email,
        eventType: 'MFA_REPLAY_BLOCKED',
        outcome: 'REJECTED',
        correlationId,
        details: 'Blocked reuse of a previously accepted 6-digit TOTP code.',
      });
      return {
        error: new DomainError(
          'TOTP_REPLAY',
          'That verification code was already used. Please wait for the next 6-digit code.',
          400
        ),
      };
    }

    if (!check.valid) {
      const lockout = await handleFailedCodeInTx(
        tx,
        ref,
        user,
        profile,
        nowMs,
        correlationId,
        isStepUp ? 'STEP_UP_MFA' : 'MFA_VERIFICATION'
      );
      if (lockout.shouldLock) {
        return {
          lockedUntilMs: lockout.lockedUntilMs,
          error: new DomainError(
            'ACCOUNT_LOCKED',
            'Your account is locked for 15 minutes for your security.',
            423
          ),
        };
      }
      return {
        remainingAttempts: lockout.remainingAttempts,
        error: new DomainError(
          'INVALID_MFA_CODE',
          `That code is not correct. Please check it and try again (${lockout.remainingAttempts} attempt${
            lockout.remainingAttempts === 1 ? '' : 's'
          } left).`,
          401
        ),
      };
    }

    const existingAbs = Number(profile.absoluteExpiresAtMs || 0);
    const sameAuth = Number(profile.mfaVerifiedAuthTime || 0) === Number(user.authTime || 0);
    const absoluteExpiresAtMs =
      isStepUp && sameAuth && existingAbs > nowMs
        ? existingAbs
        : nowMs + SECURITY_POLICY.ABSOLUTE_SESSION_MS;
    const sessionExpiresAtMs = Math.min(
      nowMs + SECURITY_POLICY.INACTIVITY_TIMEOUT_MS,
      absoluteExpiresAtMs
    );
    const nowIso = new Date(nowMs).toISOString();

    const updated = {
      ...profile,
      mfaVerifiedAuthTime: Number(user.authTime || 0),
      mfaVerifiedAtMs: isStepUp && sameAuth ? profile.mfaVerifiedAtMs || nowMs : nowMs,
      lastActivityAtMs: nowMs,
      sessionExpiresAtMs,
      absoluteExpiresAtMs,
      stepUpVerifiedAtMs: nowMs,
      lastUsedTotpStep: check.matchedStep,
      failedAttemptTimestamps: [],
      lockedUntilMs: 0,
      updatedAt: nowIso,
    };

    tx.set(ref, updated);

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: isStepUp ? 'STEP_UP_MFA_VERIFIED' : 'MFA_VERIFIED',
      outcome: 'SUCCESS',
      correlationId,
      details: isStepUp
        ? 'Fresh step-up TOTP verification completed for high-risk transaction.'
        : 'Two-factor authentication verified; protected banking session established.',
    });

    return { profile: updated };
  });

  if (outcome.error) {
    if (outcome.lockedUntilMs) {
      outcome.error.lockedUntil = new Date(outcome.lockedUntilMs).toISOString();
    }
    throw outcome.error;
  }

  return formatStatusResponse(user, outcome.profile, nowMs);
}

export async function refreshSessionHeartbeat(user) {
  const nowMs = Date.now();
  const ref = profileRef(user.uid);
  const snap = await ref.get();
  const profile = snap.exists ? snap.data() : null;
  const status = formatStatusResponse(user, profile, nowMs);

  if (status.state !== 'VERIFIED') {
    return status;
  }

  const nextExpiry = Math.min(
    nowMs + SECURITY_POLICY.INACTIVITY_TIMEOUT_MS,
    Number(profile.absoluteExpiresAtMs || nowMs)
  );

  await ref.update({
    lastActivityAtMs: nowMs,
    sessionExpiresAtMs: nextExpiry,
    updatedAt: new Date(nowMs).toISOString(),
  });

  return formatStatusResponse(
    user,
    { ...profile, lastActivityAtMs: nowMs, sessionExpiresAtMs: nextExpiry },
    nowMs
  );
}

export async function revokeMfaSession(user, correlationId) {
  const nowMs = Date.now();
  const ref = profileRef(user.uid);
  const snap = await ref.get();
  if (snap.exists) {
    await ref.update({
      mfaVerifiedAuthTime: 0,
      sessionExpiresAtMs: 0,
      absoluteExpiresAtMs: 0,
      stepUpVerifiedAtMs: 0,
      updatedAt: new Date(nowMs).toISOString(),
    });
  }
  await recordAuditEvent({
    ownerId: user.uid,
    actorEmail: user.email,
    eventType: 'SESSION_LOGOUT',
    outcome: 'SUCCESS',
    correlationId,
    details: 'Customer signed out and server-side MFA session grant was revoked.',
  });
  return { revoked: true };
}

/**
 * Express middleware enforcing that the caller has completed 2FA for their
 * current Firebase Auth session, is not locked out, and has not timed out.
 */
export async function requireMfaSession(req, res, next) {
  try {
    const nowMs = Date.now();
    const ref = profileRef(req.user.uid);
    const snap = await ref.get();
    const profile = snap.exists ? snap.data() : null;
    const status = formatStatusResponse(req.user, profile, nowMs);

    if (status.state === 'LOCKED') {
      return res.status(423).json({
        error: 'ACCOUNT_LOCKED',
        lockedUntil: status.lockedUntil,
        message: 'Your account is temporarily locked for 15 minutes for your security.',
      });
    }

    if (status.state === 'ENROLLMENT_REQUIRED') {
      return res.status(403).json({
        error: 'MFA_ENROLLMENT_REQUIRED',
        message: 'Set up 2-factor authentication to access your banking accounts.',
      });
    }

    if (status.state !== 'VERIFIED') {
      return res.status(403).json({
        error: 'MFA_REQUIRED',
        message: 'Please complete 2-factor verification to continue.',
      });
    }

    // Slide 15-minute inactivity window when >60s has elapsed (capped at 8h absolute limit)
    if (nowMs - Number(profile.lastActivityAtMs || 0) > 60_000) {
      const nextExpiry = Math.min(
        nowMs + SECURITY_POLICY.INACTIVITY_TIMEOUT_MS,
        Number(profile.absoluteExpiresAtMs || nowMs)
      );
      ref
        .update({
          lastActivityAtMs: nowMs,
          sessionExpiresAtMs: nextExpiry,
          updatedAt: new Date(nowMs).toISOString(),
        })
        .catch(() => {});
    }

    req.securityProfile = profile;
    return next();
  } catch (err) {
    return next(err);
  }
}

/**
 * Express middleware enforcing SR-1.6: high-risk financial actions (withdrawals & transfers)
 * require fresh TOTP verification within the last 5 minutes.
 */
export async function requireFreshStepUp(req, res, next) {
  try {
    const nowMs = Date.now();
    const lastStepUp = Number(req.securityProfile?.stepUpVerifiedAtMs || 0);
    if (nowMs - lastStepUp <= SECURITY_POLICY.STEP_UP_FRESHNESS_MS) {
      return next();
    }

    const stepUpCode = req.headers['x-mfa-code'] || req.body?.mfaCode;
    if (stepUpCode) {
      await verifyMfaChallenge(req.user, stepUpCode, req.correlationId, { isStepUp: true });
      return next();
    }

    return res.status(403).json({
      error: 'STEP_UP_MFA_REQUIRED',
      message: 'For your security, enter a fresh 6-digit authenticator code to confirm this action.',
    });
  } catch (err) {
    if (err instanceof DomainError) {
      return res.status(err.statusCode).json({
        error: err.code,
        message: err.message,
        ...(err.lockedUntil ? { lockedUntil: err.lockedUntil } : {}),
      });
    }
    return next(err);
  }
}
