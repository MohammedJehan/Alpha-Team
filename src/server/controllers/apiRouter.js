import express from 'express';
import { DomainError } from '../db/unitOfWork.js';
import { AuditRepository } from '../db/repositories.js';
import { requireAuth } from '../security/authMiddleware.js';
import { financialRateLimiter, mfaRateLimiter } from '../security/securityMiddleware.js';
import {
  getSecurityStatus,
  startMfaEnrollment,
  confirmMfaEnrollment,
  verifyMfaChallenge,
  refreshSessionHeartbeat,
  revokeMfaSession,
  requireMfaSession,
  requireFreshStepUp,
} from '../security/mfaService.js';
import {
  listCustomerAccounts,
  getAccountDetails,
  createBankAccount,
} from '../modules/accountsService.js';
import {
  depositFunds,
  withdrawFunds,
  transferFunds,
  listCustomerTransactions,
} from '../modules/transactionsService.js';
import {
  getFxRateTable,
  createFxQuote,
  confirmFxQuote,
  getSimulatedMetalPrices,
  listSimulatedMetalHoldings,
  executeSimulatedMetalTrade,
} from '../modules/fxAndMetalsService.js';

const router = express.Router();

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

// Public read-only market reference endpoints (for preview before sign-in)
router.get('/fx/rates', (_req, res) => {
  res.json(getFxRateTable());
});

router.get('/metals/prices', (_req, res) => {
  res.json(getSimulatedMetalPrices());
});

// Factor 1: Firebase Auth ID token + verified email required on all routes below
router.use(requireAuth);

router.get('/me', (req, res) => {
  res.json({ user: req.user });
});

// Factor 2 & Session Lifecycle routes (accessible after Factor 1 sign-in)
router.get(
  '/security/status',
  asyncHandler(async (req, res) => {
    const security = await getSecurityStatus(req.user);
    res.json({ security });
  })
);

router.post(
  '/security/mfa/enroll/start',
  mfaRateLimiter,
  asyncHandler(async (req, res) => {
    const enrollment = await startMfaEnrollment(req.user, req.correlationId);
    res.status(201).json({ enrollment });
  })
);

router.post(
  '/security/mfa/enroll/confirm',
  mfaRateLimiter,
  asyncHandler(async (req, res) => {
    const security = await confirmMfaEnrollment(req.user, req.body?.code, req.correlationId);
    res.status(200).json({ security });
  })
);

router.post(
  '/security/mfa/verify',
  mfaRateLimiter,
  asyncHandler(async (req, res) => {
    const security = await verifyMfaChallenge(req.user, req.body?.code, req.correlationId, {
      isStepUp: Boolean(req.body?.isStepUp),
    });
    res.status(200).json({ security });
  })
);

router.post(
  '/security/heartbeat',
  asyncHandler(async (req, res) => {
    const security = await refreshSessionHeartbeat(req.user);
    res.json({ security });
  })
);

router.post(
  '/security/logout',
  asyncHandler(async (req, res) => {
    const result = await revokeMfaSession(req.user, req.correlationId);
    res.json(result);
  })
);

// Factor 2 Gate: All banking routes below require active, unlocked, MFA-verified session
router.use(requireMfaSession);

router.get(
  '/accounts',
  asyncHandler(async (req, res) => {
    const accounts = await listCustomerAccounts(req.user);
    res.json({ accounts });
  })
);

router.post(
  '/accounts',
  financialRateLimiter,
  asyncHandler(async (req, res) => {
    const data = await createBankAccount(req.user, req.body, req.correlationId);
    res.status(201).json(data);
  })
);

router.get(
  '/accounts/:accountId',
  asyncHandler(async (req, res) => {
    const data = await getAccountDetails(req.user, req.params.accountId, req.correlationId);
    res.json(data);
  })
);

router.get(
  '/transactions',
  asyncHandler(async (req, res) => {
    const transactions = await listCustomerTransactions(req.user, {
      accountId: req.query.accountId,
      type: req.query.type,
      limit: req.query.limit,
    });
    res.json({ transactions });
  })
);

router.post(
  '/transactions/deposit',
  financialRateLimiter,
  asyncHandler(async (req, res) => {
    const idempotencyKey = req.headers['x-idempotency-key'] || req.body?.idempotencyKey;
    const data = await depositFunds(
      req.user,
      { ...req.body, idempotencyKey },
      req.correlationId
    );
    res.status(201).json(data);
  })
);

// High-risk money-out operations enforce SR-1.6 (5-minute step-up MFA freshness)
router.post(
  '/transactions/withdraw',
  financialRateLimiter,
  requireFreshStepUp,
  asyncHandler(async (req, res) => {
    const idempotencyKey = req.headers['x-idempotency-key'] || req.body?.idempotencyKey;
    const data = await withdrawFunds(
      req.user,
      { ...req.body, idempotencyKey },
      req.correlationId
    );
    res.status(201).json(data);
  })
);

router.post(
  '/transactions/transfer',
  financialRateLimiter,
  requireFreshStepUp,
  asyncHandler(async (req, res) => {
    const idempotencyKey = req.headers['x-idempotency-key'] || req.body?.idempotencyKey;
    const data = await transferFunds(
      req.user,
      { ...req.body, idempotencyKey },
      req.correlationId
    );
    res.status(201).json(data);
  })
);

router.post(
  '/fx/quotes',
  financialRateLimiter,
  asyncHandler(async (req, res) => {
    const quote = await createFxQuote(req.user, req.body);
    res.status(201).json({ quote });
  })
);

router.post(
  '/fx/quotes/:quoteId/confirm',
  financialRateLimiter,
  requireFreshStepUp,
  asyncHandler(async (req, res) => {
    const idempotencyKey = req.headers['x-idempotency-key'] || req.body?.idempotencyKey;
    const data = await confirmFxQuote(
      req.user,
      { quoteId: req.params.quoteId, idempotencyKey },
      req.correlationId
    );
    res.status(201).json(data);
  })
);

router.get(
  '/metals/holdings',
  asyncHandler(async (req, res) => {
    const holdings = await listSimulatedMetalHoldings(req.user);
    res.json({ holdings });
  })
);

router.post(
  '/metals/simulate',
  financialRateLimiter,
  asyncHandler(async (req, res) => {
    const idempotencyKey = req.headers['x-idempotency-key'] || req.body?.idempotencyKey;
    const data = await executeSimulatedMetalTrade(
      req.user,
      { ...req.body, idempotencyKey },
      req.correlationId
    );
    res.status(201).json(data);
  })
);

router.get(
  '/audit-logs',
  asyncHandler(async (req, res) => {
    const auditLogs = await AuditRepository.findByOwner(req.user.uid, 50);
    res.json({ auditLogs });
  })
);

// Centralized API error handler
router.use((err, req, res, _next) => {
  if (err instanceof DomainError) {
    return res.status(err.statusCode).json({
      error: err.code,
      message: err.message,
      ...(err.lockedUntil ? { lockedUntil: err.lockedUntil } : {}),
      correlationId: req.correlationId,
    });
  }
  console.error('[API Error]', req.correlationId, err?.message || err);
  return res.status(500).json({
    error: 'INTERNAL_ERROR',
    message: 'Something went wrong and no changes were made. Your balance is unchanged.',
    correlationId: req.correlationId,
  });
});

export default router;