import express from 'express';
import { DomainError } from '../db/unitOfWork.js';
import { AuditRepository } from '../db/repositories.js';
import { requireAuth } from '../security/authMiddleware.js';
import { financialRateLimiter } from '../security/securityMiddleware.js';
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

// Authenticated routes (Firebase Admin ID token verification required)
router.use(requireAuth);

router.get('/me', (req, res) => {
  res.json({ user: req.user });
});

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

router.post(
  '/transactions/withdraw',
  financialRateLimiter,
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