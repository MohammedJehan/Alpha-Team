import crypto from 'crypto';
import { db } from './firestoreClient.js';

/**
 * Business rules from SCMP 401 SRS & Database Design specification:
 * - Current Account: overdraft up to $500 (50000 cents), no minimum balance
 * - Savings Account: 2.5% annual interest (250 bps), $100 minimum balance (10000 cents)
 */
export const ACCOUNT_RULES = Object.freeze({
  CURRENT: Object.freeze({
    overdraftLimitCents: 50000,
    minimumBalanceCents: 0,
    interestRateBps: 0,
  }),
  SAVINGS: Object.freeze({
    overdraftLimitCents: 0,
    minimumBalanceCents: 10000,
    interestRateBps: 250,
  }),
});

export class DomainError extends Error {
  constructor(code, message, statusCode = 400) {
    super(message);
    this.name = 'DomainError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

/**
 * Executes a financial Unit of Work inside a single ACID Firestore transaction.
 * Any thrown error rolls back all reads/writes so no partial balance update occurs.
 */
export async function runAtomicTransaction(workFn) {
  return db.runTransaction(async (tx) => workFn(tx));
}

export function generateAccountNumber(accountType) {
  const prefix = accountType === 'SAVINGS' ? 'SAV' : 'CUR';
  const part1 = String(crypto.randomInt(1000, 9999));
  const part2 = String(crypto.randomInt(1000, 9999));
  return `SB-${prefix}-${part1}-${part2}`;
}

export function generateReference(prefix = 'TXN') {
  const shortId = crypto.randomUUID().replace(/-/g, '').slice(0, 12).toUpperCase();
  return `${prefix}-${shortId}`;
}

/**
 * Validates monetary amounts in fixed-precision integer cents (no floating-point drift).
 */
export function assertValidAmountCents(amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) {
    throw new DomainError(
      'INVALID_AMOUNT',
      'Enter an amount greater than $0.',
      400
    );
  }
  if (amountCents > 100_000_000_00) {
    throw new DomainError(
      'AMOUNT_LIMIT_EXCEEDED',
      'Transaction amount exceeds the single-operation limit.',
      400
    );
  }
}

/**
 * Enforces Current ($500 overdraft) and Savings ($100 minimum balance) withdrawal rules.
 */
export function validateWithdrawalRules(account, amountCents) {
  if (!account || account.status !== 'ACTIVE') {
    throw new DomainError(
      'ACCOUNT_INACTIVE',
      'This account is not available for transactions.',
      400
    );
  }

  assertValidAmountCents(amountCents);

  const resultingBalance = account.balanceCents - amountCents;

  if (account.accountType === 'SAVINGS') {
    const minBal = account.minimumBalanceCents ?? ACCOUNT_RULES.SAVINGS.minimumBalanceCents;
    if (resultingBalance < minBal) {
      throw new DomainError(
        'SAVINGS_MIN_BALANCE_VIOLATED',
        'This withdrawal would take your balance below the $100 minimum.',
        400
      );
    }
  } else if (account.accountType === 'CURRENT') {
    const overdraft = account.overdraftLimitCents ?? ACCOUNT_RULES.CURRENT.overdraftLimitCents;
    if (resultingBalance < -overdraft) {
      throw new DomainError(
        'OVERDRAFT_LIMIT_EXCEEDED',
        'This amount is more than your balance plus the $500 overdraft limit.',
        400
      );
    }
  }

  return resultingBalance;
}