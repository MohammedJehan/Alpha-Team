import fs from 'fs';
import path from 'path';
import { describe, it, expect } from 'vitest';
import {
  ACCOUNT_RULES,
  DomainError,
  generateAccountNumber,
  generateReference,
  assertValidAmountCents,
  validateWithdrawalRules,
} from '../src/server/db/unitOfWork.js';
import { IdempotencyRepository } from '../src/server/db/repositories.js';
import { assertAccountOwnership } from '../src/server/security/authMiddleware.js';
import { buildAuditEntry } from '../src/server/security/auditLogger.js';
import { sanitizeText } from '../src/server/security/securityMiddleware.js';
import {
  getFxRateTable,
  getSimulatedMetalPrices,
} from '../src/server/modules/fxAndMetalsService.js';

describe('RTM — UR-1 / US-01: AuthenticationTest & Security Controls', () => {
  it('enforces server-side account ownership and rejects cross-user access with a neutral message', () => {
    const account = { id: 'acc-1', ownerId: 'user-owner', status: 'ACTIVE' };
    expect(() => assertAccountOwnership(account, 'user-owner')).not.toThrow();
    expect(() => assertAccountOwnership(account, 'user-attacker')).toThrow(DomainError);
    try {
      assertAccountOwnership(account, 'user-attacker');
    } catch (err) {
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe('This account is not available for transactions.');
    }
  });

  it('sanitizes XSS angle brackets and enforces length bounds', () => {
    const clean = sanitizeText('<script>alert(1)</script> Savings  Account', 60);
    expect(clean).not.toContain('<');
    expect(clean).not.toContain('>');
    expect(clean.length).toBeLessThanOrEqual(60);
  });

  it('redacts sensitive secrets from append-only audit log entries', () => {
    const entry = buildAuditEntry({
      ownerId: 'uid-123',
      actorEmail: 'customer@example.com',
      eventType: 'AUTH_CHECK',
      outcome: 'REJECTED',
      details: 'Rejected Bearer eyJhbGciOi and password=123',
    });
    expect(entry.details).not.toContain('eyJhbGciOi');
    expect(entry.details).toContain('[REDACTED]');
    expect(entry.outcome).toBe('REJECTED');
  });
});

describe('RTM — UR-2 / US-02: AccountManagementTest', () => {
  it('defines exact Current ($500 overdraft) and Savings ($100 min balance, 2.5% APY) rules', () => {
    expect(ACCOUNT_RULES.CURRENT.overdraftLimitCents).toBe(50000);
    expect(ACCOUNT_RULES.CURRENT.minimumBalanceCents).toBe(0);
    expect(ACCOUNT_RULES.SAVINGS.overdraftLimitCents).toBe(0);
    expect(ACCOUNT_RULES.SAVINGS.minimumBalanceCents).toBe(10000);
    expect(ACCOUNT_RULES.SAVINGS.interestRateBps).toBe(250);
  });

  it('generates formatted Current and Savings account numbers matching blueprint regex', () => {
    const cur = generateAccountNumber('CURRENT');
    const sav = generateAccountNumber('SAVINGS');
    expect(cur).toMatch(/^SB-CUR-\d{4}-\d{4}$/);
    expect(sav).toMatch(/^SB-SAV-\d{4}-\d{4}$/);
    expect(cur).not.toBe(sav);
  });
});

describe('RTM — UR-3 / US-03: BalanceInquiryTest & Data Integrity', () => {
  it('rejects null or closed accounts before exposing transactions', () => {
    expect(() => assertAccountOwnership(null, 'uid-1')).toThrow(DomainError);
    const closed = { accountType: 'CURRENT', balanceCents: 20000, status: 'CLOSED' };
    expect(() => validateWithdrawalRules(closed, 1000)).toThrow(
      'This account is not available for transactions.'
    );
  });

  it('generates unique transaction tracking references', () => {
    const ref1 = generateReference('DEP');
    const ref2 = generateReference('DEP');
    expect(ref1).toMatch(/^DEP-[A-F0-9]{12}$/);
    expect(ref1).not.toBe(ref2);
  });
});

describe('RTM — UR-4 / US-04: DepositAtomicTest & Idempotency', () => {
  it('accepts positive integer cents and rejects zero, negative, or floating-point values', () => {
    expect(() => assertValidAmountCents(5000)).not.toThrow();
    expect(() => assertValidAmountCents(0)).toThrow('Enter an amount greater than $0.');
    expect(() => assertValidAmountCents(-500)).toThrow('Enter an amount greater than $0.');
    expect(() => assertValidAmountCents(12.34)).toThrow('Enter an amount greater than $0.');
  });

  it('produces deterministic owner-scoped idempotency hashes to block duplicate processing', () => {
    const hashA1 = IdempotencyRepository.makeDocId('user-1', 'key-abc');
    const hashA2 = IdempotencyRepository.makeDocId('user-1', 'key-abc');
    const hashB = IdempotencyRepository.makeDocId('user-2', 'key-abc');
    expect(hashA1).toBe(hashA2);
    expect(hashA1).not.toBe(hashB);
    expect(hashA1).toHaveLength(64);
  });
});

describe('RTM — UR-5 / US-05: WithdrawalAtomicTest (Overdraft & Min Balance Rules)', () => {
  it('allows Current account withdrawals up to balance + $500 overdraft and rejects beyond', () => {
    const currentAcc = {
      accountType: 'CURRENT',
      balanceCents: 10000, // $100.00
      overdraftLimitCents: 50000, // $500.00
      status: 'ACTIVE',
    };
    // Exact boundary: $100 - $600 = -$500 (allowed)
    expect(validateWithdrawalRules(currentAcc, 60000)).toBe(-50000);
    // 1 cent over boundary: -$500.01 (rejected)
    expect(() => validateWithdrawalRules(currentAcc, 60001)).toThrow(
      'This amount is more than your balance plus the $500 overdraft limit.'
    );
  });

  it('enforces Savings account $100 minimum balance on withdrawals', () => {
    const savingsAcc = {
      accountType: 'SAVINGS',
      balanceCents: 25000, // $250.00
      minimumBalanceCents: 10000, // $100.00
      status: 'ACTIVE',
    };
    // Exact boundary: $250 - $150 = $100 (allowed)
    expect(validateWithdrawalRules(savingsAcc, 15000)).toBe(10000);
    // 1 cent below $100 minimum: $99.99 (rejected)
    expect(() => validateWithdrawalRules(savingsAcc, 15001)).toThrow(
      'This withdrawal would take your balance below the $100 minimum.'
    );
  });
});

describe('SR-4 & SR-5: Currency Exchange & Simulated Gold/Silver', () => {
  it('provides indicative FX rates with fee and quote validity metadata', () => {
    const fx = getFxRateTable();
    expect(fx.indicativeOnly).toBe(true);
    expect(fx.feePercent).toBeGreaterThan(0);
    expect(fx.quoteValiditySeconds).toBeGreaterThan(0);
    expect(fx.rates['USD/IQD']).toBeGreaterThan(0);
    expect(fx.rates['USD/EUR']).toBeGreaterThan(0);
  });

  it('clearly labels Gold & Silver prices as simulated reference information', () => {
    const metals = getSimulatedMetalPrices();
    expect(metals.simulated).toBe(true);
    expect(metals.disclaimer.toLowerCase()).toContain('simulated');
    expect(metals.metals.GOLD_24K.pricePerGramCents).toBeGreaterThan(0);
    expect(metals.metals.SILVER_999.pricePerGramCents).toBeGreaterThan(0);
  });
});

describe('Architecture Governance: Blueprint & Security Rules Integrity', () => {
  it('defines all 6 banking collections in firebase-blueprint.json and protects writes in firestore.rules', () => {
    const root = process.cwd();
    const blueprint = JSON.parse(
      fs.readFileSync(path.join(root, 'firebase-blueprint.json'), 'utf8')
    );
    expect(Object.keys(blueprint.firestore)).toEqual(
      expect.arrayContaining([
        '/accounts/{accountId}',
        '/transactions/{transactionId}',
        '/fxQuotes/{quoteId}',
        '/metalHoldings/{holdingId}',
        '/auditLogs/{auditId}',
        '/idempotencyKeys/{keyId}',
      ])
    );

    const rules = fs.readFileSync(path.join(root, 'firestore.rules'), 'utf8');
    expect(rules.trimStart().startsWith("rules_version = '2';")).toBe(true);
    expect(rules).toContain('allow create, update, delete: if false;');
  });
});