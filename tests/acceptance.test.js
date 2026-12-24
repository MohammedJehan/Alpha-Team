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
  SECURITY_POLICY,
  generateBase32Secret,
  generateTotpCode,
  verifyTotpCode,
  encryptSecret,
  decryptSecret,
  evaluateLockoutWindow,
} from '../src/server/security/mfaService.js';
import {
  getFxRateTable,
  getSimulatedMetalPrices,
} from '../src/server/modules/fxAndMetalsService.js';

describe('RTM — UR-1 / US-01: AuthenticationTest, TOTP 2FA, Lockout & Security Controls', () => {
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

  it('generates and verifies RFC 6238 6-digit TOTP codes and blocks code replay (SR-1.3)', () => {
    const secret = generateBase32Secret();
    const nowMs = 1766500000000;
    const step = Math.floor(nowMs / 1000 / SECURITY_POLICY.TOTP_STEP_SECONDS);
    const validCode = generateTotpCode(secret, step);

    expect(validCode).toMatch(/^\d{6}$/);
    const first = verifyTotpCode(secret, validCode, { nowMs, lastUsedStep: 0 });
    expect(first.valid).toBe(true);
    expect(first.replayed).toBe(false);
    expect(first.matchedStep).toBe(step);

    // Replay of the exact same code in the same time step must be rejected
    const replay = verifyTotpCode(secret, validCode, { nowMs, lastUsedStep: first.matchedStep });
    expect(replay.valid).toBe(false);
    expect(replay.replayed).toBe(true);

    // Wrong code must fail
    const wrong = verifyTotpCode(secret, validCode === '000000' ? '111111' : '000000', {
      nowMs,
      lastUsedStep: 0,
    });
    expect(wrong.valid).toBe(false);
  });

  it('encrypts and decrypts MFA secrets at rest using AES-256-GCM with tamper detection', () => {
    const secret = generateBase32Secret();
    const enc1 = encryptSecret(secret);
    const enc2 = encryptSecret(secret);
    expect(enc1).not.toBe(enc2); // fresh random IV every time
    expect(enc1).not.toContain(secret);
    expect(decryptSecret(enc1)).toBe(secret);
    expect(decryptSecret(enc2)).toBe(secret);

    // Tampered ciphertext must throw
    const tampered = enc1.slice(0, -2) + (enc1.endsWith('aa') ? 'bb' : 'aa');
    expect(() => decryptSecret(tampered)).toThrow();
  });

  it('locks account for 15 minutes after 3 consecutive failed attempts within 5 minutes (SR-1.2)', () => {
    const t0 = 1766500000000;
    const fail1 = evaluateLockoutWindow([], t0);
    expect(fail1.shouldLock).toBe(false);
    expect(fail1.remainingAttempts).toBe(2);

    const fail2 = evaluateLockoutWindow(fail1.recentFailures, t0 + 60_000);
    expect(fail2.shouldLock).toBe(false);
    expect(fail2.remainingAttempts).toBe(1);

    const fail3 = evaluateLockoutWindow(fail2.recentFailures, t0 + 120_000);
    expect(fail3.shouldLock).toBe(true);
    expect(fail3.remainingAttempts).toBe(0);
    expect(fail3.lockedUntilMs).toBe(t0 + 120_000 + 15 * 60 * 1000);

    // Failures older than 5 minutes expire out of the sliding window
    const afterWindow = evaluateLockoutWindow(fail2.recentFailures, t0 + 7 * 60 * 1000);
    expect(afterWindow.shouldLock).toBe(false);
    expect(afterWindow.remainingAttempts).toBe(2);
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
      balanceCents: 10000,
      overdraftLimitCents: 50000,
      status: 'ACTIVE',
    };
    expect(validateWithdrawalRules(currentAcc, 60000)).toBe(-50000);
    expect(() => validateWithdrawalRules(currentAcc, 60001)).toThrow(
      'This amount is more than your balance plus the $500 overdraft limit.'
    );
  });

  it('enforces Savings account $100 minimum balance on withdrawals', () => {
    const savingsAcc = {
      accountType: 'SAVINGS',
      balanceCents: 25000,
      minimumBalanceCents: 10000,
      status: 'ACTIVE',
    };
    expect(validateWithdrawalRules(savingsAcc, 15000)).toBe(10000);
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
  it('defines all 7 collections in firebase-blueprint.json and enforces MFA + server-only writes in firestore.rules', () => {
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
        '/securityProfiles/{uid}',
        '/idempotencyKeys/{keyId}',
      ])
    );

    const rules = fs.readFileSync(path.join(root, 'firestore.rules'), 'utf8');
    expect(rules.trimStart().startsWith("rules_version = '2';")).toBe(true);
    expect(rules).toContain('function isMfaVerified()');
    expect(rules).toContain('match /securityProfiles/{uid}');
    expect(rules).toContain('allow create, update, delete: if false;');
  });
});