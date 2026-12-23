import {
  ACCOUNT_RULES,
  DomainError,
  runAtomicTransaction,
  generateAccountNumber,
  generateReference,
} from '../db/unitOfWork.js';
import { AccountRepository, TransactionRepository } from '../db/repositories.js';
import { assertAccountOwnership } from '../security/authMiddleware.js';
import { appendAuditInTx, recordAuditEvent } from '../security/auditLogger.js';
import { sanitizeText } from '../security/securityMiddleware.js';

export async function listCustomerAccounts(user) {
  return AccountRepository.findByOwner(user.uid);
}

export async function getAccountDetails(user, accountId, correlationId) {
  const account = await AccountRepository.findById(accountId);
  assertAccountOwnership(account, user.uid);

  if (account.status !== 'ACTIVE') {
    throw new DomainError(
      'ACCOUNT_INACTIVE',
      'This account is not available for transactions.',
      403
    );
  }

  const transactions = await TransactionRepository.findByAccount(user.uid, accountId, 50);

  await recordAuditEvent({
    ownerId: user.uid,
    actorEmail: user.email,
    eventType: 'BALANCE_INQUIRY',
    outcome: 'SUCCESS',
    correlationId,
    relatedReference: account.accountNumber,
    details: `Viewed balance and history for ${account.accountType} account.`,
  });

  return { account, transactions };
}

export async function createBankAccount(user, payload, correlationId) {
  const accountType = String(payload?.accountType || '').toUpperCase();
  if (accountType !== 'CURRENT' && accountType !== 'SAVINGS') {
    throw new DomainError(
      'INVALID_ACCOUNT_TYPE',
      'Please choose either Current Account or Savings Account.',
      400
    );
  }

  const nickname = sanitizeText(
    payload?.nickname || (accountType === 'SAVINGS' ? 'Personal Savings' : 'Everyday Current'),
    60
  );
  if (!nickname) {
    throw new DomainError('INVALID_NICKNAME', 'This field is required.', 400);
  }

  const initialDepositCents =
    payload?.initialDepositCents === undefined || payload?.initialDepositCents === null
      ? 0
      : Number(payload.initialDepositCents);

  if (!Number.isInteger(initialDepositCents) || initialDepositCents < 0) {
    throw new DomainError(
      'INVALID_INITIAL_DEPOSIT',
      'Opening deposit must be $0 or a positive amount.',
      400
    );
  }
  if (initialDepositCents > 10_000_000_00) {
    throw new DomainError(
      'INVALID_INITIAL_DEPOSIT',
      'Opening deposit exceeds the allowed limit.',
      400
    );
  }

  const rules = ACCOUNT_RULES[accountType];
  const now = new Date().toISOString();
  const accountNumber = generateAccountNumber(accountType);

  return runAtomicTransaction(async (tx) => {
    const account = AccountRepository.createInTx(tx, {
      ownerId: user.uid,
      accountNumber,
      accountType,
      nickname,
      balanceCents: initialDepositCents,
      overdraftLimitCents: rules.overdraftLimitCents,
      minimumBalanceCents: rules.minimumBalanceCents,
      interestRateBps: rules.interestRateBps,
      currency: 'USD',
      status: 'ACTIVE',
      createdAt: now,
      updatedAt: now,
    });

    let openingTransaction = null;
    if (initialDepositCents > 0) {
      openingTransaction = TransactionRepository.createInTx(tx, {
        ownerId: user.uid,
        accountId: account.id,
        accountNumber,
        type: 'DEPOSIT',
        amountCents: initialDepositCents,
        balanceAfterCents: initialDepositCents,
        currency: 'USD',
        description: 'Opening deposit',
        reference: generateReference('DEP'),
        status: 'COMPLETED',
        createdAt: now,
      });
    }

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: 'ACCOUNT_CREATED',
      outcome: 'SUCCESS',
      correlationId,
      relatedReference: accountNumber,
      details: `Created ${accountType} account (${nickname}).`,
    });

    return { account, openingTransaction };
  });
}