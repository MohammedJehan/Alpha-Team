import {
  DomainError,
  runAtomicTransaction,
  generateReference,
  assertValidAmountCents,
  validateWithdrawalRules,
} from '../db/unitOfWork.js';
import {
  AccountRepository,
  TransactionRepository,
  IdempotencyRepository,
} from '../db/repositories.js';
import { assertAccountOwnership } from '../security/authMiddleware.js';
import { appendAuditInTx, recordAuditEvent } from '../security/auditLogger.js';
import { sanitizeText } from '../security/securityMiddleware.js';

export async function depositFunds(user, payload, correlationId) {
  const accountId = String(payload?.accountId || '').trim();
  const amountCents = Number(payload?.amountCents);
  const description = sanitizeText(payload?.description || 'Cash / online deposit', 200);
  const idempotencyKey = sanitizeText(payload?.idempotencyKey || '', 128);

  if (!accountId) {
    throw new DomainError('INVALID_ACCOUNT', 'Please select an account.', 400);
  }
  assertValidAmountCents(amountCents);

  return runAtomicTransaction(async (tx) => {
    const existing = await IdempotencyRepository.getInTx(tx, user.uid, idempotencyKey);
    if (existing) {
      return { ...existing.responsePayload, idempotentReplay: true };
    }

    const accountRef = AccountRepository.ref(accountId);
    const accountSnap = await tx.get(accountRef);
    const account = accountSnap.exists ? { id: accountSnap.id, ...accountSnap.data() } : null;

    assertAccountOwnership(account, user.uid);
    if (account.status !== 'ACTIVE') {
      throw new DomainError(
        'ACCOUNT_INACTIVE',
        'This account is not available for transactions.',
        400
      );
    }

    const now = new Date().toISOString();
    const newBalanceCents = account.balanceCents + amountCents;
    const reference = generateReference('DEP');

    AccountRepository.updateBalanceInTx(tx, accountRef, newBalanceCents, now);

    const transaction = TransactionRepository.createInTx(tx, {
      ownerId: user.uid,
      accountId: account.id,
      accountNumber: account.accountNumber,
      type: 'DEPOSIT',
      amountCents,
      balanceAfterCents: newBalanceCents,
      currency: account.currency || 'USD',
      description: description || 'Deposit',
      reference,
      ...(idempotencyKey ? { idempotencyKey } : {}),
      status: 'COMPLETED',
      createdAt: now,
    });

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: 'DEPOSIT_COMPLETED',
      outcome: 'SUCCESS',
      correlationId,
      relatedReference: reference,
      details: `Deposited ${(amountCents / 100).toFixed(2)} USD into ${account.accountNumber}.`,
    });

    const result = {
      transaction,
      account: { ...account, balanceCents: newBalanceCents, updatedAt: now },
    };

    IdempotencyRepository.saveInTx(tx, user.uid, idempotencyKey, 'DEPOSIT', result);
    return result;
  });
}

export async function withdrawFunds(user, payload, correlationId) {
  const accountId = String(payload?.accountId || '').trim();
  const amountCents = Number(payload?.amountCents);
  const description = sanitizeText(payload?.description || 'Account withdrawal', 200);
  const idempotencyKey = sanitizeText(payload?.idempotencyKey || '', 128);

  if (!accountId) {
    throw new DomainError('INVALID_ACCOUNT', 'Please select an account.', 400);
  }
  assertValidAmountCents(amountCents);

  try {
    return await runAtomicTransaction(async (tx) => {
      const existing = await IdempotencyRepository.getInTx(tx, user.uid, idempotencyKey);
      if (existing) {
        return { ...existing.responsePayload, idempotentReplay: true };
      }

      const accountRef = AccountRepository.ref(accountId);
      const accountSnap = await tx.get(accountRef);
      const account = accountSnap.exists ? { id: accountSnap.id, ...accountSnap.data() } : null;

      assertAccountOwnership(account, user.uid);
      const newBalanceCents = validateWithdrawalRules(account, amountCents);

      const now = new Date().toISOString();
      const reference = generateReference('WDR');

      AccountRepository.updateBalanceInTx(tx, accountRef, newBalanceCents, now);

      const transaction = TransactionRepository.createInTx(tx, {
        ownerId: user.uid,
        accountId: account.id,
        accountNumber: account.accountNumber,
        type: 'WITHDRAWAL',
        amountCents,
        balanceAfterCents: newBalanceCents,
        currency: account.currency || 'USD',
        description: description || 'Withdrawal',
        reference,
        ...(idempotencyKey ? { idempotencyKey } : {}),
        status: 'COMPLETED',
        createdAt: now,
      });

      appendAuditInTx(tx, {
        ownerId: user.uid,
        actorEmail: user.email,
        eventType: 'WITHDRAWAL_COMPLETED',
        outcome: 'SUCCESS',
        correlationId,
        relatedReference: reference,
        details: `Withdrew ${(amountCents / 100).toFixed(2)} USD from ${account.accountNumber}.`,
      });

      const result = {
        transaction,
        account: { ...account, balanceCents: newBalanceCents, updatedAt: now },
      };

      IdempotencyRepository.saveInTx(tx, user.uid, idempotencyKey, 'WITHDRAWAL', result);
      return result;
    });
  } catch (err) {
    if (err instanceof DomainError) {
      await recordAuditEvent({
        ownerId: user.uid,
        actorEmail: user.email,
        eventType: 'WITHDRAWAL_REJECTED',
        outcome: 'REJECTED',
        correlationId,
        relatedReference: accountId,
        details: `${err.code}: ${err.message}`,
      });
    }
    throw err;
  }
}

export async function transferFunds(user, payload, correlationId) {
  const fromAccountId = String(payload?.fromAccountId || '').trim();
  let toAccountId = String(payload?.toAccountId || '').trim();
  const toAccountNumber = sanitizeText(payload?.toAccountNumber || '', 32).toUpperCase();
  const amountCents = Number(payload?.amountCents);
  const description = sanitizeText(payload?.description || 'Account transfer', 200);
  const idempotencyKey = sanitizeText(payload?.idempotencyKey || '', 128);

  if (!fromAccountId) {
    throw new DomainError('INVALID_SOURCE_ACCOUNT', 'Please select a source account.', 400);
  }
  assertValidAmountCents(amountCents);

  if (!toAccountId && toAccountNumber) {
    const found = await AccountRepository.findByAccountNumber(toAccountNumber);
    if (!found) {
      throw new DomainError(
        'DESTINATION_NOT_FOUND',
        'Destination account number was not found.',
        404
      );
    }
    toAccountId = found.id;
  }

  if (!toAccountId) {
    throw new DomainError(
      'INVALID_DESTINATION_ACCOUNT',
      'Please choose a destination account or enter an account number.',
      400
    );
  }

  if (fromAccountId === toAccountId) {
    throw new DomainError(
      'SAME_ACCOUNT_TRANSFER',
      'Source and destination accounts must be different.',
      400
    );
  }

  try {
    return await runAtomicTransaction(async (tx) => {
      const existing = await IdempotencyRepository.getInTx(tx, user.uid, idempotencyKey);
      if (existing) {
        return { ...existing.responsePayload, idempotentReplay: true };
      }

      const sourceRef = AccountRepository.ref(fromAccountId);
      const destRef = AccountRepository.ref(toAccountId);
      const [sourceSnap, destSnap] = await Promise.all([tx.get(sourceRef), tx.get(destRef)]);

      const source = sourceSnap.exists ? { id: sourceSnap.id, ...sourceSnap.data() } : null;
      const dest = destSnap.exists ? { id: destSnap.id, ...destSnap.data() } : null;

      assertAccountOwnership(source, user.uid);

      if (!dest || dest.status !== 'ACTIVE') {
        throw new DomainError(
          'DESTINATION_UNAVAILABLE',
          'Destination account is not available for transfers.',
          400
        );
      }

      const newSourceBalance = validateWithdrawalRules(source, amountCents);
      const newDestBalance = dest.balanceCents + amountCents;
      const now = new Date().toISOString();
      const reference = generateReference('TRF');

      AccountRepository.updateBalanceInTx(tx, sourceRef, newSourceBalance, now);
      AccountRepository.updateBalanceInTx(tx, destRef, newDestBalance, now);

      const debitTx = TransactionRepository.createInTx(tx, {
        ownerId: source.ownerId,
        accountId: source.id,
        accountNumber: source.accountNumber,
        counterpartyAccountId: dest.id,
        counterpartyAccountNumber: dest.accountNumber,
        type: 'TRANSFER_OUT',
        amountCents,
        balanceAfterCents: newSourceBalance,
        currency: source.currency || 'USD',
        description: description || `Transfer to ${dest.accountNumber}`,
        reference,
        ...(idempotencyKey ? { idempotencyKey } : {}),
        status: 'COMPLETED',
        createdAt: now,
      });

      TransactionRepository.createInTx(tx, {
        ownerId: dest.ownerId,
        accountId: dest.id,
        accountNumber: dest.accountNumber,
        counterpartyAccountId: source.id,
        counterpartyAccountNumber: source.accountNumber,
        type: 'TRANSFER_IN',
        amountCents,
        balanceAfterCents: newDestBalance,
        currency: dest.currency || 'USD',
        description: description || `Transfer from ${source.accountNumber}`,
        reference,
        status: 'COMPLETED',
        createdAt: now,
      });

      appendAuditInTx(tx, {
        ownerId: user.uid,
        actorEmail: user.email,
        eventType: 'TRANSFER_COMPLETED',
        outcome: 'SUCCESS',
        correlationId,
        relatedReference: reference,
        details: `Transferred ${(amountCents / 100).toFixed(2)} USD from ${source.accountNumber} to ${dest.accountNumber}.`,
      });

      const result = {
        reference,
        transaction: debitTx,
        sourceAccount: { ...source, balanceCents: newSourceBalance, updatedAt: now },
        destinationAccountNumber: dest.accountNumber,
      };

      IdempotencyRepository.saveInTx(tx, user.uid, idempotencyKey, 'TRANSFER', result);
      return result;
    });
  } catch (err) {
    if (err instanceof DomainError) {
      await recordAuditEvent({
        ownerId: user.uid,
        actorEmail: user.email,
        eventType: 'TRANSFER_REJECTED',
        outcome: 'REJECTED',
        correlationId,
        relatedReference: fromAccountId,
        details: `${err.code}: ${err.message}`,
      });
    }
    throw err;
  }
}

export async function listCustomerTransactions(user, { accountId, type, limit = 50 } = {}) {
  const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 100);
  let records = accountId
    ? await TransactionRepository.findByAccount(user.uid, accountId, safeLimit)
    : await TransactionRepository.findByOwner(user.uid, safeLimit);

  if (type && type !== 'ALL') {
    records = records.filter((item) => item.type === type);
  }
  return records;
}