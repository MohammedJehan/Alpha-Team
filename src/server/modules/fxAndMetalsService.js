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
  FxQuoteRepository,
  MetalHoldingRepository,
  IdempotencyRepository,
} from '../db/repositories.js';
import { assertAccountOwnership } from '../security/authMiddleware.js';
import { appendAuditInTx } from '../security/auditLogger.js';
import { sanitizeText } from '../security/securityMiddleware.js';

/**
 * Sample indicative FX rates (academic prototype only — not guaranteed live bank rates).
 */
const FX_RATES_FROM_USD = Object.freeze({
  USD: 1,
  EUR: 0.92,
  IQD: 1310,
});

const FX_FEE_PERCENT = 0.5;
const QUOTE_TTL_SECONDS = 120;

/**
 * Indicative simulated Gold & Silver prices (academic simulation only).
 */
const METAL_CATALOG = Object.freeze({
  GOLD_24K: Object.freeze({
    name: '24K Gold',
    purity: '999.9 (24K)',
    pricePerGramCents: 8650,
    pricePerOunceCents: 269050,
    spreadPercent: 1.0,
  }),
  SILVER_999: Object.freeze({
    name: 'Fine Silver',
    purity: '999.0 Fine',
    pricePerGramCents: 102,
    pricePerOunceCents: 3175,
    spreadPercent: 1.0,
  }),
});

export function getFxRateTable() {
  return {
    baseCurrency: 'USD',
    feePercent: FX_FEE_PERCENT,
    quoteValiditySeconds: QUOTE_TTL_SECONDS,
    indicativeOnly: true,
    disclaimer: 'Sample indicative exchange rates for academic demonstration — not guaranteed live bank rates.',
    timestamp: new Date().toISOString(),
    rates: {
      'USD/IQD': FX_RATES_FROM_USD.IQD,
      'USD/EUR': FX_RATES_FROM_USD.EUR,
      'EUR/USD': Number((1 / FX_RATES_FROM_USD.EUR).toFixed(4)),
      'EUR/IQD': Number((FX_RATES_FROM_USD.IQD / FX_RATES_FROM_USD.EUR).toFixed(2)),
      'IQD/USD': Number((1 / FX_RATES_FROM_USD.IQD).toFixed(6)),
      'IQD/EUR': Number((FX_RATES_FROM_USD.EUR / FX_RATES_FROM_USD.IQD).toFixed(6)),
    },
  };
}

function getCrossRate(fromCurrency, toCurrency) {
  const fromUsd = FX_RATES_FROM_USD[fromCurrency];
  const toUsd = FX_RATES_FROM_USD[toCurrency];
  if (!fromUsd || !toUsd || fromCurrency === toCurrency) {
    throw new DomainError(
      'INVALID_CURRENCY_PAIR',
      'Select two different supported currencies (USD, EUR, IQD).',
      400
    );
  }
  return toUsd / fromUsd;
}

export async function createFxQuote(user, payload) {
  const sourceAccountId = String(payload?.sourceAccountId || '').trim();
  const fromCurrency = String(payload?.fromCurrency || 'USD').toUpperCase();
  const toCurrency = String(payload?.toCurrency || '').toUpperCase();
  const sourceAmountCents = Number(payload?.sourceAmountCents);

  if (!sourceAccountId) {
    throw new DomainError('INVALID_ACCOUNT', 'Please select a source account.', 400);
  }
  assertValidAmountCents(sourceAmountCents);

  const account = await AccountRepository.findById(sourceAccountId);
  assertAccountOwnership(account, user.uid);
  if (account.status !== 'ACTIVE') {
    throw new DomainError(
      'ACCOUNT_INACTIVE',
      'This account is not available for transactions.',
      400
    );
  }

  const rate = getCrossRate(fromCurrency, toCurrency);
  const feeCents = Math.max(1, Math.round((sourceAmountCents * FX_FEE_PERCENT) / 100));
  const sourceMajor = sourceAmountCents / 100;
  const targetAmountMinor = Math.round(sourceMajor * rate * 100);

  const now = new Date();
  const expiresAt = new Date(now.getTime() + QUOTE_TTL_SECONDS * 1000).toISOString();

  return FxQuoteRepository.create({
    ownerId: user.uid,
    sourceAccountId,
    fromCurrency,
    toCurrency,
    rate: Number(rate.toFixed(6)),
    feePercent: FX_FEE_PERCENT,
    sourceAmountCents,
    feeCents,
    targetAmountMinor,
    expiresAt,
    status: 'QUOTED',
    createdAt: now.toISOString(),
  });
}

export async function confirmFxQuote(user, { quoteId, idempotencyKey }, correlationId) {
  const safeIdempotency = sanitizeText(idempotencyKey || '', 128);
  if (!quoteId) {
    throw new DomainError('INVALID_QUOTE', 'Missing quote identifier.', 400);
  }

  return runAtomicTransaction(async (tx) => {
    const existing = await IdempotencyRepository.getInTx(tx, user.uid, safeIdempotency);
    if (existing) {
      return { ...existing.responsePayload, idempotentReplay: true };
    }

    const quoteRef = FxQuoteRepository.ref(quoteId);
    const quoteSnap = await tx.get(quoteRef);
    const quote = quoteSnap.exists ? { id: quoteSnap.id, ...quoteSnap.data() } : null;

    if (!quote || quote.ownerId !== user.uid) {
      throw new DomainError('QUOTE_NOT_FOUND', 'Exchange quote was not found.', 404);
    }
    if (quote.status !== 'QUOTED') {
      throw new DomainError('QUOTE_ALREADY_USED', 'This exchange quote has already been executed.', 400);
    }
    if (new Date(quote.expiresAt).getTime() <= Date.now()) {
      throw new DomainError(
        'QUOTE_EXPIRED',
        'This exchange quote has expired. Please request a fresh quote.',
        400
      );
    }

    const accountRef = AccountRepository.ref(quote.sourceAccountId);
    const accountSnap = await tx.get(accountRef);
    const account = accountSnap.exists ? { id: accountSnap.id, ...accountSnap.data() } : null;
    assertAccountOwnership(account, user.uid);

    const totalDebitCents = quote.sourceAmountCents + quote.feeCents;
    const newBalanceCents = validateWithdrawalRules(account, totalDebitCents);

    const now = new Date().toISOString();
    const reference = generateReference('FX');
    const convertedDisplay = (quote.targetAmountMinor / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });

    AccountRepository.updateBalanceInTx(tx, accountRef, newBalanceCents, now);
    FxQuoteRepository.markExecutedInTx(tx, quoteRef, now);

    const transaction = TransactionRepository.createInTx(tx, {
      ownerId: user.uid,
      accountId: account.id,
      accountNumber: account.accountNumber,
      type: 'FX_EXCHANGE',
      amountCents: totalDebitCents,
      balanceAfterCents: newBalanceCents,
      currency: account.currency || 'USD',
      description: `FX ${quote.fromCurrency}→${quote.toCurrency}: ${convertedDisplay} ${quote.toCurrency} @ ${quote.rate} (fee $${(quote.feeCents / 100).toFixed(2)})`,
      reference,
      ...(safeIdempotency ? { idempotencyKey: safeIdempotency } : {}),
      status: 'COMPLETED',
      createdAt: now,
    });

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: 'FX_EXCHANGE_COMPLETED',
      outcome: 'SUCCESS',
      correlationId,
      relatedReference: reference,
      details: `Exchanged ${(quote.sourceAmountCents / 100).toFixed(2)} ${quote.fromCurrency} to ${convertedDisplay} ${quote.toCurrency}.`,
    });

    const result = {
      quote: { ...quote, status: 'EXECUTED', executedAt: now },
      transaction,
      account: { ...account, balanceCents: newBalanceCents, updatedAt: now },
    };

    IdempotencyRepository.saveInTx(tx, user.uid, safeIdempotency, 'FX_EXCHANGE', result);
    return result;
  });
}

export function getSimulatedMetalPrices() {
  return {
    simulated: true,
    disclaimer:
      'Simulated reference price information only — not real precious-metal ownership, custody, or live trading.',
    timestamp: new Date().toISOString(),
    metals: METAL_CATALOG,
  };
}

export async function listSimulatedMetalHoldings(user) {
  return MetalHoldingRepository.findByOwner(user.uid);
}

export async function executeSimulatedMetalTrade(user, payload, correlationId) {
  const accountId = String(payload?.accountId || '').trim();
  const metalType = String(payload?.metalType || '').toUpperCase();
  const unit = String(payload?.unit || '').toUpperCase();
  const action = String(payload?.action || 'BUY').toUpperCase();
  const quantity = Number(payload?.quantity);
  const idempotencyKey = sanitizeText(payload?.idempotencyKey || '', 128);

  if (!accountId) {
    throw new DomainError('INVALID_ACCOUNT', 'Please select an account.', 400);
  }
  const metal = METAL_CATALOG[metalType];
  if (!metal) {
    throw new DomainError('INVALID_METAL', 'Choose 24K Gold or Fine Silver.', 400);
  }
  if (unit !== 'GRAM' && unit !== 'OUNCE') {
    throw new DomainError('INVALID_UNIT', 'Choose gram or ounce.', 400);
  }
  if (action !== 'BUY' && action !== 'SELL') {
    throw new DomainError('INVALID_ACTION', 'Choose BUY or SELL.', 400);
  }
  if (!Number.isFinite(quantity) || quantity <= 0 || quantity > 1000) {
    throw new DomainError('INVALID_QUANTITY', 'Enter a quantity greater than 0 (max 1,000).', 400);
  }

  const baseUnitPriceCents = unit === 'OUNCE' ? metal.pricePerOunceCents : metal.pricePerGramCents;
  const spreadMultiplier = action === 'BUY' ? 1 + metal.spreadPercent / 100 : 1 - metal.spreadPercent / 100;
  const effectiveUnitPriceCents = Math.round(baseUnitPriceCents * spreadMultiplier);
  const totalAmountCents = Math.max(1, Math.round(effectiveUnitPriceCents * quantity));

  return runAtomicTransaction(async (tx) => {
    const existing = await IdempotencyRepository.getInTx(tx, user.uid, idempotencyKey);
    if (existing) {
      return { ...existing.responsePayload, idempotentReplay: true };
    }

    const accountRef = AccountRepository.ref(accountId);
    const holdingRef = MetalHoldingRepository.ref(user.uid, metalType, unit);
    const [accountSnap, holdingSnap] = await Promise.all([tx.get(accountRef), tx.get(holdingRef)]);

    const account = accountSnap.exists ? { id: accountSnap.id, ...accountSnap.data() } : null;
    assertAccountOwnership(account, user.uid);
    if (account.status !== 'ACTIVE') {
      throw new DomainError(
        'ACCOUNT_INACTIVE',
        'This account is not available for transactions.',
        400
      );
    }

    const currentHolding = holdingSnap.exists ? holdingSnap.data() : null;
    const currentQty = currentHolding ? Number(currentHolding.quantity) : 0;

    let newBalanceCents;
    let newQty;
    let newAvgPriceCents;

    if (action === 'BUY') {
      newBalanceCents = validateWithdrawalRules(account, totalAmountCents);
      newQty = Number((currentQty + quantity).toFixed(4));
      const prevCost = currentQty * (currentHolding?.avgPricePerUnitCents || effectiveUnitPriceCents);
      newAvgPriceCents = Math.round((prevCost + quantity * effectiveUnitPriceCents) / newQty);
    } else {
      if (currentQty < quantity) {
        throw new DomainError(
          'INSUFFICIENT_HOLDING',
          `You only hold ${currentQty} ${unit.toLowerCase()}(s) of simulated ${metal.name}.`,
          400
        );
      }
      newBalanceCents = account.balanceCents + totalAmountCents;
      newQty = Number((currentQty - quantity).toFixed(4));
      newAvgPriceCents = currentHolding?.avgPricePerUnitCents || effectiveUnitPriceCents;
    }

    const now = new Date().toISOString();
    const reference = generateReference('MTL');

    AccountRepository.updateBalanceInTx(tx, accountRef, newBalanceCents, now);

    const holding = MetalHoldingRepository.upsertInTx(tx, user.uid, metalType, unit, {
      ownerId: user.uid,
      metalType,
      unit,
      quantity: newQty,
      avgPricePerUnitCents: newAvgPriceCents,
      simulated: true,
      updatedAt: now,
    });

    const transaction = TransactionRepository.createInTx(tx, {
      ownerId: user.uid,
      accountId: account.id,
      accountNumber: account.accountNumber,
      type: 'METALS_SIM',
      amountCents: totalAmountCents,
      balanceAfterCents: newBalanceCents,
      currency: account.currency || 'USD',
      description: `Simulated ${action} ${quantity} ${unit.toLowerCase()} ${metal.name} (indicative)`,
      reference,
      ...(idempotencyKey ? { idempotencyKey } : {}),
      status: 'COMPLETED',
      createdAt: now,
    });

    appendAuditInTx(tx, {
      ownerId: user.uid,
      actorEmail: user.email,
      eventType: 'METALS_SIM_TRADE',
      outcome: 'SUCCESS',
      correlationId,
      relatedReference: reference,
      details: `Simulated ${action} ${quantity} ${unit} of ${metalType} for $${(totalAmountCents / 100).toFixed(2)}.`,
    });

    const result = {
      holding,
      transaction,
      account: { ...account, balanceCents: newBalanceCents, updatedAt: now },
      simulated: true,
    };

    IdempotencyRepository.saveInTx(tx, user.uid, idempotencyKey, 'METALS_SIM', result);
    return result;
  });
}