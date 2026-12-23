import crypto from 'crypto';
import { db, COLLECTIONS } from './firestoreClient.js';

function sortDescByDate(items, field = 'createdAt') {
  return items.sort((a, b) => String(b[field] || '').localeCompare(String(a[field] || '')));
}

export const AccountRepository = {
  ref(accountId) {
    return db.collection(COLLECTIONS.ACCOUNTS).doc(accountId);
  },

  async findByOwner(ownerId) {
    const snap = await db
      .collection(COLLECTIONS.ACCOUNTS)
      .where('ownerId', '==', ownerId)
      .get();
    const accounts = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    return sortDescByDate(accounts, 'createdAt');
  },

  async findById(accountId) {
    const snap = await this.ref(accountId).get();
    return snap.exists ? { id: snap.id, ...snap.data() } : null;
  },

  async findByAccountNumber(accountNumber) {
    const snap = await db
      .collection(COLLECTIONS.ACCOUNTS)
      .where('accountNumber', '==', accountNumber)
      .limit(1)
      .get();
    if (snap.empty) return null;
    const doc = snap.docs[0];
    return { id: doc.id, ...doc.data() };
  },

  createInTx(tx, accountData) {
    const ref = db.collection(COLLECTIONS.ACCOUNTS).doc();
    tx.set(ref, accountData);
    return { id: ref.id, ...accountData };
  },

  updateBalanceInTx(tx, accountRef, newBalanceCents, now) {
    tx.update(accountRef, {
      balanceCents: newBalanceCents,
      updatedAt: now,
    });
  },
};

export const TransactionRepository = {
  async findByOwner(ownerId, limit = 50) {
    const snap = await db
      .collection(COLLECTIONS.TRANSACTIONS)
      .where('ownerId', '==', ownerId)
      .get();
    const records = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    return sortDescByDate(records, 'createdAt').slice(0, limit);
  },

  async findByAccount(ownerId, accountId, limit = 50) {
    const all = await this.findByOwner(ownerId, 200);
    return all.filter((item) => item.accountId === accountId).slice(0, limit);
  },

  createInTx(tx, txData) {
    const ref = db.collection(COLLECTIONS.TRANSACTIONS).doc();
    tx.set(ref, txData);
    return { id: ref.id, ...txData };
  },
};

export const IdempotencyRepository = {
  makeDocId(ownerId, idempotencyKey) {
    return crypto
      .createHash('sha256')
      .update(`${ownerId}:${idempotencyKey}`)
      .digest('hex');
  },

  ref(ownerId, idempotencyKey) {
    return db
      .collection(COLLECTIONS.IDEMPOTENCY_KEYS)
      .doc(this.makeDocId(ownerId, idempotencyKey));
  },

  async getInTx(tx, ownerId, idempotencyKey) {
    if (!idempotencyKey) return null;
    const snap = await tx.get(this.ref(ownerId, idempotencyKey));
    return snap.exists ? snap.data() : null;
  },

  saveInTx(tx, ownerId, idempotencyKey, operation, responsePayload) {
    if (!idempotencyKey) return;
    tx.set(this.ref(ownerId, idempotencyKey), {
      ownerId,
      operation,
      status: 'COMPLETED',
      responsePayload,
      createdAt: new Date().toISOString(),
    });
  },
};

export const FxQuoteRepository = {
  ref(quoteId) {
    return db.collection(COLLECTIONS.FX_QUOTES).doc(quoteId);
  },

  async create(quoteData) {
    const ref = db.collection(COLLECTIONS.FX_QUOTES).doc();
    await ref.set(quoteData);
    return { id: ref.id, ...quoteData };
  },

  async getInTx(tx, quoteId) {
    const snap = await tx.get(this.ref(quoteId));
    return snap.exists ? { id: snap.id, ...snap.data() } : null;
  },

  markExecutedInTx(tx, quoteRef, now) {
    tx.update(quoteRef, { status: 'EXECUTED', executedAt: now });
  },
};

export const MetalHoldingRepository = {
  makeDocId(ownerId, metalType, unit) {
    return `${ownerId}_${metalType}_${unit}`;
  },

  ref(ownerId, metalType, unit) {
    return db
      .collection(COLLECTIONS.METAL_HOLDINGS)
      .doc(this.makeDocId(ownerId, metalType, unit));
  },

  async findByOwner(ownerId) {
    const snap = await db
      .collection(COLLECTIONS.METAL_HOLDINGS)
      .where('ownerId', '==', ownerId)
      .get();
    return snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
  },

  upsertInTx(tx, ownerId, metalType, unit, holdingData) {
    const ref = this.ref(ownerId, metalType, unit);
    tx.set(ref, holdingData, { merge: false });
    return { id: ref.id, ...holdingData };
  },
};

export const AuditRepository = {
  async append(auditData) {
    const ref = db.collection(COLLECTIONS.AUDIT_LOGS).doc();
    await ref.set(auditData);
    return { id: ref.id, ...auditData };
  },

  appendInTx(tx, auditData) {
    const ref = db.collection(COLLECTIONS.AUDIT_LOGS).doc();
    tx.set(ref, auditData);
    return { id: ref.id, ...auditData };
  },

  async findByOwner(ownerId, limit = 50) {
    const snap = await db
      .collection(COLLECTIONS.AUDIT_LOGS)
      .where('ownerId', '==', ownerId)
      .get();
    const records = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    return sortDescByDate(records, 'createdAt').slice(0, limit);
  },
};