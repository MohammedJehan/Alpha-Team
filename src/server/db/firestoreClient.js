import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const configPath = path.resolve(__dirname, '../../../firebase-applet-config.json');

export const firebaseConfig = JSON.parse(fs.readFileSync(configPath, 'utf8'));

export const adminApp =
  getApps().length > 0
    ? getApp()
    : initializeApp({ projectId: firebaseConfig.projectId });

export const adminAuth = getAuth(adminApp);
export const db = getFirestore(adminApp, firebaseConfig.firestoreDatabaseId);

export const COLLECTIONS = Object.freeze({
  ACCOUNTS: 'accounts',
  TRANSACTIONS: 'transactions',
  FX_QUOTES: 'fxQuotes',
  METAL_HOLDINGS: 'metalHoldings',
  AUDIT_LOGS: 'auditLogs',
  IDEMPOTENCY_KEYS: 'idempotencyKeys',
  SECURITY_PROFILES: 'securityProfiles',
});