import React, { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged } from 'firebase/auth';
import { collection, onSnapshot, query, where } from 'firebase/firestore';
import {
  ShieldCheck,
  Landmark,
  Plus,
  ArrowDownLeft,
  ArrowUpRight,
  ArrowLeftRight,
  RefreshCw,
  Coins,
  FileText,
  LogOut,
  CheckCircle2,
  AlertTriangle,
  Info,
  Copy,
  Check,
  Eye,
  EyeOff,
  ExternalLink,
  ArrowLeft,
  Lock,
  Clock,
} from 'lucide-react';
import {
  auth,
  db,
  OperationType,
  handleFirestoreError,
  signInWithGoogle,
  signOutCustomer,
  getStandaloneUrl,
  isEmbeddedPreview,
} from './firebase.js';
import {
  bankingApi,
  formatMoney,
  parseDollarsToCents,
  maskAccountNumber,
  formatDateTime,
  createIdempotencyKey,
} from './api.js';
import SecurityGate from './SecurityGate.jsx';

function sortDesc(list, field = 'createdAt') {
  return [...list].sort((a, b) => String(b[field] || '').localeCompare(String(a[field] || '')));
}

function formatMinutesSeconds(ms) {
  const sec = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}m ${String(s).padStart(2, '0')}s`;
}

export default function App() {
  const [user, setUser] = useState(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState('');
  const [showOpenInBrowser, setShowOpenInBrowser] = useState(() => isEmbeddedPreview());
  const [signingIn, setSigningIn] = useState(false);

  // Server-enforced 2FA / MFA & session security status
  const [security, setSecurity] = useState(null);
  const [securityLoading, setSecurityLoading] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [extendingSession, setExtendingSession] = useState(false);

  // Navigation state
  const [activeView, setActiveView] = useState('dashboard');
  const [selectedAccountId, setSelectedAccountId] = useState('');
  const [resultBanner, setResultBanner] = useState(null);

  // Live customer data from Firestore (owner-scoped + MFA-gated real-time subscriptions)
  const [accounts, setAccounts] = useState([]);
  const [transactions, setTransactions] = useState([]);
  const [metalHoldings, setMetalHoldings] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [dataLoading, setDataLoading] = useState(false);
  const [dataError, setDataError] = useState('');

  // Public market reference data (FX + Simulated Metals)
  const [fxTable, setFxTable] = useState(null);
  const [metalPrices, setMetalPrices] = useState(null);

  // Normalize 127.0.0.1 -> localhost on initial load for Google Sign-In
  useEffect(() => {
    if (window.location.hostname === '127.0.0.1') {
      window.location.replace(getStandaloneUrl());
    }
  }, []);

  // Load public FX & Simulated Metals indicative reference tables
  useEffect(() => {
    bankingApi.getFxRates().then(setFxTable).catch(() => {});
    bankingApi.getMetalPrices().then(setMetalPrices).catch(() => {});
  }, []);

  // Track Factor 1 (Firebase Auth) and fetch Factor 2 (Server MFA/Lockout Status)
  useEffect(() => {
    let active = true;
    const unsubAuth = onAuthStateChanged(auth, async (currentUser) => {
      setUser(currentUser);
      setAuthReady(true);
      setDataError('');

      if (!currentUser) {
        setSecurity(null);
        setSecurityLoading(false);
        setAccounts([]);
        setTransactions([]);
        setMetalHoldings([]);
        setAuditLogs([]);
        setDataLoading(false);
        return;
      }

      setSecurityLoading(true);
      try {
        const res = await bankingApi.getSecurityStatus();
        if (active) setSecurity(res.security);
      } catch (err) {
        if (active) {
          setAuthError(err.message);
          setSecurity(null);
        }
      } finally {
        if (active) setSecurityLoading(false);
      }
    });

    return () => {
      active = false;
      unsubAuth();
    };
  }, []);

  // Attach owner-scoped Firestore listeners ONLY after BOTH Factor 1 AND Factor 2 (MFA) pass
  useEffect(() => {
    if (!user || security?.state !== 'VERIFIED') {
      setAccounts([]);
      setTransactions([]);
      setMetalHoldings([]);
      setAuditLogs([]);
      setDataLoading(false);
      return undefined;
    }

    setDataLoading(true);
    setDataError('');
    const uid = user.uid;

    const subscribe = (colName, setter, sortField = 'createdAt') => {
      const q = query(collection(db, colName), where('ownerId', '==', uid));
      return onSnapshot(
        q,
        (snap) => {
          const items = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
          setter(sortField ? sortDesc(items, sortField) : items);
          if (colName === 'accounts') setDataLoading(false);
        },
        (err) => {
          handleFirestoreError(err, OperationType.LIST, colName);
          setDataError('Session verification refreshed or expired. Please reload or verify 2FA.');
          setDataLoading(false);
        }
      );
    };

    const unsubs = [
      subscribe('accounts', setAccounts, 'createdAt'),
      subscribe('transactions', setTransactions, 'createdAt'),
      subscribe('metalHoldings', setMetalHoldings, 'updatedAt'),
      subscribe('auditLogs', setAuditLogs, 'createdAt'),
    ];

    return () => {
      unsubs.forEach((fn) => fn());
    };
  }, [user, security?.state]);

  // Live 15-minute session inactivity timer while verified
  useEffect(() => {
    if (!user || security?.state !== 'VERIFIED' || !security?.sessionExpiresAtMs) {
      return undefined;
    }
    const timer = setInterval(() => {
      const now = Date.now();
      setNowMs(now);
      if (now >= security.sessionExpiresAtMs) {
        clearInterval(timer);
        handleSignOut('You have been signed out due to 15 minutes of inactivity. Please log in again.');
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [user, security?.state, security?.sessionExpiresAtMs]);

  const selectedAccount = useMemo(
    () => accounts.find((a) => a.id === selectedAccountId) || accounts[0] || null,
    [accounts, selectedAccountId]
  );

  const totalBalanceCents = useMemo(
    () => accounts.reduce((sum, acc) => sum + (acc.balanceCents || 0), 0),
    [accounts]
  );

  const sessionRemainingMs =
    security?.state === 'VERIFIED' && security?.sessionExpiresAtMs
      ? Math.max(0, security.sessionExpiresAtMs - nowMs)
      : null;

  const showTimeoutWarning =
    sessionRemainingMs !== null && sessionRemainingMs > 0 && sessionRemainingMs <= 2 * 60 * 1000;

  async function handleGoogleSignIn(afterView = null) {
    setAuthError('');
    setSigningIn(true);
    try {
      const res = await signInWithGoogle();
      if (res?.user && afterView) {
        setActiveView(afterView);
      }
    } catch (err) {
      const code = err?.code || '';
      if (
        code === 'auth/popup-blocked' ||
        code === 'auth/popup-closed-by-user' ||
        code === 'auth/cancelled-popup-request' ||
        code === 'auth/unauthorized-domain'
      ) {
        setShowOpenInBrowser(true);
        setAuthError(
          'Sign-in popup could not complete here. Use "Open in Browser to Sign In" or allow popups and try again.'
        );
      } else {
        setAuthError(err?.message || 'Sign-in failed. Please try again.');
      }
    } finally {
      setSigningIn(false);
    }
  }

  async function handleSignOut(noticeMessage = '') {
    try {
      if (auth.currentUser) {
        await bankingApi.revokeSession().catch(() => {});
      }
    } finally {
      await signOutCustomer();
      setSecurity(null);
      setActiveView('dashboard');
      setSelectedAccountId('');
      setResultBanner(
        noticeMessage
          ? { type: 'error', title: 'Session Ended', message: noticeMessage }
          : null
      );
    }
  }

  async function handleExtendSession() {
    setExtendingSession(true);
    try {
      const res = await bankingApi.sendHeartbeat();
      setSecurity(res.security);
      setNowMs(Date.now());
    } catch {
      await handleSignOut('Your session has expired. Please log in again.');
    } finally {
      setExtendingSession(false);
    }
  }

  function handleSecurityGateError(err) {
    if (err?.code === 'ACCOUNT_LOCKED' || err?.status === 423) {
      setSecurity((prev) => ({
        ...(prev || {}),
        state: 'LOCKED',
        lockedUntil: err.lockedUntil || new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        lockedUntilMs: err.lockedUntil
          ? new Date(err.lockedUntil).getTime()
          : Date.now() + 15 * 60 * 1000,
      }));
      return true;
    }
    if (err?.code === 'MFA_REQUIRED' || err?.code === 'MFA_ENROLLMENT_REQUIRED') {
      setSecurity((prev) => ({
        ...(prev || {}),
        state: err.code === 'MFA_ENROLLMENT_REQUIRED' ? 'ENROLLMENT_REQUIRED' : 'MFA_REQUIRED',
      }));
      return true;
    }
    return false;
  }

  function navigateTo(view, accountId = null) {
    setResultBanner(null);
    if (accountId) setSelectedAccountId(accountId);
    setActiveView(view);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  const isFullyVerified = Boolean(user && security?.state === 'VERIFIED');

  return (
    <div>
      <header className="topbar">
        <div className="topbar-inner">
          <button
            type="button"
            className="brand"
            onClick={() => navigateTo('dashboard')}
            aria-label="SecureBank Home"
          >
            <span className="brand-mark" aria-hidden="true">
              <Landmark size={20} />
            </span>
            <span>SecureBank</span>
          </button>

          <div className="topbar-right">
            {user ? (
              <>
                {isFullyVerified && sessionRemainingMs !== null && (
                  <span className="security-pill-verified tabular" title="Two-Factor Verified Session">
                    <ShieldCheck size={15} aria-hidden="true" />
                    <span>2FA Verified • {Math.ceil(sessionRemainingMs / 60000)}m</span>
                  </span>
                )}
                <span className="user-pill">
                  <span>{user.displayName || user.email}</span>
                </span>
                <button type="button" className="btn btn-secondary" onClick={() => handleSignOut()}>
                  <LogOut size={16} aria-hidden="true" />
                  <span>Sign out</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleGoogleSignIn()}
                disabled={signingIn}
              >
                <Lock size={16} aria-hidden="true" />
                <span>{signingIn ? 'Signing in...' : 'Sign in with Google'}</span>
              </button>
            )}
          </div>
        </div>
      </header>

      {isFullyVerified && (
        <nav className="nav-bar" aria-label="Primary banking navigation">
          <div className="nav-bar-inner">
            <button
              type="button"
              className={`nav-tab ${
                ['dashboard', 'account-details', 'create-account', 'deposit', 'withdraw'].includes(
                  activeView
                )
                  ? 'active'
                  : ''
              }`}
              onClick={() => navigateTo('dashboard')}
            >
              <Landmark size={16} aria-hidden="true" />
              <span>My Accounts</span>
            </button>
            <button
              type="button"
              className={`nav-tab ${activeView === 'transfer' ? 'active' : ''}`}
              onClick={() => navigateTo('transfer')}
            >
              <ArrowLeftRight size={16} aria-hidden="true" />
              <span>Transfer</span>
            </button>
            <button
              type="button"
              className={`nav-tab ${activeView === 'fx' ? 'active' : ''}`}
              onClick={() => navigateTo('fx')}
            >
              <RefreshCw size={16} aria-hidden="true" />
              <span>Currency Exchange</span>
            </button>
            <button
              type="button"
              className={`nav-tab ${activeView === 'metals' ? 'active' : ''}`}
              onClick={() => navigateTo('metals')}
            >
              <Coins size={16} aria-hidden="true" />
              <span>Gold &amp; Silver</span>
            </button>
            <button
              type="button"
              className={`nav-tab ${activeView === 'audit' ? 'active' : ''}`}
              onClick={() => navigateTo('audit')}
            >
              <FileText size={16} aria-hidden="true" />
              <span>Statements &amp; Audit</span>
            </button>
          </div>
        </nav>
      )}

      <main className="container">
        {showTimeoutWarning && (
          <div className="alert alert-warning" role="alert" aria-live="polite">
            <Clock size={18} aria-hidden="true" />
            <div style={{ flex: 1 }}>
              <strong>Session expiring soon:</strong> Your protected banking session will sign out in{' '}
              <span className="tabular">{formatMinutesSeconds(sessionRemainingMs)}</span> due to
              inactivity.
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ minHeight: 36, padding: '6px 12px' }}
              disabled={extendingSession}
              onClick={handleExtendSession}
            >
              <span>{extendingSession ? 'Extending...' : 'Stay signed in'}</span>
            </button>
          </div>
        )}

        {authError && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <div>
              <div>{authError}</div>
              {showOpenInBrowser && (
                <div style={{ marginTop: 8 }}>
                  <a
                    href={getStandaloneUrl()}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-secondary"
                  >
                    <ExternalLink size={15} aria-hidden="true" />
                    <span>Open in Browser to Sign In</span>
                  </a>
                </div>
              )}
            </div>
          </div>
        )}

        {dataError && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{dataError}</span>
          </div>
        )}

        {resultBanner && (
          <div
            className={`alert ${
              resultBanner.type === 'success' ? 'alert-success' : 'alert-error'
            }`}
            role="alert"
            aria-live="polite"
          >
            {resultBanner.type === 'success' ? (
              <CheckCircle2 size={20} aria-hidden="true" />
            ) : (
              <AlertTriangle size={20} aria-hidden="true" />
            )}
            <div style={{ flex: 1 }}>
              <strong>{resultBanner.title}</strong>
              <div>{resultBanner.message}</div>
              {resultBanner.meta && <div className="small">{resultBanner.meta}</div>}
            </div>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => setResultBanner(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {!authReady || (user && securityLoading) ? (
          <div className="grid-2">
            <div className="skeleton" />
            <div className="skeleton" />
          </div>
        ) : !user ? (
          <PublicWorkspace
            fxTable={fxTable}
            metalPrices={metalPrices}
            signingIn={signingIn}
            showOpenInBrowser={showOpenInBrowser}
            onSignIn={handleGoogleSignIn}
          />
        ) : !isFullyVerified ? (
          <SecurityGate
            user={user}
            security={security || { state: 'MFA_REQUIRED' }}
            onVerified={(nextSecurity) => {
              setSecurity(nextSecurity);
              setNowMs(Date.now());
              setResultBanner({
                type: 'success',
                title: 'Two-factor verification complete',
                message:
                  'Your banking session is verified and protected (15-minute inactivity timeout active).',
              });
            }}
            onStatusUpdate={(nextSecurity) => setSecurity(nextSecurity)}
            onSignOut={() => handleSignOut()}
          />
        ) : (
          <>
            {activeView === 'dashboard' && (
              <DashboardView
                user={user}
                accounts={accounts}
                totalBalanceCents={totalBalanceCents}
                transactions={transactions}
                loading={dataLoading}
                onOpenAccount={(id) => navigateTo('account-details', id)}
                onCreateAccount={() => navigateTo('create-account')}
                onNavigate={navigateTo}
              />
            )}

            {activeView === 'create-account' && (
              <CreateAccountView
                onBack={() => navigateTo('dashboard')}
                onSecurityError={handleSecurityGateError}
                onSuccess={(created) => {
                  setSelectedAccountId(created.id);
                  setActiveView('account-details');
                  setResultBanner({
                    type: 'success',
                    title: 'Account created successfully',
                    message: `${created.nickname} (${created.accountNumber}) is now active with balance ${formatMoney(created.balanceCents)}.`,
                  });
                }}
              />
            )}

            {activeView === 'account-details' && (
              <AccountDetailsView
                account={selectedAccount}
                transactions={transactions.filter((t) => t.accountId === selectedAccount?.id)}
                onBack={() => navigateTo('dashboard')}
                onDeposit={() => navigateTo('deposit', selectedAccount?.id)}
                onWithdraw={() => navigateTo('withdraw', selectedAccount?.id)}
                onTransfer={() => navigateTo('transfer', selectedAccount?.id)}
              />
            )}

            {activeView === 'deposit' && (
              <MoneyActionView
                mode="deposit"
                account={selectedAccount}
                accounts={accounts}
                security={security}
                onSelectAccount={setSelectedAccountId}
                onSecurityError={handleSecurityGateError}
                onBack={() =>
                  navigateTo(selectedAccount ? 'account-details' : 'dashboard', selectedAccount?.id)
                }
                onCompleted={(res) => {
                  setActiveView('account-details');
                  setResultBanner({
                    type: 'success',
                    title: 'Deposit successful',
                    message: `${formatMoney(res.transaction.amountCents)} deposited. New balance: ${formatMoney(res.account.balanceCents)}.`,
                    meta: `Ref: ${res.transaction.reference} • ${formatDateTime(res.transaction.createdAt)}`,
                  });
                }}
              />
            )}

            {activeView === 'withdraw' && (
              <MoneyActionView
                mode="withdraw"
                account={selectedAccount}
                accounts={accounts}
                security={security}
                onSelectAccount={setSelectedAccountId}
                onSecurityError={handleSecurityGateError}
                onBack={() =>
                  navigateTo(selectedAccount ? 'account-details' : 'dashboard', selectedAccount?.id)
                }
                onCompleted={(res) => {
                  setActiveView('account-details');
                  setResultBanner({
                    type: 'success',
                    title: 'Withdrawal successful',
                    message: `${formatMoney(res.transaction.amountCents)} withdrawn. New balance: ${formatMoney(res.account.balanceCents)}.`,
                    meta: `Ref: ${res.transaction.reference} • ${formatDateTime(res.transaction.createdAt)}`,
                  });
                }}
              />
            )}

            {activeView === 'transfer' && (
              <TransferView
                accounts={accounts}
                security={security}
                initialFromId={selectedAccount?.id || ''}
                onSecurityError={handleSecurityGateError}
                onBack={() => navigateTo('dashboard')}
                onCompleted={(res) => {
                  setActiveView('dashboard');
                  setResultBanner({
                    type: 'success',
                    title: 'Transfer successful',
                    message: `${formatMoney(res.transaction.amountCents)} transferred to ${res.destinationAccountNumber}. Updated source balance: ${formatMoney(res.sourceAccount.balanceCents)}.`,
                    meta: `Ref: ${res.reference} • ${formatDateTime(res.transaction.createdAt)}`,
                  });
                }}
              />
            )}

            {activeView === 'fx' && (
              <FxExchangeView
                accounts={accounts}
                security={security}
                fxTable={fxTable}
                onSecurityError={handleSecurityGateError}
                onCompleted={(res) => {
                  setResultBanner({
                    type: 'success',
                    title: 'Currency exchange completed',
                    message: res.transaction.description,
                    meta: `Ref: ${res.transaction.reference} • New balance: ${formatMoney(res.account.balanceCents)}`,
                  });
                }}
              />
            )}

            {activeView === 'metals' && (
              <SimulatedMetalsView
                accounts={accounts}
                metalPrices={metalPrices}
                holdings={metalHoldings}
                onSecurityError={handleSecurityGateError}
                onCompleted={(res) => {
                  setResultBanner({
                    type: 'success',
                    title: 'Simulated trade recorded',
                    message: `${res.transaction.description}. Updated balance: ${formatMoney(res.account.balanceCents)}.`,
                    meta: `Ref: ${res.transaction.reference} • Simulated holding only`,
                  });
                }}
              />
            )}

            {activeView === 'audit' && (
              <StatementsAndAuditView
                accounts={accounts}
                transactions={transactions}
                auditLogs={auditLogs}
              />
            )}
          </>
        )}
      </main>

      <footer className="footer">
        SecureBank Online Banking • Alpha-Team (SCMP 401) • Two-factor verified sessions &amp; atomic transaction ledger
      </footer>
    </div>
  );
}

/* ===========================
   Public Welcome & Calculators
   =========================== */
function PublicWorkspace({ fxTable, metalPrices, signingIn, showOpenInBrowser, onSignIn }) {
  const [fxAmount, setFxAmount] = useState('100');
  const [fxPair, setFxPair] = useState('USD/IQD');
  const [metalType, setMetalType] = useState('GOLD_24K');
  const [metalUnit, setMetalUnit] = useState('GRAM');
  const [metalQty, setMetalQty] = useState('5');

  const rate = fxTable?.rates?.[fxPair] || (fxPair === 'USD/IQD' ? 1310 : 0.92);
  const parsedFx = Number(fxAmount) > 0 ? Number(fxAmount) : 0;
  const targetCurrency = fxPair.split('/')[1];
  const converted = parsedFx * rate;

  const metalInfo = metalPrices?.metals?.[metalType];
  const unitPriceCents =
    metalUnit === 'OUNCE'
      ? metalInfo?.pricePerOunceCents || 269050
      : metalInfo?.pricePerGramCents || 8650;
  const estimatedMetalCents = Math.round(unitPriceCents * (Number(metalQty) > 0 ? Number(metalQty) : 0));

  return (
    <div>
      <section className="hero-card">
        <h1>Simple, clear, and secure everyday banking.</h1>
        <p>
          Open Current and Savings accounts, monitor balances in real time, perform atomic
          deposits, withdrawals, and transfers, preview currency exchange quotes, and track
          simulated gold &amp; silver holdings.
        </p>
        <div className="hero-actions">
          <button
            type="button"
            className="btn btn-white"
            onClick={() => onSignIn('dashboard')}
            disabled={signingIn}
          >
            <ShieldCheck size={18} aria-hidden="true" />
            <span>{signingIn ? 'Signing in...' : 'Sign in with Google (2FA Protected)'}</span>
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => onSignIn('create-account')}
            disabled={signingIn}
          >
            <Plus size={18} aria-hidden="true" />
            <span>Open a New Account</span>
          </button>
          {showOpenInBrowser && (
            <a
              href={getStandaloneUrl()}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-secondary"
            >
              <ExternalLink size={16} aria-hidden="true" />
              <span>Open in Browser to Sign In</span>
            </a>
          )}
        </div>
        <div className="trust-note">
          <Lock size={15} aria-hidden="true" />
          <span>
            Mandatory Authenticator App 2FA, 15-minute lockout after 3 failed attempts, step-up
            verification, and immutable audit logging.
          </span>
        </div>
      </section>

      <div className="grid-2" style={{ marginBottom: 24 }}>
        <div className="card">
          <span className="badge badge-current">Current Account</span>
          <h2 className="section-title" style={{ marginTop: 10 }}>
            Built for daily spending &amp; transfers
          </h2>
          <p className="muted small">
            Frequent deposits, withdrawals, and transfers with built-in overdraft protection.
          </p>
          <ul className="small muted">
            <li>Overdraft limit up to <strong>$500.00</strong></li>
            <li>No minimum balance requirement</li>
            <li>Instant atomic balance &amp; ledger updates</li>
          </ul>
        </div>
        <div className="card">
          <span className="badge badge-savings">Savings Account</span>
          <h2 className="section-title" style={{ marginTop: 10 }}>
            Grow your balance steadily
          </h2>
          <p className="muted small">
            Interest-bearing account with clear minimum-balance protection on withdrawals.
          </p>
          <ul className="small muted">
            <li><strong>2.5% annual interest</strong> (calculated on minimum daily balance)</li>
            <li><strong>$100.00</strong> minimum balance rule for withdrawals</li>
            <li>Full transaction statements &amp; receipts</li>
          </ul>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="section-title">Currency Exchange Preview</h2>
          <p className="small muted">
            Sample indicative rates (0.5% service fee) — sign in to lock a 2-minute quote and exchange.
          </p>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="pub-fx-pair">Currency pair</label>
              <select
                id="pub-fx-pair"
                className="select"
                value={fxPair}
                onChange={(e) => setFxPair(e.target.value)}
              >
                <option value="USD/IQD">USD → IQD</option>
                <option value="USD/EUR">USD → EUR</option>
                <option value="EUR/USD">EUR → USD</option>
                <option value="EUR/IQD">EUR → IQD</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="pub-fx-amount">Amount</label>
              <input
                id="pub-fx-amount"
                className="input tabular"
                type="number"
                min="1"
                value={fxAmount}
                onChange={(e) => setFxAmount(e.target.value)}
              />
            </div>
          </div>
          <div className="confirm-panel">
            <div className="summary-row">
              <span>Indicative rate</span>
              <strong className="tabular">1 {fxPair.split('/')[0]} = {rate} {targetCurrency}</strong>
            </div>
            <div className="summary-row">
              <span>Estimated output</span>
              <strong className="tabular">
                {converted.toLocaleString('en-US', { maximumFractionDigits: 2 })} {targetCurrency}
              </strong>
            </div>
          </div>
        </div>

        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <h2 className="section-title" style={{ margin: 0 }}>Gold &amp; Silver Calculator</h2>
            <span className="badge badge-simulated">Simulated</span>
          </div>
          <p className="small muted" style={{ marginTop: 8 }}>
            Simulated reference prices only — not real precious-metal custody or live trading.
          </p>
          <div className="grid-3">
            <div className="field">
              <label htmlFor="pub-metal">Metal</label>
              <select
                id="pub-metal"
                className="select"
                value={metalType}
                onChange={(e) => setMetalType(e.target.value)}
              >
                <option value="GOLD_24K">24K Gold</option>
                <option value="SILVER_999">Fine Silver</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="pub-unit">Unit</label>
              <select
                id="pub-unit"
                className="select"
                value={metalUnit}
                onChange={(e) => setMetalUnit(e.target.value)}
              >
                <option value="GRAM">Gram</option>
                <option value="OUNCE">Ounce</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="pub-qty">Quantity</label>
              <input
                id="pub-qty"
                className="input tabular"
                type="number"
                min="0.1"
                step="0.1"
                value={metalQty}
                onChange={(e) => setMetalQty(e.target.value)}
              />
            </div>
          </div>
          <div className="confirm-panel">
            <div className="summary-row">
              <span>Reference unit price</span>
              <strong className="tabular">{formatMoney(unitPriceCents)} / {metalUnit.toLowerCase()}</strong>
            </div>
            <div className="summary-row">
              <span>Simulated value</span>
              <strong className="tabular">{formatMoney(estimatedMetalCents)}</strong>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ===========================
   S4: Dashboard / My Accounts
   =========================== */
function DashboardView({
  user,
  accounts,
  totalBalanceCents,
  transactions,
  loading,
  onOpenAccount,
  onCreateAccount,
  onNavigate,
}) {
  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">
            Welcome back, {(user.displayName || 'Customer').split(' ')[0]}
          </h1>
          <p className="page-subtitle">
            Total balance across {accounts.length} active account{accounts.length === 1 ? '' : 's'}:{' '}
            <strong className="tabular">{formatMoney(totalBalanceCents)}</strong>
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={onCreateAccount}>
          <Plus size={18} aria-hidden="true" />
          <span>Create new account</span>
        </button>
      </div>

      {loading ? (
        <div className="grid-2">
          <div className="skeleton" />
          <div className="skeleton" />
        </div>
      ) : accounts.length === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '44px 24px' }}>
          <Landmark size={40} color="#1F3A5F" aria-hidden="true" />
          <h2 style={{ margin: '12px 0 6px' }}>You don&apos;t have an account yet.</h2>
          <p className="muted" style={{ marginBottom: 20 }}>
            Create your first Current or Savings account to deposit, withdraw, and transfer funds.
          </p>
          <button type="button" className="btn btn-primary" onClick={onCreateAccount}>
            <Plus size={18} aria-hidden="true" />
            <span>Create your first account</span>
          </button>
        </div>
      ) : (
        <>
          <div className="grid-2" style={{ marginBottom: 24 }}>
            {accounts.map((acc) => (
              <button
                key={acc.id}
                type="button"
                className="account-card"
                onClick={() => onOpenAccount(acc.id)}
              >
                <div className="account-card-top">
                  <span
                    className={`badge ${
                      acc.accountType === 'SAVINGS' ? 'badge-savings' : 'badge-current'
                    }`}
                  >
                    {acc.accountType === 'SAVINGS' ? 'Savings Account' : 'Current Account'}
                  </span>
                  <span className="small muted tabular">{maskAccountNumber(acc.accountNumber)}</span>
                </div>
                <div style={{ fontWeight: 600 }}>{acc.nickname}</div>
                <div
                  className={`balance-figure tabular ${
                    acc.balanceCents < 0 ? 'balance-negative' : ''
                  }`}
                >
                  {formatMoney(acc.balanceCents, acc.currency)}
                </div>
                <div className="small muted">
                  {acc.accountType === 'SAVINGS'
                    ? '2.5% annual interest • $100 minimum balance'
                    : 'Overdraft available: up to $500'}
                </div>
              </button>
            ))}
          </div>

          <div className="card">
            <div className="page-header" style={{ marginBottom: 14 }}>
              <h2 className="section-title" style={{ margin: 0 }}>Recent Transactions</h2>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => onNavigate('audit')}
              >
                View all statements
              </button>
            </div>
            <TransactionsTable transactions={transactions.slice(0, 6)} />
          </div>
        </>
      )}
    </div>
  );
}

/* ===========================
   S5: Create Account
   =========================== */
function CreateAccountView({ onBack, onSecurityError, onSuccess }) {
  const [accountType, setAccountType] = useState('CURRENT');
  const [nickname, setNickname] = useState('');
  const [initialDeposit, setInitialDeposit] = useState('250');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    const cleanName = nickname.trim() || (accountType === 'SAVINGS' ? 'Personal Savings' : 'Everyday Current');
    let depositCents = 0;
    if (initialDeposit.trim() !== '' && initialDeposit.trim() !== '0') {
      const parsed = parseDollarsToCents(initialDeposit);
      if (parsed === null) {
        setError('Enter a valid opening deposit (0 or positive dollar amount).');
        return;
      }
      depositCents = parsed;
    }

    setSubmitting(true);
    try {
      const res = await bankingApi.createAccount({
        accountType,
        nickname: cleanName,
        initialDepositCents: depositCents,
      });
      onSuccess(res.account);
    } catch (err) {
      if (!onSecurityError(err)) setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="narrow">
      <button type="button" className="btn btn-ghost" onClick={onBack} style={{ marginBottom: 12 }}>
        <ArrowLeft size={16} aria-hidden="true" />
        <span>Back to accounts</span>
      </button>

      <div className="card">
        <h1 className="page-title" style={{ fontSize: '1.5rem' }}>Create a Bank Account</h1>
        <p className="page-subtitle" style={{ marginBottom: 20 }}>
          Choose the account type that fits your needs.
        </p>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="grid-2" style={{ marginBottom: 18 }}>
            <button
              type="button"
              className={`option-card ${accountType === 'CURRENT' ? 'selected' : ''}`}
              onClick={() => setAccountType('CURRENT')}
              aria-pressed={accountType === 'CURRENT'}
            >
              <h3>Current Account</h3>
              <div className="small muted">For frequent everyday transactions</div>
              <ul>
                <li>Overdraft up to $500</li>
                <li>No minimum balance</li>
              </ul>
            </button>

            <button
              type="button"
              className={`option-card ${accountType === 'SAVINGS' ? 'selected' : ''}`}
              onClick={() => setAccountType('SAVINGS')}
              aria-pressed={accountType === 'SAVINGS'}
            >
              <h3>Savings Account</h3>
              <div className="small muted">Earn interest on your savings</div>
              <ul>
                <li>2.5% annual interest</li>
                <li>$100 minimum balance for withdrawals</li>
              </ul>
            </button>
          </div>

          <div className="field">
            <label htmlFor="acc-nickname">Account label</label>
            <input
              id="acc-nickname"
              className="input"
              maxLength={60}
              placeholder={accountType === 'SAVINGS' ? 'e.g. Emergency Savings' : 'e.g. Everyday Current'}
              value={nickname}
              onChange={(e) => setNickname(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="acc-opening">Opening deposit (optional, USD)</label>
            <div className="amount-wrap">
              <span className="amount-prefix">$</span>
              <input
                id="acc-opening"
                className="input"
                inputMode="decimal"
                placeholder="0.00"
                value={initialDeposit}
                onChange={(e) => setInitialDeposit(e.target.value)}
              />
            </div>
            <div className="field-hint">
              {accountType === 'SAVINGS'
                ? 'Tip: Deposit at least $100 to start above the Savings minimum balance.'
                : 'You can open with $0 or add an initial balance immediately.'}
            </div>
          </div>

          <div className="btn-row">
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              <Plus size={16} aria-hidden="true" />
              <span>{submitting ? 'Creating account...' : 'Create account'}</span>
            </button>
            <button type="button" className="btn btn-secondary" onClick={onBack}>
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

/* ===========================
   S6: Account Details
   =========================== */
function AccountDetailsView({ account, transactions, onBack, onDeposit, onWithdraw, onTransfer }) {
  const [showFullNumber, setShowFullNumber] = useState(false);
  const [copied, setCopied] = useState(false);

  if (!account) {
    return (
      <div className="card">
        <p>This account is not available for transactions.</p>
        <button type="button" className="btn btn-secondary" onClick={onBack}>
          Back to accounts
        </button>
      </div>
    );
  }

  const availableToWithdrawCents =
    account.accountType === 'CURRENT'
      ? account.balanceCents + (account.overdraftLimitCents ?? 50000)
      : Math.max(0, account.balanceCents - (account.minimumBalanceCents ?? 10000));

  async function copyNumber() {
    try {
      await navigator.clipboard.writeText(account.accountNumber);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in some embedded contexts
    }
  }

  return (
    <div>
      <button type="button" className="btn btn-ghost" onClick={onBack} style={{ marginBottom: 12 }}>
        <ArrowLeft size={16} aria-hidden="true" />
        <span>Back to accounts</span>
      </button>

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="page-header" style={{ marginBottom: 12 }}>
          <div>
            <span
              className={`badge ${
                account.accountType === 'SAVINGS' ? 'badge-savings' : 'badge-current'
              }`}
            >
              {account.accountType === 'SAVINGS' ? 'Savings Account' : 'Current Account'}
            </span>
            <h1 className="page-title" style={{ marginTop: 8 }}>{account.nickname}</h1>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 6 }}>
              <span className="muted tabular">
                {showFullNumber ? account.accountNumber : maskAccountNumber(account.accountNumber)}
              </span>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ minHeight: 32, padding: '4px 8px' }}
                onClick={() => setShowFullNumber((v) => !v)}
              >
                {showFullNumber ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
                <span className="small">{showFullNumber ? 'Hide' : 'Show full'}</span>
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                style={{ minHeight: 32, padding: '4px 8px' }}
                onClick={copyNumber}
              >
                {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
                <span className="small">{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          </div>

          <div style={{ textAlign: 'right' }}>
            <div className="small muted">Current balance</div>
            <div
              className={`balance-figure tabular ${
                account.balanceCents < 0 ? 'balance-negative' : ''
              }`}
            >
              {formatMoney(account.balanceCents, account.currency)}
            </div>
            <div className="small muted tabular">
              Available to withdraw: <strong>{formatMoney(availableToWithdrawCents)}</strong>
            </div>
          </div>
        </div>

        <div className="alert alert-info" style={{ marginBottom: 18 }}>
          <Info size={18} aria-hidden="true" />
          <span>
            {account.accountType === 'SAVINGS'
              ? 'Minimum balance for withdrawals: $100. Earns 2.5% annual interest on minimum daily balance.'
              : 'Overdraft available: up to $500.'}
          </span>
        </div>

        <div className="btn-row" style={{ marginTop: 0 }}>
          <button type="button" className="btn btn-primary" onClick={onDeposit}>
            <ArrowDownLeft size={17} aria-hidden="true" />
            <span>Deposit</span>
          </button>
          <button type="button" className="btn btn-secondary" onClick={onWithdraw}>
            <ArrowUpRight size={17} aria-hidden="true" />
            <span>Withdraw</span>
          </button>
          <button type="button" className="btn btn-secondary" onClick={onTransfer}>
            <ArrowLeftRight size={17} aria-hidden="true" />
            <span>Transfer</span>
          </button>
        </div>
      </div>

      <div className="card">
        <h2 className="section-title">Account Transactions</h2>
        <TransactionsTable transactions={transactions} />
      </div>
    </div>
  );
}

/* ===========================
   S7 & S8: Deposit & Withdraw (with Review, Confirm & SR-1.6 Step-Up)
   =========================== */
function MoneyActionView({
  mode,
  account,
  accounts,
  security,
  onSelectAccount,
  onSecurityError,
  onBack,
  onCompleted,
}) {
  const isDeposit = mode === 'deposit';
  const [amountInput, setAmountInput] = useState('');
  const [description, setDescription] = useState('');
  const [step, setStep] = useState('form');
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [idemKey, setIdemKey] = useState(() => createIdempotencyKey(mode));

  const amountCents = parseDollarsToCents(amountInput);

  let liveRuleError = '';
  if (amountInput.trim() !== '' && amountCents === null) {
    liveRuleError = 'Enter an amount greater than $0.';
  } else if (!isDeposit && account && amountCents) {
    const resulting = account.balanceCents - amountCents;
    if (account.accountType === 'SAVINGS' && resulting < (account.minimumBalanceCents ?? 10000)) {
      liveRuleError = 'This withdrawal would take your balance below the $100 minimum.';
    } else if (
      account.accountType === 'CURRENT' &&
      resulting < -(account.overdraftLimitCents ?? 50000)
    ) {
      liveRuleError = 'This amount is more than your balance plus the $500 overdraft limit.';
    }
  }

  const resultingBalanceCents =
    account && amountCents
      ? isDeposit
        ? account.balanceCents + amountCents
        : account.balanceCents - amountCents
      : null;

  function handleReview(e) {
    e.preventDefault();
    setError('');
    if (!account) return setError('Please select an active account.');
    if (!amountCents) return setError('Enter an amount greater than $0.');
    if (liveRuleError) return setError(liveRuleError);

    setIdemKey(createIdempotencyKey(mode));
    const freshStepUpExpired =
      !isDeposit &&
      Number(security?.stepUpFreshUntilMs || 0) > 0 &&
      Date.now() > Number(security.stepUpFreshUntilMs);
    setNeedsStepUp(freshStepUpExpired);
    setMfaCode('');
    setStep('confirm');
  }

  async function handleConfirm() {
    setError('');
    if (needsStepUp && !/^\d{6}$/.test(mfaCode)) {
      setError('Enter a fresh 6-digit authenticator code to authorize this withdrawal.');
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        accountId: account.id,
        amountCents,
        description: description.trim() || (isDeposit ? 'Online deposit' : 'Online withdrawal'),
      };
      const res = isDeposit
        ? await bankingApi.deposit(payload, idemKey)
        : await bankingApi.withdraw(payload, idemKey, mfaCode);
      onCompleted(res);
    } catch (err) {
      if (err.code === 'STEP_UP_MFA_REQUIRED') {
        setNeedsStepUp(true);
        setError(err.message);
      } else if (!onSecurityError(err)) {
        setError(err.message);
        if (err.code !== 'INVALID_MFA_CODE' && err.code !== 'TOTP_REPLAY') {
          setStep('form');
        }
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="narrow">
      <button type="button" className="btn btn-ghost" onClick={onBack} style={{ marginBottom: 12 }}>
        <ArrowLeft size={16} aria-hidden="true" />
        <span>Back to account</span>
      </button>

      <div className="card">
        <h1 className="page-title" style={{ fontSize: '1.5rem' }}>
          {isDeposit ? 'Deposit Funds' : 'Withdraw Funds'}
        </h1>
        <p className="page-subtitle" style={{ marginBottom: 18 }}>
          {account
            ? `${account.nickname} (${maskAccountNumber(account.accountNumber)}) — Balance: ${formatMoney(account.balanceCents)}`
            : 'Select an account to continue.'}
        </p>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {step === 'form' ? (
          <form onSubmit={handleReview}>
            {accounts.length > 1 && (
              <div className="field">
                <label htmlFor="money-account">Account</label>
                <select
                  id="money-account"
                  className="select"
                  value={account?.id || ''}
                  onChange={(e) => onSelectAccount(e.target.value)}
                >
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.nickname} ({a.accountType}) — {formatMoney(a.balanceCents)}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="field">
              <label htmlFor="money-amount">Amount (USD)</label>
              <div className="amount-wrap">
                <span className="amount-prefix">$</span>
                <input
                  id="money-amount"
                  className={`input ${liveRuleError ? 'input-error' : ''}`}
                  inputMode="decimal"
                  placeholder="0.00"
                  value={amountInput}
                  onChange={(e) => setAmountInput(e.target.value)}
                  required
                />
              </div>
              {!isDeposit && account && (
                <div className="field-hint">
                  {account.accountType === 'SAVINGS'
                    ? 'Your balance must stay at or above $100 after withdrawal.'
                    : 'You can withdraw up to your balance plus the $500 overdraft.'}
                </div>
              )}
              {liveRuleError && (
                <div className="field-error" role="alert">
                  <AlertTriangle size={15} aria-hidden="true" />
                  <span>{liveRuleError}</span>
                </div>
              )}
            </div>

            <div className="field">
              <label htmlFor="money-note">Note (optional)</label>
              <input
                id="money-note"
                className="input"
                maxLength={120}
                placeholder={isDeposit ? 'e.g. Monthly savings' : 'e.g. Cash withdrawal'}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>

            <div className="btn-row">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!amountCents || Boolean(liveRuleError)}
              >
                <span>Review {isDeposit ? 'deposit' : 'withdrawal'}</span>
              </button>
              <button type="button" className="btn btn-secondary" onClick={onBack}>
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <div>
            <div className="confirm-panel">
              <h2 className="section-title">Confirm {isDeposit ? 'Deposit' : 'Withdrawal'}</h2>
              <div className="summary-row">
                <span>Account</span>
                <strong>{account.nickname} ({maskAccountNumber(account.accountNumber)})</strong>
              </div>
              <div className="summary-row">
                <span>Amount</span>
                <strong className="tabular">{formatMoney(amountCents)}</strong>
              </div>
              <div className="summary-row">
                <span>Current balance</span>
                <span className="tabular">{formatMoney(account.balanceCents)}</span>
              </div>
              <div className="summary-row">
                <span>Resulting balance</span>
                <strong className="tabular">{formatMoney(resultingBalanceCents)}</strong>
              </div>
            </div>

            {needsStepUp && (
              <div className="field" style={{ marginTop: 14 }}>
                <label htmlFor="withdraw-stepup-code">
                  Step-Up Security Check: Enter fresh 6-digit authenticator code
                </label>
                <input
                  id="withdraw-stepup-code"
                  className="input otp-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  placeholder="000000"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                />
              </div>
            )}

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                disabled={submitting || (needsStepUp && mfaCode.length !== 6)}
                onClick={handleConfirm}
              >
                <CheckCircle2 size={16} aria-hidden="true" />
                <span>
                  {submitting
                    ? 'Processing...'
                    : isDeposit
                    ? 'Confirm deposit'
                    : 'Confirm withdrawal'}
                </span>
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={submitting}
                onClick={() => setStep('form')}
              >
                Edit
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

/* ===========================
   Atomic Account Transfer (with SR-1.6 Step-Up)
   =========================== */
function TransferView({ accounts, security, initialFromId, onSecurityError, onBack, onCompleted }) {
  const [fromId, setFromId] = useState(initialFromId || accounts[0]?.id || '');
  const [destMode, setDestMode] = useState(accounts.length > 1 ? 'own' : 'external');
  const [toAccountId, setToAccountId] = useState(
    accounts.find((a) => a.id !== (initialFromId || accounts[0]?.id))?.id || ''
  );
  const [toAccountNumber, setToAccountNumber] = useState('');
  const [amountInput, setAmountInput] = useState('');
  const [description, setDescription] = useState('');
  const [step, setStep] = useState('form');
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [idemKey, setIdemKey] = useState(() => createIdempotencyKey('trf'));

  const sourceAcc = accounts.find((a) => a.id === fromId) || accounts[0];
  const ownDestinations = accounts.filter((a) => a.id !== sourceAcc?.id);
  const amountCents = parseDollarsToCents(amountInput);

  function handleReview(e) {
    e.preventDefault();
    setError('');
    if (!sourceAcc) return setError('Create an account first before transferring.');
    if (!amountCents) return setError('Enter an amount greater than $0.');
    if (destMode === 'own' && !toAccountId) {
      return setError('Please select a destination account.');
    }
    if (destMode === 'external' && !toAccountNumber.trim()) {
      return setError('Enter the recipient account number (e.g. SB-CUR-1234-5678).');
    }
    setIdemKey(createIdempotencyKey('trf'));
    const freshExpired =
      Number(security?.stepUpFreshUntilMs || 0) > 0 &&
      Date.now() > Number(security.stepUpFreshUntilMs);
    setNeedsStepUp(freshExpired);
    setMfaCode('');
    setStep('confirm');
  }

  async function handleConfirm() {
    setError('');
    if (needsStepUp && !/^\d{6}$/.test(mfaCode)) {
      setError('Enter a fresh 6-digit authenticator code to authorize this transfer.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await bankingApi.transfer(
        {
          fromAccountId: sourceAcc.id,
          ...(destMode === 'own'
            ? { toAccountId }
            : { toAccountNumber: toAccountNumber.trim().toUpperCase() }),
          amountCents,
          description: description.trim() || 'Account transfer',
        },
        idemKey,
        mfaCode
      );
      onCompleted(res);
    } catch (err) {
      if (err.code === 'STEP_UP_MFA_REQUIRED') {
        setNeedsStepUp(true);
        setError(err.message);
      } else if (!onSecurityError(err)) {
        setError(err.message);
        if (err.code !== 'INVALID_MFA_CODE' && err.code !== 'TOTP_REPLAY') {
          setStep('form');
        }
      }
    } finally {
      setSubmitting(false);
    }
  }

  if (accounts.length === 0) {
    return (
      <div className="card narrow">
        <h2>No active accounts</h2>
        <p className="muted">Create an account first to transfer money.</p>
        <button type="button" className="btn btn-primary" onClick={onBack}>
          Back to accounts
        </button>
      </div>
    );
  }

  return (
    <div className="narrow">
      <div className="card">
        <h1 className="page-title" style={{ fontSize: '1.5rem' }}>Transfer Funds</h1>
        <p className="page-subtitle" style={{ marginBottom: 18 }}>
          Atomic debit and credit — if any check fails, neither balance changes.
        </p>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {step === 'form' ? (
          <form onSubmit={handleReview}>
            <div className="field">
              <label htmlFor="trf-from">From account</label>
              <select
                id="trf-from"
                className="select"
                value={sourceAcc?.id || ''}
                onChange={(e) => {
                  setFromId(e.target.value);
                  const nextDest = accounts.find((a) => a.id !== e.target.value);
                  setToAccountId(nextDest?.id || '');
                }}
              >
                {accounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.nickname} ({a.accountType}) — {formatMoney(a.balanceCents)}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label>Transfer destination</label>
              <div className="btn-row" style={{ marginTop: 0 }}>
                {ownDestinations.length > 0 && (
                  <button
                    type="button"
                    className={`btn ${destMode === 'own' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setDestMode('own')}
                  >
                    Between my accounts
                  </button>
                )}
                <button
                  type="button"
                  className={`btn ${destMode === 'external' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => setDestMode('external')}
                >
                  By account number
                </button>
              </div>
            </div>

            {destMode === 'own' && ownDestinations.length > 0 ? (
              <div className="field">
                <label htmlFor="trf-to-own">To my account</label>
                <select
                  id="trf-to-own"
                  className="select"
                  value={toAccountId}
                  onChange={(e) => setToAccountId(e.target.value)}
                >
                  {ownDestinations.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.nickname} ({a.accountType}) — {formatMoney(a.balanceCents)}
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="field">
                <label htmlFor="trf-to-num">Recipient account number</label>
                <input
                  id="trf-to-num"
                  className="input"
                  placeholder="SB-CUR-1234-5678"
                  value={toAccountNumber}
                  onChange={(e) => setToAccountNumber(e.target.value)}
                />
              </div>
            )}

            <div className="field">
              <label htmlFor="trf-amount">Amount (USD)</label>
              <div className="amount-wrap">
                <span className="amount-prefix">$</span>
                <input
                  id="trf-amount"
                  className="input"
                  inputMode="decimal"
                  placeholder="0.00"
                  value={amountInput}
                  onChange={(e) => setAmountInput(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="trf-note">Reference note (optional)</label>
              <input
                id="trf-note"
                className="input"
                maxLength={120}
                placeholder="e.g. Monthly savings transfer"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>

            <div className="btn-row">
              <button type="submit" className="btn btn-primary" disabled={!amountCents}>
                Review transfer
              </button>
              <button type="button" className="btn btn-secondary" onClick={onBack}>
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <div>
            <div className="confirm-panel">
              <h2 className="section-title">Confirm Atomic Transfer</h2>
              <div className="summary-row">
                <span>From</span>
                <strong>{sourceAcc.nickname} ({maskAccountNumber(sourceAcc.accountNumber)})</strong>
              </div>
              <div className="summary-row">
                <span>To</span>
                <strong>
                  {destMode === 'own'
                    ? accounts.find((a) => a.id === toAccountId)?.nickname
                    : toAccountNumber.toUpperCase()}
                </strong>
              </div>
              <div className="summary-row">
                <span>Amount</span>
                <strong className="tabular">{formatMoney(amountCents)}</strong>
              </div>
              <div className="summary-row">
                <span>Source balance after transfer</span>
                <strong className="tabular">{formatMoney(sourceAcc.balanceCents - amountCents)}</strong>
              </div>
            </div>

            {needsStepUp && (
              <div className="field" style={{ marginTop: 14 }}>
                <label htmlFor="trf-stepup-code">
                  Step-Up Security Check: Enter fresh 6-digit authenticator code
                </label>
                <input
                  id="trf-stepup-code"
                  className="input otp-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  placeholder="000000"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                />
              </div>
            )}

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                disabled={submitting || (needsStepUp && mfaCode.length !== 6)}
                onClick={handleConfirm}
              >
                <CheckCircle2 size={16} aria-hidden="true" />
                <span>{submitting ? 'Transferring...' : 'Confirm transfer'}</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={submitting}
                onClick={() => setStep('form')}
              >
                Edit
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

/* ===========================
   SR-4: Currency Exchange
   =========================== */
function FxExchangeView({ accounts, security, fxTable, onSecurityError, onCompleted }) {
  const [accountId, setAccountId] = useState(accounts[0]?.id || '');
  const [toCurrency, setToCurrency] = useState('IQD');
  const [amountInput, setAmountInput] = useState('50');
  const [quote, setQuote] = useState(null);
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [idemKey, setIdemKey] = useState('');

  useEffect(() => {
    if (!accountId && accounts[0]) setAccountId(accounts[0].id);
  }, [accounts, accountId]);

  async function handleGetQuote(e) {
    e.preventDefault();
    setError('');
    setQuote(null);
    const amountCents = parseDollarsToCents(amountInput);
    if (!amountCents) return setError('Enter an amount greater than $0.');
    if (!accountId) return setError('Create an account first to exchange currency.');

    setLoading(true);
    try {
      const res = await bankingApi.createFxQuote({
        sourceAccountId: accountId,
        fromCurrency: 'USD',
        toCurrency,
        sourceAmountCents: amountCents,
      });
      setQuote(res.quote);
      setIdemKey(createIdempotencyKey('fx'));
      setNeedsStepUp(
        Number(security?.stepUpFreshUntilMs || 0) > 0 &&
          Date.now() > Number(security.stepUpFreshUntilMs)
      );
      setMfaCode('');
    } catch (err) {
      if (!onSecurityError(err)) setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleConfirmQuote() {
    if (!quote) return;
    setError('');
    setLoading(true);
    try {
      const res = await bankingApi.confirmFxQuote(quote.id, idemKey, mfaCode);
      setQuote(null);
      setMfaCode('');
      onCompleted(res);
    } catch (err) {
      if (err.code === 'STEP_UP_MFA_REQUIRED') {
        setNeedsStepUp(true);
        setError(err.message);
      } else if (!onSecurityError(err)) {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="grid-2">
      <div className="card">
        <h1 className="page-title" style={{ fontSize: '1.5rem' }}>Currency Exchange</h1>
        <p className="page-subtitle" style={{ marginBottom: 16 }}>
          Request a time-limited indicative quote showing rate, fee, and expiry before confirmation.
        </p>

        <div className="alert alert-info">
          <Info size={18} aria-hidden="true" />
          <span>
            {fxTable?.disclaimer ||
              'Sample indicative exchange rates for academic demonstration — not guaranteed live bank rates.'}
          </span>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleGetQuote}>
          <div className="field">
            <label htmlFor="fx-acc">Source USD Account</label>
            <select
              id="fx-acc"
              className="select"
              value={accountId}
              onChange={(e) => setAccountId(e.target.value)}
            >
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.nickname} — {formatMoney(a.balanceCents)}
                </option>
              ))}
            </select>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="fx-to">Target Currency</label>
              <select
                id="fx-to"
                className="select"
                value={toCurrency}
                onChange={(e) => setToCurrency(e.target.value)}
              >
                <option value="IQD">IQD — Iraqi Dinar</option>
                <option value="EUR">EUR — Euro</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="fx-amt">Amount (USD)</label>
              <div className="amount-wrap">
                <span className="amount-prefix">$</span>
                <input
                  id="fx-amt"
                  className="input"
                  inputMode="decimal"
                  value={amountInput}
                  onChange={(e) => setAmountInput(e.target.value)}
                  required
                />
              </div>
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={loading || accounts.length === 0}>
            <RefreshCw size={16} aria-hidden="true" />
            <span>{loading ? 'Calculating...' : 'Get exchange quote'}</span>
          </button>
        </form>

        {quote && (
          <div className="confirm-panel" style={{ marginTop: 18 }}>
            <h2 className="section-title">Quote Ready — Review &amp; Confirm</h2>
            <div className="summary-row">
              <span>Exchange rate</span>
              <strong className="tabular">
                1 {quote.fromCurrency} = {quote.rate} {quote.toCurrency}
              </strong>
            </div>
            <div className="summary-row">
              <span>Service fee ({quote.feePercent}%)</span>
              <span className="tabular">{formatMoney(quote.feeCents)}</span>
            </div>
            <div className="summary-row">
              <span>Total debited</span>
              <strong className="tabular">
                {formatMoney(quote.sourceAmountCents + quote.feeCents)}
              </strong>
            </div>
            <div className="summary-row">
              <span>Converted amount</span>
              <strong className="tabular">
                {formatMoney(quote.targetAmountMinor, quote.toCurrency)}
              </strong>
            </div>
            <div className="summary-row">
              <span>Quote expires at</span>
              <span className="small tabular">{formatDateTime(quote.expiresAt)}</span>
            </div>

            {needsStepUp && (
              <div className="field" style={{ marginTop: 12 }}>
                <label htmlFor="fx-stepup-code">
                  Step-Up Security Check: Fresh 6-digit authenticator code
                </label>
                <input
                  id="fx-stepup-code"
                  className="input otp-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  placeholder="000000"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                />
              </div>
            )}

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                disabled={loading || (needsStepUp && mfaCode.length !== 6)}
                onClick={handleConfirmQuote}
              >
                <CheckCircle2 size={16} aria-hidden="true" />
                <span>{loading ? 'Executing...' : 'Confirm exchange'}</span>
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={loading}
                onClick={() => setQuote(null)}
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <h2 className="section-title">Sample Reference Rate Table</h2>
        <p className="small muted">Updated: {formatDateTime(fxTable?.timestamp)}</p>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Pair</th>
                <th>Indicative Rate</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(fxTable?.rates || {}).map(([pair, val]) => (
                <tr key={pair}>
                  <td><strong>{pair}</strong></td>
                  <td className="tabular">{val}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

/* ===========================
   SR-5: Simulated Gold & Silver
   =========================== */
function SimulatedMetalsView({ accounts, metalPrices, holdings, onSecurityError, onCompleted }) {
  const [accountId, setAccountId] = useState(accounts[0]?.id || '');
  const [metalType, setMetalType] = useState('GOLD_24K');
  const [unit, setUnit] = useState('GRAM');
  const [action, setAction] = useState('BUY');
  const [quantity, setQuantity] = useState('1');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!accountId && accounts[0]) setAccountId(accounts[0].id);
  }, [accounts, accountId]);

  const metal = metalPrices?.metals?.[metalType];
  const baseUnitCents =
    unit === 'OUNCE' ? metal?.pricePerOunceCents || 269050 : metal?.pricePerGramCents || 8650;
  const spreadMult = action === 'BUY' ? 1.01 : 0.99;
  const effectiveUnitCents = Math.round(baseUnitCents * spreadMult);
  const qtyNum = Number(quantity) > 0 ? Number(quantity) : 0;
  const estimatedTotalCents = Math.round(effectiveUnitCents * qtyNum);

  async function handleExecute(e) {
    e.preventDefault();
    setError('');
    if (!accountId) return setError('Create an account first.');
    if (!qtyNum) return setError('Enter a valid quantity greater than 0.');

    setSubmitting(true);
    try {
      const res = await bankingApi.simulateMetalTrade(
        { accountId, metalType, unit, action, quantity: qtyNum },
        createIdempotencyKey('mtl')
      );
      onCompleted(res);
    } catch (err) {
      if (!onSecurityError(err)) setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid-2">
      <div className="card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h1 className="page-title" style={{ fontSize: '1.5rem' }}>Gold &amp; Silver</h1>
          <span className="badge badge-simulated">Simulated Service</span>
        </div>

        <div className="alert alert-warning" style={{ marginTop: 14 }}>
          <AlertTriangle size={18} aria-hidden="true" />
          <span>
            {metalPrices?.disclaimer ||
              'Simulated reference price information only — not real precious-metal ownership, custody, or live trading.'}
          </span>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleExecute}>
          <div className="field">
            <label htmlFor="mtl-acc">Funding Account</label>
            <select
              id="mtl-acc"
              className="select"
              value={accountId}
              onChange={(e) => setAccountId(e.target.value)}
            >
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.nickname} — {formatMoney(a.balanceCents)}
                </option>
              ))}
            </select>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="mtl-type">Metal</label>
              <select
                id="mtl-type"
                className="select"
                value={metalType}
                onChange={(e) => setMetalType(e.target.value)}
              >
                <option value="GOLD_24K">24K Gold (999.9)</option>
                <option value="SILVER_999">Fine Silver (999.0)</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="mtl-unit">Unit</label>
              <select
                id="mtl-unit"
                className="select"
                value={unit}
                onChange={(e) => setUnit(e.target.value)}
              >
                <option value="GRAM">Gram</option>
                <option value="OUNCE">Troy Ounce</option>
              </select>
            </div>
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="mtl-action">Action</label>
              <select
                id="mtl-action"
                className="select"
                value={action}
                onChange={(e) => setAction(e.target.value)}
              >
                <option value="BUY">Simulated Buy</option>
                <option value="SELL">Simulated Sell</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="mtl-qty">Quantity</label>
              <input
                id="mtl-qty"
                className="input tabular"
                type="number"
                min="0.1"
                step="0.1"
                value={quantity}
                onChange={(e) => setQuantity(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="confirm-panel" style={{ marginBottom: 16 }}>
            <div className="summary-row">
              <span>Indicative price (incl. 1% sample spread)</span>
              <strong className="tabular">{formatMoney(effectiveUnitCents)} / {unit.toLowerCase()}</strong>
            </div>
            <div className="summary-row">
              <span>Estimated total ({action})</span>
              <strong className="tabular">{formatMoney(estimatedTotalCents)}</strong>
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting || accounts.length === 0}>
            <Coins size={16} aria-hidden="true" />
            <span>{submitting ? 'Recording...' : `Confirm simulated ${action.toLowerCase()}`}</span>
          </button>
        </form>
      </div>

      <div className="card">
        <h2 className="section-title">Your Simulated Holdings</h2>
        <p className="small muted">
          Reference timestamp: {formatDateTime(metalPrices?.timestamp)}
        </p>
        {holdings.filter((h) => h.quantity > 0).length === 0 ? (
          <p className="muted">No simulated gold or silver holdings yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Metal</th>
                  <th>Quantity</th>
                  <th>Avg Price</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {holdings
                  .filter((h) => h.quantity > 0)
                  .map((h) => (
                    <tr key={h.id}>
                      <td><strong>{h.metalType === 'GOLD_24K' ? '24K Gold' : 'Fine Silver'}</strong></td>
                      <td className="tabular">{h.quantity} {h.unit.toLowerCase()}(s)</td>
                      <td className="tabular">{formatMoney(h.avgPricePerUnitCents)}</td>
                      <td><span className="badge badge-simulated">Simulated</span></td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ===========================
   Statements & Immutable Audit Trail
   =========================== */
function StatementsAndAuditView({ accounts, transactions, auditLogs }) {
  const [filterAccount, setFilterAccount] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');

  const filtered = transactions.filter((tx) => {
    if (filterAccount !== 'ALL' && tx.accountId !== filterAccount) return false;
    if (filterType !== 'ALL' && tx.type !== filterType) return false;
    return true;
  });

  return (
    <div>
      <div className="card" style={{ marginBottom: 20 }}>
        <div className="page-header" style={{ marginBottom: 14 }}>
          <div>
            <h1 className="page-title" style={{ fontSize: '1.5rem' }}>Transaction Statements</h1>
            <p className="page-subtitle">Immutable ledger records across your accounts.</p>
          </div>
        </div>

        <div className="grid-2" style={{ marginBottom: 16 }}>
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="flt-acc">Filter by account</label>
            <select
              id="flt-acc"
              className="select"
              value={filterAccount}
              onChange={(e) => setFilterAccount(e.target.value)}
            >
              <option value="ALL">All accounts</option>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.nickname} ({maskAccountNumber(a.accountNumber)})
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="flt-type">Filter by type</label>
            <select
              id="flt-type"
              className="select"
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
            >
              <option value="ALL">All types</option>
              <option value="DEPOSIT">Deposits</option>
              <option value="WITHDRAWAL">Withdrawals</option>
              <option value="TRANSFER_OUT">Transfers Out</option>
              <option value="TRANSFER_IN">Transfers In</option>
              <option value="FX_EXCHANGE">Currency Exchange</option>
              <option value="METALS_SIM">Simulated Metals</option>
            </select>
          </div>
        </div>

        <TransactionsTable transactions={filtered} />
      </div>

      <div className="card">
        <h2 className="section-title">Security &amp; Activity Audit Log</h2>
        <p className="small muted" style={{ marginBottom: 14 }}>
          Append-only record of sensitive account, authentication, balance inquiry, and monetary actions.
        </p>
        {auditLogs.length === 0 ? (
          <p className="muted">No audit events recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Outcome</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.slice(0, 30).map((log) => (
                  <tr key={log.id}>
                    <td className="small tabular">{formatDateTime(log.createdAt)}</td>
                    <td><strong>{log.eventType}</strong></td>
                    <td>
                      <span
                        className={`badge ${
                          log.outcome === 'SUCCESS' ? 'badge-savings' : 'badge-simulated'
                        }`}
                      >
                        {log.outcome}
                      </span>
                    </td>
                    <td className="small muted">{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function TransactionsTable({ transactions }) {
  if (!transactions || transactions.length === 0) {
    return <p className="muted">No transactions yet.</p>;
  }

  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Date</th>
            <th>Type</th>
            <th>Description</th>
            <th>Reference</th>
            <th>Amount</th>
            <th>Balance After</th>
          </tr>
        </thead>
        <tbody>
          {transactions.map((tx) => {
            const isCredit = tx.type === 'DEPOSIT' || tx.type === 'TRANSFER_IN' || tx.type === 'INTEREST';
            return (
              <tr key={tx.id}>
                <td className="small tabular">{formatDateTime(tx.createdAt)}</td>
                <td>
                  <span className="badge badge-neutral">{tx.type.replace('_', ' ')}</span>
                </td>
                <td className="small">{tx.description}</td>
                <td className="small muted tabular">{tx.reference}</td>
                <td className={`tabular ${isCredit ? 'amount-pos' : 'amount-neg'}`}>
                  {isCredit ? '+' : '-'}
                  {formatMoney(tx.amountCents, tx.currency)}
                </td>
                <td className="tabular">{formatMoney(tx.balanceAfterCents, tx.currency)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}