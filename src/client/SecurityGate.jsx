import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  ShieldCheck,
  Lock,
  AlertTriangle,
  Copy,
  Check,
  Smartphone,
  LogOut,
  RefreshCw,
} from 'lucide-react';
import { bankingApi } from './api.js';

function formatCountdown(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function formatSecretGroups(secret) {
  return String(secret || '')
    .replace(/(.{4})/g, '$1 ')
    .trim();
}

export default function SecurityGate({ user, security, onVerified, onStatusUpdate, onSignOut }) {
  const [enrollment, setEnrollment] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [startingEnroll, setStartingEnroll] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Tick live countdown when locked
  useEffect(() => {
    if (security?.state !== 'LOCKED') return undefined;
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [security?.state]);

  // Automatically start TOTP enrollment when customer has not enrolled yet
  useEffect(() => {
    if (security?.state !== 'ENROLLMENT_REQUIRED') return undefined;
    let cancelled = false;
    setStartingEnroll(true);
    setError('');
    setEnrollment(null);
    setQrDataUrl('');

    bankingApi
      .startMfaEnrollment()
      .then(async (res) => {
        if (cancelled) return;
        setEnrollment(res.enrollment);
        try {
          const dataUrl = await QRCode.toDataURL(res.enrollment.otpauthUri, {
            width: 220,
            margin: 2,
            color: { dark: '#1F3A5F', light: '#FFFFFF' },
          });
          if (!cancelled) setQrDataUrl(dataUrl);
        } catch (qrErr) {
          console.error('QR render fallback:', qrErr);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setStartingEnroll(false);
      });

    return () => {
      cancelled = true;
    };
  }, [security?.state, refreshNonce]);

  async function handleCopySecret() {
    if (!enrollment?.secretBase32) return;
    try {
      await navigator.clipboard.writeText(enrollment.secretBase32);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard may be unavailable in some mobile WebViews
    }
  }

  function handleRefreshEnrollment() {
    setCode('');
    setError('');
    setRefreshNonce((n) => n + 1);
  }

  async function handleSubmitCode(e) {
    e.preventDefault();
    setError('');
    const cleaned = code.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleaned)) {
      setError('Enter the 6-digit code from your authenticator app.');
      return;
    }

    setLoading(true);
    try {
      const res =
        security.state === 'ENROLLMENT_REQUIRED'
          ? await bankingApi.confirmMfaEnrollment(cleaned)
          : await bankingApi.verifyMfa(cleaned, false);
      setCode('');
      onVerified(res.security);
    } catch (err) {
      setCode('');
      if (err.code === 'ACCOUNT_LOCKED' || err.status === 423) {
        onStatusUpdate({
          ...security,
          state: 'LOCKED',
          lockedUntil: err.lockedUntil || new Date(Date.now() + 15 * 60 * 1000).toISOString(),
          lockedUntilMs: err.lockedUntil
            ? new Date(err.lockedUntil).getTime()
            : Date.now() + 15 * 60 * 1000,
        });
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleRecheckLockout() {
    setLoading(true);
    setError('');
    try {
      const res = await bankingApi.getSecurityStatus();
      onStatusUpdate(res.security);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // S3 — Account Locked Screen
  if (security?.state === 'LOCKED') {
    const remainingMs = Math.max(0, Number(security.lockedUntilMs || 0) - nowMs);
    const lockExpired = remainingMs === 0;

    return (
      <div className="narrow">
        <div className="card" style={{ textAlign: 'center', padding: '36px 28px' }}>
          <div className="lock-icon-badge" aria-hidden="true">
            <Lock size={34} />
          </div>
          <h1 className="page-title" style={{ fontSize: '1.5rem', marginTop: 14 }}>
            Account Temporarily Locked
          </h1>
          <p className="muted" style={{ maxWidth: 460, margin: '10px auto 18px' }}>
            Your account is temporarily locked for 15 minutes for your security after 3 consecutive
            incorrect verification attempts.
          </p>

          <div className="confirm-panel" style={{ maxWidth: 320, margin: '0 auto 20px' }}>
            <div className="small muted">Time remaining before unlock</div>
            <div className="balance-figure tabular" style={{ margin: '4px 0' }}>
              {formatCountdown(remainingMs)}
            </div>
          </div>

          {error && (
            <div className="alert alert-error" role="alert">
              <AlertTriangle size={18} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <div className="btn-row" style={{ justifyContent: 'center' }}>
            {lockExpired && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={handleRecheckLockout}
                disabled={loading}
              >
                <RefreshCw size={16} aria-hidden="true" />
                <span>{loading ? 'Checking...' : 'Continue to verification'}</span>
              </button>
            )}
            <button type="button" className="btn btn-secondary" onClick={onSignOut}>
              <LogOut size={16} aria-hidden="true" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  // S2 — First-Time 2FA Authenticator Enrollment
  if (security?.state === 'ENROLLMENT_REQUIRED') {
    return (
      <div className="narrow">
        <div className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
            <span className="brand-mark" aria-hidden="true">
              <Smartphone size={20} />
            </span>
            <div>
              <h1 className="page-title" style={{ fontSize: '1.4rem' }}>
                Set Up Two-Factor Authentication
              </h1>
              <div className="small muted">
                Required before accessing accounts for <strong>{user.email}</strong>
              </div>
            </div>
          </div>

          <div className="alert alert-info" style={{ marginTop: 14 }}>
            <ShieldCheck size={18} aria-hidden="true" />
            <span>
              Scan this QR code in <strong>Google Authenticator</strong>,{' '}
              <strong>Microsoft Authenticator</strong>, or <strong>Authy</strong>. Your secret key
              is encrypted at rest with AES-256-GCM and codes cannot be reused.
            </span>
          </div>

          {error && (
            <div className="alert alert-error" role="alert">
              <AlertTriangle size={18} aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {startingEnroll || !enrollment ? (
            <div className="skeleton" style={{ height: 220, marginBottom: 16 }} />
          ) : (
            <div className="mfa-setup-box">
              {qrDataUrl && (
                <img
                  src={qrDataUrl}
                  alt="Scan this QR code with your authenticator app"
                  className="mfa-qr-img"
                />
              )}
              <div style={{ flex: 1, minWidth: 220 }}>
                <div className="small muted" style={{ fontWeight: 600, marginBottom: 4 }}>
                  Or enter this setup key manually:
                </div>
                <div className="secret-key-box tabular">
                  {formatSecretGroups(enrollment.secretBase32)}
                </div>
                <div className="btn-row" style={{ marginTop: 10 }}>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ minHeight: 38, padding: '6px 12px' }}
                    onClick={handleCopySecret}
                  >
                    {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
                    <span className="small">{copied ? 'Key copied' : 'Copy setup key'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost"
                    style={{ minHeight: 38, padding: '6px 10px' }}
                    onClick={handleRefreshEnrollment}
                  >
                    <RefreshCw size={15} aria-hidden="true" />
                    <span className="small">New key</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          <form onSubmit={handleSubmitCode} style={{ marginTop: 18 }}>
            <div className="field">
              <label htmlFor="mfa-enroll-code">Enter the 6-digit code from your app</label>
              <input
                id="mfa-enroll-code"
                className="input otp-input"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                placeholder="000000"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                required
              />
              <div className="field-hint">
                3 consecutive wrong codes within 5 minutes temporarily locks the account for 15
                minutes.
              </div>
            </div>

            <div className="btn-row">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={loading || code.length !== 6 || !enrollment}
              >
                <ShieldCheck size={17} aria-hidden="true" />
                <span>{loading ? 'Verifying...' : 'Activate 2FA & Enter SecureBank'}</span>
              </button>
              <button type="button" className="btn btn-secondary" onClick={onSignOut}>
                <LogOut size={16} aria-hidden="true" />
                <span>Sign out</span>
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  // S2 — MFA Verification Screen (Returning User)
  return (
    <div className="narrow">
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={20} />
          </span>
          <div>
            <h1 className="page-title" style={{ fontSize: '1.45rem' }}>
              Two-Factor Verification
            </h1>
            <div className="small muted">
              Signed in as <strong>{user.email}</strong>
            </div>
          </div>
        </div>

        <p className="muted" style={{ marginBottom: 16 }}>
          Enter the 6-digit verification code from your authenticator app to unlock your banking
          accounts.
        </p>

        {error && (
          <div className="alert alert-error" role="alert">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmitCode}>
          <div className="field">
            <label htmlFor="mfa-verify-code">6-digit authenticator code</label>
            <input
              id="mfa-verify-code"
              className="input otp-input"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              placeholder="000000"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              autoFocus
              required
            />
            <div className="field-hint">
              Single-use TOTP code • 3 wrong attempts within 5 minutes locks access for 15 minutes.
            </div>
          </div>

          <div className="btn-row">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading || code.length !== 6}
            >
              <Lock size={16} aria-hidden="true" />
              <span>{loading ? 'Verifying...' : 'Verify & Unlock Accounts'}</span>
            </button>
            <button type="button" className="btn btn-secondary" onClick={onSignOut}>
              <LogOut size={16} aria-hidden="true" />
              <span>Back to sign in</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
