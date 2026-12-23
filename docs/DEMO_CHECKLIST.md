# SecureBank — Live Presentation & Studio Defense Checklist

**Prepared by:** Shakar Tahsin (Product Owner) & Alpha-Team  
**Course:** SCMP 401 – Software Engineering Studio  

## 1. Live Demo Script (5–7 Minutes)

1. **Public Preview & Security (`UR-1`)**:
   - Open the live SecureBank URL.
   - Show the Current vs. Savings comparison, live indicative Currency Exchange calculator, and Simulated Gold & Silver calculator.
   - Click **Sign in with Google** to establish an authenticated customer session.
2. **Account Creation (`UR-2` / `US-02`)**:
   - Create a **Current Account** (note the \$500 overdraft rule) with \$250 opening deposit.
   - Create a **Savings Account** (note 2.5% APY & \$100 minimum balance) with \$200 opening deposit.
3. **Real-Time Balance Inquiry (`UR-3` / `US-03`)**:
   - Open Account Details; show masked account number toggle, full number copy, and sub-second balance display.
4. **Atomic Deposit (`UR-4` / `US-04`)**:
   - Deposit \$100 into Current Account → show the **Review & Confirm** step → verify updated balance & ledger entry.
5. **Withdrawal Business Rules (`UR-5` / `US-05`)**:
   - On Savings (\$200 balance), try withdrawing \$150 → show clear rejection: *"This withdrawal would take your balance below the \$100 minimum."*
   - Withdraw \$50 from Savings → succeeds, balance becomes \$150.
   - On Current, show overdraft allowance up to -\$500 and rejection past -\$500.
6. **Atomic Transfer (`SR-3`)**:
   - Transfer \$75 from Current to Savings → show debit (`TRANSFER_OUT`) and credit (`TRANSFER_IN`) committed atomically with the same tracking reference.
7. **Currency Exchange (`SR-4`) & Simulated Gold/Silver (`SR-5`)**:
   - Request a 2-minute `USD → IQD` exchange quote showing rate, 0.5% fee, and expiry, then confirm.
   - Record a simulated 24K Gold buy (1 gram) and point out the clear **Simulated** badge and disclaimer.
8. **Statements & Immutable Audit Log**:
   - Open **Statements & Audit** to show filtered ledger entries and the append-only security/financial audit trail.

## 2. Defense Verification Points

- **GitHub Collaboration**: Every team member contributed on their own feature branch (`feature/database-schema`, `feature/security-auth`, `feature/backend-banking`, `feature/ui-frontend`, `feature/po-tests`) merged via PRs into `develop` and `main`.
- **Automated RTM Tests**: Run `npm test` to verify `AuthenticationTest`, `AccountManagementTest`, `BalanceInquiryTest`, `DepositAtomicTest`, `WithdrawalAtomicTest`, FX/Metals, and Security Rules governance.
- **Zero Client-Side Tampering**: Client reads are owner-scoped (`ownerId == request.auth.uid`); all financial writes and audit logs execute server-side inside atomic transactions with idempotency protection.