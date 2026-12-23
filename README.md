# SecureBank — Secure Web-Based Banking System (Alpha-Team)

**Course:** SCMP 401 – Software Engineering Studio  
**Instructor:** Dr. Bestoon Hussien  

SecureBank is a Modular Monolith web-based banking system supporting secure customer authentication, Current and Savings accounts, real-time balance inquiries, atomic deposits/withdrawals/transfers with idempotency protection, currency exchange quotes, simulated gold & silver tracking, and an immutable audit trail.

---

## Team Members & Responsibilities

| Member | Role | Branch | Deliverable |
| --- | --- | --- | --- |
| **Muhammad Jihan** | Scrum Master | `develop` | Repo setup, branching workflow, project scaffold, PR reviews & release |
| **Akar Walid** | Database Designer | `feature/database-schema` | Data model blueprint (`firebase-blueprint.json`), atomic Unit of Work & repositories |
| **Awder Muhamed** | System Architecture & Security | `feature/security-auth` | Auth token verification, RBAC/ownership guard, rate limiting, security headers, audit logger, `firestore.rules` |
| **Shadyar Faruq** | Backend Developer | `feature/backend-banking` | Accounts, Deposits, Withdrawals, Transfers, Currency Exchange, Simulated Metals use cases & REST controllers |
| **Akar Omer** | UI/UX Designer | `feature/ui-frontend` | Responsive React UI (`S1`–`S9`, Transfer, FX, Metals, Audit Trail) matching `#1F3A5F` design system |
| **Shakar Tahsin** | Product Owner | `feature/po-tests` | Automated acceptance tests mapped to `US-01`–`US-05` & RTM verification |

---

## Architecture Overview

- **Pattern:** Modular Monolith + Layered Architecture (`Controllers → Application Use Cases → Repository / Unit of Work`)
- **Modules:** Auth/Security, Accounts, Deposit/Withdraw, Transfer/Ledger, Currency Exchange, Simulated Metals, Audit Log
- **Data Integrity:** Fixed-precision integer cents for all monetary values, ACID database transactions, unique idempotency keys, and append-only ledger/audit logs.

---

## GitHub Workflow

1. All feature branches are created from `develop`.
2. Each team member commits their assigned files to their feature branch.
3. Open a Pull Request into `develop` for Scrum Master review & approval.
4. Once all features pass acceptance tests, `develop` is merged into `main` for release.

---

## Local Development

```bash
npm install
npm run build
npm start
```

- Development UI server: `npm run dev` (proxies `/api` to `http://localhost:8080`)
- Run automated tests: `npm test`
- Lint Firestore security rules: `npm run lint:rules`