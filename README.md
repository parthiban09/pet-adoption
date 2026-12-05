# Paws & Homes — secure pet adoption app

Author: Parthiban Rathna Prakash

A members-only web app where a small animal rescue lists pets that need homes and registered members apply to adopt them. The main security focus is protecting applicants' personal data and the administrator account: strong authentication with two-step verification, server-side access control, encryption at rest and a tamper-evident audit log.

Node 22.13+ · Express 5 · SQLite (`node:sqlite`) · EJS server-rendered pages.

```bash
npm install
npm run seed     # creates admin + 9 sample pets with photos; dev password goes to .dev-admin-credentials
npm start        # http://localhost:3000
npm test         # 33 end-to-end security tests
```

Already ran an older version? Replace the old sample pets with the new detailed ones (this deletes existing pets and their applications):
```bash
npm run seed -- --reset-pets
```

## Setup and installation
1. Install Node.js 22.13 or newer.
2. `npm install`
3. Optional: create `.env` with `SESSION_SECRET`, `APP_ENCRYPTION_KEY` (64 hex chars) and `ADMIN_PASSWORD` (see the production checklist below). In development, safe random values are generated if they are missing.
4. `npm run seed`, then `npm start`, and open http://localhost:3000.

## Project structure
| Path | Purpose |
|---|---|
| `src/index.js` | Starts the HTTP server |
| `src/app.js` | Builds the Express app: HTTPS enforcement, Helmet/CSP headers, rate limits, sessions, CSRF, sign-in gate, routers |
| `src/security.js` | Role guards, CSRF and Origin checks, input validation, audit helper |
| `src/mfa.js` | TOTP two-step verification and AES-256-GCM encryption helpers |
| `src/pii.js` | Field-level encryption of applicants' phone numbers and messages |
| `src/audit.js` | HMAC-chained, tamper-evident audit log |
| `src/upload.js` | Photo validation and EXIF/XMP metadata stripping |
| `src/db.js`, `src/session-store.js` | SQLite schema, transactions and the session store |
| `src/routes/` | One router per area: `auth`, `pets`, `applications`, `account`, `admin` |
| `views/` | EJS templates (auto-escaped output) |
| `public/` | CSS, images and the single external script (no inline JS) |
| `scripts/seed.js` | Creates the admin account and sample pets |
| `test/security.test.js` | 33 end-to-end security tests |
| `data/` | Database and uploaded photos (not committed) |

## Usage
- **Sign up / sign in:** create an account on the sign-up page; all other pages require signing in.
- **Browse and apply:** use the filters on the pets page, open a profile and submit an application (one per pet, at most 3 pending).
- **My applications:** track status or withdraw a pending application.
- **Account:** change name or password, turn on two-step verification, sign out other devices, or delete your account.
- **Admin:** sign in as the seeded admin (two-step verification is required on first sign-in), then manage pets, approve or reject applications and review the audit log.

## Features
- **Members-only:** every page except login and sign-up requires an account, including pet photos.
- **Detailed pet profiles:** photo, breed, colour, age, sex, size, weight, energy level, vaccination / neutering / microchip / house-training status, compatibility with children, dogs and cats, personality, health notes, adoption fee, location and arrival date.
- **Account & security page:** edit profile, change password (signs out other devices), two-step verification with an authenticator app + one-time recovery codes, active sessions, recent sign-in activity.
- **Users:** search and filter pets (species, size, good with kids), apply to adopt, track or withdraw applications.
- **Admins:** add/edit/delete pets with photo upload, approve/reject applications (approving marks the pet adopted and auto-rejects other pending applications), view audit log.

Sample photos are free Unsplash images; see `seed-photos/CREDITS.md`.

## Security controls
| Threat | Control |
|---|---|
| Password theft | bcrypt (cost 12), min 12 chars, common-password block-list, must not contain the email name, 72-byte cap |
| Brute force | Per-IP rate limit on auth; account lockout after 5 failures for 15 min; 2FA step resets after 5 wrong codes |
| Stolen password | Optional TOTP two-step verification (RFC 6238), replay-protected; secrets AES-256-GCM encrypted at rest; recovery codes stored as SHA-256 hashes, single-use |
| Compromised device | Password change and "sign out other devices" revoke all other sessions server-side |
| User enumeration | Identical login responses + dummy bcrypt compare for unknown emails |
| Session hijack / fixation | HttpOnly, SameSite=Lax, Secure (prod) cookie; id regenerated on login; 30 min idle / 8 h absolute timeout; sessions issued before a password change are rejected; server-side destroy on logout; SQLite session store |
| CSRF | Per-session synchronizer token on every POST + Origin check; multipart only allowed on upload routes |
| XSS | EJS auto-escaping everywhere; strict CSP (no inline scripts/styles); uploads served with `sandbox` CSP |
| SQL injection | Prepared statements only; LIKE wildcards escaped |
| Broken access control / IDOR | Whole site behind login; `requireAuth`/`requireAdmin` middleware; ownership in WHERE clauses; role re-read from DB each request |
| Malicious uploads | 2 MB limit, memory buffer, magic-byte sniffing (JPEG/PNG/WebP), random filenames, written only after CSRF check |
| Open redirect | `next=` restricted to same-site relative paths |
| Stale/cached assets | Content-hashed static URLs (`style.css?v=…`) so browsers always load the current CSS/JS |
| Clickjacking / sniffing / leaks | Helmet: `frame-ancestors 'none'`, nosniff, Referrer-Policy, Permissions-Policy, no `X-Powered-By`, `Cache-Control: no-store` |
| Info disclosure | Generic 500 page, no stack traces |
| Admin account takeover | Two-step verification is compulsory for administrators: no admin page or action works until it is on |
| Database theft / leaked backup | Applicants' phone numbers and messages encrypted with AES-256-GCM (HKDF sub-key, row-bound AAD); TOTP secrets encrypted; passwords bcrypt; recovery codes hashed |
| Log tampering | Audit log is an HMAC chain (key outside the DB); the audit page verifies it and flags the first altered or missing entry |
| Location leaks in photos | EXIF / XMP / text chunks (GPS, camera serial) stripped from JPEG, PNG and WebP before saving; malformed files rejected |
| DOM-based XSS | CSP `require-trusted-types-for 'script'` with no policies allowed, plus COEP/COOP/CORP isolation |
| Application spam | At most 3 applications waiting for a decision per member |
| Right to erasure | Members can delete their account (password + 2FA code); applications removed, sessions ended, log keeps no name or email |
| Vulnerability reporting | `/.well-known/security.txt` (RFC 9116) |
| Accountability | Audit log of logins, failures, lockouts, deletions and all admin actions |

## Testing process
- **Functional and security tests:** `npm test` runs 33 end-to-end tests with Node's built-in test runner. Each run starts the real app on a random port with a fresh database and drives it like a browser (cookies, CSRF tokens). They cover access control/IDOR, CSRF, XSS escaping, SQL injection, lockout, 2FA, uploads, headers, encryption at rest and audit-log integrity. Result: 33/33 pass.
- **SAST:** ESLint 9 with `eslint-plugin-security`: 0 errors, 33 warnings, all reviewed as false positives (keys from constant lists, server-generated file paths, bounded regexes).
- **Dependencies:** `npm audit`: 0 known vulnerabilities.
- **Manual checks:** attempted script injection, forged requests, SQL injection in search and direct database tampering; see the screenshots in the project report.
- **Areas for improvement:** no dynamic scan (e.g. OWASP ZAP), no load test, uploads are not virus-scanned.

## Deploy with HTTPS
See **[DEPLOY.md](DEPLOY.md)**: one-click Render Blueprint (`render.yaml`) with a trusted HTTPS certificate, HTTP→HTTPS redirect, HSTS and Secure cookies.

## Production checklist
1. `NODE_ENV=production`, a random `SESSION_SECRET` (≥32 chars), a random `APP_ENCRYPTION_KEY` (64 hex), `ADMIN_PASSWORD` set before seeding.
2. Serve over HTTPS behind a reverse proxy; set `TRUST_PROXY=1` so secure cookies and rate limits see real client IPs.
3. Back up `data/` (database + uploads); keep `.env` and `data/` out of version control.
4. Run `npm audit` regularly.

## Contributions and references
- Design, implementation, tests and report: Parthiban Rathna Prakash.
- Libraries: Express 5, express-session, Helmet, express-rate-limit, bcryptjs, EJS, multer, qrcode and Node.js built-ins (`node:sqlite`, `node:crypto`, `node:test`); see `package.json`.
- Guidance: OWASP Top 10 (2021), OWASP ASVS 4.0.3, NIST SP 800-63B, RFC 6238 (TOTP), RFC 6265 (cookies), Express security best practices.
- Sample pet photos: Unsplash, credited in `seed-photos/CREDITS.md`.
