# Paws & Homes — secure pet adoption app

Author: Parthiban Rathna Prakash

Node 22.13+ · Express 5 · SQLite (`node:sqlite`) · EJS server-rendered pages.

```bash
npm install
npm run seed     # creates admin + 9 sample pets with photos; dev password goes to .dev-admin-credentials
npm start        # http://localhost:3000
npm test         # 21 end-to-end security tests
```

Already ran an older version? Replace the old sample pets with the new detailed ones (this deletes existing pets and their applications):
```bash
npm run seed -- --reset-pets
```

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
| Password theft | bcrypt (cost 12), min 12 chars, common-password check, 72-byte cap |
| Brute force | Per-IP rate limit on auth; account lockout after 5 failures for 15 min; 2FA step resets after 5 wrong codes |
| Stolen password | Optional TOTP two-step verification (RFC 6238), replay-protected; secrets AES-256-GCM encrypted at rest; recovery codes stored as SHA-256 hashes, single-use |
| Compromised device | Password change and "sign out other devices" revoke all other sessions server-side |
| User enumeration | Identical login responses + dummy bcrypt compare for unknown emails |
| Session hijack / fixation | HttpOnly, SameSite=Lax, Secure (prod) cookie; id regenerated on login; 2h idle / 12h absolute timeout; server-side destroy on logout; SQLite session store |
| CSRF | Per-session synchronizer token on every POST + Origin check; multipart only allowed on upload routes |
| XSS | EJS auto-escaping everywhere; strict CSP (no inline scripts/styles); uploads served with `sandbox` CSP |
| SQL injection | Prepared statements only; LIKE wildcards escaped |
| Broken access control / IDOR | Whole site behind login; `requireAuth`/`requireAdmin` middleware; ownership in WHERE clauses; role re-read from DB each request |
| Malicious uploads | 2 MB limit, memory buffer, magic-byte sniffing (JPEG/PNG/WebP), random filenames, written only after CSRF check |
| Open redirect | `next=` restricted to same-site relative paths |
| Stale/cached assets | Content-hashed static URLs (`style.css?v=…`) so browsers always load the current CSS/JS |
| Clickjacking / sniffing / leaks | Helmet: `frame-ancestors 'none'`, nosniff, Referrer-Policy, Permissions-Policy, no `X-Powered-By`, `Cache-Control: no-store` |
| Info disclosure | Generic 500 page, no stack traces |
| Accountability | Audit log of logins, failures, lockouts, and all admin actions |

## Deploy with HTTPS
See **[DEPLOY.md](DEPLOY.md)**: one-click Render Blueprint (`render.yaml`) with a trusted HTTPS certificate, HTTP→HTTPS redirect, HSTS and Secure cookies.

## Production checklist
1. `NODE_ENV=production`, a random `SESSION_SECRET` (≥32 chars), a random `APP_ENCRYPTION_KEY` (64 hex), `ADMIN_PASSWORD` set before seeding.
2. Serve over HTTPS behind a reverse proxy; set `TRUST_PROXY=1` so secure cookies and rate limits see real client IPs.
3. Back up `data/` (database + uploads); keep `.env` and `data/` out of version control.
4. Run `npm audit` regularly.
