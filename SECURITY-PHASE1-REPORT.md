# WEBX TEST AI — Security Phase 1 Report

Date: 2026-12-12
Scope: local implementation and verification only. **Nothing in this phase has
been uploaded or deployed to the live hosts.**

Backend mirror: `origin/main` (brand assets in `1c6e785`, mark glow and this
report in `c806816`), built on Phase 1 commits `89ccb91` (verified domains,
verified email, static headers) and `103addd` (session domain cleanup).

## 1. What changed

### Verified email is part of the API identity gate
- `lib/firebaseAdmin.js` rejects Firebase tokens without `email_verified: true`
  in both `requireUser` and `requireOperator`.
- Response: `403`, `code: "EMAIL_NOT_VERIFIED"`.
- The login screen keeps an unverified account out of the workspace and exposes
  the existing resend-verification control.

### Verified-domain registry and proof of control
- New `lib/domains.js`: encrypted, owner-scoped registry at
  `data/domains.enc.json` using the existing AES-256-GCM key.
- DNS TXT challenge at `_webx-verify.<host>`.
- HTML file challenge at `https://<host>/.well-known/webx-verify.txt`.
- Random 24-byte token, bounded DNS response, timeouts, encrypted atomic writes,
  one-year quarantine/retention, owner isolation.
- Exact-host matching is the default. DNS subdomain scope requires an explicit
  `scope: "domain"` request; HTML proof is always exact-host.
- Proofs expire after `WEBX_DOMAIN_VERIFICATION_DAYS` (default 90) and can be
  revoked. Revocation, expiry and pending state are recomputed on every check.
- IP literals and reserved/local names cannot be verified. Cloud metadata
  addresses remain blocked even when `WEBX_ALLOW_PRIVATE=1`.

### Deny-by-default scan admission
- `POST /api/scans`, `GET /api/scan` (SSE), `POST /api/compare/websites`,
  `POST /api/monitors`, manual monitor checks and scheduled monitor checks all
  require a current proof for every initial target host.
- Refusal happens before any target request and does not consume quota.
- `POST /api/domains`, `POST /api/domains/:id/verify` and
  `DELETE /api/domains/:id` are owner-scoped and rate-limited.
- Redirect hops for the scanned document and crawled internal pages are
  re-authorized before each request, so a verified host cannot redirect the
  scanner onto an unproven target.
- Consent records store action, hosts, UTC time, client address, user agent and
  policy version. They are attached to the domain proof, stored scans,
  comparison reports and monitors.

### Static-origin browser hardening
`.htaccess` now sets:
- CSP (`default-src 'self'`, no `unsafe-inline`, no `unsafe-eval`), with the
  Render API origin and Firebase auth/database origins explicitly allowed.
- HSTS, nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  Permissions-Policy, CORP, `X-Permitted-Cross-Domain-Policies`,
  `X-DNS-Prefetch-Control`, `Origin-Agent-Cluster`.
- COOP changed to `same-origin-allow-popups` for Firebase Google sign-in.
- Existing source-file and log blocking is preserved.

### UI
- New **Domains** view under Configuration: create DNS/HTML challenge, optional
  DNS subdomain scope, publish token, verify, revoke, expiry/status display.
- Scan failures with `DOMAIN_NOT_VERIFIED` link the user to the Domains view.
- Cache-busting version bumped to `2.2.0-logo`.

### Brand refresh bundled with the frontend
- The inline flower SVG is replaced by a self-hosted vector mark at
  `public/brand/webx-mark.svg`, with `favicon.svg`, `favicon-32.png` and
  `apple-touch-icon.png` for tabs and home-screen icons.
- The app header, auth screen and support page share the same mark. No icon
  font, third-party image host or CDN is used.
- `scripts/upload-hosting.py` mirrors the brand files to both `/htdocs` and
  `/htdocs/webx-test-ai/`.

## 2. Verification evidence

| Check | Result |
|---|---|
| Full suite, working tree | **PASS** — 68 tests, 68 pass, 0 fail |
| Full suite, backend mirror | **PASS** — 68 tests, 68 pass, 0 fail |
| Existing suite preserved | **PASS** — all prior contracts still pass |
| Integrity manifest | **PASS** — 52/52 protected files match (both trees) |
| Domain normalisation / reserved names / IP rejection | **PASS** |
| DNS proof success, wrong token, missing record | **PASS** |
| HTML proof success, wrong token, exact-host scope | **PASS** |
| Exact-host default + explicit DNS subdomain scope | **PASS** |
| Expiry and revocation close access | **PASS** |
| Cross-tenant read/verify/replay isolation | **PASS** |
| Consent shape: action, hosts, time, IP, user agent, version | **PASS** |
| Metadata IP blocked in private test mode | **PASS** |
| HTTP admission: scan/monitor/compare denied before quota/network | **PASS** |
| Refused admission does not consume quota or write history | **PASS** |
| Revoke endpoint returns revoked state and future denial | **PASS** |
| Unauthorized redirect hop never requested | **PASS** |
| Static headers present, no CSP `unsafe-inline`/`unsafe-eval` | **PASS** |
| `email_verified` helper accepts only `true` | **PASS** |

Representative test commands:

```text
cd /storage/emulated/0/ai/webx-test-ai && npm test
ℹ tests 68
ℹ pass 68
ℹ fail 0

cd '/storage/emulated/0/ai/note backend' && npm test
ℹ tests 68
ℹ pass 68
ℹ fail 0

npm run integrity:verify
Integrity manifest verified: all protected files match.
```

## 3. Remaining risks / blockers

| Risk | Status |
|---|---|
| Live Render API returns `404 x-render-routing: no-server`; no Render access | **BLOCKED** |
| Phase 1 code is not deployed; live headers, email gate and domain proof are absent | **BLOCKED pending approval** |
| `webxtestai.xo.je` not yet added to Firebase authorized domains | **OPEN** |
| Render free plan has no persistent disk; domain registry, history, monitors and keys can be lost on restart | **OPEN** |
| `WEBX_DATA_KEY` may be unset on Render; an ephemeral key weakens backup/recovery | **OPEN** |
| Existing live users/monitors will be denied until they verify a domain | **EXPECTED migration impact** |
| Outbound link reachability probes (bounded HEAD/GET) still touch third-party links by product design; they are not deep scans | **RESIDUAL, documented** |
| Cross-origin CSS/JS analysis fetches are bounded but can still cause GETs to third-party assets | **RESIDUAL, bounded** |
| Subdomain scope, when explicitly chosen, trusts the apex owner for all descendants (including delegated subdomains) | **USER CHOICE, documented** |
| RBAC/admin roles, MFA, durable audit trail, account export/deletion, Turnstile | **NOT IN PHASE 1** |
| Live Google popup/CSP interaction has not been exercised | **NOT VERIFIED LIVE** |

No SQL database or upload endpoints exist, so SQL injection and upload-specific
tests are not applicable today. SSRF, CSRF, XSS escaping, tenant isolation,
rate-limit and negative-auth tests are covered by the existing and new suites.

## 4. Deploy / rollback outline (requires explicit approval)

Pre-change backups:
- `backups/webx-frontend-20261211-security-pre-change.tar.gz`
- `backups/webx-backend-mirror-20261211-security-pre-change.tar.gz`

Before any upload:
1. Back up the live `.htaccess` and every changed frontend file from `/htdocs`
   and `/htdocs/webx-test-ai/`.
2. Add `webxtestai.xo.je` to Firebase Authentication authorized domains.
3. In Render, set `WEBX_REQUIRE_DOMAIN_VERIFICATION=1`,
   `WEBX_DOMAIN_VERIFICATION_DAYS=90`, `WEBX_DOMAIN_LIMIT=20`,
   `WEBX_ALLOW_PRIVATE=0`, and a durable `WEBX_DATA_KEY`.
4. Deploy backend `origin/main` (at least `c806816`), then run `GET /api/health` and
   `GET /api/domains` smoke checks.
5. Upload frontend through the existing FTP script to `/htdocs` only; never
   delete or overwrite without the backup above. Verify SHA-256 for every file.
6. Smoke-test: verified login, unverified-email denial, DNS and HTML proof,
   scan, monitor, comparison, report PDF, revoke-then-403, headers, and a
   negative cross-tenant request.
7. Rollback: restore the backup archives, re-upload the previous files, restore
   the previous Render deploy, and unset the new verification flags if needed.

Live status: the static frontend is the previously deployed 3D build plus the
logo refresh (`2.0.2-logo`, deployed 2026-12-12; see
`docs/BRAND-DEPLOY-2026-12-12.md`). Phase 1 security code, the Domains view,
verified-email gate, domain-proof APIs and the new static headers remain
local-only. Live API remains unavailable and live Phase 1 smoke tests remain
blocked.
