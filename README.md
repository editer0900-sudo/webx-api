# WEBX TEST AI

Isolated, evidence-backed website quality testing. This is an upgrade of the
existing WEBX TEST AI project: the original Express + CommonJS structure,
`/api/scan` SSE endpoint and `/api/report/:id` PDF endpoint are preserved.

## What it does

- Fetches a public HTTP(S) page, resolves its DNS, and pins the validated IP at the
  socket layer. Downloaded content is parsed as text only; untrusted JavaScript is
  never executed by the scan server.
- Runs real checks for accessibility markup, SEO metadata, mobile readiness,
  domain configuration, transfer performance, HTML/CSS/JS syntax, public security
  headers, broken internal and sampled external links, and connectivity.
- Reports a transparent, severity-weighted score out of 100 with disclosed
  coverage. Checks that cannot be measured are reported as `unavailable` or
  `skip`, never as passes. Below 60% measured coverage the overall score is
  withheld.
- Optionally uses an official Gemini, Anthropic or OpenAI API connection to
  explain the prioritized findings. Keys are write-only, encrypted server-side
  with AES-256-GCM and scoped to the signed-in account. Without a usable
  connection, built-in rule-based explanations are generated from the same
  evidence; a failed provider is never silently replaced unless the operator
  configured an explicit fallback.
- Requires Firebase sign-in by default for scans, history, monitoring, reports,
  settings and provider connections. A verified ID token supplies the owner UID;
  the local operator token remains available only when `WEBX_LOGIN_GATE=0`.
- Stores scan history encrypted with AES-256-GCM, with retention and size limits.
- Generates a multi-page PDF report containing URL, date, score, category scores,
  coverage, passed/failed/skipped checks, broken links, accessibility, SEO,
  mobile, domain, performance and security findings, recommendations, limitations,
  comparison deltas and report version.
- Tracks public websites with bounded availability monitors, response times,
  uptime, content-change snapshots, interval/daily/weekly schedules and event
  history.
- Compares two stored reports or two live websites using the same WEBX TEST AI
  criteria, with score deltas, category changes and new/resolved/persistent issues.
- Includes a clearly labelled `support.html` page and a home-page sponsor banner
  with an optional external Adsterra Smartlink. The first action in a browser
  session shows a disclosed sponsor gate; the requested action runs only after
  Continue. The link is user-initiated and never opened automatically.
- Renders a procedural Three.js hero (extruded WEBX wordmark, orbit rings,
  particles and a scan band) with local GSAP/ScrollTrigger reveals. The 3D stack
  is injected by `webx-boot.js` only after the signed-in dashboard is revealed,
  so the login screen stays light; the loader is a same-origin classic script,
  which the strict `script-src 'self'` CSP allows. The scene is paused offscreen
  and in background tabs, honours `prefers-reduced-motion`, caps device pixel
  ratio, disposes its GPU resources and falls back to a CSS poster when WebGL is
  unavailable. Three.js and GSAP are vendored under `public/vendor/` so no CDN
  or inline exception is needed.

## Requirements

- Node.js 20 or later (tested on Node 26).
- No Chromium is required. Browser-based viewport, console and Core Web Vitals
  checks are reported as unavailable unless a Playwright Chromium install is
  explicitly configured.

## Quick start

```sh
npm install
npm start
```

Open <http://127.0.0.1:3000> and sign in with Google or email/password. The app
binds to `127.0.0.1` by default; set `WEBX_HOST=0.0.0.0` only when you have a
trusted network boundary. For a deliberately single-user local install without
Firebase, set `WEBX_LOGIN_GATE=0` and optionally `WEBX_AUTH_TOKEN`.

## Static frontend and separate Node backend

InfinityFree serves the static interface but cannot execute the Node scanner. To
connect the live frontend to a Node host:

1. Deploy this repository to a Node 20+ host and start `server.js`.
2. Give the backend a public HTTPS URL and set:

   ```sh
   WEBX_HOST=0.0.0.0
   PORT=3000
   TRUST_PROXY=1
   WEBX_CORS_ORIGINS=https://webxtestai.xo.je
   FIREBASE_PROJECT_ID=webxtestai
   ```

   Add every exact frontend origin that will call the API, including
   `https://www.webxtestai.xo.je` if that hostname is used. Do not add a trailing
   slash. If the frontend is served from a subdirectory, its origin is still just
   scheme plus host.
3. Edit `public/config.js` and set `apiBase` to the backend origin, without a
   trailing slash and without `/api`:

   ```js
   window.WEBX_CONFIG = { apiBase: 'https://your-node-host.example' };
   ```

   Leave `apiBase` empty when the frontend and backend share one origin. A
   `http://` backend is refused when the frontend is loaded over HTTPS, except
   for loopback development.
4. Run `npm run deploy` to upload the interface and `config.js` to InfinityFree.
5. Check `https://your-node-host.example/api/health` and confirm the browser
   preflight succeeds for `https://webxtestai.xo.je`:

   ```sh
   curl -i -X OPTIONS https://your-node-host.example/api/health \
     -H 'Origin: https://webxtestai.xo.je' \
     -H 'Access-Control-Request-Method: GET'
   ```

The backend must stay running. A static-only deployment will keep showing the
"Scanner API unavailable" notice; no scan result is ever fabricated.

### Brand assets

The header mark is the self-hosted vector at `public/brand/webx-mark.svg`,
with `public/favicon.svg`, `public/favicon-32.png` and
`public/apple-touch-icon.png` for browser tabs and home-screen icons. The
uploader places all of them at the web root and in the `/webx-test-ai/` mirror
so both entry points resolve the same relative paths. `webx-mark-512.png` is
the raster master for external use. There is no third-party image host, icon
font or CDN dependency.

## Configure

Copy `config/.env.example` and export the variables you need, or set them in your
process manager. Key options:

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `WEBX_HOST` | `127.0.0.1` | Bind address |
| `TRUST_PROXY` | unset | Set `1` only behind a trusted reverse proxy that terminates HTTPS |
| `WEBX_DATA_DIR` | `./data` | Encrypted history, key and integrity manifest |
| `WEBX_DATA_KEY` | generated `data/master.key` | AES-256-GCM key (32-byte hex or base64) |
| `WEBX_LOGIN_GATE` | `1` | Firebase sign-in required for protected API routes; set `0` only for local operator mode |
| `WEBX_AUTH_TOKEN` | unset | Local-mode bearer token, used only when the login gate is off |
| `WEBX_FIREBASE_ALLOWED_UIDS` | unset | Comma-separated Firebase UIDs allowed to use operator actions |
| `WEBX_FIREBASE_BLOCKED_UIDS` | unset | Comma-separated Firebase UIDs denied by the server even if their token is still valid |
| `WEBX_FIREBASE_CHECK_REVOKED` | `0` | Set `1` to check token revocation; requires a service account |
| `WEBX_CORS_ORIGINS` | unset | Comma-separated exact origins allowed to call the API |
| `WEBX_ALLOW_PRIVATE` | `0` | **Test only.** Permits loopback/private targets |
| `WEBX_REQUIRE_DOMAIN_VERIFICATION` | `1` | Refuse scans, monitors and comparisons without a current domain proof; set `0` only for local fixtures |
| `WEBX_DOMAIN_VERIFICATION_DAYS` | `90` | Lifetime of a verified domain proof |
| `WEBX_DOMAIN_LIMIT` | `20` | Maximum pending/verified domain records per account |
| `WEBX_DOMAIN_CHECK_TIMEOUT_MS` | `10000` | DNS/HTML proof check timeout |
| `WEBX_BROWSER` | `off` | Set to `playwright` to enable browser checks |
| `WEBX_BROWSER_PATH` | unset | Explicit Chromium executable path |
| `WEBX_PROVIDER_KEY` | generated `data/provider.key` | Separate 32-byte AES key for provider credentials |
| `WEBX_PROVIDER_KEYS` | unset | Rotation keyring as `id:base64,id2:base64` |
| `WEBX_AI_PROVIDER` | unset | Preferred connected provider: `gemini`, `anthropic` or `openai` |
| `WEBX_AI_FALLBACK_PROVIDER` | unset | Explicit fallback only; empty disables fallback |
| `WEBX_USER_SCAN_QUOTA` | `30` | Daily scans per owner |
| `WEBX_USER_ACTIVE_SCANS` | `2` | Concurrent scans per owner |
| `ANTHROPIC_API_KEY` | unset | Optional legacy server-side Anthropic key; never exposed to clients |
| `WEBX_RETENTION_DAYS` | `30` | History retention window |
| `WEBX_HISTORY_LIMIT` | `100` | Maximum stored scans per owner |
| `WEBX_MONITOR_TICK_MS` | `60000` | Monitor scheduler tick |
| `WEBX_MONITOR_TIMEOUT_MS` | `8000` | Per-monitor check timeout |
| `WEBX_MONITOR_MAX` | `50` | Maximum monitors per owner |

See `config/.env.example` for all scan limits and rate limits.

## API

| Method | Route | Access | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Version, runtime, limits and non-secret provider status |
| `GET` | `/api/health/live` | Public | Liveness probe |
| `GET` | `/api/health/ready` | Public | Readiness probe; `503` when a required dependency is unavailable |
| `GET` | `/api/session` | Public | Auth mode for the SPA |
| `GET` | `/api/auth-config` | Public | Firebase discovery metadata |
| `GET` | `/api/account/me` | Firebase user | Caller's UID, email, name, photo, verification and operator flag |
| `GET` | `/api/scan?url=…&authorized=1` | Signed-in user | **Preserved** SSE compatibility stream; `stage`, `result` and `fail` events |
| `POST` | `/api/scans` | Signed-in user | Start a scan; requires `{"url":"…","authorized":true}` and a verified target host; returns `202` with a job `id` and `poll` URL |
| `GET` | `/api/scans/:id` | Owner | Poll job state and receive the report on completion |
| `DELETE` | `/api/scans/:id` | Owner | Cancel a queued or running scan |
| `GET` | `/api/scan/:id` | Owner | Stored report |
| `DELETE` | `/api/scan/:id` | Owner | Delete one scan |
| `GET` | `/api/history` | Owner | Scan summaries and stats |
| `DELETE` | `/api/history` | Owner | Clear this account's history |
| `GET` | `/api/history/compare?a=&b=` | Owner | Compare two stored reports |
| `POST` | `/api/compare/websites` | Signed-in user | Start a two-website comparison; requires `authorized: true` and verified hosts |
| `GET` | `/api/compare/jobs/:id` | Owner | Poll a comparison job |
| `GET` | `/api/monitors` | Owner | List monitors |
| `POST` | `/api/monitors` | Signed-in user | Add a monitor; requires `authorized: true` and a verified host |
| `GET` | `/api/monitors/:id` | Owner | Read one monitor |
| `DELETE` | `/api/monitors/:id` | Owner | Remove a monitor |
| `POST` | `/api/monitors/:id/check` | Owner | Run one immediate check |
| `GET` | `/api/monitors/:id/events` | Owner | Monitor event history |
| `GET` | `/api/monitors/:id/snapshots` | Owner | Content snapshots |
| `POST` | `/api/monitors/:id/baseline/reset` | Owner | Reset the change baseline |
| `PUT` | `/api/monitors/:id/schedule` | Owner | Update interval/daily/weekly schedule |
| `GET` | `/api/report/:id` | Owner | **Preserved** PDF download |
| `GET` | `/api/report/compare?a=&b=` | Owner | PDF containing a stored-report comparison |
| `GET` | `/api/domains` | Owner | List this account's domain proofs and policy |
| `POST` | `/api/domains` | Signed-in user | Create a DNS TXT or HTML proof challenge; requires `authorized: true` |
| `POST` | `/api/domains/:id/verify` | Owner | Check the published proof and record verification |
| `DELETE` | `/api/domains/:id` | Owner | Revoke a proof; future scans of the host are refused |
| `GET` | `/api/settings` | Signed-in user | Bounded scan defaults |
| `PUT` | `/api/settings` | Operator | Update scan defaults |
| `POST` | `/api/settings/reset` | Operator | Restore defaults |
| `GET` | `/api/providers` | Signed-in user | List provider status; never returns keys |
| `PUT` | `/api/providers/:provider` | Signed-in user | Save or replace a key, or update the model only |
| `POST` | `/api/providers/:provider/test` | Signed-in user | Verify the saved key against the official model-list endpoint |
| `DELETE` | `/api/providers/:provider` | Signed-in user | Remove a provider connection |
| `POST` | `/api/providers/rotate` | Operator | Re-seal all provider keys with the current keyring key |

With the default `WEBX_LOGIN_GATE=1`, protected routes require a verified
Firebase ID token in `X-Firebase-Token` (or `Authorization: Bearer`). The UID
from that token is the owner namespace for scans, history, monitors, jobs and
provider connections. Unauthenticated requests return `401`; authenticated
non-operators receive `403` for operator actions. Accounts listed in
`WEBX_FIREBASE_BLOCKED_UIDS` receive `403` with code `ACCOUNT_SUSPENDED`.

`GET /api/account/me` returns the signed-in user's role, account status and
server-side session timestamps (`authTime`, `issuedAt`, `expiresAt`) from the
verified token. The UI shows the same metadata on the account view. Password
reset and email verification are handled by Firebase Authentication; WEBX never
receives or stores a password.

`WEBX_LOGIN_GATE=0` preserves local operator mode. If `WEBX_AUTH_TOKEN` is set,
API requests then require `Authorization: Bearer …`; otherwise they are
single-owner local requests. Mutations are checked against `Origin` and
`Sec-Fetch-Site` in every mode. See `docs/API.md` for request/response details
and error codes.

### Domain ownership and consent

A signed-in account must prove control of a target host before a scan, monitor
or comparison can start. Two methods are supported:

- **DNS TXT:** publish the generated token at
  `_webx-verify.<host>`. This proof covers that exact host by default; tick the
  subdomain option to cover descendants as well.
- **HTML file:** publish the token at
  `https://<host>/.well-known/webx-verify.txt`. This proof is bound to the
  exact host.

Proofs are owner-scoped, expire after `WEBX_DOMAIN_VERIFICATION_DAYS` (default
90), and can be revoked. The domain challenge and every admitted scan, monitor
or comparison store a consent record with the action, hosts, UTC time, client
address, user agent and consent version. Unverified hosts receive
`403` with code `DOMAIN_NOT_VERIFIED` before any network request. Redirects of
the scanned document (and crawled internal pages) must stay inside the verified
scope, so a verified site cannot redirect the scanner onto a target the account
has not proven. IP addresses and reserved hostnames cannot be verified.

Protected API routes also require `email_verified: true` in the Firebase token.
An unverified password account is kept on the account screen with a resend
control; the API returns `403` with code `EMAIL_NOT_VERIFIED` if it is called
directly.

## Scan lifecycle

The UI no longer depends on one long-lived browser connection. It starts a job
with `POST /api/scans`, then polls `/api/scans/:id` and shows the real state:
`Connecting`, `Scan queued`, `Scanning`, `Scan completed`, `Scan failed`,
`Scan timed out` or `Scan cancelled`. The final poll returns the full report.
The preserved SSE route streams the same in-process job for older integrations.

Jobs are deliberately in memory: after a backend restart, polling an old id
returns `404` and the UI asks the user to run the scan again. Timeouts,
unreachable targets and cancellations are contained and never terminate the
server.

Every scan, monitor and website comparison must include an explicit permission
confirmation (`authorized: true` in the JSON body or `X-Webx-Authorized:
confirmed`). The server also enforces a per-owner daily scan quota and a
per-owner concurrent-scan limit; both return `429` with a machine-readable code.
Jobs, reports and monitors are visible only inside the owner namespace derived
from the verified Firebase UID (or the local operator namespace when the gate is
off).

## Deployment

Create a private deploy config from `.env.deploy.example`, fill in the
InfinityFree FTP credentials, then deploy with one command:

```sh
mkdir -p ~/.config/webx
cp .env.deploy.example ~/.config/webx/deploy.env
chmod 600 ~/.config/webx/deploy.env
npm run deploy
```

`npm run deploy:check` lists files without connecting. `npm run deploy:verify`
checks remote sizes without uploading. The uploader loads credentials only from
`~/.config/webx/deploy.env`, `.env.deploy` or the environment, excludes secrets
and local data, reconnects on failure and verifies every uploaded file. Vendored
3D libraries and `webx-3d.js` are uploaded to the web root and the
`/webx-test-ai/` mirror so both entry points resolve their relative imports.
See `DEPLOY-CPANEL.md`.

## Integrity

Critical source files are hashed into a signed manifest stored in `data/`.
The server checks it on boot and reports the result at `/api/health`.

```sh
npm run integrity:init    # after an intentional upgrade
npm run integrity:verify  # check current files against the manifest
```

Set `WEBX_INTEGRITY_ENFORCE=1` to refuse to start when verification fails.

## Tests

```sh
npm test
```

The suite uses a real local fixture site with `WEBX_ALLOW_PRIVATE=1` set only in
the test process. It covers URL/SSRF guards, both encryption stores, provider
owner isolation and rotation, explicit provider fallback, the login gate, CORS
and security headers, integrity, coverage-aware scoring, settings validation, a
full scan, permission confirmations, history, PDF output, CSRF, decoy routes,
monitoring, comparison, strict-CSP frontend structure, the local 3D hero and its
fallbacks, and the deployment uploader. All 53 tests pass.

## Documentation

- `docs/API.md` — routes, authentication, ownership, provider contracts and errors
- `docs/SECURITY.md` — threat model and security controls
- `docs/FIREBASE-INTEGRATION.md` — Firebase Authentication, presence and rules
- `docs/SCANNER_LIMITATIONS.md` — what the checks can and cannot prove
- `docs/DESIGN.md` — architecture and design decisions
- `docs/CLOUDFLARE.md` — Cloudflare assessment and safe rollout plan
- `docs/IMPLEMENTATION_PLAN.md` — role-by-role upgrade plan
