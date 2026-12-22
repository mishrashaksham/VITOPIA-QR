# VITOPIA-QR — Prototype Backend, Gate UI & Mail Delivery (Phases 1–6)

Node.js (TypeScript) + PostgreSQL backend prototype for the 3-lane LAN check-in flow.

## Scope

- **3 lanes** (1 laptop + 1 Android scanner per lane) over private LAN (`HOST=0.0.0.0`).
- **Single entry window:** `19:00`–`21:00` IST (`Asia/Kolkata`, start inclusive / end exclusive). No re-entry, no exit scan flow, and no 9 AM–9 AM rollover logic.
- **QR token format:** `<pass_id>.<base64url(es256_ieee_p1363_sig)>` — strictly a short random 16-character `pass_id` and its ES256 (ECDSA P-256) signature. No PII is encoded in the QR.
- **Email relay:** Generic SMTP/relay via `nodemailer` configured solely by environment variables (no Amazon SES dependency).
- **Non-negotiable invariants:**
  1. DB row is committed with `email_status='PENDING'` **before** any email is sent; mail failures mark `FAILED` and never roll back the pass.
  2. Atomic conditional `UPDATE` prevents reused QR scans across concurrent lanes; retries with the same `scan_id` return `RETRY` without creating duplicate `GRANTED` logs.
  3. `POST /api/scans/reject` rolls back `used=false` **only** when `last_scan_id` matches the active check-in, logs `REJECTED`, and allows the real owner to enter later.

## Setup

Requires Node.js `>=20.12.0` (tested on Node 24) and PostgreSQL 14+.

```bash
# 1. Install dependencies
npm install

# 2. Configure environment variables (never commit .env)
cp .env.example .env
# Edit .env with your DATABASE_URL and VIT-AP SMTP relay settings

# 3. Generate local dev ES256 keypair (written to gitignored ./keys/)
npm run generate-keys

# 4. Run database migration (requires psql and DATABASE_URL set in shell)
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f src/db/migrate.sql

# 5. Seed local test passes
npm run db:seed
```

### Windows PowerShell migration example

```powershell
$env:DATABASE_URL="postgres://vitopia:change_me@127.0.0.1:5432/vitopia_qr"
psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f src/db/migrate.sql
```

## Run & Build

```bash
# Development server (auto-loads .env)
npm run dev

# Typecheck & compile to dist/
npm run typecheck
npm run build

# Run compiled server
npm start
```

Set `ENFORCE_ENTRY_WINDOW=false` in `.env` when testing `/api/scans/verify` outside 7:00 PM–9:00 PM IST.

## Tests

```bash
# Runs unit tests always; runs PostgreSQL invariant tests when DATABASE_URL or TEST_DATABASE_URL is set
npm test

# Example with explicit test database
TEST_DATABASE_URL="postgres://vitopia:change_me@127.0.0.1:5432/vitopia_qr_test" npm test
```

## Phase 2 Operations

### Batch import passes (CSV or JSON)

Expected columns/fields: `reg_number`, `holder_name`, `email`, `event_code`.

```bash
# Validate file only (no DB writes, no emails)
npm run import:passes -- ./exports/registrations.csv --dry-run

# Commit passes to DB with email_status='PENDING' (send emails later)
npm run import:passes -- ./exports/registrations.csv --skip-email

# Full DB-first import + bounded-concurrency email dispatch (default BATCH_EMAIL_CONCURRENCY=2)
npm run import:passes -- ./exports/registrations.json --concurrency 2

# Allow inserting a duplicate (reg_number, event_code)
npm run import:passes -- ./exports/registrations.csv --allow-duplicate
```

### Retry failed or pending emails

```bash
# Inspect candidate passes without sending emails
npm run retry:emails -- --dry-run

# Retry up to 50 FAILED/PENDING non-revoked passes
npm run retry:emails -- --limit 50
```

### Student lost-pass re-download

With the server running on the LAN laptop (`HOST=0.0.0.0`), students can open:

```text
http://<laptop-ip>:3000/pass
```

Enter a Registration Number to view and save/download the QR pass (revoked passes are blocked with `403`, and `email` / signing keys are never returned).

## Phase 3 LAN Pages

With the server running (`HOST=0.0.0.0`, default port `3000`):

- **Gate Scanner (Android Chrome):** `http://<laptop-ip>:3000/scan` (use HTTPS or `localhost` for camera `BarcodeDetector` & torch; manual token fallback works over plain HTTP LAN). Stores lane (`LANE-1` / `LANE-2` / `LANE-3`), volunteer label, and pending retry queue (`scan_id` preserved) in `localStorage`.
- **Admin / Help Desk:** `http://<laptop-ip>:3000/admin` (live counts polled every 5s, lookup without `email`, revoke action, and optional manual check-in override gated by `ADMIN_OVERRIDE_TOKEN`).
- **Student Pass Re-download:** `http://<laptop-ip>:3000/pass`

## Phase 4 Verification & Ops Runbook

See [docs/PHASE4-RUNBOOK.md](./docs/PHASE4-RUNBOOK.md) for the complete 3-lane LAN setup, HTTPS/torch note, failure drills, and post-event export/cleanup checklist.

```bash
# Pre-event sanity & key/timezone check
npm run drill:check -- --url http://127.0.0.1:3000

# Full scan lifecycle drill on a dedicated throwaway pass
npm run drill:check -- --url http://127.0.0.1:3000 --pass-id SEEDPASS00000001

# Concurrent duplicate & retry stress checks
npm run stress:scan -- --url http://127.0.0.1:3000 --passes ./drill-passes.json --mode duplicates --concurrency 20 --requests 60 --lanes 3
npm run stress:scan -- --url http://127.0.0.1:3000 --passes ./drill-passes.json --mode retries --concurrency 20 --requests 60
```

## Phase 5 Single-Port Access & Cross-Device Generate/Scan

See [docs/PHASE5-ACCESS.md](./docs/PHASE5-ACCESS.md) for fast phone testing via `ngrok http 3000`, Windows Firewall rules for port `3000`, and offline local HTTPS options.

```bash
# Print active LAN IPv4 URLs for /, /generate, /pass, /scan, /admin
npm run lan:urls
```

## Phase 6 Live Pass Email Delivery & SMTP Setup

Emails are sent as mobile-friendly **HTML + plain-text** multipart messages containing the holder name, registration number, event code, pass ID, an **inline CID QR PNG**, a **downloadable backup attachment** (`vitopia-pass-<reg_number>.png`), entry instructions (7:00 PM–9:00 PM IST, no re-entry, college ID required, screenshot reminder), and an optional `<PUBLIC_BASE_URL>/pass` re-download link.

### Prototype testing with Gmail App Password

1. Enable **2-Step Verification** on the Google account used for testing.
2. Create a 16-character **App Password** (Google Account → Security → App passwords).
3. Copy the commented Gmail block in `.env.example` into `.env`:
   - `SMTP_HOST=smtp.gmail.com`
   - `SMTP_PORT=587`, `SMTP_SECURE=false`, `SMTP_REQUIRE_TLS=true`
   - `SMTP_USER=<your-gmail>`, `SMTP_PASS=<app-password>` (never commit `.env`)
   - `SMTP_FROM="VITOPIA-QR Prototype <<your-gmail>>"`
   - Optionally set `PUBLIC_BASE_URL=https://<your-ngrok-or-lan-url>` to include the `/pass` re-download link.
4. Verify connectivity (and optionally send one test email):

```bash
# Verify SMTP login/TLS without printing secrets
npm run check:smtp

# Verify SMTP and send a single test email
npm run check:smtp -- --to your.inbox@example.com
```

To switch to the **VIT-AP mail relay** on event day, update only the `SMTP_*` env vars — no code changes are needed. Failed pass emails stay safely saved in PostgreSQL with `email_status='FAILED'` and can be resent with `npm run retry:emails`.

## API Endpoints

| Method | Path | Body / Query | Notes |
| --- | --- | --- | --- |
| `GET` | `/` | — | Single-port landing page linking to `/generate`, `/pass`, `/scan`, `/admin` |
| `GET` | `/generate` | — | Cross-device pass generator page (`public/generate.html`) |
| `GET` | `/health` | — | DB ping + current IST entry window status |
| `GET` | `/pass` | — | Minimal mobile-friendly lost-pass re-download page (`public/pass.html`) |
| `GET` | `/scan` | — | Mobile-first gate scanner page (`public/scan.html`, `BarcodeDetector` + torch + retry queue) |
| `GET` | `/admin` | — | Tiny admin/help-desk page (`public/admin.html`, live summary + lookup + revoke) |
| `GET` | `/api/admin/summary` | — | Aggregate pass counts + per-lane `GRANTED`/`REJECTED` counts |
| `POST` | `/api/admin/override` | `{ pass_id, reason, lane_id? }` + `x-admin-token` | Disabled unless `ADMIN_OVERRIDE_TOKEN` is set; logs `[ADMIN_OVERRIDE]` in `scan_logs` |
| `POST` | `/api/passes/issue` | `{ reg_number, holder_name, email, event_code }` | DB-first commit, then ES256 QR email (`SENT` / `FAILED`) |
| `GET` | `/api/passes/lookup?reg_number=...` | Query `reg_number` | Returns latest pass summary (no `email`; `404` if not found) |
| `GET` | `/api/passes/download?reg_number=...` | Query `reg_number` (optional `event_code`) | Returns pass + `qr_data_url` (no `email`; `403` if revoked, `404` if missing) |
| `POST` | `/api/scans/verify` | `{ token, lane_id, scan_id }` | Checks window + ES256 sig + atomic claim (`GRANTED` / `RETRY` / `ALREADY_USED` / `REVOKED`) |
| `POST` | `/api/scans/reject` | `{ pass_id, scan_id, lane_id, reason }` | Rolls back `used=false` only if `last_scan_id` matches |
| `POST` | `/api/passes/:passId/revoke` | `{ reason, lane_id? }` | Marks pass `revoked=true` and logs `REVOKED` |

## Assumptions

- **VIT-AP SMTP relay:** Assumes standard SMTP over port `587` with STARTTLS (`SMTP_SECURE=false`, `SMTP_REQUIRE_TLS=true`) and optional username/password auth; set `SMTP_SECURE=true` for implicit TLS (port `465`) or `SMTP_REQUIRE_TLS=false` only on trusted campus-internal plaintext relays.
- **PostgreSQL version:** Targets PostgreSQL `14+` using standard `BIGSERIAL`, `TIMESTAMPTZ`, `CHECK` constraints, and row-level locking (`UPDATE ... WHERE` + `SELECT ... FOR UPDATE`).
