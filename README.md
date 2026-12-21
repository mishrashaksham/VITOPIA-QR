# VITOPIA-QR — Phase 1 Backend Prototype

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

## API Endpoints

| Method | Path | Body / Query | Notes |
| --- | --- | --- | --- |
| `GET` | `/health` | — | DB ping + current IST entry window status |
| `POST` | `/api/passes/issue` | `{ reg_number, holder_name, email, event_code }` | DB-first commit, then ES256 QR email (`SENT` / `FAILED`) |
| `GET` | `/api/passes/lookup?reg_number=...` | Query `reg_number` | Returns latest pass summary (`404` if not found) |
| `POST` | `/api/scans/verify` | `{ token, lane_id, scan_id }` | Checks window + ES256 sig + atomic claim (`GRANTED` / `RETRY` / `ALREADY_USED` / `REVOKED`) |
| `POST` | `/api/scans/reject` | `{ pass_id, scan_id, lane_id, reason }` | Rolls back `used=false` only if `last_scan_id` matches |
| `POST` | `/api/passes/:passId/revoke` | `{ reason, lane_id? }` | Marks pass `revoked=true` and logs `REVOKED` |

## Assumptions

- **VIT-AP SMTP relay:** Assumes standard SMTP over port `587` with STARTTLS (`SMTP_SECURE=false`, `SMTP_REQUIRE_TLS=true`) and optional username/password auth; set `SMTP_SECURE=true` for implicit TLS (port `465`) or `SMTP_REQUIRE_TLS=false` only on trusted campus-internal plaintext relays.
- **PostgreSQL version:** Targets PostgreSQL `14+` using standard `BIGSERIAL`, `TIMESTAMPTZ`, `CHECK` constraints, and row-level locking (`UPDATE ... WHERE` + `SELECT ... FOR UPDATE`).
