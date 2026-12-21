# VITOPIA-QR — Phase 4 LAN & Event-Day Ops Runbook

Concise operational runbook for the **3-lane prototype** (1 laptop + 1 Android scanner per lane, private venue LAN, single entry **7:00 PM – 9:00 PM IST**).

---

## 1. Laptop IP Discovery & Server Start

Bind the API server to `0.0.0.0:3000` (set `ENFORCE_ENTRY_WINDOW=true` on event day; only set `false` during off-hours drills).

```powershell
# Windows PowerShell — find LAN IPv4 address
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' } | Select-Object InterfaceAlias, IPAddress

# Start server
npm run build
npm start
```

```bash
# macOS / Linux — find LAN IPv4 address
hostname -I   # Linux
ipconfig getifaddr en0   # macOS

npm run build && npm start
```

Share these URLs on the private event Wi-Fi:
- **Gate Scanner:** `http://<laptop-ip>:3000/scan`
- **Admin / Help Desk:** `http://<laptop-ip>:3000/admin`
- **Student Pass Re-download:** `http://<laptop-ip>:3000/pass`

### Android Chrome Camera & Torch Note
- Chrome restricts `getUserMedia()`, `BarcodeDetector`, and torch control to **secure contexts** (`https://` or `localhost`).
- For live camera + torch over LAN, terminate local HTTPS in front of `127.0.0.1:3000` (for example with `mkcert` + a local reverse proxy, or Chrome's `chrome://flags/#unsafely-treat-insecure-origin-as-secure` only on dedicated volunteer test phones).
- Over plain `http://<laptop-ip>:3000/scan`, use the built-in **Manual QR Token Fallback** input box.

---

## 2. Pre-Event Sanity Drill (`drill:check`)

Run against the live venue server before gates open (use a dedicated throwaway drill pass ID):

```bash
# Reachability, IST timezone, window flag, ES256 key hygiene, invalid QR check
npm run drill:check -- --url http://127.0.0.1:3000

# Full scan lifecycle drill (GRANTED -> RETRY -> ALREADY_USED -> wrong-scan reject refused -> reject rollback -> replay blocked -> re-scan GRANTED)
npm run drill:check -- --url http://127.0.0.1:3000 --pass-id SEEDPASS00000001
```

Confirm:
- `ok: true` and `failed: 0`.
- On event day, `entry_window_enforcement` reports `PASS` (not `WARN` for disabled flag).
- Key permissions are restricted (`chmod 600 keys/es256-private.pem` on Linux/macOS; restricted ACLs on Windows) and never committed to git.

---

## 3. Event-Day Failure & Load Drills

### A. 50–100 Burst Scan Drill (`stress:scan`)
Create a temporary JSON file `drill-passes.json` containing unused drill `pass_id`s or signed tokens:

```json
[
  { "pass_id": "SEEDPASS00000001" },
  { "pass_id": "SEEDPASS00000002" },
  { "pass_id": "SEEDPASS00000003" }
]
```

Run concurrent cross-lane duplicate and retry checks:

```bash
# Duplicate storm across 3 lanes — must report double_grant_detected: false
npm run stress:scan -- --url http://127.0.0.1:3000 --passes ./drill-passes.json --mode duplicates --concurrency 20 --requests 60 --lanes 3

# Idempotent retry storm (same lane + same scan_id) — must report double_grant_detected: false
npm run stress:scan -- --url http://127.0.0.1:3000 --passes ./drill-passes.json --mode retries --concurrency 20 --requests 60

# Mixed traffic for 15 seconds
npm run stress:scan -- --url http://127.0.0.1:3000 --passes ./drill-passes.json --mode mixed --concurrency 25 --duration-sec 15 --lanes 3
```

Pass criteria: `double_grant_detected: false`, `errors: 0`, stable p95 latency well under 500 ms on LAN.

### B. Duplicate Pass Across 2 Lanes
1. Open `/scan` on Phone 1 (`LANE-1`) and Phone 2 (`LANE-2`).
2. Scan the same valid QR simultaneously on both phones.
3. Expect **one Green (`GRANTED`)** and **one Red (`ALREADY_USED`)**.
4. Verify `/admin` shows `used_count` incremented by `1` (never `2`).

### C. ID-Mismatch Reject -> Real Owner Re-Entry
1. Scan a valid QR on `LANE-1` -> **Green (`GRANTED`)**.
2. Tap **Reject & Roll Back Entry** with reason `College ID mismatch` -> card turns **Red (`REJECTED — ROLLED BACK`)**.
3. Re-submitting that exact rejected `scan_id` returns `409 REJECTED_SCAN_REPLAY`.
4. Real owner scans the same QR on `LANE-2` (new `scan_id`) -> **Green (`GRANTED`)**.
5. `/admin` shows `LANE-1` has `GRANTED: 1, REJECTED: 1` and `LANE-2` has `GRANTED: 1`.

### D. Wi-Fi Drop (Yellow Queue) + Reconnect Sync
1. Disable Wi-Fi on a scanner phone (or pause LAN reachability).
2. Submit a scan -> after the 4s timeout, phone shows **Yellow (`PENDING RETRY`)** and displays `1 pending retry scan(s) saved locally`.
3. Re-enable Wi-Fi (or tap **Retry Now**).
4. Client retries with the **exact same `scan_id`**; queue clears and card turns **Green (`GRANTED` or `RETRY`)**.

### E. Laptop / Lane Swap
1. The API server and PostgreSQL DB are stateless with respect to lanes.
2. If a lane laptop fails, move the volunteer phone to a spare laptop on the same LAN, or switch the lane dropdown on another phone in `/scan` (`localStorage` persists the selection).
3. No server restart is required.

### F. Paper Fallback
- Before gates open, export and print the active roster (Registration Number + Name only, sorted by `reg_number` — no tokens/emails).
- If the entire LAN goes down: check students off against the printed sheet, collect a physical tick/signature, and reconcile entries later via `POST /api/admin/override` (with `ADMIN_OVERRIDE_TOKEN` set) once the server is back.

---

## 4. Post-Event Export & Cleanup

1. Export passes and audit logs for record-keeping (store outside git, restrict access):
   ```bash
   psql "$DATABASE_URL" -c "\copy (SELECT pass_id, reg_number, event_code, used, revoked, used_at, used_lane, email_status FROM passes ORDER BY reg_number) TO 'vitopia-passes-final.csv' CSV HEADER"
   psql "$DATABASE_URL" -c "\copy (SELECT log_id, pass_id, scan_id, lane_id, action, reason, created_at FROM scan_logs ORDER BY log_id) TO 'vitopia-scan-logs-final.csv' CSV HEADER"
   ```
2. Remove temporary drill files (`drill-passes.json`, exported CSVs from working dir).
3. Disable `ADMIN_OVERRIDE_TOKEN` in `.env` after reconciliation is complete.
4. Rotate or securely archive the ES256 private key (`keys/es256-private.pem`) — never commit keys, `.env`, or exported PII CSVs.
