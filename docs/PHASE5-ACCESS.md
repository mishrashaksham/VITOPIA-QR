# VITOPIA-QR — Phase 5 Single-Port Access & Cross-Device Guide

Everything runs from **one HTTP server** (`HOST=0.0.0.0`, default `PORT=3000`). All static pages (`/`, `/generate`, `/pass`, `/scan`, `/admin`) use **relative `/api/...` paths**, so the exact same server works over `localhost`, LAN IP, local HTTPS, or an **ngrok** tunnel with zero config changes.

## Quick LAN URL Discovery

```bash
npm run start        # or npm run dev
npm run lan:urls     # prints active LAN IPv4 URLs for /generate, /pass, /scan, /admin
```

Pages served from the single port:
- `/` — Landing index linking to all pages
- `/generate` — Issue a pass (DB-first) from laptop or phone, view QR, `email_status`, PNG download, and copyable QR token
- `/pass` — Student lost-pass re-download by Registration Number
- `/scan` — Gate scanner (Android Chrome camera + torch, manual token fallback, reject rollback, retry queue)
- `/admin` — Live summary counts, lookup (no `email`), revoke, and optional gated override

---

## Option A: Fast Phone Testing via ngrok (Instant HTTPS)

Android Chrome requires a secure context (`https://` or `localhost`) for live camera QR scanning (`BarcodeDetector`) and torch control. For quick remote/phone testing:

```bash
# Terminal 1: start the single-port server
npm run dev

# Terminal 2: expose port 3000 over HTTPS
ngrok http 3000
```

Open the printed `https://<random>.ngrok-free.app` URL on your Android phone:
- `https://<random>.ngrok-free.app/generate` — issue a test pass
- `https://<random>.ngrok-free.app/scan` — scan it live with camera + torch

*(Keep `ENFORCE_ENTRY_WINDOW=false` in `.env` while testing outside 7:00 PM–9:00 PM IST.)*

---

## Option B: Event-Day Offline Venue LAN

1. **Bind all interfaces:** Keep `HOST=0.0.0.0` and `PORT=3000` in `.env`.
2. **Allow port `3000` in Windows Firewall** (run PowerShell as Administrator on the server laptop):
   ```powershell
   New-NetFirewallRule -DisplayName "VITOPIA-QR LAN (TCP 3000)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3000 -Profile Private
   ```
3. **Discover & share LAN URLs:** Run `npm run lan:urls` and open `http://<laptop-ip>:3000/` on lane laptops/phones.
4. **Offline HTTPS for Android camera & torch (no internet required):**
   - Put a lightweight local HTTPS reverse proxy (e.g., Caddy or nginx) in front of `127.0.0.1:3000` using a certificate issued by `mkcert` (install the local root CA on the 3 volunteer Android phones), **OR**
   - On plain `http://<laptop-ip>:3000/scan`, the scanner page automatically displays a reminder banner and keeps the **Manual QR Token Fallback** ready (you can copy tokens directly from `/generate`).
