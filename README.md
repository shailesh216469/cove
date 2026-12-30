# Cove — Private End-to-End Encrypted Chat

A simple, human-first messaging web app built with **Prisma Postgres**, **Express + WebSockets / Netlify Functions**, **OpenStreetMap (Leaflet)**, and **Web Crypto API** end-to-end encryption.

## Features

- **1v1 Private E2EE Chat (Signal-style):** Browser-generated `ECDH P-256` + `ECDSA P-256` identity keys, per-message ephemeral ECDH keys, `HKDF-SHA-256`, `AES-256-GCM`, message signatures, and 60-digit **Safety Number** verification. Private keys stay strictly in browser IndexedDB; PostgreSQL stores ciphertext only.
- **Encrypted Group Chats:** Shareable `GRP-WORD-XXXX` invite codes. Group messages and files use a 256-bit AES-GCM Group Sender Key wrapped individually for each member via pairwise ECDH + ECDSA, with admin key rotation.
- **No-Signup Code Entry:** Instant anonymous profile with a short shareable chat code (`SAGE-4821`), QR code, and optional passphrase-encrypted `.covekey` backup/restore across devices.
- **Any-Type File Sharing (No Artificial Limits):** Zero MIME restrictions (`multiple`, drag-and-drop, clipboard paste). Every file is AES-256-GCM encrypted client-side:
  1. **Direct Peer-to-Peer (WebRTC DataChannel):** Streams directly browser-to-browser in 64 KB encrypted chunks with **no server storage or size cap**.
  2. **Encrypted Chunked Relay:** Falls back automatically to 1.5 MB encrypted slices in PostgreSQL so files work offline and inside serverless HTTP body limits.
- **Encrypted OpenStreetMap Location Pins:** Pick or search a location via **OpenStreetMap / Nominatim + Leaflet** and send coordinates encrypted inside the E2EE message envelope.
- **Profiles, Settings & Privacy:** Custom display name, bio, color/emoji or uploaded photo avatar, tri-state theme (`System` / `Light` / `Dark`), read-receipt and typing privacy toggles, file transfer mode, key fingerprint, and backup/rotation controls.
- **Admin Panel (`/admin`):** Protected strictly by **Google Sign-In** (`google-auth-library` ID token verification + `ADMIN_EMAILS` allowlist + HttpOnly HMAC session cookie). Review, filter, triage, and resolve user reports, restrict flagged chat/group codes, view metrics, and inspect the audit log.

## Local Development

1. Start PostgreSQL (or use your Prisma Postgres URL):
   ```bash
   docker compose up -d
   ```
2. Configure environment variables:
   ```bash
   cp .env.example .env
   ```
3. Push the Prisma schema and generate the client:
   ```bash
   npx prisma generate
   npx prisma db push
   ```
4. Run API + WebSocket server and Vite frontend together:
   ```bash
   npm run dev
   ```
   Open `http://localhost:5173`. (Production preview: `npm run build && npm start` on `http://localhost:8080`.)

## Deploying to Netlify + Prisma Postgres

1. **Database:** Create a [Prisma Postgres](https://www.prisma.io/postgres) database and copy both the pooled connection string (`DATABASE_URL`) and direct migration URL (`DIRECT_URL`). Run `npx prisma db push` once against your database.
2. **Netlify Site Settings → Environment Variables:**
   - `DATABASE_URL` — Prisma Postgres connection string
   - `DIRECT_URL` — Prisma Postgres direct URL
   - `SESSION_SECRET` — strong random string (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`)
   - `GOOGLE_CLIENT_ID` — Google OAuth 2.0 Web Client ID (add your Netlify URL as an Authorized JavaScript Origin in Google Cloud Console)
   - `ADMIN_EMAILS` — comma-separated Google emails allowed into `/admin`
3. **Build & Deploy:** Connect the repository to Netlify. `netlify.toml` handles:
   - `npx prisma generate && npm run build`
   - Serving the static frontend from `dist/`
   - Routing `/api/*` to the serverless function `netlify/functions/api.mjs`
   - Automatic HTTP polling + HTTP-relayed WebRTC signaling (no WebSocket server required on Netlify)

## Environment Notes

- **File sharing:** Direct WebRTC P2P streams unlimited file sizes between online peers without touching server storage. The encrypted relay chunks uploads into 1.5 MB slices for serverless compatibility; set `MAX_RELAY_FILE_BYTES` if your hosted database has a storage quota.
- **Admin security:** Cove never uses hardcoded admin passwords or bypass logins. Until `GOOGLE_CLIENT_ID` and `ADMIN_EMAILS` are set, `/admin` shows the configuration guide and rejects all `/api/admin/*` calls with `401`.
