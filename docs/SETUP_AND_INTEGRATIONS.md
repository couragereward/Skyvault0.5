# Sky Vault — Setup, Architecture & Integration Status

## 1. Platform & Scope
- **Platforms**: Web + Android Companion only.
- **Web App**: React 19 + TypeScript + Tailwind CSS v4 + TanStack Query + Motion, backed by Express (`server.ts`) in AI Studio / Node with optional Supabase Postgres persistence.
- **Android Companion**: Native Kotlin app shares the same backend/Supabase project and performs background device backup runs during the `~08:00 AM` and `~08:00 PM` windows. The web app displays, monitors, and manages backup settings and history.
- **Sky Vault Intelligence (SVI)**: Powered by Gemini (`gemini-4-hydrogen`) strictly on the server (`/api/svi/chat` in Express and `supabase/functions/svi-assistant/index.ts` in Supabase).

## 2. Direct Credential-Based Pooled Cloud Storage
Every new account is pre-provisioned with 5 default storage slots (`Cloudflare R2`, `Backblaze B2`, `Storj DCS`, `Tigris Data`, and `MEGA`) in `awaiting_credentials` state, plus support for linking `WebDAV` (Nextcloud, ownCloud, NAS) and `SFTP` servers. Credentials are encrypted per-user with AES-256-GCM (`ENCRYPTION_KEY` / `TOKEN_ENCRYPTION_KEY`, with optional `ENCRYPTION_KEY_VERSION` key rotation):
- **S3-Compatible Presets**: Cloudflare R2, Backblaze B2, Storj DCS, Tigris Data (`@aws-sdk/client-s3` + `@aws-sdk/lib-storage`)
- **MEGA**: Email + password native encrypted protocol (`megajs`)
- **WebDAV**: Nextcloud / ownCloud / NAS App Tokens & WebDAV (`webdav`)
- **SFTP**: Hostname, port, username, password or PEM private key (`ssh2-sftp-client`)
- **Starter Storage Bucket (Optional)**: Feature-flagged via `STARTER_STORAGE_ENABLED=true` and `STARTER_S3_*`, placed at priority `0` ahead of external accounts with admin-configurable quota (default 1 GB).
- **SkyVault Paid S3 Storage**: Feature-flagged via `SKYVAULT_S3_*` and gated to active paid subscribers.

Uploads automatically overflow across linked accounts in user-defined priority order, split cleanly across accounts when needed with SHA-256 verification, and optionally maintain cross-provider replicas.

## 3. Essential Environment Variables (4 Keys)
Copy `.env.example` to `.env` and configure only the 4 core keys:
1. `ENCRYPTION_KEY` — Master key for AES-256-GCM encryption of users' linked cloud credentials.
2. `PAYSTACK_SECRET_KEY` — Enables Paystack NGN checkout, transaction verification, and HMAC-SHA512 webhooks (`/api/webhooks/paystack`).
3. `GEMINI_API_KEY` — Powers Sky Vault Intelligence (SVI) assistant routes (`/api/svi/chat`).
4. `ADMIN_ACCESS_PASSWORD` — Secures the Admin Config Dashboard (`/api/admin/login`).

*(Built-in account authentication, local vault persistence, and direct pooled provider connections work automatically without extra keys. Optional integrations such as Supabase Postgres, Render Persistent Disk `SKYVAULT_DATA_DIR`, Resend email, or Starter/Paid S3 buckets can still be added later if needed.)*

## 4. Local Build & Deploying to Render
Sky Vault is packaged as a unified full-stack Node web service (`render.yaml`) where `server.ts` serves both `/api/*` and the built Vite SPA (`dist/`) on `0.0.0.0:$PORT`:
1. Build & run locally:
   - `npm install`
   - `npm run build`
   - `npm start`
2. Deploy to Render via **New → Blueprint** (uses `/render.yaml`) or **New → Web Service**:
   - **Runtime**: Node (`22`)
   - **Build Command**: `npm install && npm run build`
   - **Start Command**: `npm start`
   - **Health Check Path**: `/health` (also exposes `/api/health`)
3. Set the 4 environment variables in Render (`ENCRYPTION_KEY` auto-generates via Blueprint, plus `PAYSTACK_SECRET_KEY`, `GEMINI_API_KEY`, and `ADMIN_ACCESS_PASSWORD`).
4. In your Paystack Dashboard (**Settings → API Keys & Webhooks**), set the Webhook URL to `https://<your-render-service>.onrender.com/api/webhooks/paystack`.


