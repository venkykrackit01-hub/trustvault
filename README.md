# TrustVault
Node/Express + Postgres. Files stored in Postgres (`bytea`, 10 MB cap), never publicly addressable.

**Live app:** https://trustvault-1-ri0f.onrender.com

> The first load can take about a minute because the free Render tier sleeps.

## How to try it
1. Sign up two users (for example alice and bob).
2. Alice uploads a file, then shares it with bob as `view`.
3. Bob can open it but gets 403 on `/download`.
4. Alice revokes; bob gets 404 on the same links immediately.
5. Alice clicks **audit** to see every action. An admin can open `/api/audit/verify` to check the hash chain.

## Run
    cp .env.example .env   # set DATABASE_URL, SESSION_SECRET, ADMIN_EMAIL
    npm install && npm start      # migrations run on boot
    TEST_DATABASE_URL=postgres://... npm test   # use a throwaway DB

## Deploy (Render + Neon)
1. Create a free Neon Postgres; copy the connection string.
2. Render > New Web Service from the GitHub repo; build `npm install`, start `npm start`.
3. Env: `DATABASE_URL`, `SESSION_SECRET` (long random), `ADMIN_EMAIL`, `NODE_ENV=production`.

## Design
See THREATS.md. All access decisions: `src/authz.js`. Audit chain: `src/audit.js` + `migrations/001_init.sql`.
