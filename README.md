# TrustVault
Node/Express + Postgres. Files stored in Postgres (`bytea`, 10 MB cap), never publicly addressable.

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
