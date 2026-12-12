# THREATS

| # | Attack | Defence (where) | Test |
|---|--------|-----------------|------|
| 1 | Guess/change document id or URL | Single `authorize()` in `src/authz.js` on every route; strangers get 404 identical to "doesn't exist"; ids are random UUIDs | G1 test |
| 2 | Call API directly, skipping UI | All checks server-side; UI only mirrors them | G1/G3/G4 tests |
| 3 | Unauthenticated access | `need` middleware + `authorize` rejects null user (401) | G1 test |
| 4 | View-only user downloads | `authorize(...,'download')` requires level `download` (403) | G3 test |
| 5 | Non-owner shares/revokes/deletes | OWNER_ONLY actions limited to owner/admin, else 404 | G4 test |
| 6 | Use old link/id after revoke | Grants re-read from DB each request; no tokens, signed URLs or cached rights; revoke is a row delete in a transaction | G2 test |
| 7 | Edit/delete audit rows via app | No route touches `audit_log`; DB triggers block UPDATE/DELETE/TRUNCATE | G5 test |
| 8 | Edit audit rows with DB access | SHA-256 hash chain; `/api/audit/verify` detects any change | G5 test |
| 9 | Missing/duplicate audit entry | Entry written in same transaction as action (all-or-nothing); advisory lock serialises chain | G5 count test |
| 10 | CSRF on share/revoke | Per-session token header required on all non-GET; SameSite=Lax cookie | CSRF test |
| 11 | Session fixation | `session.regenerate` on login/signup | review |
| 12 | Brute force / user enumeration | Rate limit on auth; generic error; dummy bcrypt compare for unknown email | review |
| 13 | Stored XSS via uploaded file | Served with `nosniff`, CSP `sandbox`, attachment or allow-listed inline types only; UI escapes filenames | review |
| 14 | SQL injection | Parameterised queries only; UUID format validated | G1 test |
| 15 | Privilege escalation to admin | Admin only via `ADMIN_EMAIL` env at signup; role re-read from DB each request | review |

## Known limits (honest)
- A DB superuser can bypass triggers; the hash chain makes that **detectable**, not impossible. Anchor the head hash externally for stronger guarantees.
- Denied attempts (404/403) are not audited, to keep "exactly one entry per action".
- Admin sees all documents by design.
