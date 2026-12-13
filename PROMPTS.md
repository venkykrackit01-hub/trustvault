# PROMPTS.md

## 2026-12-12: Test expected wrong audit counts (audit trail)
- **Asked:** AI to scaffold the whole app and tests, including a test that every action writes exactly one audit entry.
- **Produced:** security.test.js expecting `download: 1`.
- **Wrong:** The document is downloaded successfully twice (in the G3 and G2 tests), so the app correctly wrote 2 entries. The test was wrong, not the app. I checked by counting the 200-status download assertions.
- **Did:** Changed the expectation to `download: 2`. Refused downloads (403) correctly write nothing. Commit: 2dfad3d

## 2026-12-12: Tamper test left the audit chain broken (audit trail)
- **Asked:** A test proving a forged audit row is detected.
- **Produced:** A test that disables the trigger, edits a row, and never undoes it.
- **Wrong:** Every later test run would fail chain verification, and it could corrupt a real database.
- **Did:** Wrapped it in try/finally to restore the row and re-enable the trigger, then verify again expecting ok:true. Ran the tests twice. Commit: 28636f6

## 2026-12-12: My hand-edit bloated the test file (process)
- **Asked:** AI for a two-part edit to the test file.
- **Produced:** Correct instructions, but my Notepad edit duplicated content (238 lines instead of about 74).
- **Did:** Replaced the file with a clean copy and kept the bad commit in history. Commit: 28636f6

## 2026-12-12: Placeholder connection string (setup)
- **Asked:** AI how to run the tests against a Neon test branch.
- **Produced:** Instructions with placeholder text; I ran them literally and got ENOTFOUND.
- **Wrong:** The `set` commands also broke on Windows (`&` splits commands), and the stale variable overrode `--env-file`.
- **Did:** Moved the string into a git-ignored .env.test and cleared the old variable.

## 2026-12-13: Reviewing authorize() (authorization)
- **Asked:** AI to design one authorize() function for every access check.
- **Produced:** One function in src/authz.js: strangers get 404, grant holders without permission get 403.
- **Checked:** - **Checked:** Ran the 7 integration tests against a separate Neon test branch; all pass (G1 strangers get 404 on every path including malformed ids, G3 view-only gets 403 on download, G4 non-owners get 404 on share/revoke/delete/audit, G2 revoke blocks the very next request). On the live deployment I shared a file as `view`, the second user opened it three times, and I revoked it. The audit log showed exactly one entry per step, in order, with no gaps in the sequence numbers (29 to 48), and the second user's "Shared with me" list was empty afterwards.
- **Found:** The revoke audit entry stores the revoked user's id in `detail`, not their email, so it is hard to read. Refused attempts (403/404) are not logged, which I kept on purpose so that each action produces exactly one entry. It is a security trade-off I can explain: a tester probing documents leaves no trace in the log.