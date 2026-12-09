# PROMPTS.md

AI tools used: Claude (claude.ai chat) for planning, code and tests; Antigravity for page styling and review of the finished app.
Repository: https://github.com/VakaVenkatesh/trace-vault

## Entries

### 2026-12-04 - Planning and Requirements analysis

- **What I asked for:** I asked claude to plan everything and ask me for any questions, requirements, choices - for given problem statement & instructions. Context - TrustVault.
- **What the tool produced:** timeline, design plan and principles, tech stack and architrecture options.

### 2026-12-05 - Setup

- **What I asked for:** setup db, neon & render, and git repo, venv
- **What the tool produced:** gave queries to create database, steps to setup neon string, and git commit plan.
- **What was wrong:** I had only created an empty private repository on GitHub. Nothing on my machine was a git repository.
- **What I did instead:** I told Claude, cloned the repository, moved the project into the clone, checked that `.env` and `.venv` were not staged, and committed in groups. I also moved the project out of OneDrive out the sync risk.

### 2026-12-05 - Core project repo

- **What I asked for:** project initial repo
- **What the tool produced:** gave project zip file with initial files and structure, along with steps to setup.
- **What was wrong:** It assumed psql is present, but it wasn't recognized in CLI.
- **What I did instead:** I created dbs in pgAdmin manually. Told claude to update its memory and proceed that way.
- **Commit:** chore: project skeleton and config

### 2026-12-05 - Upload size limit returned 400 instead of 413

- **What I asked for:** document upload with a 10 MB limit.
- **What the tool produced:** a middleware that cut off oversized bodies. In the test with a streamed 30 MB upload, FastAPI caught the exception and answered 400 "error parsing the body".
- **What was wrong:** the limit worked but the answer was wrong, and nothing told the client the upload was too large.
- **What I did instead:** the failing test caught it. Claude rewrote the middleware to replace the app's answer with a 413. A real-server test with a 20 MB file then returned 413 and a small file uploaded normally.
- **Commit:** feat: filename cleaning and upload size limit

### 2026-12-06 - A test that did not test what it claimed

- **What I asked for:** tests for the upload page, including filenames with HTML in them.
- **What the tool produced:** a filename-escaping test using `<script>alert(1)</script>.txt`.
- **What was wrong:** the filename cleaner keeps only the text after the last `/`, so the stored name was `script>.txt` and the test never checked escaping.
- **What I did instead:** the test was rewritten with `<img src=x onerror=alert(1)>.txt`, which has no slash, and now checks that the page shows it escaped.
- **Commit:** test: upload, privacy and size-limit tests

### 2026-12-06 - Notes and to-do comments left inside project files

- **What I asked for:** that nothing addressed to me, such as suggestions or tasks, is written inside any file, because I commit files without reading them.
- **What the tool produced:** code comments marked "AUDIT (Step 4)", instruction text inside `PROMPTS.md` and `THREATS.md`, and a stale status line in `README.md`.
- **What was wrong:** these were notes to me inside files that might get committed.
- **What I did instead:** Claude removed all of them and re-ran the tests (59 passed). From then on notes came only in the chat.
- **Commit:** feat: share, revoke, view, download, delete and admin listing; docs: threats 15 to 28, clean prompts and readme

### 2026-12-06 - Audit trail: tests that failed for the wrong reasons

- **What I asked for:** tests proving the audit log is append-only, complete and tamper-evident.
- **What the tool produced:** a first version where one test logged in twice with the same browser (the second login page redirects, so there was no CSRF token), and another updated `WHERE id = 1`, but ids do not restart after the tables are emptied, so no row matched and the trigger never fired.
- **What was wrong:** both tests failed, but because of the tests, not because of the audit code.
- **What I did instead:** Claude used a fresh browser for the failed login and the real first row id for the update, and the tests passed. In pgAdmin I ran `UPDATE audit_log SET detail = 'x'` myself: the dev database refused it with "audit_log is append-only", and the empty test database answered `UPDATE 0`. Claude explained that a row-level trigger only fires on matching rows, so I use the dev database result as my proof.
- **Commit:** test: audit completeness, append-only and tamper detection

### 2026-12-06 - Two audit files with the same name

- **What I asked for:** the audit trail step with its pages and routes.
- **What the tool produced:** a module `app/audit.py` and a routes module also called `audit.py`. When Claude staged the files for me, one overwrote the other.
- **What was wrong:** the delivered set was missing a file, and the app would not have started.
- **What I did instead:** noticed while staging, renamed the routes module to `audit_pages.py`, updated the import in `main.py`, and re-ran tests.
- **Commit:** feat: audit trail pages for owners and admins

### 2026-12-07 - Keep-warm pinger would have used up the database's free hours

- **What I asked for:** a way to stop Render's free instance sleeping when graders open the site.
- **What the tool produced:** the option "a pinger hitting /healthz every 10 minutes", where `/healthz` runs a database query.
- **What was wrong:** after reading Neon's free-plan limits, a query every few minutes would keep the scale-to-zero database awake about half the time and could use up its monthly compute hours, which would take the app down. Claude also found that Render's default Python is now 3.14, which my dependencies are not tested on.
- **What I did instead:** a `/ping` route that never touches the database, used by both Render's health check and UptimeRobot, plus `.python-version` pinned to 3.12. A test records the database statements to show `/ping` runs none.
- **Commit:** feat: database-free ping endpoint and deploy config tests; chore: render blueprint and python version

### 2026-12-07 - Styling and testing app with various ui themes

- **What I asked for:** to give simple thematic styles for app
- **What the tool produced:** provided various designs
- **What was wrong:** changed order of name and value in the hidden CSRF input. The tests found it with a pattern that depends on that order.
- **What I did instead:** I defined some ruled while changing style themes to keep logic safe
- **Commit:** style: apply styles of security theme

### 2026-12-07 - Access control: viewing hands the original file to view-only users

- **What I asked for:** view-only users must not be able to download, enforced on the server.
- **What the tool produced:** `/download` refuses view-only users with a 403, but `/view` sends the original file inline.
- **What was wrong:** the rule is enforced only at `/download`. A view-only user's browser save button, or a script using their session on `/view`, gets the same bytes.
- **What I did instead:** I asked whether we could build our own viewer. Claude described a server-rendered viewer with watermarks, and its costs and limits. I chose not to build it and to document the limit.
- **Commit:** docs: document view-only copying limit and test view headers

### 2026-12-07 - Access control and audit trail: gaps found by a second AI review

- **What I asked for:** I asked Antigravity to review the finished code and gave its review to Claude to check each claim.
- **What the tool produced:** Claude tested the claims instead of trusting them. Five were real: a second login left the old session valid (two live sessions for one user), the revoke entry did not say whom it revoked, a null byte in an email crashed login and signup with an unhandled database error, only the upload had a body-size cap (a 30 MB POST to `/login` was accepted), and the 413 reply had no security headers.
- **What was wrong:** these gaps were in Claude's earlier code.
- **What I did instead:** a new login now destroys the browser's old session, the revoke entry shows the person's email, emails with control characters are refused before any query, every route has a 64 KB cap, and the 413 carries the security headers. I also chose to add a lock after 10 failed logins in 15 minutes and HSTS, and to skip an owner audit page. 22 new tests cover all of it.
- **Commit:** feat: end old sessions on login and throttle repeated failed logins; fix: refuse control characters in emails; fix: cap request bodies on every route; feat: shared security headers with HSTS and permissions policy

### 2026-12-07 - The login lock's first version crashed on a null byte

- **What I asked for:** the 10-failures-in-15-minutes login lock.
- **What the tool produced:** a lock that read the audit table by the typed email.
- **What was wrong:** with a null byte in the email, that new query itself crashed, the same bug I was fixing elsewhere. The new tests caught it.
- **What I did instead:** the lock now looks up the same cleaned form of the email that the audit log stores.
- **Commit:** feat: end old sessions on login and throttle repeated failed logins

### 2026-12-08 - Rejected: keying the audit hash with the app secret

- **What I asked for:** an audit trail that shows tampering.
- **What the tool produced:** the review suggested keying the chain with the secret key. Claude pointed out that the entries already stored on the live database were hashed without a key, so verification would immediately report "Chain broken", and a changed secret would break every entry.
- **What was wrong:** the suggestion ignored the data already in production and the key-rotation risk.
- **What I did instead:** I kept the plain SHA-256 chain, which I had chosen earlier, and documented the gap in THREATS.md: someone with direct database write access who switches the triggers off could recompute the chain.
- **Commit:** docs: explain the unkeyed hash chain gap

### 2026-12-09 - Audit trail: a migration test that did not test the real situation

- **What I asked for:** to harden the audit trail with a keyed hash (HMAC) without breaking the entries already stored on the live database.
- **What the tool produced:** versioned hashing (version 1 for old entries, version 2 keyed) and a migration, then a check of the migration against my development database.
- **What was wrong:** that database held no audit entries, so the check proved nothing about old entries. The output said "0 existing audit entries".
- **What I did instead:** Claude built a fresh database at the previous revision, wrote five entries the way the deployed code writes them, ran the migration, and confirmed the old chain verifies with 0 keyed entries, a new entry is keyed, and the database still refuses edits. It also wrote tests where an edited keyed entry, a keyed entry relabelled as old, and the wrong key are all detected.
- **Commit:** feat: keyed audit hash chain with versioned entries
