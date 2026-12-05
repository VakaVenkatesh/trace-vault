# THREATS.md

For each way in: what the attacker tries, what stops it, and the test that proves it.
Fill this in as you build each feature. Do not list a test that does not exist.

| # | Threat | Defence (where in code) | Test |
|---|--------|-------------------------|------|
| 1 | Stealing a login by reading the session cookie with JavaScript | HttpOnly cookie (`app/routes/auth.py`) | `test_session_cookie_flags_and_token_stored_hashed` |
| 2 | Database leak reveals session tokens | Only SHA-256 of the token is stored (`app/sessions.py`) | `test_session_cookie_flags_and_token_stored_hashed` |
| 3 | Replaying an old session cookie after logout | Logout deletes the server-side row | `test_logout_destroys_session_server_side` |
| 4 | Forged cross-site form posts (CSRF) | Signed double-submit token on every POST (`app/web.py`) | `test_post_without_csrf_token_is_refused` |
| 5 | Learning whether an email has an account via login | Same error for wrong password and unknown email | `test_login_wrong_password_and_unknown_email_give_same_message` |
| 6 | Weak or leaked passwords | Argon2 hashing, password rule | `test_signup_logs_in_and_stores_only_a_hash`, `test_weak_passwords_rejected` |
| 7 | Stale sessions | 8 h absolute and 60 min idle expiry | `test_absolute_expiry`, `test_idle_timeout` |

## Known gaps (be honest here)

- Signup reveals whether an email is already registered. No rate limiting yet.
