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
| 8 | Huge upload exhausting memory or disk | 10 MB cap enforced while the body streams in (`app/limits.py`) and again on the file (`app/routes/documents.py`) | `test_file_over_limit_is_rejected_and_nothing_stored`, `test_huge_body_is_cut_off_even_without_content_length` |
| 9 | Malicious filename (path tricks, HTML injection) | `clean_filename` keeps only the last path part; name is a label, never a disk path; templates escape output | `test_filename_is_cleaned`, `test_filename_is_escaped_in_html` |
| 10 | Uploading as someone else by sending an owner id | Owner is always the logged-in user, form fields are ignored | `test_owner_is_the_logged_in_user` |
| 11 | Uploading without logging in, or cross-site upload | `require_user` plus CSRF token on the upload route | `test_upload_requires_login`, `test_upload_without_csrf_is_refused` |
| 12 | Another user seeing my documents in their list | List query filters by `owner_id`; documents are private until shared | `test_documents_are_private_by_default` |
| 13 | Injecting text through the success-message link | Only fixed message keys are accepted | `test_unknown_message_key_shows_nothing` |
| 14 | Listing pages loading file contents | Bytes live in a separate table that list queries never touch | `test_listing_never_reads_file_bytes` |

## Known gaps (be honest here)

- The uploader's declared content type is untrusted; how files are served (view vs download) is decided in Step 3.
- Signup reveals whether an email is already registered. No rate limiting yet.
