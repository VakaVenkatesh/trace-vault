# THREATS.md

Each row gives the threat, what stops it in the code, and the tests that cover it.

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
| 15 | Guessing or changing a document id or URL (G1) | One check, `load_access` in `app/authz.py`; strangers get the same 404 as a made-up id; bad ids are 404 | `test_stranger_gets_404_on_every_document_route`, `test_stranger_response_is_identical_to_nonexistent_id`, `test_malformed_ids_are_404` |
| 16 | Calling a document address directly without logging in (G1) | `require_user` on every document route | `test_logged_out_visitor_is_sent_to_login_and_gets_no_bytes` |
| 17 | Someone who was never given access reading a shared document's neighbours | Private by default; access needs ownership or a live grant row | `test_private_by_default_nobody_else_can_open_it`, `test_shared_with_bob_does_not_leak_to_carol` |
| 18 | Using a link, id or session that worked before revoke (G2) | Revoke deletes the grant row; every request re-reads the database, nothing is cached | `test_revoke_takes_effect_on_the_very_next_request`, `test_revoke_only_affects_the_named_user` |
| 19 | Browser or proxy cache re-serving revoked content | `Cache-Control: no-store, private` on view and download | `test_download_grant_can_download_with_attachment_headers` |
| 20 | View-only user downloading (G3) | `require_content(..., "download")` returns 403 | `test_view_grant_can_view_but_not_download`, `test_sharing_again_updates_the_level_both_ways` |
| 21 | Non-owner sharing, revoking or deleting (G4) | `require_manage`: owner or admin only; strangers get 404, grantees 403 | `test_stranger_cannot_share_revoke_or_delete`, `test_grantee_cannot_share_revoke_or_delete_even_with_download` |
| 22 | An admin account used to read confidential contents | Admins manage sharing and deletion but get no content access unless granted like anyone else | `test_admin_can_manage_sharing_but_not_open_contents`, `test_admin_can_open_contents_once_it_is_shared_like_anyone_else` |
| 23 | Stored XSS through an uploaded HTML or SVG file | Inline only for PDF, PNG, JPEG and text decided from the real bytes; text is always `text/plain`; `nosniff`; downloads are `application/octet-stream` | `test_html_upload_is_shown_as_plain_text_never_as_html`, `test_declared_type_is_ignored_when_bytes_disagree`, `test_sniffing_recognises_real_formats` |
| 24 | Header injection through a crafted filename | `content_disposition` strips everything outside a safe set and percent-encodes the rest | `test_filename_in_download_header_cannot_inject_headers` |
| 25 | Finding out which emails have accounts by trying to share | The share answer is identical for known, unknown and own emails; the real outcome goes to the audit log | `test_unknown_email_gets_the_same_answer_as_a_real_one`, `test_sharing_with_yourself_creates_no_grant` |
| 26 | Cross-site forged share, revoke or delete | CSRF token on every state-changing route | `test_state_changing_routes_need_csrf` |
| 27 | A deleted document staying reachable | Delete removes the bytes and all grants; the row stays as a tombstone | `test_owner_delete_removes_bytes_and_access_but_keeps_a_tombstone`, `test_admin_can_delete_someone_elses_document`, `test_every_document_route_is_404_for_everyone_after_deletion`, `test_share_revoke_and_delete_do_nothing_after_deletion`, `test_only_owner_and_admin_can_read_the_trail_of_a_deleted_document` |
| 28 | Non-admins reaching admin pages | `require_admin` returns 404 | `test_admin_listing_is_admin_only` |
| 29 | Editing or deleting an audit entry through the app | No route changes the log; the database refuses UPDATE, DELETE and TRUNCATE on it (`audit_log_refuse_changes` trigger in migration 0004) | `test_the_app_has_no_route_that_changes_the_audit_log`, `test_database_refuses_update_delete_and_truncate_on_the_audit_log` |
| 30 | An action happening with no audit entry | The entry is written in the same transaction as the action; if the entry cannot be written the action does not happen | `test_every_action_writes_exactly_one_entry_in_order`, `test_if_the_audit_entry_cannot_be_written_the_action_does_not_happen`, `test_actions_that_do_not_happen_write_nothing` |
| 31 | Quietly editing or removing entries with direct database access (trigger switched off) | SHA-256 hash chain; `python -m app.verify_audit` and the admin audit page recompute it and name the first broken entry | `test_editing_an_entry_is_detected`, `test_changing_the_actor_is_detected`, `test_removing_a_middle_entry_is_detected`, `test_command_line_check_reports_ok_and_broken`, `test_admin_sees_every_trail_and_the_chain_status` |
| 32 | Two simultaneous requests forking the chain | A Postgres advisory lock serialises writers for the length of their transaction | `test_simultaneous_writers_cannot_fork_the_chain` |
| 33 | Probing someone else's document leaving no trace | Refused attempts on existing documents are recorded with the reason | `test_denied_attempts_are_recorded_with_reason`, `test_admin_without_a_grant_is_recorded_when_refused_contents` |
| 34 | Password guessing leaving no trace | Failed logins are recorded for known and unknown emails | `test_failed_logins_are_recorded_for_known_and_unknown_emails` |
| 35 | Reading the audit trail of a document that is not yours | Owner or admin only; everyone else gets 404 and the attempt is recorded | `test_others_cannot_read_a_documents_trail`, `test_owner_sees_the_trail_for_their_own_document_only`, `test_admin_audit_page_is_admin_only` |
| 36 | The history of a deleted document disappearing | The documents row stays as a tombstone and its entries stay readable to owner and admin | `test_trail_of_a_deleted_document_stays_readable_to_its_owner` |
| 37 | HTML injection through text stored in audit entries | Output is escaped by the templates; control characters are stripped before storing | `test_entry_text_is_escaped_in_the_audit_page` |
| 38 | Control characters (NUL bytes) in an email crashing a request | Emails containing control characters are refused before any database query; login treats them as a failed login | `test_control_characters_in_emails_are_refused_not_crashes`, `test_control_character_in_share_email_is_handled_like_an_unknown_user` |
| 39 | Huge request bodies on any route | `BodyLimitMiddleware` caps every request at 64 KB (10 MB only for the upload); the 413 carries the security headers | `test_oversized_bodies_are_refused_on_ordinary_routes_with_security_headers`, `test_a_normal_upload_is_still_allowed_the_larger_limit` |
| 40 | An old session staying alive after logging in again | A new login or signup destroys the session the browser already held | `test_logging_in_again_ends_the_session_the_browser_already_held`, `test_signup_while_holding_a_session_ends_that_session` |
| 41 | Guessing passwords for one account | 10 failed logins in 15 minutes lock that account name (429 with Retry-After), counted from the audit trail; a success resets the count; unknown emails are throttled the same way | `test_ten_failed_logins_lock_that_account_for_a_while`, `test_other_accounts_are_not_affected_by_someone_elses_lock`, `test_unknown_emails_are_throttled_the_same_way`, `test_a_successful_login_resets_the_count`, `test_the_lock_expires_after_fifteen_minutes` |
| 42 | Session fixation (the attacker chooses the victim's session id) | Login and signup always create a new random token and never use one supplied by the browser | `test_session_fixation_a_cookie_chosen_by_the_attacker_is_never_adopted` |
| 43 | Creating an admin by adding form fields to signup (mass assignment) | `is_admin` is set in code, never read from the request | `test_signup_cannot_create_an_admin_by_adding_form_fields` |
| 44 | Open redirects after login, signup or logout | Every redirect goes to a fixed internal path; `next` and similar parameters are ignored | `test_auth_redirects_only_go_to_fixed_internal_paths` |
| 45 | Missing browser protections | Permissions-Policy on every response; HSTS when served over HTTPS; frame, sniffing and content-security headers | `test_hsts_is_sent_only_when_the_site_is_served_over_https`, `test_every_response_carries_the_permissions_policy_and_frame_protection` |
| 46 | Not knowing whom a revoke removed | The revoke entry records the person's email, shown on the audit page | `test_revoke_entry_names_the_person_in_the_audit_page` |

## Known gaps

- A view-only user who is shown a PDF or image can still use the browser's own "save" button. The server refuses the download endpoint, but it cannot stop a browser saving what it has already been allowed to display.
- A download that has already started when access is revoked is not interrupted.
- The share answer is identical for known and unknown emails, but the unknown-email path does slightly less work, so a very precise timing measurement might tell them apart.
- Signup still says an email is already registered, so account existence can be learned there. Signup and the sharing form are not rate limited.
- The uploader's declared content type is stored but never trusted for serving.
- The hash chain uses plain SHA-256 with no secret key. It detects accidental corruption and casual row edits, but someone with write access to the database who also switches the trigger off could recompute every hash and not be detected. Keying the hash (HMAC) with a secret held only by the server would close that gap, at the cost of one more environment variable: if that key were changed or lost, every earlier entry would fail verification.
- Removing the newest entries leaves a valid, shorter chain. Nothing outside the database records the latest hash.
- The app connects as the table owner, so a person with database access can disable the triggers. A separate restricted database user would prevent that.
- Every refused attempt on an existing document is a database write, and these are not rate limited.
- The admin audit page recomputes the whole chain on every load, so it gets slower as the log grows.
- Requests that name a random or malformed document id are not recorded.
- The trail of a deleted document is reached by its address or from the admin audit page, not from the owner's document list.
- The login lock lets someone who knows an email address lock that account out for 15 minutes, including the admin account.
- Blocked login attempts are not written to the audit trail; the failed attempts that caused the lock are.
- The login throttle reads the audit table by email without a dedicated index, so it slows as the log grows.
- HSTS is sent without the subdomain and preload options.