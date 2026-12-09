# THREATS.md

Each row gives the threat, what stops it in the code, and the tests that cover it.

| # | Threat | Defence (where in code) | Test |
| --- | --- | --- | --- |
| 1 | Stealing a login by reading the session cookie with JavaScript | HttpOnly cookie (`app/routes/auth.py`) | `test_session_cookie_flags_and_token_stored_hashed` |
| 2 | Database leak reveals session tokens | Only SHA-256 of the token is stored (`app/sessions.py`) | `test_session_cookie_flags_and_token_stored_hashed` |
| 3 | Replaying an old session cookie after logout | Logout deletes the server-side row | `test_logout_destroys_session_server_side` |
| 4 | Forged cross-site form posts (CSRF) | Signed double-submit token on every POST (`app/web.py`) | `test_post_without_csrf_token_is_refused` |
| 5 | Learning whether an email has an account via login | Same error for wrong password and unknown email | `test_login_wrong_password_and_unknown_email_give_same_message` |
| 6 | Weak or leaked passwords | Argon2 hashing, password rule | `test_signup_logs_in_and_stores_only_a_hash`, `test_weak_passwords_rejected` |
| 7 | Stale sessions | 8 h absolute and 60 min idle expiry | `test_absolute_expiry`, `test_idle_timeout` |
| 8 | Malicious filename (path tricks, HTML injection) | `clean_filename` keeps only the last path part; name is a label, never a disk path; templates escape output | `test_filename_is_cleaned`, `test_filename_is_escaped_in_html` |
| 9 | Uploading as someone else by sending an owner id | Owner is always the logged-in user, form fields are ignored | `test_owner_is_the_logged_in_user` |
| 10 | Uploading without logging in, or cross-site upload | `require_user` plus CSRF token on the upload route | `test_upload_requires_login`, `test_upload_without_csrf_is_refused` |
| 11 | Another user seeing my documents in their list | List query filters by `owner_id`; documents are private until shared | `test_documents_are_private_by_default` |
| 12 | Guessing or changing a document id or URL (G1) | One check, `load_access` in `app/authz.py`; strangers get the same 404 as a made-up id; bad ids are 404 | `test_stranger_gets_404_on_every_document_route`, `test_stranger_response_is_identical_to_nonexistent_id`, `test_malformed_ids_are_404` |
| 13 | Calling a document address directly without logging in (G1) | `require_user` on every document route | `test_logged_out_visitor_is_sent_to_login_and_gets_no_bytes` |
| 14 | Someone who was never given access reading a shared document's neighbours | Private by default; access needs ownership or a live grant row | `test_private_by_default_nobody_else_can_open_it`, `test_shared_with_bob_does_not_leak_to_carol` |
| 15 | Using a link, id or session that worked before revoke (G2) | Revoke deletes the grant row; every request re-reads the database, nothing is cached | `test_revoke_takes_effect_on_the_very_next_request`, `test_revoke_only_affects_the_named_user` |
| 16 | Browser or proxy cache re-serving revoked content | `Cache-Control: no-store, private` on view and download | `test_download_grant_can_download_with_attachment_headers` |
| 17 | View-only user downloading (G3) | `require_content(..., "download")` returns 403 | `test_view_grant_can_view_but_not_download`, `test_sharing_again_updates_the_level_both_ways` |
| 18 | Non-owner sharing, revoking or deleting (G4) | `require_manage`: owner or admin only; strangers get 404, grantees 403 | `test_stranger_cannot_share_revoke_or_delete`, `test_grantee_cannot_share_revoke_or_delete_even_with_download` |
| 19 | An admin account used to read confidential contents | Admins manage sharing and deletion but get no content access unless granted like anyone else | `test_admin_can_manage_sharing_but_not_open_contents`, `test_admin_can_open_contents_once_it_is_shared_like_anyone_else` |
| 20 | Stored XSS through an uploaded HTML or SVG file | Inline only for PDF, PNG, JPEG and text decided from the real bytes; text is always `text/plain`; `nosniff`; downloads are `application/octet-stream` | `test_html_upload_is_shown_as_plain_text_never_as_html`, `test_declared_type_is_ignored_when_bytes_disagree`, `test_sniffing_recognises_real_formats` |
| 21 | Header injection through a crafted filename | `content_disposition` strips everything outside a safe set and percent-encodes the rest | `test_filename_in_download_header_cannot_inject_headers` |
| 22 | Finding out which emails have accounts by trying to share | The share answer is identical for known, unknown and own emails; the real outcome goes to the audit log | `test_unknown_email_gets_the_same_answer_as_a_real_one`, `test_sharing_with_yourself_creates_no_grant` |
| 23 | Cross-site forged share, revoke or delete | CSRF token on every state-changing route | `test_state_changing_routes_need_csrf` |
| 24 | A deleted document staying reachable | Delete removes the bytes and all grants; the row stays as a tombstone | `test_owner_delete_removes_bytes_and_access_but_keeps_a_tombstone`, `test_admin_can_delete_someone_elses_document`, `test_every_document_route_is_404_for_everyone_after_deletion`, `test_share_revoke_and_delete_do_nothing_after_deletion`, `test_only_owner_and_admin_can_read_the_trail_of_a_deleted_document` |
| 25 | Non-admins reaching admin pages | `require_admin` returns 404 | `test_admin_listing_is_admin_only` |
| 26 | Editing or deleting an audit entry through the app | No route changes the log; the database refuses UPDATE, DELETE and TRUNCATE on it (`audit_log_refuse_changes` trigger in migration 0004) | `test_the_app_has_no_route_that_changes_the_audit_log`, `test_database_refuses_update_delete_and_truncate_on_the_audit_log` |
| 27 | An action happening with no audit entry | The entry is written in the same transaction as the action; if the entry cannot be written the action does not happen | `test_every_action_writes_exactly_one_entry_in_order`, `test_if_the_audit_entry_cannot_be_written_the_action_does_not_happen`, `test_actions_that_do_not_happen_write_nothing` |
| 28 | Quietly editing or removing entries with direct database access (trigger switched off) | SHA-256 hash chain; `python -m app.verify_audit` and the admin audit page recompute it and name the first broken entry | `test_editing_an_entry_is_detected`, `test_changing_the_actor_is_detected`, `test_removing_a_middle_entry_is_detected`, `test_command_line_check_reports_ok_and_broken`, `test_admin_sees_every_trail_and_the_chain_status` |
| 29 | Two simultaneous requests forking the chain | A Postgres advisory lock serialises writers for the length of their transaction | `test_simultaneous_writers_cannot_fork_the_chain` |
| 30 | Probing someone else's document leaving no trace | Refused attempts on existing documents are recorded with the reason | `test_denied_attempts_are_recorded_with_reason`, `test_admin_without_a_grant_is_recorded_when_refused_contents` |
| 31 | Password guessing leaving no trace | Failed logins are recorded for known and unknown emails | `test_failed_logins_are_recorded_for_known_and_unknown_emails` |
| 32 | Reading the audit trail of a document that is not yours | Owner or admin only; everyone else gets 404 and the attempt is recorded | `test_others_cannot_read_a_documents_trail`, `test_owner_sees_the_trail_for_their_own_document_only`, `test_admin_audit_page_is_admin_only` |
| 33 | The history of a deleted document disappearing | The documents row stays as a tombstone and its entries stay readable to owner and admin | `test_trail_of_a_deleted_document_stays_readable_to_its_owner` |
| 34 | HTML injection through text stored in audit entries | Output is escaped by the templates; control characters are stripped before storing | `test_entry_text_is_escaped_in_the_audit_page` |
| 35 | An old session staying alive after logging in again | A new login or signup destroys the session the browser already held | `test_logging_in_again_ends_the_session_the_browser_already_held`, `test_signup_while_holding_a_session_ends_that_session` |
| 36 | Guessing passwords for one account | Progressive backoff per account name, computed from the audit trail: after 5 failed logins a wait of 30 s, after 8 a wait of 5 min, after 10 a wait of 15 min (429 with Retry-After); a success resets the count; unknown emails are treated the same way; blocked attempts are not logged | `test_login_backoff_gets_longer_with_each_tier`, `test_a_successful_login_resets_the_count`, `test_other_accounts_are_not_affected`, `test_unknown_emails_are_throttled_the_same_way`, `test_the_wait_page_carries_security_headers` |
| 37 | Session fixation (the attacker chooses the victim's session id) | Login and signup always create a new random token and never use one supplied by the browser | `test_session_fixation_a_cookie_chosen_by_the_attacker_is_never_adopted` |
| 38 | Creating an admin by adding form fields to signup (mass assignment) | `is_admin` is set in code, never read from the request | `test_signup_cannot_create_an_admin_by_adding_form_fields` |
| 39 | Open redirects after login, signup or logout | Every redirect goes to a fixed internal path; `next` and similar parameters are ignored | `test_auth_redirects_only_go_to_fixed_internal_paths` |
| 40 | Missing browser protections | Permissions-Policy on every response; HSTS when served over HTTPS; frame, sniffing and content-security headers | `test_hsts_is_sent_only_when_the_site_is_served_over_https`, `test_every_response_carries_the_permissions_policy_and_frame_protection` |
| 41 | Quietly editing the audit log with direct database access | Entries are chained with HMAC-SHA256 keyed by `AUDIT_HMAC_KEY` (hash version 2). Without the key a changed entry cannot be given a valid hash; older entries (version 1) keep verifying and the first keyed entry after them fixes their place in the chain; a keyed entry cannot be relabelled as unkeyed; a wrong key is detected; the app refuses to start without the key | `test_an_attacker_without_the_key_cannot_edit_a_keyed_entry`, `test_editing_an_old_unkeyed_entry_breaks_the_keyed_entries_that_follow`, `test_a_keyed_entry_cannot_be_followed_by_an_unkeyed_one`, `test_the_wrong_key_is_detected`, `test_old_unkeyed_entries_keep_verifying_with_keyed_ones_after_them`, `test_the_app_refuses_to_start_without_a_proper_audit_key` |
| 42 | Probing for documents with unknown or malformed ids leaving no trace | Each such request by a logged-in user is recorded as a `probe`, the first 20 per user per hour; after that one `rate_limited` summary entry and no more probe entries, so guessing cannot flood the log; the answer stays the same plain 404 | `test_unknown_and_malformed_ids_are_recorded_as_probes`, `test_probes_are_recorded_up_to_the_cap_then_summarised_once`, `test_logged_out_visitors_leave_no_entries` |

## Known gaps

- Viewing and downloading differ in what the server permits, not in what the browser receives. A view-only user is sent the file's bytes by `/view` (inline and `no-store`), so the browser's own save or print controls, or a script using that user's session, can keep a copy. The server refuses `/download` for view-only users and records each view and each download once, but it cannot stop a user copying what it has allowed them to see. Serving view-only users from rendered pages instead of the original file would narrow this.
- A download that has already started when access is revoked is not interrupted.
- Audit entries written before the key existed use plain SHA-256. Someone with direct write access to the database who also switches the triggers off could rewrite the whole log as unkeyed entries and not be detected; the admin audit page shows how many entries are keyed, so a drop in that number would be a warning sign. Deleting only the newest entries leaves a valid, shorter chain, and nothing outside the database records the latest hash.
- `AUDIT_HMAC_KEY` must never change or be lost. If it did, the keyed entries could no longer be verified. The app also connects as the table owner, so a person with database access can disable the triggers; a separate restricted database user would prevent that and is not implemented.
- The login backoff lets someone who knows an email address slow that account's logins, for up to 15 minutes at a time, including the admin account.
- Signup still says an email is already registered, so account existence can be learned there. The share form hides it, but its timing might still differ slightly.

## Checked by hand on the live site

Done with three accounts in separate browser sessions on https://trace-vault-5yql.onrender.com; all of these behaved as expected.

- A user with no access gets 404 on a document's page, view, download, audit and delete addresses, and the same 404 as for a made-up id
- Logged-out visitors are sent to the login page
- A view-only user gets 403 on the download address; after an upgrade to download it works
- After a revoke, the next request for the page and the old download address returns 404
- A non-owner who sends a share request directly from the browser console gets 403
- An uploaded HTML file is shown as plain text and no script runs
- Files over 10 MB are refused
- The session cookie is HttpOnly and Secure, and the security headers are present on responses
- The audit trail shows the actions and refused attempts; the admin audit page reports "Chain verified"
- Ten failed logins on a throwaway account lock it
