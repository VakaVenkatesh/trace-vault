# trace-vault

Secure document sharing: documents are private by default, shared per user at view or download level,
and access can be revoked instantly.

Stack: Python 3.12, FastAPI, Jinja2 templates, PostgreSQL (SQLAlchemy 2 + Alembic), deployed on Render + Neon.

## Features

- Accounts with server-side sessions and Argon2 password hashing
- Upload (up to 10 MB, any file type), private until shared
- Share with another user at view or download level; sharing again changes the level
- Revoke access (effective on the next request) and delete documents
- Admin listing of all documents; admins manage sharing and deletion but cannot open file contents unless granted access
- All authorisation is checked on the server in `app/authz.py`
- Audit trail for signup, login (successful and failed), logout, upload, share, revoke, view, download, delete and refused access attempts
- The audit log is append-only (database triggers) and hash-chained; owners read the trail of their documents and admins read all of it

## Run locally (Windows)

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
copy .env.example .env      # then edit .env
alembic upgrade head
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000

## Run the tests

Tests use a separate database (they empty its tables). Create it once and put its URL in
`TEST_DATABASE_URL` in `.env`:

```
python -m pytest -q
```

## Verify the audit trail

```
python -m app.verify_audit
```

Prints how many entries were verified, or the first entry where the hash chain breaks. The admin audit page shows the same result.

## Configuration

All settings are environment variables; see `.env.example`. Nothing secret is committed.

## Security notes

`THREATS.md` lists the threats considered, the defences, and the tests that cover them. `PROMPTS.md` is the AI usage log.
