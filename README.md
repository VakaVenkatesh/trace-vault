# trace-vault

Secure document sharing: private by default, shared per user at *view* or *download* level,
revocable instantly, with a tamper-evident audit trail.

Stack: Python 3.12, FastAPI, Jinja2 templates, PostgreSQL (SQLAlchemy 2 + Alembic), deployed on Render + Neon.

> Status: work in progress. Step 1 done: accounts, server-side sessions, CSRF, migrations, CI.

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

## Configuration

All settings are environment variables; see `.env.example`. Nothing secret is committed.

## Security notes

See `THREATS.md` (threats, defences, and the tests that prove them) and `PROMPTS.md` (AI usage log).
