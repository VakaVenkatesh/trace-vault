from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.db import SessionLocal
from app.models import User
from app.files import MAX_REQUEST_BYTES
from app.limits import BodyLimitMiddleware
from app.routes import admin, auth, documents, pages, sharing
from app.routes import audit_pages
from app.security import hash_password


def seed_admin() -> None:
    """Create the admin from environment variables if it does not exist yet.

    There is deliberately no admin signup in the app. An existing account's
    password is never overwritten here.
    """
    if not settings.admin_email or not settings.admin_password:
        return
    with SessionLocal() as db:
        user = db.execute(select(User).where(User.email == settings.admin_email)).scalar_one_or_none()
        if user is None:
            db.add(User(email=settings.admin_email, password_hash=hash_password(settings.admin_password), is_admin=True))
        elif not user.is_admin:
            user.is_admin = True
        db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    seed_admin()
    yield


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        return response


app = FastAPI(title="trace-vault", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SecurityHeaders)
# Added last, so it is the outermost layer and sees the raw request first.
app.add_middleware(BodyLimitMiddleware, limits={"/documents/upload": MAX_REQUEST_BYTES})
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(pages.router)
app.include_router(auth.router)
app.include_router(documents.router)
app.include_router(sharing.router)
app.include_router(admin.router)
app.include_router(audit_pages.router)


@app.exception_handler(StarletteHTTPException)
async def http_error_page(request: Request, exc: StarletteHTTPException):
    """Plain HTML error pages instead of raw JSON. Redirect 'errors' (303) pass through."""
    if exc.status_code == 303:
        return Response(status_code=303, headers=dict(exc.headers or {}))
    from app.web import templates

    titles = {403: "Not allowed", 404: "Not found", 413: "Too large"}
    return templates.TemplateResponse(
        request,
        "error.html",
        {"status": exc.status_code, "title": titles.get(exc.status_code, "Error"), "detail": str(exc.detail)},
        status_code=exc.status_code,
    )