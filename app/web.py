"""Shared helpers for rendering pages and checking CSRF."""
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.config import settings
from app.security import csrf_form_token, csrf_is_valid, new_csrf_cookie_value

templates = Jinja2Templates(directory="app/templates")  # autoescape is on for .html

CSRF_COOKIE = "tv_csrf"


def render(request: Request, name: str, context: dict | None = None, status_code: int = 200) -> HTMLResponse:
    """Render a template with a CSRF token available as {{ csrf_token }}."""
    cookie_value = request.cookies.get(CSRF_COOKIE)
    is_new = cookie_value is None
    if is_new:
        cookie_value = new_csrf_cookie_value()
    ctx = dict(context or {})
    ctx["csrf_token"] = csrf_form_token(cookie_value)
    response = templates.TemplateResponse(request, name, ctx, status_code=status_code)
    if is_new:
        response.set_cookie(
            CSRF_COOKIE, cookie_value, httponly=True, samesite="lax", secure=settings.cookie_secure, path="/"
        )
    return response


async def verify_csrf(request: Request) -> None:
    """Dependency for every state-changing (POST) route."""
    form = await request.form()
    if not csrf_is_valid(request.cookies.get(CSRF_COOKIE), form.get("csrf_token")):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
