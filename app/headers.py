"""Security headers sent on every response, including error responses made outside the main app."""
from app.config import settings

CSP = "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"


def security_headers(secure: bool) -> dict[str, str]:
    headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "same-origin",
        "Content-Security-Policy": CSP,
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    }
    if secure:
        # Browsers will only use HTTPS for this site for the next year. Sent only when
        # the site is served over HTTPS (production), never on plain-http local runs.
        headers["Strict-Transport-Security"] = "max-age=31536000"
    return headers


def current_security_headers() -> dict[str, str]:
    return security_headers(settings.cookie_secure)
