"""Stops oversized request bodies while they are still arriving.

Without this, the server would accept the whole body of a huge request (even
gigabytes) before any route code could say "too big". The upload gets a 10 MB
allowance; every other request gets a small default.
"""
from app.headers import current_security_headers


DEFAULT_BODY_BYTES = 64 * 1024  # every route except the upload takes small forms only


class RequestTooLarge(Exception):
    pass


async def _send_413(send) -> None:
    body = b"Request too large."
    headers = [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode())]
    # This response is produced outside the main app, so it needs the security headers added by hand.
    headers += [(k.lower().encode(), v.encode()) for k, v in current_security_headers().items()]
    await send({"type": "http.response.start", "status": 413, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class BodyLimitMiddleware:
    """Pure ASGI middleware: caps every request body, with a larger allowance for chosen paths."""

    def __init__(self, app, limits: dict[str, int], default_limit: int):
        self.app = app
        self.limits = limits
        self.default_limit = default_limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.default_limit
        if scope["method"] == "POST":
            limit = self.limits.get(scope.get("path"), self.default_limit)

        # Fast path: the client announced a size that is already too big.
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await _send_413(send)
            return

        # Slow path: count the bytes as they arrive (covers chunked uploads
        # and clients that lie about content-length).
        received = 0
        exceeded = False
        response_started = False

        async def limited_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    raise RequestTooLarge
            return message

        async def tracking_send(message):
            nonlocal response_started
            if exceeded:
                # Whatever the app tried to answer (FastAPI turns the broken
                # body into a 400), the honest answer is 413. Replace it.
                if not response_started and message["type"] == "http.response.start":
                    response_started = True
                    await _send_413(send)
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except RequestTooLarge:
            if not response_started:
                await _send_413(send)
        except BaseExceptionGroup as group:  # Starlette's middleware may wrap errors in a group
            if group.subgroup(RequestTooLarge) is None:
                raise
            if not response_started:
                await _send_413(send)