import hmac


class BearerAuthMiddleware:
    """ASGI middleware that rejects HTTP requests without the shared bearer token."""

    def __init__(self, app, token: str):
        if not token:
            raise ValueError("token must not be empty")
        self.app = app
        self._token = token.encode()

    async def __call__(self, scope, receive, send):
        # Lifespan events carry no request and must reach the wrapped app.
        if scope["type"] == "http" and not self._is_authorized(scope):
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate", b"Bearer"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b'{"error":"unauthorized"}'})
            return
        await self.app(scope, receive, send)

    def _is_authorized(self, scope) -> bool:
        values = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, credentials = values[0].partition(b" ")
        return scheme.lower() == b"bearer" and hmac.compare_digest(credentials.strip(), self._token)
