"""RFC 6749 §5.2 token endpoint error responses."""

from __future__ import annotations

from fastapi.responses import JSONResponse


class OAuthError(Exception):
    """Raised by services to signal an RFC 6749 §5.2 error response."""

    def __init__(self, error: str, description: str | None = None, status: int = 400):
        self.error = error
        self.description = description
        self.status = status
        super().__init__(error)


def public_description(description: str) -> str:
    """Keep protocol messages single-line and omit token library diagnostics."""
    prefix, sep, _ = description.partition(": ")
    if sep and prefix.endswith(
        (" validation failed", " verification failed", " signature invalid")
    ):
        description = f"{prefix}: invalid token"
    return "".join(char for char in description if char.isprintable())


def oauth_error(error: str, description: str | None = None, status: int = 400) -> JSONResponse:
    if error == "invalid_client":
        status = 401
    body: dict[str, str] = {"error": error}
    if description is not None:
        body["error_description"] = public_description(description)
    headers = {"Cache-Control": "no-store"}
    if error == "invalid_client":
        headers["WWW-Authenticate"] = "Basic"
    return JSONResponse(body, status_code=status, headers=headers)
