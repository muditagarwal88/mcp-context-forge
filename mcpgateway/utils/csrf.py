"""CSRF protection utilities for cookie-based authentication.

Implements double-submit cookie pattern: CSRF token set in a non-httpOnly
cookie (so JS can read it after page refresh) and validated against the
X-CSRF-Token request header. The JWT session cookie remains httpOnly.
"""

import secrets
from typing import Optional

from fastapi import HTTPException, Request, Response

from mcpgateway.config import settings


def generate_csrf_token() -> str:
    """Generate cryptographically secure CSRF token.

    Returns:
        str: URL-safe random token (32 bytes = 43 characters base64)
    """
    return secrets.token_urlsafe(32)


def set_csrf_cookie(response: Response, token: str) -> None:
    """Set CSRF token in a non-httpOnly cookie so JS can read it after page refresh."""
    response.set_cookie(
        key="csrf_token",
        value=token,
        httponly=False,
        secure=(settings.environment == "production") or settings.secure_cookies,
        samesite="strict",
        path="/app/auth",
        max_age=settings.token_expiry * 60,
    )


def get_csrf_token_from_cookie(request: Request) -> Optional[str]:
    """Extract CSRF token from cookie.

    Args:
        request: FastAPI Request object

    Returns:
        Optional[str]: CSRF token if present, None otherwise
    """
    return request.cookies.get("csrf_token")


def get_csrf_token_from_header(request: Request) -> Optional[str]:
    """Extract CSRF token from X-CSRF-Token header.

    Args:
        request: FastAPI Request object

    Returns:
        Optional[str]: CSRF token if present, None otherwise
    """
    return request.headers.get("X-CSRF-Token")


def validate_csrf_token(request: Request) -> None:
    """Validate CSRF token: cookie value must match X-CSRF-Token header.

    Cross-origin attackers cannot set custom headers, so a matching
    cookie+header pair proves the request originates from the same site.
    """
    cookie_token = get_csrf_token_from_cookie(request)
    header_token = get_csrf_token_from_header(request)

    if not cookie_token:
        raise HTTPException(status_code=403, detail="CSRF token missing from cookie")

    if not header_token:
        raise HTTPException(status_code=403, detail="CSRF token missing from header")

    if not secrets.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="CSRF token mismatch")


def clear_csrf_cookie(response: Response) -> None:
    """Clear CSRF token cookie.

    Args:
        response: FastAPI Response object
    """
    response.delete_cookie(key="csrf_token", path="/app/auth")
