"""Unit tests for React App API router (/app/auth/* endpoints)."""

import pytest
from fastapi import status
from fastapi.testclient import TestClient
from unittest.mock import AsyncMock, patch

from mcpgateway.main import app


@pytest.fixture
def client():
    """Create test client."""
    return TestClient(app)


class TestAuthLogin:
    """Tests for POST /app/auth/login endpoint."""

    # Successful login is covered by tests/e2e/test_app_auth.py::TestFullLoginFlow
    # which runs the full stack against a real DB. Unit-testing it here would require
    # mocking create_access_token and generate_csrf_token (internal functions), which
    # tests routing plumbing rather than real behavior.

    @patch("mcpgateway.routers.app.EmailAuthService")
    def test_login_invalid_credentials(self, mock_auth_service, client):
        """Test login with invalid credentials returns 401."""
        # Setup mock to return None (authentication failed)
        mock_auth_instance = AsyncMock()
        mock_auth_instance.authenticate_user = AsyncMock(return_value=None)
        mock_auth_service.return_value = mock_auth_instance

        # Make request
        response = client.post(
            "/app/auth/login",
            json={"email": "test@example.com", "password": "wrongpassword"},  # pragma: allowlist secret
        )

        # Assertions
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
        assert "Invalid email or password" in response.json()["detail"]

        # Verify no cookies set
        assert "jwt_token" not in response.cookies
        assert "csrf_token" not in response.cookies

    def test_login_missing_email(self, client):
        """Test login without email returns 422."""
        response = client.post(
            "/app/auth/login",
            json={"password": "password123"},  # pragma: allowlist secret
        )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    def test_login_missing_password(self, client):
        """Test login without password returns 422."""
        response = client.post(
            "/app/auth/login",
            json={"email": "test@example.com"},
        )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    def test_login_invalid_email_format(self, client):
        """Test login with invalid email format returns 422."""
        response = client.post(
            "/app/auth/login",
            json={"email": "not-an-email", "password": "password123"},  # pragma: allowlist secret
        )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY

    @patch("mcpgateway.routers.app.EmailAuthService")
    def test_login_service_error(self, mock_auth_service, client):
        """Test login handles service errors gracefully."""
        # Setup mock to raise exception
        mock_auth_instance = AsyncMock()
        mock_auth_instance.authenticate_user = AsyncMock(side_effect=Exception("Database error"))
        mock_auth_service.return_value = mock_auth_instance

        # Make request
        response = client.post(
            "/app/auth/login",
            json={"email": "test@example.com", "password": "password123"},  # pragma: allowlist secret
        )

        # Assertions
        assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
        assert "Authentication failed" in response.json()["detail"]


class TestGetCurrentUser:
    """Tests for GET /app/auth/me endpoint."""

    @patch("mcpgateway.routers.app.get_current_user_from_cookie")
    def test_get_me_with_valid_cookie(self, mock_get_user, client):
        """Test GET /app/auth/me with valid JWT cookie returns user info."""
        from datetime import datetime

        mock_get_user.return_value = {
            "email": "test@example.com",
            "full_name": None,
            "is_admin": False,
            "is_active": True,
            "auth_provider": "local",
            "password_change_required": False,
            "email_verified": True,
            "failed_login_attempts": 0,
            "locked_until": None,
            "is_locked": False,
            "last_login": None,
            "created_at": datetime(2024, 1, 1),
            "updated_at": datetime(2024, 1, 1),
            "jti": None,
        }

        # Make request with cookie
        response = client.get(
            "/app/auth/me",
            cookies={"jwt_token": "valid-jwt-token"},
        )

        # Assertions
        assert response.status_code == status.HTTP_200_OK
        data = response.json()
        assert data["email"] == "test@example.com"
        assert data["is_admin"] is False

    def test_get_me_without_cookie(self, client):
        """Test GET /app/auth/me without cookie returns 401."""
        response = client.get("/app/auth/me")

        # Should return 401 or 403 depending on auth middleware
        assert response.status_code in [
            status.HTTP_401_UNAUTHORIZED,
            status.HTTP_403_FORBIDDEN,
        ]

    @patch("mcpgateway.routers.app.get_current_user_from_cookie")
    def test_get_me_with_invalid_cookie(self, mock_get_user, client):
        """Test GET /app/auth/me with invalid JWT cookie returns 401."""
        # Setup mock to raise HTTPException
        from fastapi import HTTPException

        mock_get_user.side_effect = HTTPException(status_code=401, detail="Invalid token")

        # Make request with invalid cookie
        response = client.get(
            "/app/auth/me",
            cookies={"jwt_token": "invalid-jwt-token"},
        )

        # Assertions
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


class TestLogout:
    """Tests for POST /app/auth/logout endpoint."""

    @patch("mcpgateway.routers.app.get_current_user_from_cookie")
    @patch("mcpgateway.routers.app.validate_csrf_token")
    def test_logout_success(self, mock_validate_csrf, mock_get_user, client):
        """Test successful logout clears cookies."""
        mock_get_user.return_value = {"email": "test@example.com", "is_admin": False, "jti": None}
        mock_validate_csrf.return_value = None

        # Make request with valid cookies and CSRF token
        response = client.post(
            "/app/auth/logout",
            cookies={
                "jwt_token": "valid-jwt-token",
                "csrf_token": "valid-csrf-token",
            },
            headers={"X-CSRF-Token": "valid-csrf-token"},
        )

        # Assertions
        assert response.status_code == status.HTTP_200_OK
        assert response.json()["message"] == "Logged out successfully"

        # Verify CSRF validation was called
        mock_validate_csrf.assert_called_once()

    @patch("mcpgateway.routers.app.get_current_user_from_cookie")
    @patch("mcpgateway.routers.app.validate_csrf_token")
    def test_logout_missing_csrf_token(self, mock_validate_csrf, mock_get_user, client):
        """Test logout without CSRF token returns 403."""
        from fastapi import HTTPException

        mock_get_user.return_value = {"email": "test@example.com", "is_admin": False, "jti": None}
        mock_validate_csrf.side_effect = HTTPException(status_code=403, detail="CSRF token missing from header")

        # Make request without CSRF header
        response = client.post(
            "/app/auth/logout",
            cookies={
                "jwt_token": "valid-jwt-token",
                "csrf_token": "valid-csrf-token",
            },
        )

        # Assertions
        assert response.status_code == status.HTTP_403_FORBIDDEN
        assert "CSRF token" in response.json()["detail"]

    @patch("mcpgateway.routers.app.get_current_user_from_cookie")
    @patch("mcpgateway.routers.app.validate_csrf_token")
    def test_logout_invalid_csrf_token(self, mock_validate_csrf, mock_get_user, client):
        """Test logout with mismatched CSRF token returns 403."""
        from fastapi import HTTPException

        mock_get_user.return_value = {"email": "test@example.com", "is_admin": False, "jti": None}
        mock_validate_csrf.side_effect = HTTPException(status_code=403, detail="CSRF token mismatch")

        # Make request with mismatched CSRF tokens
        response = client.post(
            "/app/auth/logout",
            cookies={
                "jwt_token": "valid-jwt-token",
                "csrf_token": "cookie-csrf-token",
            },
            headers={"X-CSRF-Token": "different-csrf-token"},
        )

        # Assertions
        assert response.status_code == status.HTTP_403_FORBIDDEN
        assert "CSRF token" in response.json()["detail"]

    def test_logout_without_authentication(self, client):
        """Test logout without authentication returns 401."""
        response = client.post("/app/auth/logout")

        # Should return 401 or 403 depending on auth middleware
        assert response.status_code in [
            status.HTTP_401_UNAUTHORIZED,
            status.HTTP_403_FORBIDDEN,
        ]


class TestCSRFProtection:
    """Tests for CSRF protection utilities."""

    def test_csrf_token_generation(self):
        """Test CSRF token generation produces unique tokens."""
        from mcpgateway.utils.csrf import generate_csrf_token

        token1 = generate_csrf_token()
        token2 = generate_csrf_token()

        # Tokens should be different
        assert token1 != token2

        # Tokens should be URL-safe base64 (43 chars for 32 bytes)
        assert len(token1) == 43
        assert len(token2) == 43

    def test_csrf_cookie_security_flags(self):
        """Test CSRF cookie has samesite=strict, non-httpOnly, and path=/app."""
        from fastapi import Response
        from mcpgateway.utils.csrf import set_csrf_cookie

        response = Response()
        set_csrf_cookie(response, "test-token")

        set_cookie_headers = [v.decode() if isinstance(v, bytes) else v for k, v in response.raw_headers if (k.decode() if isinstance(k, bytes) else k).lower() == "set-cookie"]
        assert set_cookie_headers, "No Set-Cookie header found"
        csrf_cookie = next((h for h in set_cookie_headers if "csrf_token=" in h), "")
        assert csrf_cookie, "csrf_token cookie not found in Set-Cookie"
        assert "samesite=strict" in csrf_cookie.lower()
        assert "httponly" not in csrf_cookie.lower(), "CSRF cookie must not be httpOnly — JS needs to read it"
        assert "path=/app" in csrf_cookie.lower()


class TestSPAServing:
    """Tests for React SPA serving."""

    @patch("mcpgateway.routers.app.settings")
    def test_spa_returns_404_when_not_built(self, mock_settings, client, tmp_path):
        """Test /app returns 404 with helpful message when React app is not built."""
        mock_settings.static_dir = tmp_path  # tmp_path has no app/index.html
        response = client.get("/app")
        assert response.status_code == status.HTTP_404_NOT_FOUND
        assert "not built" in response.json()["detail"]

    @patch("mcpgateway.routers.app.FileResponse")
    @patch("mcpgateway.routers.app.settings")
    def test_spa_serves_index_when_built(self, mock_settings, mock_file_response, client, tmp_path):
        """Test /app serves index.html when React app is built."""
        import os
        from fastapi.responses import HTMLResponse

        os.makedirs(tmp_path / "app")
        (tmp_path / "app" / "index.html").write_text("<html/>")
        mock_settings.static_dir = tmp_path
        mock_file_response.return_value = HTMLResponse(content="<html/>", status_code=200)

        response = client.get("/app")
        assert response.status_code == status.HTTP_200_OK

    @patch("mcpgateway.routers.app.settings")
    def test_spa_nested_route_returns_404_when_not_built(self, mock_settings, client, tmp_path):
        """Test /app/nested/route returns 404 when React app is not built."""
        mock_settings.static_dir = tmp_path
        response = client.get("/app/nested/route")
        assert response.status_code == status.HTTP_404_NOT_FOUND
