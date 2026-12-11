"""Regression: invalid social-provider URL must not echo unrelated credentials.

Pydantic's ValidationError renders every field's `input_value` by default, so
one bad URL previously leaked the GitHub client secret and JWT signing secret
into startup logs. The startup error must name only the invalid field.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from oauth2_server.config import Config

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"
CANARY_GITHUB = "REVIEW_ONLY_CANARY_GITHUB_SECRET"
CANARY_JWT = "REVIEW_ONLY_CANARY_JWT_SECRET_PREFIX"


def test_invalid_provider_url_error_does_not_leak_other_secrets(monkeypatch):
    monkeypatch.delenv("OAUTH2_CONFORMANCE_MODE", raising=False)
    monkeypatch.setenv("OAUTH2_ENV", "production")
    # Env-source construction is the startup path: every field's env value is
    # included in Pydantic's error context unless inputs are hidden.
    monkeypatch.setenv("OAUTH2_JWT_SECRET", CANARY_JWT)
    monkeypatch.setenv("OAUTH2_GITHUB_CLIENT_ID", "gh-id")
    monkeypatch.setenv("OAUTH2_GITHUB_CLIENT_SECRET", CANARY_GITHUB)
    monkeypatch.setenv("OAUTH2_GOOGLE_TOKEN_URL", "http://idp.example/token")
    with pytest.raises(ValidationError) as exc:
        Config()
    message = str(exc.value)
    assert "google_token_url" in message
    # Pydantic truncates the middle of its input dump, so assert on fragments
    # too — the reviewer observed the secret's suffix leaking in startup logs.
    assert "REVIEW_ONLY" not in message
    assert "CANARY_GITHUB_SECRET" not in message
    assert CANARY_GITHUB not in message
    assert CANARY_JWT not in message
