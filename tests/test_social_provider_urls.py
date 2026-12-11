"""RED tests: configurable social-provider endpoints (contract §2a / §7.10).

Covers the three required properties before implementation:
  * configured endpoint overrides are used for authorize/token/userinfo;
  * defaults are exactly today's URLs when no override is set;
  * loopback/http overrides are refused outside conformance/test mode, and
    the outbound guard admits loopback only with an explicit allow flag.
"""

from __future__ import annotations

import pytest

from oauth2_server.config import Config
from oauth2_server.services.social import resolve_provider_config

BASE = {"jwt_secret": "unit-test-secret-not-for-production-0123456789abcdef"}


def _config(monkeypatch, **overrides) -> Config:
    monkeypatch.setenv("OAUTH2_ENV", "test")
    return Config(**{**BASE, **overrides})


# ---------------------------------------------------------------------------
# Configured base URL used
# ---------------------------------------------------------------------------


def test_configured_provider_endpoints_are_used(monkeypatch):
    config = _config(
        monkeypatch,
        google_client_id="g-id",
        google_client_secret="g-secret",
        google_auth_url="http://127.0.0.1:8098/authorize",
        google_token_url="http://127.0.0.1:8098/token",
        google_userinfo_url="http://127.0.0.1:8098/userinfo",
    )
    rc = resolve_provider_config(config, "google")
    assert rc is not None
    assert rc.authorize_url == "http://127.0.0.1:8098/authorize"
    assert rc.token_url == "http://127.0.0.1:8098/token"
    assert rc.userinfo_url == "http://127.0.0.1:8098/userinfo"


# ---------------------------------------------------------------------------
# Defaults unchanged when unset
# ---------------------------------------------------------------------------


def test_default_provider_endpoints_are_unchanged(monkeypatch):
    config = _config(
        monkeypatch,
        google_client_id="g-id",
        google_client_secret="g-secret",
        github_client_id="gh-id",
        github_client_secret="gh-secret",
        microsoft_client_id="ms-id",
        microsoft_client_secret="ms-secret",
    )
    google = resolve_provider_config(config, "google")
    github = resolve_provider_config(config, "github")
    microsoft = resolve_provider_config(config, "microsoft")
    assert google.authorize_url == "https://accounts.google.com/o/oauth2/v2/auth"
    assert google.token_url == "https://oauth2.googleapis.com/token"
    assert google.userinfo_url == "https://www.googleapis.com/oauth2/v2/userinfo"
    assert github.authorize_url == "https://github.com/login/oauth/authorize"
    assert github.token_url == "https://github.com/login/oauth/access_token"
    assert (
        microsoft.authorize_url == "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    )
    assert microsoft.token_url == "https://login.microsoftonline.com/common/oauth2/v2.0/token"
    assert microsoft.userinfo_url == "https://graph.microsoft.com/v1.0/me"


# ---------------------------------------------------------------------------
# Loopback/insecure override refused outside conformance/test
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "override",
    [
        {"google_auth_url": "http://127.0.0.1:8098/authorize"},
        {"google_token_url": "http://localhost:8098/token"},
        {"google_userinfo_url": "http://127.0.0.1:8098/userinfo"},
    ],
)
def test_loopback_override_refused_in_production(monkeypatch, override):
    monkeypatch.delenv("OAUTH2_CONFORMANCE_MODE", raising=False)
    monkeypatch.setenv("OAUTH2_ENV", "production")
    with pytest.raises(ValueError):
        Config(**{**BASE, **override})


def test_loopback_override_allowed_in_conformance_mode(monkeypatch):
    monkeypatch.delenv("OAUTH2_ENV", raising=False)
    monkeypatch.setenv("OAUTH2_CONFORMANCE_MODE", "1")
    config = Config(
        **{
            **BASE,
            "google_auth_url": "http://127.0.0.1:8098/authorize",
        }
    )
    assert config.google_auth_url == "http://127.0.0.1:8098/authorize"


@pytest.mark.parametrize("environment", ["test", "development", "dev", "local"])
def test_loopback_override_allowed_in_non_production_env(monkeypatch, environment):
    monkeypatch.delenv("OAUTH2_CONFORMANCE_MODE", raising=False)
    monkeypatch.setenv("OAUTH2_ENV", environment)
    config = Config(
        **{
            **BASE,
            "google_auth_url": "http://127.0.0.1:8098/authorize",
        }
    )
    assert config.social_endpoints_allow_insecure is True


def test_insecure_override_refused_for_other_hosts_even_in_test(monkeypatch):
    monkeypatch.setenv("OAUTH2_ENV", "test")
    with pytest.raises(ValueError):
        Config(**{**BASE, "google_auth_url": "http://evil.example/authorize"})


def test_https_override_allowed_in_production(monkeypatch):
    monkeypatch.delenv("OAUTH2_CONFORMANCE_MODE", raising=False)
    monkeypatch.setenv("OAUTH2_ENV", "production")
    config = Config(**{**BASE, "google_auth_url": "https://idp.example/authorize"})
    assert config.google_auth_url == "https://idp.example/authorize"
