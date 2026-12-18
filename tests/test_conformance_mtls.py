"""Conformance-only RFC 8705 listener, with real test certificates and sockets."""

import asyncio
import base64
import ipaddress
import socket
import ssl
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx
import pytest
import uvicorn
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from oauth2_server.app import build
from oauth2_server.conformance import ConformanceError
from oauth2_server.security import decode_unverified_claims
from tests.test_conformance_sut_v2 import (
    BASIC,
    REDIRECT,
    SECRET,
    SEED,
    _code,
    _exchange_form,
    _http,
)

PREFIX = "OAUTH2_CONFORMANCE_MTLS_"
DN = "CN=client-mtls,O=oauth2-conformance"


def _generate_test_mtls_bundle(tmp_path):
    now = datetime.now(UTC)

    def issue(name, cn, *, issuer=None, ca=False):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "oauth2-conformance"),
                x509.NameAttribute(NameOID.COMMON_NAME, cn),
            ]
        )
        signer, signer_key = issuer or (subject, key)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(signer)
            .serial_number(x509.random_serial_number())
            .public_key(key.public_key())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if name == "server":
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
                ),
                critical=False,
            )
        cert = builder.sign(signer_key, hashes.SHA256())
        (tmp_path / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (tmp_path / f"{name}.key.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return subject, key

    ca = issue("ca", "Test CA", ca=True)
    issue("server", "localhost", issuer=ca)
    issue("client-cert-a", "client-mtls", issuer=ca)
    issue("client-cert-wrong-dn", "client-mtls-wrong-dn", issuer=ca)
    issue("untrusted", "client-mtls")
    return tmp_path


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    return _generate_test_mtls_bundle(tmp_path_factory.mktemp("mtls"))


@pytest.fixture
def configured(monkeypatch, tmp_path, bundle, unused_tcp_port_factory):
    seed = yaml.safe_load(SEED)
    seed["mtls"] = {"client_ca": (bundle / "ca.pem").read_text()}
    seed["clients"].append(
        {
            "client_id": "client-mtls",
            "token_endpoint_auth_method": "tls_client_auth",
            "tls_client_auth_subject_dn": DN,
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "client_credentials"],
            "scopes": ["openid", "read"],
        }
    )
    seed["users"][0]["auto_approve_clients"].append("client-mtls")
    path = tmp_path / "seed.yaml"
    path.write_text(yaml.safe_dump(seed))
    monkeypatch.setenv("OAUTH2_JWT_SECRET", SECRET)
    monkeypatch.setenv("OAUTH2_ENV", "test")
    monkeypatch.delenv("OAUTH2_DATABASE_URL", raising=False)
    monkeypatch.setenv("OAUTH2_CONFORMANCE_MODE", "1")
    monkeypatch.setenv("OAUTH2_CONFORMANCE_SEED", str(path))
    monkeypatch.setenv("OAUTH2_PORT", str(unused_tcp_port_factory()))
    monkeypatch.setenv(PREFIX + "ADDR", f"127.0.0.1:{unused_tcp_port_factory()}")
    monkeypatch.setenv(PREFIX + "CERT", str(bundle / "server.pem"))
    monkeypatch.setenv(PREFIX + "KEY", str(bundle / "server.key.pem"))
    monkeypatch.delenv(PREFIX + "BASE_URL", raising=False)
    return path


@pytest.mark.parametrize(
    "name,value",
    [
        ("ADDR", None),
        ("CERT", None),
        ("KEY", None),
        ("ADDR", ""),
        *(
            ("ADDR", addr)
            for addr in (
                "localhost",
                ":443",
                "::1:443",
                "localhost:abc",
                "localhost:0",
                "localhost:70000",
                "0.0.0.0:8443",
            )
        ),
        *(
            ("BASE_URL", url)
            for url in (
                "http://localhost",
                "https://localhost/",
                "https://example.com",
                "https://localhost/a",
                "https://localhost?q",
                "https://localhost#frag",
                "https://[::1",
                "https://localhost:99999",
            )
        ),
        ("CERT", "bad"),
        ("KEY", "bad"),
        ("KEY", "swapped"),
        ("seed", "missing"),
        ("seed", "bad"),
    ],
)
def test_bad_config_aborts_build_before_storage(configured, monkeypatch, bundle, name, value):
    monkeypatch.setattr(
        "oauth2_server.app.create_storage", lambda cfg: pytest.fail("opened storage")
    )
    if name == "seed":
        data = yaml.safe_load(SEED)
        if value == "bad":
            data["mtls"] = {"client_ca": "invalid CA"}
        configured.write_text(yaml.safe_dump(data))
    elif value is None:
        monkeypatch.delenv(PREFIX + name)
    elif value == "swapped":
        monkeypatch.setenv(PREFIX + "CERT", str(bundle / "server.key.pem"))
        monkeypatch.setenv(PREFIX + "KEY", str(bundle / "server.pem"))
    else:
        monkeypatch.setenv(PREFIX + name, str(configured) if value == "bad" else value)
    with pytest.raises(ConformanceError):
        build()


async def test_listener_env_ignored_outside_conformance(configured, monkeypatch):
    monkeypatch.delenv("OAUTH2_CONFORMANCE_MODE")
    monkeypatch.delenv("OAUTH2_CONFORMANCE_SEED")
    monkeypatch.setenv(PREFIX + "ADDR", "invalid")
    app = build()
    async with app.state.http_client:
        assert app.state.conformance_mtls_proxy_token is None
        assert app.state.conformance_mtls_base_url is None


@pytest.mark.parametrize(
    "addr,override",
    [("127.0.0.1:443", None), ("[::1]:65535", None), ("localhost:1", "https://localhost:443")],
)
async def test_listener_capability(configured, monkeypatch, addr, override):
    monkeypatch.setenv(PREFIX + "ADDR", addr)
    if override:
        monkeypatch.setenv(PREFIX + "BASE_URL", override)
    app = build()
    async with app.state.http_client, _http(app) as client:
        assert not app.state.config.trust_proxy_headers
        assert len(bytes.fromhex(app.state.conformance_mtls_proxy_token)) == 32
        assert (await client.get("/conformance/capabilities")).json() == {
            "interface_version": 2,
            "capabilities": [
                "test-clock",
                "dpop-nonce-mode",
                "storage-fault",
                "provider-base-url-configurable",
                "mtls",
            ],
            "mtls": {"base_url": override or f"https://{addr}"},
        }


def _tls(bundle, name=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(bundle / "ca.pem")
    if name:
        ctx.load_cert_chain(bundle / f"{name}.pem", bundle / f"{name}.key.pem")
    return ctx


@pytest.fixture
async def live(configured):
    app = build()
    app.state.seen = []

    @app.middleware("http")
    async def observe(request, call_next):
        app.state.seen.append(request.headers)
        return await call_next(request)

    @app.get("/cookies")
    async def cookies():
        from fastapi.responses import RedirectResponse

        response = RedirectResponse("/health")
        response.headers.append("set-cookie", "a=1; Path=/")
        response.headers.append("set-cookie", "b=2; HttpOnly")
        return response

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=app.state.config.port,
        log_level="error",
        proxy_headers=False,
        ws="none",
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        async with asyncio.timeout(15):
            while not server.started:
                assert not task.done(), "SUT did not start"
                await asyncio.sleep(0.01)
        yield app.state
    finally:
        server.should_exit = True
        await task


TOKEN = "x-internal-mtls-proxy-token"
THUMB = "x-client-cert-thumbprint"
SUBJECT = "x-ssl-client-s-dn"
SPOOF = {THUMB: "forged", SUBJECT: "CN=forged", TOKEN: "forged"}
GRANT = {"client_id": "client-mtls", "grant_type": "client_credentials", "scope": "read"}


async def test_plain_loopback_cannot_forge_binding(live):
    async with httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{live.config.port}", trust_env=False
    ) as client:
        for secret in (None, b"wrong", b"\xff"):
            headers = {THUMB: "forged", SUBJECT: DN, "authorization": BASIC}
            if secret:
                headers[TOKEN] = secret
            r = await client.post(
                "/oauth/token",
                headers=headers,
                data={"grant_type": "client_credentials", "scope": "read"},
            )
            assert r.status_code == 200
            assert "cnf" not in decode_unverified_claims(r.json()["access_token"])


def _client(live, bundle, name=None):
    return httpx.AsyncClient(
        base_url=live.conformance_mtls_base_url, verify=_tls(bundle, name), trust_env=False
    )


async def test_health_strips_forged_headers_and_preserves_duplicates(live, bundle):
    async with _client(live, bundle) as client:
        headers = [
            *SPOOF.items(),
            ("Host", "forged"),
            ("X-Forwarded-For", "192.0.2.1"),
            ("Forwarded", "for=bad"),
            ("X-SSL-Client-SAN-DNS", "bad"),
            ("X-Example", "one"),
            ("X-Example", "two"),
        ]
        assert (await client.get("/health", headers=headers)).status_code == 200
        seen = live.seen[-1]
        assert seen.getlist(TOKEN) == [live.conformance_mtls_proxy_token]
        assert seen.getlist("host") == [f"127.0.0.1:{live.config.port}"]
        assert seen.getlist("x-example") == ["one", "two"]
        for name in (THUMB, SUBJECT, "x-forwarded-for", "forwarded", "x-ssl-client-san-dns"):
            assert name not in seen
        r = await client.get("/cookies")
        assert r.status_code == 307
        assert r.headers.get_list("set-cookie") == ["a=1; Path=/", "b=2; HttpOnly"]
    async with _client(live, bundle) as other:
        await other.get("/health")
        assert "cookie" not in live.seen[-1]


async def test_tls_client_auth_binds_token_to_actual_peer(live, bundle):
    cert = x509.load_pem_x509_certificate((bundle / "client-cert-a.pem").read_bytes())
    thumb = base64.urlsafe_b64encode(cert.fingerprint(hashes.SHA256())).decode().rstrip("=")
    async with _client(live, bundle, "client-cert-a") as client:
        r = await client.post("/oauth/token", data=GRANT, headers=SPOOF)
        assert r.status_code == 200, r.text
        seen = live.seen[-1]
        assert seen.getlist(TOKEN) == [live.conformance_mtls_proxy_token]
        assert seen.getlist(THUMB) == [thumb]
        assert seen.getlist(SUBJECT) == [DN]
        assert decode_unverified_claims(r.json()["access_token"])["cnf"] == {"x5t#S256": thumb}


async def test_tls_trust_and_client_dn_are_distinct_checks(live, bundle):
    async with _client(live, bundle, "untrusted") as client:
        with pytest.raises((httpx.TransportError, ssl.SSLError)):
            await client.get("/health")
        assert not live.seen
    async with _client(live, bundle, "client-cert-wrong-dn") as client:
        r = await client.post("/oauth/token", data=GRANT, headers={SUBJECT: DN})
        assert r.status_code == 401
        assert r.json()["error"] == "invalid_client"


async def test_userinfo_requires_the_same_client_certificate(live, bundle):
    async with httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{live.config.port}", trust_env=False
    ) as plain:
        code = await _code(plain, "client-mtls")
    async with _client(live, bundle, "client-cert-a") as client:
        r = await client.post(
            "/oauth/token", data={**_exchange_form(code), "client_id": "client-mtls"}
        )
        assert r.status_code == 200, r.text
        headers = {"authorization": "Bearer " + r.json()["access_token"]}
        assert (await client.get("/oauth/userinfo", headers=headers)).status_code == 200
    for name in ("client-cert-wrong-dn", None):
        async with _client(live, bundle, name) as other:
            assert (await other.get("/oauth/userinfo", headers=headers)).status_code == 401


@pytest.mark.parametrize("missing_token", [None, ""])
async def test_missing_proxy_token_aborts_startup(configured, monkeypatch, missing_token):
    from types import SimpleNamespace

    monkeypatch.setattr(
        "oauth2_server.app.secrets", SimpleNamespace(token_hex=lambda size: missing_token)
    )
    app = build()
    with pytest.raises(ConformanceError, match="proxy token"):
        async with app.router.lifespan_context(app):
            pytest.fail("started without a proxy token")
    assert app.state.http_client.is_closed


async def test_bind_failure_aborts_startup(configured, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as busy:
        monkeypatch.setenv(PREFIX + "ADDR", f"127.0.0.1:{busy.getsockname()[1]}")
        app = build()
        with pytest.raises(ConformanceError):
            async with app.router.lifespan_context(app):
                pytest.fail("started with occupied port")
        assert app.state.http_client.is_closed


async def test_http_framing_and_size_limits(configured, bundle):
    app = build()
    async with app.router.lifespan_context(app):
        # No upstream listening: only well-framed requests should reach the 502 path.
        port = urlsplit(app.state.conformance_mtls_base_url).port
        cases = [
            (b"GET http://localhost/ HTTP/1.1\r\n\r\n", 400),
            (b"GET //localhost/ HTTP/1.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nMalformed\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nX: " + b"a" * 65536 + b"\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nContent-Length: 10485761\r\n\r\n", 413),
        ]
        chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        cases.extend(
            [
                (chunked + b"-1\r\n", 400),
                (chunked + b"1\r\nx\r\na00000\r\n", 413),
                (chunked + b"1;ext\r\nx\r\n0\r\nFoo: bar\r\n\r\n", 502),
            ]
        )
        for raw, status in cases:
            async with asyncio.timeout(3):
                reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=_tls(bundle))
                try:
                    writer.write(raw)
                    response = await reader.read()
                    assert response.startswith(f"HTTP/1.1 {status} ".encode()), response
                    assert b"Connection: close\r\n" in response
                finally:
                    writer.close()
                    await writer.wait_closed()
