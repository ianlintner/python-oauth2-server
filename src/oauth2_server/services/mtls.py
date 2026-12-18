"""Proxy-supplied mTLS client-certificate headers (RFC 8705 plumbing).

The server terminates TLS behind a reverse proxy, so the client certificate
reaches the app only as headers the proxy sets: `X-Client-Cert-Thumbprint`
(base64url SHA-256 of the DER certificate) and `X-SSL-Client-S-DN` (the
certificate subject DN).

Outside the authenticated conformance loopback proxy, these headers require
explicit proxy trust. Otherwise any client could forge a certificate binding.
"""

from __future__ import annotations

import hmac
import ipaddress
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from oauth2_server.config import Config

THUMBPRINT_HEADER = "x-client-cert-thumbprint"
SUBJECT_DN_HEADER = "x-ssl-client-s-dn"
# Header name only; build() generates the secret at runtime.
INTERNAL_PROXY_TOKEN_HEADER = "x-internal-mtls-proxy-token"  # nosec B105


class _HasHeaders(Protocol):
    """Structural type for what this module needs off a request — a
    case-insensitive `headers` mapping (Starlette's `Request`, or any stand-in)."""

    @property
    def headers(self) -> Mapping[str, str]: ...


def _thumbprint_header(request: _HasHeaders) -> str | None:
    # Starlette header lookups are case-insensitive. The thumbprint is an
    # opaque base64url token, so surrounding whitespace is proxy formatting
    # and is trimmed; an empty or whitespace-only value is treated as absent
    # so a proxy that always sets the header (blank for non-mTLS
    # connections) doesn't look like a certificate-bearing request.
    value = request.headers.get(THUMBPRINT_HEADER)
    if value is None:
        return None
    return value.strip() or None


def _subject_dn_header(request: _HasHeaders) -> str | None:
    # The DN, by contrast, is passed through VERBATIM: `tls_client_auth`
    # compares it byte-exactly against the registered
    # `tls_client_certificate_subject_dn` (no DN normalization, no case
    # folding), and trimming here would quietly make that compare lenient.
    # Only the exactly-empty header reads as "no DN presented" — the blank
    # value an always-setting proxy emits for a non-mTLS connection.
    value = request.headers.get(SUBJECT_DN_HEADER)
    if value is None or value == "":
        return None
    return value


def peer_in_trusted_proxies(peer_host: str | None, cidrs: Sequence[str]) -> bool:
    """True iff `peer_host` (the TCP peer address) lies inside one of `cidrs`.

    Fails closed: a missing or unparseable peer address is never trusted.
    """
    if not peer_host:
        return False
    try:
        address = ipaddress.ip_address(peer_host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    for cidr in cidrs:
        network = ipaddress.ip_network(cidr, strict=False)
        if address.version == network.version and address in network:
            return True
    return False


def mtls_headers(request: _HasHeaders, config: Config) -> tuple[str | None, str | None]:
    """Return `(thumbprint, subject_dn)` from the proxy's mTLS headers.

    The internal listener authenticates each request independently of the
    operator's proxy trust settings. An empty or whitespace-only thumbprint reads
    as `None`; the DN is returned verbatim and only an exactly-empty value
    reads as `None`, so the Subject DN comparison stays byte-exact.
    """
    scope = getattr(request, "scope", None)
    app = scope.get("app") if isinstance(scope, Mapping) else None
    proxy_token = getattr(getattr(app, "state", None), "conformance_mtls_proxy_token", None)
    client = getattr(request, "client", None)
    peer_host = client.host if client is not None else None
    if (
        isinstance(proxy_token, str)
        and proxy_token
        and peer_in_trusted_proxies(peer_host, ("127.0.0.1/32", "::1/128"))
        and hmac.compare_digest(
            request.headers.get(INTERNAL_PROXY_TOKEN_HEADER, "").encode("utf-8"),
            proxy_token.encode("utf-8"),
        )
    ):
        return (_thumbprint_header(request), _subject_dn_header(request))
    if not config.trust_proxy_headers:
        return (None, None)
    if config.trusted_proxy_cidrs and not peer_in_trusted_proxies(
        peer_host, config.trusted_proxy_cidrs
    ):
        return (None, None)
    return (_thumbprint_header(request), _subject_dn_header(request))
