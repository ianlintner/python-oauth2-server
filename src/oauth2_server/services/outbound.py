"""Connect-time target checks for server-initiated outbound requests.

A client-supplied URL that the server later POSTs to (the OIDC Back-Channel
Logout endpoint) is validated twice: shape at registration time
(`services/clients.py`), and — here — the *resolved* address immediately before
connecting. Resolving first and then connecting to the pinned address means a
name that only resolves to an internal address at dispatch time is refused, and
that the address checked is the address connected to.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlencode, urlparse

import httpx

_DEFAULT_PORTS = {"https": 443, "http": 80}

# The loopback hosts the conformance-mode logout receiver can run on (D4).
# One rule is shared by seed intake (`clients.is_valid_backchannel_logout_uri`)
# and the outbound dispatch below: a plaintext `http://` URL on a literal
# loopback host, no embedded userinfo, no fragment.
LOOPBACK_HTTP_HOSTS = ("127.0.0.1", "localhost", "::1")


def is_loopback_http_uri(uri: str) -> bool:
    """An `http` URL on a literal loopback host, without userinfo or fragment."""
    try:
        parsed = urlparse(uri)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or not parsed.netloc or parsed.fragment or uri.endswith("#"):
        return False
    if parsed.username or parsed.password or (port is None and parsed.netloc.endswith(":")):
        return False
    return parsed.hostname in LOOPBACK_HTTP_HOSTS


class OutboundTargetError(Exception):
    """The target URL is not acceptable for an outbound request."""


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether `address` is a globally routable unicast address."""
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return address.is_global and not address.is_multicast


async def resolve_host(host: str, port: int) -> list[str]:
    """Resolve `host` to its IP address strings (module-level so tests can
    substitute it without real DNS)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]).split("%", 1)[0] for info in infos))


_DEFAULT_RESOLVE_TIMEOUT = 10.0


def _resolve_timeout(http_client: httpx.AsyncClient) -> float:
    """The caller's connect timeout, used to bound DNS resolution too."""
    connect = http_client.timeout.connect
    return connect if connect is not None else _DEFAULT_RESOLVE_TIMEOUT


async def _pinned_url(http_client: httpx.AsyncClient, url: str) -> tuple[str, dict[str, str], str]:
    """Resolve `url`, verify every address is public, return the pinned URL,
    the Host/connection headers and the SNI hostname."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        explicit_port = parsed.port
    except ValueError as exc:
        raise OutboundTargetError("malformed target authority") from exc
    if parsed.scheme != "https" or not host:
        raise OutboundTargetError("target must be an https URL")
    port = explicit_port or _DEFAULT_PORTS["https"]

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        # Name resolution happens before httpx is involved, so the client's
        # connect timeout does not cover it; bound it explicitly so a stalled
        # lookup releases its dispatch slot without anything being sent.
        try:
            async with asyncio.timeout(_resolve_timeout(http_client)):
                addresses = await resolve_host(host, port)
        except TimeoutError as exc:
            raise OutboundTargetError("target resolution timed out") from exc
        except OSError as exc:
            raise OutboundTargetError("target did not resolve") from exc
    else:
        addresses = [str(literal)]

    parsed_addresses = []
    for text in addresses:
        try:
            parsed_addresses.append(ipaddress.ip_address(text))
        except ValueError as exc:
            raise OutboundTargetError("unparseable address") from exc
    if not parsed_addresses or not all(is_public_address(a) for a in parsed_addresses):
        raise OutboundTargetError("target resolves to a non-public address")

    pinned = parsed_addresses[0]
    ip_text = f"[{pinned}]" if pinned.version == 6 else str(pinned)
    netloc = f"{ip_text}:{port}" if parsed.port else ip_text
    pinned_url = parsed._replace(netloc=netloc).geturl()
    host_header = parsed.netloc.rsplit("@", 1)[-1]
    # The pinned IP is the URL host, so httpx's pool keys connections by
    # (scheme, IP, port) alone: a kept-alive connection whose TLS session was
    # authenticated for one hostname could be reused for another hostname
    # that resolves to the same address. `Connection: close` makes every
    # request use (and then discard) its own connection, authenticated for
    # exactly this SNI hostname.
    headers = {"Host": host_header, "Connection": "close"}
    return pinned_url, headers, host


async def post_to_public_https_target(
    http_client: httpx.AsyncClient,
    url: str,
    *,
    content: str,
    headers: dict[str, str],
    allow_insecure_loopback: bool = False,
) -> httpx.Response:
    """POST to an `https` URL whose every resolved address is public.

    The request is sent to the first resolved address (with the original
    `Host` header and TLS server name), redirects are not followed, and the
    caller's client timeout applies. Raises `OutboundTargetError` when the URL
    is not https, has no host, or any resolved address is non-public.

    `allow_insecure_loopback` is passed **only** by the logout route when
    conformance mode is on (D4): it admits a plaintext `http://` URL on a
    literal loopback host (`127.0.0.1` / `localhost` / `::1`, no embedded
    credentials, no fragment — the single rule `clients.is_loopback_http_uri`
    shared with seed intake), which is where the contract's logout receiver
    listens. That branch connects through a loopback-only, proxy-disabled
    transport pinned to the loopback address, so a loopback URI can never be
    routed elsewhere by environment proxy settings. Every other target — and
    every call with the default `False`, including `allow_insecure_defaults=
    True` social endpoints — goes through the resolve-then-pin public-address
    guard.
    """
    if allow_insecure_loopback and is_loopback_http_uri(url):
        return await _post_loopback(url, content=content, headers=headers)
    pinned_url, pinned_headers, sni_host = await _pinned_url(http_client, url)
    return await http_client.post(
        pinned_url,
        content=content,
        headers={**headers, **pinned_headers},
        extensions={"sni_hostname": sni_host},
        follow_redirects=False,
    )


async def get_from_social_endpoint(
    http_client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    allow_insecure: bool,
) -> httpx.Response:
    """GET a configured social-provider endpoint through the outbound guard.

    Public https endpoints go through the resolve-then-pin path (same as JWKS
    fetches). A loopback http endpoint is admitted only with `allow_insecure`,
    which the Config derives exclusively from conformance mode / test env; no
    other non-public or plaintext target can reach a provider fetch.
    """
    if url.startswith("https://"):
        pinned_url, pinned_headers, sni_host = await _pinned_url(http_client, url)
        return await http_client.get(
            pinned_url,
            headers={**headers, **pinned_headers},
            extensions={"sni_hostname": sni_host},
            follow_redirects=False,
        )
    if allow_insecure and _is_loopback_http(url):
        return await http_client.get(url, headers=headers, follow_redirects=False)
    raise OutboundTargetError(
        "social provider endpoint is not an allowed https or loopback-test target"
    )


async def post_to_social_endpoint(
    http_client: httpx.AsyncClient,
    url: str,
    *,
    data: dict[str, str],
    headers: dict[str, str],
    allow_insecure: bool,
) -> httpx.Response:
    """POST a configured social-provider token endpoint through the guard."""
    if url.startswith("https://"):
        return await post_to_public_https_target(
            http_client,
            url,
            content=urlencode(data),
            headers={"content-type": "application/x-www-form-urlencoded", **headers},
        )
    if allow_insecure and _is_loopback_http(url):
        return await http_client.post(url, data=data, headers=headers, follow_redirects=False)
    raise OutboundTargetError(
        "social provider endpoint is not an allowed https or loopback-test target"
    )


def _is_loopback_http(url: str) -> bool:
    """Loopback `http://` target for the social-endpoint helpers below (the
    one shared loopback rule is defined at the top of this module)."""
    return is_loopback_http_uri(url)


_LOOPBACK_ADDRESS = {"localhost": "127.0.0.1", "127.0.0.1": "127.0.0.1", "::1": "::1"}


async def _post_loopback(url: str, *, content: str, headers: dict[str, str]) -> httpx.Response:
    """POST to a `http://` loopback URL through a loopback-only transport.

    Conformance-mode exception (D4): the contract's logout receiver listens on
    `http://127.0.0.1:<port>`. This transport ignores environment proxy
    settings (`trust_env=False`) and pins the local source address to the
    loopback address the URI names, so the request cannot leave loopback.
    """
    if not is_loopback_http_uri(url):
        raise OutboundTargetError("target is not a loopback http URL")
    host = urlparse(url).hostname or ""
    local = _LOOPBACK_ADDRESS[host]
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(local_address=local), trust_env=False, timeout=10
    ) as client:
        return await client.post(url, content=content, headers=headers, follow_redirects=False)


async def stream_from_public_https_target(
    http_client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
):
    """Open a streaming GET to an `https` URL whose every resolved address
    is public.

    Mirrors `post_to_public_https_target`: resolve-then-pin, original Host
    header and TLS server name, redirects explicitly off, connection close
    so a pinned-IP connection cannot be reused for a different hostname.
    No body is read until the caller enters the returned context manager,
    so the caller can enforce a size cap before anything is buffered.
    Raises `OutboundTargetError` when the URL is not https, has no host, or
    any resolved address is non-public.
    """
    pinned_url, pinned_headers, sni_host = await _pinned_url(http_client, url)
    return http_client.stream(
        "GET",
        pinned_url,
        headers={**(headers or {}), **pinned_headers},
        extensions={"sni_hostname": sni_host},
        follow_redirects=False,
        timeout=timeout,
    )
