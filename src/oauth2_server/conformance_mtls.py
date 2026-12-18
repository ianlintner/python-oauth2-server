"""Optional loopback TLS listener for the conformance runner, never a production proxy."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import ssl
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from http.cookiejar import DefaultCookiePolicy
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography import x509

from oauth2_server.conformance import ConformanceError, Seed
from oauth2_server.services.mtls import (
    INTERNAL_PROXY_TOKEN_HEADER,
    SUBJECT_DN_HEADER,
    THUMBPRINT_HEADER,
)

_PREFIX = "OAUTH2_CONFORMANCE_MTLS_"


@dataclass(frozen=True)
class MtlsProxyConfig:
    host: str
    port: int
    cert_path: Path
    key_path: Path
    client_ca_pem: str
    base_url: str
    ssl_context: ssl.SSLContext


def parse_mtls_addr(raw: str) -> tuple[str, int]:
    match = re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})", raw)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise ConformanceError(f"{_PREFIX}ADDR must be a loopback host and port (1-65535)")
    return match[1].strip("[]"), int(match[2])


def _validate_base_url(url: str) -> None:
    try:
        parts = urlsplit(url)
        if (
            parts.scheme == "https"
            and parts.hostname in {"127.0.0.1", "localhost", "::1"}
            and parts.username is None
            and parts.port != 0
            and not parts.netloc.endswith(":")
            and url == f"https://{parts.netloc}"
        ):
            return
    except ValueError:
        pass
    raise ConformanceError(f"{_PREFIX}BASE_URL must be a loopback HTTPS origin without a path")


def mtls_config_from_env(environ: Mapping[str, str], seed: Seed | None) -> MtlsProxyConfig | None:
    """Validate all TLS inputs before opening storage. Bind only during startup."""
    if seed is None:
        return None
    addr = environ.get(_PREFIX + "ADDR")
    if not addr:
        if any(_PREFIX + key in environ for key in ("CERT", "KEY", "BASE_URL")):
            raise ConformanceError(f"{_PREFIX}ADDR is required with mTLS settings")
        return None
    host, port = parse_mtls_addr(addr)
    base_url = environ.get(_PREFIX + "BASE_URL", f"https://{addr}")
    _validate_base_url(base_url)
    cert, key = environ.get(_PREFIX + "CERT"), environ.get(_PREFIX + "KEY")
    if not cert or not key or seed.mtls is None:
        raise ConformanceError("Conformance mTLS requires CERT, KEY and seed.mtls.client_ca")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        # Do not let OpenSSL prompt for an encrypted key during startup.
        ctx.load_cert_chain(cert, key, password=b"")
        ctx.load_verify_locations(cadata=seed.mtls.client_ca)
    except (OSError, ValueError) as exc:
        raise ConformanceError(f"Invalid conformance mTLS certificate, key or CA: {exc}") from exc
    ctx.verify_mode = ssl.CERT_OPTIONAL
    return MtlsProxyConfig(host, port, Path(cert), Path(key), seed.mtls.client_ca, base_url, ctx)


_MAX_HEADER_BYTES = 65_536
_MAX_BODY_BYTES = 10 * 1024 * 1024
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
}
_STRIP_REQUEST = _HOP_HEADERS | {
    "host",
    "forwarded",
    THUMBPRINT_HEADER,
    SUBJECT_DN_HEADER,
    INTERNAL_PROXY_TOKEN_HEADER,
    "x-ssl-client-san-uri",
    "x-ssl-client-san-dns",
}


class _BodyTooLarge(Exception):
    pass


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        size = line[:-2].partition(b";")[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]+", size):
            raise ValueError("invalid chunk size")
        n = int(size, 16)
        if len(body) + n > _MAX_BODY_BYTES:
            raise _BodyTooLarge
        if not n:
            # Consume trailers without forwarding them as trusted request headers.
            remaining = _MAX_HEADER_BYTES
            while (line := await reader.readuntil(b"\r\n")) != b"\r\n":
                remaining -= len(line)
                if remaining < 0 or b":" not in line:
                    raise ValueError("invalid trailers")
            return bytes(body)
        body.extend(await reader.readexactly(n))
        if await reader.readexactly(2) != b"\r\n":
            raise ValueError("missing chunk terminator")


async def _read_body(reader: asyncio.StreamReader, headers: httpx.Headers) -> bytes:
    encodings = headers.get_list("transfer-encoding", split_commas=True)
    lengths = headers.get_list("content-length")
    if encodings:
        if lengths or [e.lower() for e in encodings] != ["chunked"]:
            raise ValueError("ambiguous or unsupported framing")
        return await _read_chunked(reader)
    if not lengths:
        return b""
    if len(set(lengths)) != 1 or not lengths[0].isdigit():
        raise ValueError("invalid content length")
    digits = lengths[0].lstrip("0") or "0"
    if len(digits) > len(str(_MAX_BODY_BYTES)) or int(digits) > _MAX_BODY_BYTES:
        raise _BodyTooLarge
    return await reader.readexactly(int(digits))


async def _read_request(reader: asyncio.StreamReader) -> tuple[str, str, httpx.Headers, bytes]:
    raw = await reader.readuntil(b"\r\n\r\n")
    if len(raw) > _MAX_HEADER_BYTES:
        raise ValueError("headers too large")
    first, *lines = raw[:-4].decode("ascii").split("\r\n")
    method, target, version = first.split(" ")
    if not _TOKEN.fullmatch(method) or version not in {"HTTP/1.0", "HTTP/1.1"}:
        raise ValueError("invalid request line")
    # Origin form only: never let the caller select where the secret is sent.
    if (
        not target.startswith("/")
        or target.startswith("//")
        or "#" in target
        or not target.isprintable()
    ):
        raise ValueError("invalid request target")
    pairs = []
    for line in lines:
        name, sep, value = line.partition(":")
        if not sep or not _TOKEN.fullmatch(name) or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise ValueError("invalid header")
        pairs.append((name.lower(), value.strip(" \t")))
    headers = httpx.Headers(pairs)
    return method, target, headers, await _read_body(reader, headers)


def _forwarded_headers(
    headers: httpx.Headers, proxy_token: str, der: bytes | None
) -> list[tuple[str, str]]:
    strip = _STRIP_REQUEST | {s.lower() for s in headers.get_list("connection", split_commas=True)}
    forwarded = [
        (k, v)
        for k, v in headers.multi_items()
        if k not in strip and not k.startswith("x-forwarded-")
    ]
    forwarded.append((INTERNAL_PROXY_TOKEN_HEADER, proxy_token))
    if der:
        thumb = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode("ascii")
        subject = x509.load_der_x509_certificate(der).subject.rfc4514_string()
        forwarded.extend([(THUMBPRINT_HEADER, thumb), (SUBJECT_DN_HEADER, subject)])
    return forwarded


async def _write_response(writer: asyncio.StreamWriter, response: httpx.Response) -> None:
    writer.write(f"HTTP/1.1 {response.status_code} {response.reason_phrase}\r\n".encode("ascii"))
    strip = _HOP_HEADERS | {
        s.lower() for s in response.headers.get_list("connection", split_commas=True)
    }
    for name, value in response.headers.multi_items():
        # httpx already decoded the response body.
        if name not in strip and name != "content-encoding":
            writer.write(f"{name}: {value}\r\n".encode(response.headers.encoding))
    writer.write(f"Content-Length: {len(response.content)}\r\nConnection: close\r\n\r\n".encode())
    writer.write(response.content)
    await writer.drain()


class _NoCookies(DefaultCookiePolicy):
    # Relay Set-Cookie to the requesting client, never replay it to another one.
    def set_ok(self, cookie, request):
        return False


@dataclass
class RunningMtlsProxy:
    server: asyncio.Server
    upstream_client: httpx.AsyncClient
    host: str
    port: int
    base_url: str

    async def aclose(self) -> None:
        self.server.close()
        await self.server.wait_closed()
        await self.upstream_client.aclose()


async def start_mtls_proxy(
    cfg: MtlsProxyConfig, *, upstream_url: str, proxy_token: str
) -> RunningMtlsProxy:
    upstream_client = httpx.AsyncClient(
        base_url=upstream_url,
        timeout=httpx.Timeout(30.0, connect=5.0),
        follow_redirects=False,
        trust_env=False,
    )
    upstream_client.cookies.jar.set_policy(_NoCookies())

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                async with asyncio.timeout(30):
                    method, target, headers, body = await _read_request(reader)
                tls = writer.get_extra_info("ssl_object")
                der = tls.getpeercert(binary_form=True) if tls else None
                forwarded_headers = _forwarded_headers(headers, proxy_token, der)
                response = await upstream_client.request(
                    method, target, headers=forwarded_headers, content=body
                )
            except _BodyTooLarge:
                response = httpx.Response(413)
            except (
                ValueError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                httpx.InvalidURL,
                TimeoutError,
            ):
                response = httpx.Response(400)
            except httpx.HTTPError:
                response = httpx.Response(502)
            await _write_response(writer, response)
        except ConnectionError:
            pass  # Client disconnected.
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await writer.wait_closed()

    try:
        server = await asyncio.start_server(
            handle_client, cfg.host, cfg.port, ssl=cfg.ssl_context, limit=_MAX_HEADER_BYTES
        )
    except BaseException as exc:
        await upstream_client.aclose()
        if isinstance(exc, OSError):
            raise ConformanceError(f"Cannot bind conformance mTLS listener: {exc}") from exc
        raise
    return RunningMtlsProxy(server, upstream_client, cfg.host, cfg.port, cfg.base_url)
