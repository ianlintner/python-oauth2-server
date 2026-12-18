"""RFC 8707 Resource Indicators — validation of the `resource` parameter.

Divergence 32 (deliberate, beyond Rust): the Rust server accepts any string as
a `resource` value and copies it verbatim into the access token's `aud` claim.
This port enforces RFC 8707 §2's requirement that the value be an absolute URI
without a fragment, rejecting anything else with `invalid_target` — a
malformed audience is a configuration bug that is far cheaper to surface at the
request than to debug at the resource server.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Sequence
from urllib.parse import urlsplit

from oauth2_server.errors import OAuthError
from oauth2_server.services.limits import LimitError, check_len

if TYPE_CHECKING:
    from oauth2_server.config import Config
    from oauth2_server.models import Client

_INVALID_TARGET_DESCRIPTION = "resource must be an absolute URI without a fragment"
_MAX_RESOURCE_LEN = 2048


def validate_resource(value: str | None) -> str | None:
    """Return `value` unchanged when it is a usable resource indicator.

    `None` (the parameter was absent) passes straight through — callers treat
    that as "no resource requested", leaving `aud` as `[client_id]`. Anything
    present but not an absolute, fragment-free URI raises `OAuthError`
    (`invalid_target`, RFC 8707 §2).

    "Absolute URI" is RFC 3986 §4.3: a scheme, a hier-part, and no fragment.
    The hier-part does NOT have to carry an authority — `urn:example:api` is a
    perfectly good resource indicator and is accepted, as is any other
    authority-less scheme (`mailto:`, `tag:`, ...). What is rejected is a
    relative reference (no scheme, e.g. `/api/orders`) and a scheme with
    nothing after it (`https:`), which name nothing.

    Divergence 57: the raw value is length-capped at 2048 characters BEFORE
    it is parsed, so an oversized indicator is rejected (`invalid_target`)
    rather than copied into a token claim and every log line downstream.
    """
    if value is None:
        return None
    try:
        check_len(value, name="resource", max_len=_MAX_RESOURCE_LEN)
    except LimitError as exc:
        raise OAuthError("invalid_target", exc.description, 400) from None
    split = urlsplit(value)
    # urlsplit puts an authority-less hier-part entirely in `path`, so the
    # "names something" check is netloc/path/query rather than netloc alone.
    names_something = bool(split.netloc or split.path or split.query)
    if not split.scheme or not names_something or split.fragment:
        raise OAuthError("invalid_target", _INVALID_TARGET_DESCRIPTION, 400)
    return value


def validate_resource_for_client(client: Client, config: Config, value: str | None) -> str | None:
    """`validate_resource`, then restrict to the resources the client may request.

    The permitted set is the client's own `resources` list when it is
    non-empty, otherwise the server-wide `resource_allow_list`. When neither
    is configured every syntactically valid resource is accepted (the
    default). Membership is exact string equality — no prefix, host or
    trailing-slash normalisation. An absent `resource` always passes.
    """
    resource = validate_resource(value)
    if resource is None:
        return None
    allowed = client.resource_list() or config.resource_allow_list
    if allowed and resource not in allowed:
        raise OAuthError("invalid_target", "resource is not permitted for this client", 400)
    return resource


def validate_resources_for_client(
    client: Client, config: Config, values: Sequence[object]
) -> list[str] | None:
    """Validate a LIST of `resource` indicators (RFC 8707 §2/§3).

    An ABSENT `resource` parameter yields an empty `values` and returns
    `None` (no resource requested). Anything present — including a single
    blank `resource=` — proceeds through per-item validation: a non-`str`
    or blank item is `invalid_target`, every item must satisfy
    `validate_resource_for_client` (absolute, fragment-free URI, <= 2048
    chars, and membership in the client/server allow-list), and the result
    is deduplicated preserving first-seen order.
    """
    if len(values) == 0:
        return None
    validated: list[str] = []
    for item in values:
        if not isinstance(item, str) or item == "" or item.strip() == "":
            raise OAuthError("invalid_target", _INVALID_TARGET_DESCRIPTION, 400)
        resource = validate_resource_for_client(client, config, item)
        # `validate_resource_for_client` returns `None` only for an absent
        # (None) input; every item here is a non-blank `str`, so the result
        # is always a validated `str`. Guard defensively rather than relying
        # on `assert` (which is stripped under `python -O`): a `None` here
        # would mean a blank/absent item slipped through the check above.
        if resource is None:  # pragma: no cover - unreachable by the check at :96
            raise OAuthError("invalid_target", _INVALID_TARGET_DESCRIPTION, 400)
        validated.append(resource)
    return list(dict.fromkeys(validated))
