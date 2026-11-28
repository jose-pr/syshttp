"""The Negotiate and NTLM exchange: reading a challenge and running the legs.

The transport says how one leg is sent (on the connection the challenge came
on) and this module decides what to send and when to stop. A leg is one
request carrying a token."""

from __future__ import annotations

import base64 as _base64
import binascii as _binascii
import logging as _logging
import re as _re
import typing as _ty

from ..exceptions import NegotiateUnavailableError, NegotiationError
from ..negotiate import Credentials, Negotiate, NegotiateSettings
from ._headers import peer_text

Pairs = _ty.Sequence["tuple[str, str]"]
View = _ty.Tuple[int, Pairs]
"""A reply as the exchange reads it: its status and its header fields."""

_log = _logging.getLogger("syshttp.client")

SERVER = ("WWW-Authenticate", "Authorization")
PROXY = ("Proxy-Authenticate", "Proxy-Authorization")

_QUOTED = _re.compile(r'"(?:\\.|[^"\\])*"')
_CHALLENGE = _re.compile(r"(?:^|,)\s*(Negotiate|NTLM)(?:[ \t]+([A-Za-z0-9+/=_.~-]+))?[ \t]*(?=,|$)", _re.IGNORECASE)
_SCHEMES = {"negotiate": "Negotiate", "ntlm": "NTLM"}
_NONE: _ty.Any = object()  # no first token is waiting to be sent


def challenges(pairs: Pairs, header: str) -> "list[tuple[str, str | None]]":
    """The Negotiate and NTLM challenges among the `header` fields of a reply,
    as `(scheme, token)` with the scheme as it is sent and the token still
    base64 (`None` when the challenge has none). Quoted strings of other
    challenges (`Basic realm="a, NTLM"`) are not read."""
    found: "list[tuple[str, str | None]]" = []
    name = header.lower()
    for field, value in pairs:
        if field.lower() != name:
            continue
        for match in _CHALLENGE.finditer(_QUOTED.sub('""', value)):
            found.append((_SCHEMES[match.group(1).lower()], match.group(2)))
    return found


def offered(pairs: Pairs, header: str) -> "str | None":
    """The scheme to answer, `Negotiate` before `NTLM`, or `None` when the
    reply offers neither."""
    schemes = {scheme for scheme, _ in challenges(pairs, header)}
    for scheme in ("Negotiate", "NTLM"):
        if scheme in schemes:
            return scheme
    return None


def _decode(token: "str | None", scheme: str, where: str, limit: int) -> "bytes | None":
    if token is None:
        return None
    # base64 is 4 characters per 3 bytes
    if len(token) > (limit * 4) // 3 + 4:
        raise NegotiationError("%s sent a %s token over the limit of %d bytes" % (where, scheme, limit))
    try:
        raw = _base64.b64decode(token, validate=True)
    except (_binascii.Error, ValueError):
        raise NegotiationError("%s sent a %s token that is not valid base64" % (where, scheme)) from None
    if len(raw) > limit:
        raise NegotiationError("%s sent a %s token over the limit of %d bytes" % (where, scheme, limit))
    return raw


def _token(pairs: Pairs, header: str, scheme: str) -> "str | None":
    return next((token for found, token in challenges(pairs, header) if found == scheme and token), None)


def _step(context: _ty.Any, token: "bytes | None", scheme: str, where: str) -> "bytes | None":
    try:
        return context.step(token)
    except Exception as error:
        raise NegotiationError(
            "%s authentication with %s failed (%s: %s)" % (scheme, where, type(error).__name__, peer_text(error))
        ) from error


def begin(
    negotiate: Negotiate,
    host: str,
    scheme: str,
    credentials: Credentials,
    incoming: "bytes | None",
    where: str,
    proxy: bool,
) -> "tuple[_ty.Any, bytes | None, Credentials]":
    """A context for `scheme` with `credentials` and its first token (an answer
    to `incoming`). The logon identity that yields nothing is replaced by the
    host's netrc entry, when there is one and the policy reads it; the third
    item is the credentials that made the token."""
    tried = credentials
    while True:
        try:
            context = negotiate._context(host, scheme.lower(), tried)
            return context, _step(context, incoming, scheme, where), tried
        except NegotiateUnavailableError:
            raise
        except NegotiationError:
            alternative = None
            if tried.source == "logon" and negotiate.settings().netrc:
                alternative = negotiate.netrc_credentials(host)
            if alternative is None:
                raise
            _log.info("%s gave no %s token from the logon identity: using the netrc entry", where, scheme)
            tried = alternative


def preemptive(
    negotiate: Negotiate, settings: NegotiateSettings, host: str, credentials: Credentials, where: str
) -> "tuple[_ty.Any, str] | None":
    """The context and the ``Authorization`` value of a first ``Negotiate`` leg
    to send before any challenge, or `None` when no token can be made for this
    host (the request then goes without, and a challenge is answered as usual).
    `NegotiateUnavailableError` when the library is missing."""
    try:
        context, token, _ = begin(negotiate, host, "Negotiate", credentials, None, where, False)
    except NegotiateUnavailableError:
        raise
    except NegotiationError as error:
        _log.debug("no preemptive Negotiate token for %s: %s", where, error)
        return None
    if not token or len(token) > settings.max_token:
        return None
    return context, "Negotiate " + _base64.b64encode(token).decode("ascii")


def finish_preemptive(context: _ty.Any, pairs: Pairs, status: int, where: str, limit: int) -> None:
    """Takes the closing token of a reply to a preemptive first leg that was
    not a challenge. A reply with none is a server that did not ask for
    authentication: nothing was proved, and the request did not need it."""
    if status >= 400 or getattr(context, "complete", False):
        return
    closing = _decode(_token(pairs, SERVER[0], "Negotiate"), "Negotiate", where, limit)
    if closing is None:
        return
    _step(context, closing, "Negotiate", where)
    if not getattr(context, "complete", False) and getattr(context, "negotiated_protocol", None) != "ntlm":
        raise NegotiationError("%s did not prove itself: its Negotiate token does not complete the exchange" % where)


def authenticate(
    negotiate: Negotiate,
    settings: NegotiateSettings,
    host: str,
    first: View,
    send: "_ty.Callable[[str, str], View]",
    *,
    proxy: bool,
    where: str,
    credentials: "Credentials | None" = None,
    started: _ty.Any = None,
) -> View:
    """Answers the challenge in `first` (a 401, or a 407 when `proxy`) and
    returns the reply that ended the exchange.

    `send(header, value)` sends the request again with that header, on the
    connection the challenge came on, and returns the reply. Raises
    `NegotiationError` when the credentials are refused, when the legs or a
    token pass the limits, when a token is not valid, when the library fails or
    when mutual authentication was asked for and the server did not prove
    itself; it sends no more than `settings.max_legs` requests and never
    repeats one that was answered. `credentials` is whose identity answers
    (else `negotiate.credentials(host)`; none: the reply is returned).
    `started` is the context of a first ``Negotiate`` leg already sent
    (preemptively): when `first` carries the server's token for it, the
    exchange goes on from there, else a new one begins."""
    challenge, answer = PROXY if proxy else SERVER
    limit = settings.max_token
    if started is not None and _token(first[1], challenge, "Negotiate") is None:
        started = None
    if started is not None:
        scheme, context, pending, legs = "Negotiate", started, _NONE, 1
    else:
        found = offered(first[1], challenge)
        if found is None:
            return first
        scheme = found
        credentials = credentials or negotiate.credentials(host, proxy=proxy)
        if credentials is None:
            return first
        incoming = _decode(_token(first[1], challenge, scheme), scheme, where, limit)
        context, pending, _ = begin(negotiate, host, scheme, credentials, incoming, where, proxy)
        legs = 0
    incoming = _decode(_token(first[1], challenge, scheme), scheme, where, limit)
    status = first[0]
    while True:
        if legs >= settings.max_legs:
            raise NegotiationError(
                "%s authentication with %s needed more than %d legs" % (scheme, where, settings.max_legs)
            )
        outgoing = _step(context, incoming, scheme, where) if pending is _NONE else pending
        pending = _NONE
        if not outgoing:
            raise NegotiationError("%s authentication with %s produced no token to send" % (scheme, where))
        if len(outgoing) > limit:
            raise NegotiationError(
                "%s authentication with %s made a token over the limit of %d bytes" % (scheme, where, limit)
            )
        legs += 1
        reply = send(answer, "%s %s" % (scheme, _base64.b64encode(outgoing).decode("ascii")))
        status, pairs = reply
        if status == first[0]:
            # Challenged again: more to do only when the server sent a token
            # and the context has more to say.
            incoming = _decode(_token(pairs, challenge, scheme), scheme, where, limit)
            if incoming is None or getattr(context, "complete", False):
                raise NegotiationError("%s refused the %s credentials (HTTP %d)" % (where, scheme, status))
            continue
        _finish(context, pairs, challenge, scheme, status, where, limit)
        return reply


def _finish(context: _ty.Any, pairs: Pairs, challenge: str, scheme: str, status: int, where: str, limit: int) -> None:
    """Takes the server's closing token, which proves the server to the
    client where the mechanism has mutual authentication (Kerberos). A reply of
    400 or more is the server's own answer and is not checked; NTLM has no
    closing token."""
    if status >= 400 or getattr(context, "complete", False):
        return
    closing = _decode(_token(pairs, challenge, scheme), scheme, where, limit)
    if closing is None:
        if getattr(context, "negotiated_protocol", None) == "ntlm":
            return
        raise NegotiationError("%s did not prove itself: its %s reply has no closing token" % (where, scheme))
    _step(context, closing, scheme, where)
    if not getattr(context, "complete", False) and getattr(context, "negotiated_protocol", None) != "ntlm":
        raise NegotiationError("%s did not prove itself: its %s token does not complete the exchange" % (where, scheme))
