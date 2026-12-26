"""Negotiate (SPNEGO) and NTLM authentication: which servers and proxies a
client answers a challenge for, with whose credentials, and the tokens.

Nothing here is on by default. ``HTTPTransport`` (and so ``HTTPClient`` and
``fetch``) answers a ``401`` with ``WWW-Authenticate: Negotiate`` or ``NTLM``,
or a ``407`` with ``Proxy-Authenticate``, only for a host the settings name,
and only with the ``negotiate`` extra installed (``pip install
"syshttp[negotiate]"``: pyspnego, which speaks SSPI on Windows, GSSAPI
(Kerberos) where ``gssapi`` is installed, and NTLM itself).

Settings are read through an :class:`~syshttp.env.HTTPEnv`, each name under
each of its prefixes; below they are named as written. An explicit argument of
:class:`Negotiate` beats the variable, which beats the default.

``SYSHTTP_NEGOTIATE``
    The servers whose challenge is answered: a comma list of host names, a
    ``*.suffix`` for every host below a domain, ``*`` for every host. Unset:
    none.
``SYSHTTP_PROXY_NEGOTIATE``
    The same for proxies, by the proxy's host.
``SYSHTTP_NEGOTIATE_USER`` and ``SYSHTTP_NEGOTIATE_PASSWORD`` (a secret)
    An explicit identity (``DOMAIN\\user`` or ``user@REALM``) for every host
    the lists allow. Both or neither; unset, the logon session's identity
    (SSPI) or the Kerberos credential cache is used.
``SYSHTTP_NEGOTIATE_AUTOLOGON``
    The hosts the logon identity (SSPI's current user, the Kerberos credential
    cache) is released to, as a comma list like the two above. Unset: the
    hosts the lists above name, but not ``*``: a ``*`` answers every host's
    challenge and releases the logon identity to none of them. ``*`` here
    releases it to every host a list names, and is logged as a warning.
``SYSHTTP_NEGOTIATE_INTRANET``
    A boolean: also release the logon identity to a host a list names that
    is intranet, a name with no dot or a loopback, link-local, RFC 1918 or
    unique-local address. Off by default.
``SYSHTTP_NEGOTIATE_NETRC``
    A boolean (default on): a host a list names but the logon identity is not
    released to, or for which the logon identity yields no token, uses the
    ``login`` and ``password`` ``NETRC`` (else ``~/.netrc``) holds for that
    exact host name. The file is only read; its ``default`` entry is never used.
``SYSHTTP_NEGOTIATE_PREEMPTIVE``
    A boolean: send the first ``Negotiate`` token with the first request to a
    server that is answered and has an identity, without waiting for a ``401``.
    Off by default.
``SYSHTTP_NEGOTIATE_PLAIN_HTTP``
    A boolean: also authenticate over plain http to a host that is not
    loopback. Off by default; on, each such host is logged as a warning.
``SYSHTTP_NEGOTIATE_MAX_LEGS``
    Most authenticated requests of one handshake (default
    :data:`DEFAULT_MAX_LEGS`).
``SYSHTTP_NEGOTIATE_MAX_TOKEN``
    Most bytes of one token, sent or received (default
    :data:`DEFAULT_MAX_TOKEN`).
"""

from __future__ import annotations

import dataclasses
import ipaddress
import logging
import netrc as _netrc
import os as _os
import typing as _ty

from .env import HTTPEnv
from .exceptions import ConfigurationError, NegotiateUnavailableError, NegotiationError

__all__ = (
    "DEFAULT_MAX_LEGS",
    "DEFAULT_MAX_TOKEN",
    "NEGOTIATE",
    "NEGOTIATE_AUTOLOGON",
    "NEGOTIATE_INTRANET",
    "NEGOTIATE_MAX_LEGS",
    "NEGOTIATE_MAX_TOKEN",
    "NEGOTIATE_NETRC",
    "NEGOTIATE_PASSWORD",
    "NEGOTIATE_PLAIN_HTTP",
    "NEGOTIATE_PREEMPTIVE",
    "NEGOTIATE_USER",
    "PROXY_NEGOTIATE",
    "Credentials",
    "Negotiate",
    "NegotiateSettings",
    "has_negotiate",
    "is_intranet",
)

NEGOTIATE = "SYSHTTP_NEGOTIATE"
PROXY_NEGOTIATE = "SYSHTTP_PROXY_NEGOTIATE"
NEGOTIATE_USER = "SYSHTTP_NEGOTIATE_USER"
NEGOTIATE_PASSWORD = "SYSHTTP_NEGOTIATE_PASSWORD"
NEGOTIATE_PLAIN_HTTP = "SYSHTTP_NEGOTIATE_PLAIN_HTTP"
NEGOTIATE_MAX_LEGS = "SYSHTTP_NEGOTIATE_MAX_LEGS"
NEGOTIATE_MAX_TOKEN = "SYSHTTP_NEGOTIATE_MAX_TOKEN"
NEGOTIATE_AUTOLOGON = "SYSHTTP_NEGOTIATE_AUTOLOGON"
NEGOTIATE_INTRANET = "SYSHTTP_NEGOTIATE_INTRANET"
NEGOTIATE_NETRC = "SYSHTTP_NEGOTIATE_NETRC"
NEGOTIATE_PREEMPTIVE = "SYSHTTP_NEGOTIATE_PREEMPTIVE"
NETRC = "NETRC"

_log = logging.getLogger("syshttp.negotiate")

DEFAULT_MAX_LEGS = 5
"""Authenticated requests one handshake may send. NTLM takes two, Kerberos
one or two."""

DEFAULT_MAX_TOKEN = 65536
"""Bytes of one token, sent or received: the size of the header line
`http.client` reads."""

INSTALL = 'pip install "syshttp[negotiate]"'

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")
_PROTOCOLS = ("negotiate", "ntlm")


def has_negotiate() -> bool:
    """Whether the library behind Negotiate and NTLM imports (the
    ``negotiate`` extra is installed and works)."""
    try:
        _spnego()
    except NegotiateUnavailableError:
        return False
    return True


def _spnego() -> _ty.Any:
    """The pyspnego module; `NegotiateUnavailableError` naming the extra when it
    is missing, and the import's own error when it is there and fails."""
    try:
        import spnego
    except ModuleNotFoundError as error:
        if error.name not in ("spnego", None) and not str(error.name).startswith("spnego."):
            raise NegotiateUnavailableError(
                "Negotiate cannot load pyspnego: %s is missing (%s)" % (error.name, INSTALL)
            ) from error
        raise NegotiateUnavailableError("Negotiate and NTLM need the 'negotiate' extra: %s" % INSTALL) from None
    except ImportError as error:
        raise NegotiateUnavailableError(
            "Negotiate cannot load pyspnego although it is installed (%s: %s)" % (type(error).__name__, error)
        ) from error
    return spnego


def is_loopback(host: str) -> bool:
    """Whether `host` is `localhost` or a loopback address."""
    host = host.strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


_INTRANET_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)


def is_intranet(host: str) -> bool:
    """Whether `host` is on the local network by its form: a name with no dot,
    or a loopback, link-local, RFC 1918 or unique-local address. A name with a
    dot is not, whatever it resolves to."""
    host = host.strip().strip("[]").rstrip(".").lower()
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return "." not in host
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in net for net in _INTRANET_NETWORKS if net.version == address.version)


def _canonical(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def _pattern(text: str, source: str, error: _ty.Type[ValueError]) -> str:
    pattern = _canonical(text)
    bare = pattern[2:] if pattern.startswith("*.") else pattern
    if pattern != "*" and (not bare or "*" in bare or any(ch.isspace() or ch in "/@,;" for ch in bare)):
        raise error("%s lists host names, '*.suffix' or '*', not %r" % (source, text))
    return pattern


def _patterns(value: "str | _ty.Iterable[str]", source: str, error: _ty.Type[ValueError]) -> "tuple[str, ...]":
    if isinstance(value, str):
        value = value.split(",")
    found: "list[str]" = []
    for item in value:
        if not isinstance(item, str):
            raise TypeError("%s lists host names" % source)
        if item.strip():
            pattern = _pattern(item, source, error)
            if pattern not in found:
                found.append(pattern)
    return tuple(found)


def _matches(patterns: "tuple[str, ...]", host: str) -> bool:
    host = _canonical(host)
    for pattern in patterns:
        if pattern == "*" or pattern == host:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]) and len(host) > len(pattern) - 1:
            return True
    return False


def _flag(value: str, variable: str) -> bool:
    lowered = value.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ConfigurationError("%s must be one of %s, not %r" % (variable, "/".join(_TRUE + _FALSE), value))


def _count(value: str, variable: str, minimum: int) -> int:
    try:
        number = int(value)
    except ValueError:
        number = minimum - 1
    if number < minimum:
        raise ConfigurationError("%s must be a whole number of %d or more, not %r" % (variable, minimum, value))
    return number


@dataclasses.dataclass(frozen=True)
class NegotiateSettings:
    """What a :class:`Negotiate` decides by, read once: the host patterns
    answered for servers and for proxies, whether plain http to a host that is
    not loopback is allowed, the leg and token limits, and whether an explicit
    identity is set (never the identity itself)."""

    hosts: "tuple[str, ...]"
    proxies: "tuple[str, ...]"
    plain_http: bool
    max_legs: int
    max_token: int
    explicit_credentials: bool
    autologon: "tuple[str, ...] | None" = None
    intranet: bool = False
    netrc: bool = True
    preemptive: bool = False


@dataclasses.dataclass(frozen=True)
class Credentials:
    """Whose identity answers a host's challenge: `source` is ``"explicit"``
    (`username` and `password` given), ``"logon"`` (the logon session or
    credential cache; no name or password here) or ``"netrc"``. `wildcard`
    names the setting whose ``*`` released the logon identity to a host no
    list names, else ``None``. The password is in no `repr()`."""

    source: str
    username: "str | None" = None
    password: "str | None" = dataclasses.field(default=None, repr=False)
    wildcard: "str | None" = None


class Negotiate:
    """The Negotiate and NTLM policy of a transport: which hosts and proxies
    it answers a challenge for, and with which identity.

    `hosts` and `proxies` are comma lists or iterables of host names
    (``*.suffix`` for a domain, ``*`` for all); `username` and `password` an
    explicit identity, both or neither; `plain_http` allows a host that is not
    loopback over plain http; `max_legs` and `max_token` bound a handshake.

    The logon identity (SSPI's user, the credential cache) is released only to
    a host in `autologon` (default: what `hosts` or `proxies` lists, a ``*``
    included) and, with `intranet`, to an intranet host (:func:`is_intranet`);
    a host only a ``*`` covers is logged once, at INFO. For another listed host, an identity of `username` and
    `password` or, with `netrc` (default on), the ``NETRC`` file's entry for
    that host answers; with none the challenge is not answered. `preemptive`
    sends the first token with the first request instead of after a ``401``.

    An
    argument left at `None` reads its variable (see the module), then the
    default, at each use. A caller's bad argument is `ValueError` or
    `TypeError`; a bad variable is `ConfigurationError` naming it.

    The password is held and never shown: not in `repr()`, a message or a log.
    Nothing is read, imported or sent until a server or proxy challenges."""

    def __init__(
        self,
        hosts: "str | _ty.Iterable[str] | None" = None,
        proxies: "str | _ty.Iterable[str] | None" = None,
        *,
        username: "str | None" = None,
        password: "str | None" = None,
        plain_http: "bool | None" = None,
        max_legs: "int | None" = None,
        max_token: "int | None" = None,
        autologon: "str | _ty.Iterable[str] | None" = None,
        intranet: "bool | None" = None,
        netrc: "bool | None" = None,
        preemptive: "bool | None" = None,
        env: "HTTPEnv | None" = None,
    ):
        self._autologon = None if autologon is None else _patterns(autologon, "autologon", ValueError)
        for name, flag in (("intranet", intranet), ("netrc", netrc), ("preemptive", preemptive)):
            if flag is not None and not isinstance(flag, bool):
                raise TypeError("%s is a bool" % name)
        self._intranet = intranet
        self._netrc = netrc
        self._preemptive = preemptive
        self._netrc_seen: "dict[str, tuple[object, _ty.Any]]" = {}
        self._hosts = None if hosts is None else _patterns(hosts, "hosts", ValueError)
        self._proxies = None if proxies is None else _patterns(proxies, "proxies", ValueError)
        if (username is None) != (password is None):
            raise ValueError("username and password are given together or not at all")
        for name, value in (("username", username), ("password", password)):
            if value is not None:
                if not isinstance(value, str):
                    raise TypeError("%s is a str" % name)
                if any(ch in value for ch in "\r\n\0"):
                    raise ValueError("%s contains a carriage return, line feed or NUL character" % name)
        if plain_http is not None and not isinstance(plain_http, bool):
            raise TypeError("plain_http is a bool")
        for name, limit in (("max_legs", max_legs), ("max_token", max_token)):
            if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
                raise ValueError("%s is a whole number of 1 or more" % name)
        self._username = username
        self._password = password
        self._plain_http = plain_http
        self._max_legs = max_legs
        self._max_token = max_token
        self._env = HTTPEnv() if env is None else env

    def __repr__(self) -> str:
        return "Negotiate(hosts=%r, proxies=%r, credentials=%s)" % (
            self._hosts,
            self._proxies,
            "explicit" if self._username is not None else "logon",
        )

    def _variable(self, setting: str) -> str:
        found = self._env.find(setting)
        return found[0] if found else self._env.name(setting)

    def _identity(self) -> "tuple[str, str] | None":
        if self._username is not None:
            return self._username, _ty.cast(str, self._password)
        user = self._env.find(NEGOTIATE_USER)
        secret = self._env.find(NEGOTIATE_PASSWORD)
        if user is None and secret is None:
            return None
        if user is None or secret is None:
            raise ConfigurationError(
                "%s and %s are set together or not at all"
                % (self._variable(NEGOTIATE_USER), self._variable(NEGOTIATE_PASSWORD))
            )
        for found in (user, secret):
            if any(ch in found[1] for ch in "\r\n\0"):
                raise ConfigurationError("%s contains a carriage return, line feed or NUL character" % found[0])
        return user[1], secret[1]

    def _listed(self, given: "tuple[str, ...] | None", setting: str) -> "tuple[str, ...]":
        if given is not None:
            return given
        found = self._env.find(setting)
        return () if found is None else _patterns(found[1], found[0], ConfigurationError)

    def _flag(self, given: "bool | None", setting: str, default: bool) -> bool:
        if given is not None:
            return given
        found = self._env.find(setting)
        return _flag(found[1], found[0]) if found else default

    def _autologon_setting(self) -> "tuple[str, ...] | None":
        return (
            self._listed(self._autologon, NEGOTIATE_AUTOLOGON)
            if self._autologon is not None or self._env.find(NEGOTIATE_AUTOLOGON)
            else None
        )

    def settings(self) -> NegotiateSettings:
        """The policy as it reads now: the arguments, else the variables, else
        the defaults. `ConfigurationError` for a variable that cannot be used."""
        plain = self._plain_http
        if plain is None:
            found = self._env.find(NEGOTIATE_PLAIN_HTTP)
            plain = _flag(found[1], found[0]) if found else False
        legs, token = self._max_legs, self._max_token
        if legs is None:
            found = self._env.find(NEGOTIATE_MAX_LEGS)
            legs = _count(found[1], found[0], 1) if found else DEFAULT_MAX_LEGS
        if token is None:
            found = self._env.find(NEGOTIATE_MAX_TOKEN)
            token = _count(found[1], found[0], 1) if found else DEFAULT_MAX_TOKEN
        return NegotiateSettings(
            hosts=self._listed(self._hosts, NEGOTIATE),
            proxies=self._listed(self._proxies, PROXY_NEGOTIATE),
            plain_http=plain,
            max_legs=legs,
            max_token=token,
            explicit_credentials=self._identity() is not None,
            autologon=self._autologon_setting(),
            intranet=self._flag(self._intranet, NEGOTIATE_INTRANET, False),
            netrc=self._flag(self._netrc, NEGOTIATE_NETRC, True),
            preemptive=self._flag(self._preemptive, NEGOTIATE_PREEMPTIVE, False),
        )

    def wants(self, host: str, *, proxy: bool = False) -> bool:
        """Whether a challenge from `host` (a proxy's host when `proxy`) is
        answered."""
        settings = self.settings()
        return _matches(settings.proxies if proxy else settings.hosts, host)

    def credentials(self, host: str, *, proxy: bool = False) -> "Credentials | None":
        """Whose identity answers a challenge from `host` (a proxy's host when
        `proxy`), or `None` when it is not answered: the lists do not name
        the host, or they do and there is neither an explicit identity, a
        host the logon identity may go to, nor a ``NETRC`` entry. In that order
        of preference."""
        settings = self.settings()
        listed = settings.proxies if proxy else settings.hosts
        if not _matches(listed, host):
            return None
        identity = self._identity()
        if identity is not None:
            return Credentials("explicit", *identity)
        released = settings.autologon
        if released is None:
            released = listed
        named = _matches(tuple(item for item in released if item != "*"), host)
        if named or (settings.intranet and is_intranet(host)):
            return Credentials("logon")
        if _matches(released, host):
            if settings.autologon is not None:
                cause = "the autologon argument" if self._autologon is not None else self._variable(NEGOTIATE_AUTOLOGON)
            elif (self._proxies if proxy else self._hosts) is not None:
                cause = "the proxies argument" if proxy else "the hosts argument"
            else:
                cause = self._variable(PROXY_NEGOTIATE if proxy else NEGOTIATE)
            return Credentials("logon", wildcard=cause)
        return self.netrc_credentials(host) if settings.netrc else None

    def netrc_credentials(self, host: str) -> "Credentials | None":
        """The ``login`` and ``password`` of the ``NETRC`` file's entry for
        `host` (not its ``default`` entry), else `None`. The file is read,
        never written; one that cannot be read or parsed is logged and
        skipped."""
        found = self._env.find(NETRC)
        path = found[1] if found else _os.path.join(_os.path.expanduser("~"), ".netrc")
        try:
            stat = _os.stat(path)
        except OSError:
            if found is None and _os.name == "nt":
                path = _os.path.join(_os.path.expanduser("~"), "_netrc")
                try:
                    stat = _os.stat(path)
                except OSError:
                    return None
            else:
                return None
        stamp = (stat.st_mtime_ns, stat.st_size)
        cached = self._netrc_seen.get(path)
        if cached is not None and cached[0] == stamp:
            parsed = cached[1]
        else:
            try:
                parsed = _netrc.netrc(path)
            except (OSError, _netrc.NetrcParseError) as error:
                _log.warning("the netrc file %s is not used (%s: %s)", path, type(error).__name__, error)
                parsed = None
            self._netrc_seen[path] = (stamp, parsed)
        if parsed is None:
            return None
        entry = parsed.hosts.get(_canonical(host)) or parsed.hosts.get(host)
        if not entry or not entry[0] or not entry[2]:
            return None
        return Credentials("netrc", entry[0], entry[2])

    def _context(self, host: str, protocol: str, credentials: "Credentials | None" = None) -> _ty.Any:
        """A pyspnego client context for ``HTTP/<host>``, speaking `protocol`
        (``negotiate`` or ``ntlm``), asking for mutual authentication where the
        mechanism has it. Explicit credentials when set, else the logon
        session or credential cache. `NegotiateUnavailableError` without
        pyspnego, `NegotiationError` when it cannot make a context."""
        if protocol not in _PROTOCOLS:
            raise ValueError("protocol is 'negotiate' or 'ntlm'")
        spnego = _spnego()
        if credentials is None:
            credentials = self.credentials(host)
        if credentials is not None and credentials.source != "logon":
            username, password = credentials.username, credentials.password
        else:
            username = password = None
        try:
            return spnego.client(
                username,
                password,
                hostname=host.strip("[]"),
                service="HTTP",
                protocol=protocol,
                context_req=spnego.ContextReq.mutual_auth,
            )
        except Exception as error:
            raise NegotiationError(
                "%s authentication for %s could not start (%s: %s)" % (protocol, host, type(error).__name__, error)
            ) from error
