"""The system's TLS client as an ``SSLContext`` -- what the client
(``syshttp.client``) and a curl front end both connect with.

With neither ``cafile`` nor ``capath`` the context is
``sslcontext.system_context()``: certificates are verified by the operating
system's own verifier on Python 3.10+ (CryptoAPI on Windows, the Security
framework on macOS, OpenSSL over the system's store elsewhere), so
intermediate fetching, enterprise roots and policy apply as they do for the
system's own clients; on 3.9 by OpenSSL over the default store. A server that
asks for a client certificate gets one from the OS store (Windows Personal
store and smart cards, the macOS keychains, the default PKCS#11 module), chosen
as a browser chooses, or none. A ``cafile`` / ``capath`` replaces the store: a
plain ``ssl`` context trusting only them. No ``certifi`` bundle is involved.

:func:`client_context` turns a program's own ``verify`` setting into a context,
and :func:`trust_adapter` makes a ``requests`` adapter verify with it."""

from __future__ import annotations

import errno
import logging
import os
import ssl
import time
from typing import Any, Iterable, Optional, Union

import sslcontext

_log = logging.getLogger(__name__)

__all__ = (
    "OS_CONTEXT_MAX_AGE",
    "client_context",
    "new_os_context",
    "os_ssl_context",
    "trust_adapter",
)

#: How long the shared context is reused (seconds) before it is rebuilt, so a
#: certificate added to the system store is picked up.
OS_CONTEXT_MAX_AGE = 60
_os_context: "Optional[ssl.SSLContext]" = None
_os_context_at = 0.0


def new_os_context(
    cafile: Optional[str] = None, capath: Optional[str] = None, *, client_certificates: bool = True
) -> "ssl.SSLContext":
    """A fresh verifying client context: on ``cafile`` / ``capath`` when given
    (they replace the OS store), else the system's (``sslcontext.system_context``).
    ``client_certificates=False`` never offers a certificate from the OS store:
    pass it before loading a client certificate of your own, which a store
    certificate would otherwise replace. None is offered either on a Python
    whose built-in OpenSSL cannot be reached (uv's builds)."""
    if cafile or capath:
        return sslcontext.create_context(cafile=cafile, capath=capath)
    if client_certificates:
        try:
            return sslcontext.system_context()
        except sslcontext.UnsupportedOpenSSLError as exc:
            _log.debug("no client certificate from the OS store: %s", exc)
    return sslcontext.system_context(selector=False)


def os_ssl_context() -> "ssl.SSLContext":
    """The system's ``SSLContext`` (:func:`new_os_context`), shared for
    :data:`OS_CONTEXT_MAX_AGE` seconds. Shared, because urllib3 keys its
    connection pools by the context object: one per request would never reuse
    a connection. Never load a client certificate into it: use
    :func:`new_os_context` with ``client_certificates=False``."""
    global _os_context, _os_context_at
    now = time.monotonic()
    if _os_context is None or now - _os_context_at > OS_CONTEXT_MAX_AGE:
        _os_context = new_os_context()
        _os_context_at = now
    return _os_context


def client_context(
    verify: "Union[bool, str, os.PathLike[str], ssl.SSLContext]" = True,
    *,
    bundle_variables: Iterable[str] = (),
    client_certificates: bool = True,
) -> "Optional[ssl.SSLContext]":
    """The context a client verifies with for its ``verify`` setting.

    ``True``: the CA bundle the first set (non-empty) variable of
    ``bundle_variables`` names, else the system's context
    (:func:`new_os_context`, which ``client_certificates`` is for). A path: that
    bundle, a file or an OpenSSL hashed directory. A bundle is then the only
    trust. An ``SSLContext`` is returned as it is; ``False`` gives ``None``, no
    verification. A bundle that does not exist raises ``FileNotFoundError``
    naming the path and the variable it came from.
    """
    if verify is False:
        return None
    if isinstance(verify, ssl.SSLContext):
        return verify
    if verify is True:
        for name in bundle_variables:
            value = os.environ.get(name)
            if value:
                return _bundle_context(value, name)
        return new_os_context(client_certificates=client_certificates)
    if not isinstance(verify, (str, os.PathLike)):
        raise TypeError(f"verify must be a bool, a CA bundle path or an ssl.SSLContext, not {type(verify).__name__}")
    return _bundle_context(os.fspath(verify), "verify")


def _bundle_context(path: str, source: str) -> "ssl.SSLContext":
    if os.path.isdir(path):
        return new_os_context(capath=path)
    if not os.path.isfile(path):
        # ssl's own error names neither the path nor where it came from.
        raise FileNotFoundError(errno.ENOENT, f"CA bundle from {source} not found", path)
    return new_os_context(cafile=path)


def trust_adapter(adapter: Any, context: "ssl.SSLContext") -> None:
    """Make a ``requests`` ``HTTPAdapter`` (2.32.3 or later) verify https origins
    with ``context`` alone, directly and through a proxy.

    requests would otherwise load certifi, or the bundle ``REQUESTS_CA_BUNDLE``
    names, into it. A request sent with ``verify=False`` is not verified, and
    leaves ``context`` as it is. Only this adapter changes, in place, so a
    library's own adapter keeps its retries and hooks.
    """
    pool_key = adapter.build_connection_pool_key_attributes
    cert_verify = adapter.cert_verify
    proxy_manager_for = adapter.proxy_manager_for
    # For callers that ask the pool manager for a connection themselves.
    adapter.poolmanager.connection_pool_kw["ssl_context"] = context
    for manager in adapter.proxy_manager.values():
        manager.connection_pool_kw["ssl_context"] = context

    def _pool_key(request: Any, verify: Any, cert: Any = None) -> Any:
        host_params, pool_kwargs = pool_key(request, verify, cert)
        if host_params.get("scheme") == "https":
            pool_kwargs.pop("ca_certs", None)
            pool_kwargs.pop("ca_cert_dir", None)
            # None removes the pool manager's: urllib3 would switch the shared
            # context's verification off for every request that uses it.
            pool_kwargs["ssl_context"] = None if verify is False else context
        return host_params, pool_kwargs

    def _cert_verify(conn: Any, url: str, verify: Any, cert: Any) -> None:
        # The False branch names no CA file, which urllib3 would load into the
        # context; the check is switched back on here.
        cert_verify(conn, url, False, cert)
        if verify is not False and url.lower().startswith("https"):
            conn.cert_reqs = "CERT_REQUIRED"

    def _proxy_manager_for(proxy: str, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = context
        return proxy_manager_for(proxy, **kwargs)

    adapter.build_connection_pool_key_attributes = _pool_key
    adapter.cert_verify = _cert_verify
    adapter.proxy_manager_for = _proxy_manager_for
