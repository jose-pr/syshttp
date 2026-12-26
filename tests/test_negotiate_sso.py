"""Single sign-on for Negotiate: the first token sent before any challenge, the
logon identity released only to hosts the policy allows, and a netrc entry as
the identity for the others.

The security library is a fake module placed in `sys.modules` (what pyspnego's
`client()` would be asked for is recorded), so nothing here needs a Kerberos
ticket, a domain or a changed machine setting."""

import base64
import logging
import os
import sys
import types

import pytest

from client_wire import Wire, response
from syshttp import HTTPEnv
from syshttp.client import HTTPTransport
from syshttp.exceptions import ConfigurationError, NegotiateUnavailableError, NegotiationError
from syshttp.negotiate import Negotiate, is_intranet

TIMEOUT = (5, 5)
NOWHERE = HTTPEnv(environ={})
HOST = "127.0.0.1"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class Context:
    """A security context for one handshake: `first` is its opening token,
    and it needs the server's `proof` to complete (mutual authentication) when
    `mutual`."""

    def __init__(self, fake, username, password, mutual=True):
        self.fake, self.username, self.password = fake, username, password
        self.complete = False
        self.mutual = mutual
        self.negotiated_protocol = "kerberos"
        self.seen = []

    @property
    def identity(self):
        return "logon" if self.username is None else self.username

    def step(self, token=None):
        self.seen.append(token)
        if self.username is None and self.fake.logon_fails:
            raise RuntimeError("no logon credentials")
        if token is None:
            return b"first:" + self.identity.encode()
        if token == b"proof":
            self.complete = True
            return None
        return b"next:" + token


class FakeSpnego(types.ModuleType):
    """What `import spnego` gives: `client()` records its arguments."""

    class ContextReq:
        mutual_auth = "mutual_auth"

    def __init__(self):
        super().__init__("spnego")
        self.calls = []
        self.contexts = []
        self.logon_fails = False

    def client(self, username, password, **kwargs):
        self.calls.append((username, password, kwargs))
        context = Context(self, username, password)
        self.contexts.append(context)
        return context


@pytest.fixture
def spnego(monkeypatch):
    fake = FakeSpnego()
    monkeypatch.setitem(sys.modules, "spnego", fake)
    return fake


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """No test reads the real ~/.netrc."""
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setenv("HOME", str(path))
    monkeypatch.setenv("USERPROFILE", str(path))
    monkeypatch.delenv("NETRC", raising=False)
    return path


@pytest.fixture
def transport_for():
    made = []

    def make(negotiate, **kwargs):
        kwargs.setdefault("env", NOWHERE)
        transport = HTTPTransport(proxymap={}, negotiate=negotiate, **kwargs)
        made.append(transport)
        return transport

    yield make
    for transport in made:
        transport.close()


def get(transport, url, **kwargs):
    return transport.send("GET", url, headers=kwargs.pop("headers", {}), timeout=TIMEOUT, **kwargs)


def netrc_file(tmp_path, text):
    path = tmp_path / "netrc"
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)
    return path


def proved(body=b"in"):
    """A success carrying the server's closing token, as Kerberos has."""
    return response(200, {"WWW-Authenticate": "Negotiate " + b64(b"proof")}, body)


def authorizations(wire):
    return [request.header("Authorization") for request in wire.requests]


# --- the first token goes with the first request ----------------------------------------


def test_the_first_request_carries_the_token_with_no_challenge(spnego, transport_for):
    with Wire(lambda r: response(body=b"ok")) as wire:
        reply = get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")
        assert (reply.status, reply.read()) == (200, b"ok")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:logon")]


def test_nothing_is_sent_before_a_challenge_unless_asked_for(spnego, transport_for):
    with Wire(lambda r: response(body=b"ok")) as wire:
        get(transport_for(Negotiate(HOST)), wire.url + "/")
    assert authorizations(wire) == [None] and spnego.calls == []


def test_the_setting_asks_for_it_too(spnego, transport_for):
    env = HTTPEnv(environ={"SYSHTTP_NEGOTIATE_PREEMPTIVE": "yes", "SYSHTTP_NEGOTIATE": HOST})
    with Wire() as wire:
        get(transport_for(Negotiate(env=env), env=env), wire.url + "/")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:logon")]
    with pytest.raises(ConfigurationError, match="SYSHTTP_NEGOTIATE_PREEMPTIVE"):
        Negotiate(env=HTTPEnv(environ={"SYSHTTP_NEGOTIATE_PREEMPTIVE": "maybe"})).settings()


def test_a_challenge_with_a_token_continues_on_the_same_connection(spnego, transport_for):
    def script(request):
        if request.header("Authorization") == "Negotiate " + b64(b"first:logon"):
            return response(401, {"WWW-Authenticate": "Negotiate " + b64(b"challenge")})
        return proved()

    with Wire(script) as wire:
        reply = get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")
        assert (reply.status, reply.read()) == (200, b"in")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:logon"), "Negotiate " + b64(b"next:challenge")]
    assert len({r.connection for r in wire.requests}) == 1
    assert len(spnego.contexts) == 1, "the context of the first leg is the one that answers"


def test_the_servers_closing_token_on_the_reply_is_checked(spnego, transport_for):
    def script(request):
        return response(200, {"WWW-Authenticate": "Negotiate " + b64(b"proof")}, b"in")

    with Wire(script) as wire:
        assert get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/").status == 200
    (context,) = spnego.contexts
    assert context.seen == [None, b"proof"] and context.complete


def test_a_closing_token_that_does_not_prove_the_server_is_refused(spnego, transport_for):
    def script(request):
        return response(200, {"WWW-Authenticate": "Negotiate " + b64(b"forged")}, b"in")

    with Wire(script) as wire:
        with pytest.raises(NegotiationError, match="did not prove itself"):
            get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")


def test_a_server_that_never_asked_for_authentication_is_not_an_error(spnego, transport_for):
    with Wire(lambda r: response(body=b"public")) as wire:
        reply = get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")
        assert (reply.status, reply.read()) == (200, b"public")


def test_a_server_that_wants_another_scheme_gets_its_401_and_no_second_token(spnego, transport_for):
    with Wire(lambda r: response(401, {"WWW-Authenticate": 'Basic realm="x"'})) as wire:
        assert get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/").status == 401
    assert len(wire.requests) == 1


def test_a_token_is_not_added_to_a_request_that_names_its_own_credential(spnego, transport_for):
    with Wire() as wire:
        get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/", headers={"Authorization": "Bearer t"})
    assert authorizations(wire) == ["Bearer t"] and spnego.calls == []


def test_a_body_that_cannot_be_sent_twice_gets_no_first_token(spnego, transport_for):
    with Wire() as wire:
        reply = transport_for(Negotiate(HOST, preemptive=True)).send(
            "POST", wire.url + "/", headers={}, body=iter([b"a", b"b"]), timeout=TIMEOUT
        )
        assert reply.status == 200
    assert authorizations(wire) == [None]


def test_a_logon_that_makes_no_token_sends_the_request_without_one(spnego, transport_for):
    spnego.logon_fails = True
    with Wire() as wire:
        assert get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/").status == 200
    assert authorizations(wire) == [None]


def test_a_missing_library_is_a_clear_error_before_the_request_is_sent(monkeypatch, transport_for):
    monkeypatch.setitem(sys.modules, "spnego", None)
    with Wire() as wire:
        with pytest.raises(NegotiateUnavailableError) as caught:
            get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")
        assert 'pip install "syshttp[negotiate]"' in str(caught.value)
        assert wire.requests == []
        # A host the policy does not name never needs the library.
        assert get(transport_for(Negotiate("other.example", preemptive=True)), wire.url + "/").status == 200


# --- the logon identity goes only where it is allowed ------------------------------------


def test_a_star_the_user_set_sends_the_logon_token_to_any_host(spnego, transport_for):
    with Wire() as wire:
        get(transport_for(Negotiate("*", preemptive=True)), wire.url + "/")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:logon")]


def test_an_empty_allowlist_keeps_the_logon_token_from_a_star(spnego, transport_for):
    challenged = lambda r: response(401, {"WWW-Authenticate": "Negotiate"})  # noqa: E731
    with Wire(challenged) as wire:
        assert get(transport_for(Negotiate("*", autologon=[], preemptive=True)), wire.url + "/").status == 401
    assert authorizations(wire) == [None] and spnego.calls == []


@pytest.mark.parametrize(
    "host, allowed",
    [
        ("wiki", True),
        ("wiki.example.com", False),
        ("10.1.2.3", True),
        ("172.16.0.9", True),
        ("172.32.0.9", False),
        ("192.168.1.1", True),
        ("169.254.10.10", True),
        ("127.0.0.1", True),
        ("::1", True),
        ("fd12::1", True),
        ("fe80::1", True),
        ("8.8.8.8", False),
        ("2001:db8::1", False),
        ("[fd12::1]", True),
        ("Wiki.", True),
        ("", False),
    ],
)
def test_intranet_is_a_dotless_name_or_a_local_address(host, allowed):
    assert is_intranet(host) is allowed


def test_the_intranet_option_releases_the_logon_identity_to_intranet_hosts_only():
    negotiate = Negotiate("*", intranet=True)
    assert negotiate.credentials("wiki").source == "logon"
    assert negotiate.credentials("10.0.0.5").source == "logon"
    assert negotiate.credentials("www.example.com").wildcard == "the hosts argument"
    assert Negotiate("*", autologon=[], intranet=True).credentials("www.example.com") is None


def test_the_allowlist_is_what_the_lists_hold():
    negotiate = Negotiate("wiki.example.com, *.corp.example, other.test")
    for host in ("wiki.example.com", "a.corp.example", "OTHER.test"):
        assert negotiate.credentials(host).source == "logon"
    assert negotiate.credentials("corp.example") is None, "*.suffix is every host below it, not the domain"
    assert negotiate.credentials("elsewhere.example") is None
    assert Negotiate(proxies="gw.example").credentials("gw.example", proxy=True).source == "logon"
    assert Negotiate(proxies="gw.example").credentials("gw.example") is None
    star = Negotiate("*").credentials("anywhere.example")
    assert (star.source, star.wildcard) == ("logon", "the hosts argument"), "a * the user set releases it"
    proxy = Negotiate(proxies="*").credentials("gw.example", proxy=True)
    assert (proxy.source, proxy.wildcard) == ("logon", "the proxies argument")


def test_an_allowlist_of_its_own_narrows_the_lists():
    negotiate = Negotiate("*", autologon="*.corp.example")
    assert negotiate.credentials("a.corp.example").source == "logon"
    assert negotiate.credentials("a.other.example") is None
    assert Negotiate("a.example", autologon=[]).credentials("a.example") is None


def test_the_settings_name_the_allowlist_and_the_intranet():
    env = HTTPEnv(
        environ={
            "SYSHTTP_NEGOTIATE": "*",
            "SYSHTTP_NEGOTIATE_AUTOLOGON": "*.corp.example",
            "SYSHTTP_NEGOTIATE_INTRANET": "1",
        }
    )
    negotiate = Negotiate(env=env)
    settings = negotiate.settings()
    assert (settings.autologon, settings.intranet) == (("*.corp.example",), True)
    assert negotiate.credentials("x.corp.example").source == "logon"
    assert negotiate.credentials("wiki").source == "logon"
    assert negotiate.credentials("www.example.com") is None
    with pytest.raises(ConfigurationError, match="SYSHTTP_NEGOTIATE_INTRANET"):
        Negotiate(env=HTTPEnv(environ={"SYSHTTP_NEGOTIATE_INTRANET": "sometimes"})).settings()


def test_an_explicit_identity_goes_to_every_listed_host(spnego, transport_for):
    negotiate = Negotiate("*", username="DOM\\ann", password="pw", preemptive=True)
    assert negotiate.credentials("www.example.com").source == "explicit"
    with Wire() as wire:
        get(transport_for(negotiate), wire.url + "/")
    assert spnego.calls[0][:2] == ("DOM\\ann", "pw")


def test_a_host_only_a_star_covers_is_logged_once_as_information(spnego, transport_for, caplog):
    negotiate = Negotiate("*", autologon="*", preemptive=True)
    assert negotiate.credentials("anywhere.example").wildcard == "the autologon argument"
    with Wire() as wire, caplog.at_level(logging.INFO, logger="syshttp.client"):
        transport = transport_for(negotiate)
        get(transport, wire.url + "/")
        get(transport, wire.url + "/again")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:logon")] * 2
    noted = [r for r in caplog.records if r.getMessage().startswith("the logon identity goes to")]
    assert len(noted) == 1 and HOST in noted[0].getMessage() and "autologon" in noted[0].getMessage()
    assert noted[0].levelno == logging.INFO
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_host_the_lists_name_is_not_logged(spnego, transport_for, caplog):
    with Wire() as wire, caplog.at_level(logging.INFO, logger="syshttp.client"):
        get(transport_for(Negotiate(HOST, preemptive=True)), wire.url + "/")
    assert not [r for r in caplog.records if "logon identity" in r.getMessage()]


def test_the_setting_that_allows_every_host_is_named_in_the_log(spnego, transport_for, caplog):
    env = HTTPEnv(
        environ={"SYSHTTP_NEGOTIATE": "*", "SYSHTTP_NEGOTIATE_AUTOLOGON": "*", "SYSHTTP_NEGOTIATE_PREEMPTIVE": "1"}
    )
    with Wire() as wire, caplog.at_level(logging.INFO, logger="syshttp.client"):
        get(transport_for(Negotiate(env=env), env=env), wire.url + "/")
    assert any("SYSHTTP_NEGOTIATE_AUTOLOGON" in r.getMessage() for r in caplog.records)
    only = HTTPEnv(environ={"SYSHTTP_NEGOTIATE": "*"})
    assert Negotiate(env=only).credentials("anywhere.example").wildcard == "SYSHTTP_NEGOTIATE"


def test_a_reactive_challenge_is_answered_only_for_an_allowed_host(spnego, transport_for):
    def script(request):
        if request.header("Authorization") is None:
            return response(401, {"WWW-Authenticate": "Negotiate"})
        return proved()

    with Wire(script) as wire:
        assert get(transport_for(Negotiate("*", autologon=[])), wire.url + "/").status == 401
        assert spnego.calls == []
        assert get(transport_for(Negotiate("*", autologon=[], intranet=True)), wire.url + "/").status == 200
    assert spnego.calls[0][:2] == (None, None)


# --- a netrc entry is the identity for the others ----------------------------------------


def test_a_host_the_logon_identity_is_not_released_to_uses_its_netrc_entry(spnego, transport_for, tmp_path):
    path = netrc_file(
        tmp_path, "machine %s login bob@CORP.EXAMPLE password s3cret\ndefault login x password y\n" % HOST
    )
    env = HTTPEnv(environ={"NETRC": str(path)})
    negotiate = Negotiate("*", autologon=[], preemptive=True, env=env)
    with Wire() as wire:
        get(transport_for(negotiate, env=env), wire.url + "/")
    assert spnego.calls[0][:2] == ("bob@CORP.EXAMPLE", "s3cret")
    assert authorizations(wire) == ["Negotiate " + b64(b"first:bob@CORP.EXAMPLE")]
    credentials = negotiate.credentials(HOST)
    assert (credentials.source, credentials.username) == ("netrc", "bob@CORP.EXAMPLE")
    assert "s3cret" not in repr(credentials) and "s3cret" not in repr(negotiate)


def test_the_default_entry_of_the_netrc_file_is_never_used(tmp_path):
    path = netrc_file(tmp_path, "default login x password y\n")
    assert Negotiate("*", autologon=[], env=HTTPEnv(environ={"NETRC": str(path)})).credentials("host.example") is None


def test_netrc_is_looked_up_in_the_home_directory_without_the_variable(home):
    (home / ".netrc").write_bytes(b"machine h.example login u password p\n")
    os.chmod(home / ".netrc", 0o600)
    assert Negotiate("*", autologon=[], env=NOWHERE).credentials("h.example").username == "u"


def test_the_logon_identity_wins_where_it_is_allowed(tmp_path):
    path = netrc_file(tmp_path, "machine %s login u password p\n" % HOST)
    negotiate = Negotiate(HOST, env=HTTPEnv(environ={"NETRC": str(path)}))
    assert negotiate.credentials(HOST).source == "logon"


def test_netrc_can_be_turned_off(tmp_path):
    path = netrc_file(tmp_path, "machine h.example login u password p\n")
    env = HTTPEnv(environ={"NETRC": str(path)})
    assert Negotiate("*", autologon=[], netrc=False, env=env).credentials("h.example") is None
    off = HTTPEnv(environ={"NETRC": str(path), "SYSHTTP_NEGOTIATE_NETRC": "0"})
    assert Negotiate("*", autologon=[], env=off).credentials("h.example") is None


def test_a_logon_that_makes_no_token_falls_back_to_the_netrc_entry(spnego, transport_for, tmp_path):
    spnego.logon_fails = True
    path = netrc_file(tmp_path, "machine %s login bob password pw\n" % HOST)
    env = HTTPEnv(environ={"NETRC": str(path)})
    with Wire() as wire:
        get(transport_for(Negotiate(HOST, preemptive=True, env=env), env=env), wire.url + "/")
    assert [call[:2] for call in spnego.calls] == [(None, None), ("bob", "pw")]
    assert authorizations(wire) == ["Negotiate " + b64(b"first:bob")]


def test_a_challenge_is_answered_with_the_netrc_entry_too(spnego, transport_for, tmp_path):
    def script(request):
        if request.header("Authorization") is None:
            return response(401, {"WWW-Authenticate": "Negotiate"})
        return proved()

    path = netrc_file(tmp_path, "machine %s login bob password pw\n" % HOST)
    env = HTTPEnv(environ={"NETRC": str(path)})
    with Wire(script) as wire:
        assert get(transport_for(Negotiate("*", autologon=[], env=env), env=env), wire.url + "/").status == 200
    assert spnego.calls[0][:2] == ("bob", "pw")


def test_a_netrc_file_that_cannot_be_parsed_is_logged_and_skipped(tmp_path, caplog):
    path = netrc_file(tmp_path, "machine\n")
    negotiate = Negotiate("*", autologon=[], env=HTTPEnv(environ={"NETRC": str(path)}))
    with caplog.at_level(logging.WARNING, logger="syshttp.negotiate"):
        assert negotiate.credentials("h.example") is None
        assert negotiate.credentials("h.example") is None
    assert len([r for r in caplog.records if "netrc" in r.getMessage()]) == 1


def test_the_netrc_file_is_only_read(tmp_path):
    path = netrc_file(tmp_path, "machine h.example login u password p\n")
    before = (path.read_bytes(), path.stat().st_mtime_ns)
    Negotiate("*", autologon=[], env=HTTPEnv(environ={"NETRC": str(path)})).credentials("h.example")
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before
