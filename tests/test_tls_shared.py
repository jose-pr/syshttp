"""`tls.client_context` and `tls.trust_adapter`: what a program with its own
`verify` setting, and a `requests` session of its own, verify with.

The server is a loopback HTTPS server with a certificate from the test CA
(tests/pki); no operating system store holds that CA."""

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
import requests.adapters
import sslcontext

from syshttp import tls

from pki import DATA

CA = str(DATA / "ca.pem")
VARIABLES = ("FIRST_CA_BUNDLE", "SECOND_CA_BUNDLE")


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    for name in (*VARIABLES, "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")


class _Hello(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(DATA / "server.pem", DATA / "server.key")

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # a client that refuses the certificate hangs up

    httpd = Server(("127.0.0.1", 0), _Hello)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "https://127.0.0.1:%d/" % httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def trusting():
    """A session whose https adapter verifies with a context; closed after the test."""
    sessions = []

    def make(context, adapter=None):
        session = requests.Session()
        sessions.append(session)
        adapter = adapter or requests.adapters.HTTPAdapter()
        session.mount("https://", adapter)
        tls.trust_adapter(adapter, context)
        return session

    yield make
    for session in sessions:
        session.close()


def _accepts(session, url, **options):
    try:
        return session.get(url, timeout=10, **options).content == b"hello"
    except requests.exceptions.SSLError:
        return False


# ---- client_context ----------------------------------------------------------


def test_true_is_the_system_context(monkeypatch):
    asked = []
    marker = ssl.create_default_context()
    monkeypatch.setattr(tls, "new_os_context", lambda **options: asked.append(options) or marker)
    assert tls.client_context() is marker
    assert tls.client_context(client_certificates=False) is marker
    assert asked == [{"client_certificates": True}, {"client_certificates": False}]


def test_a_variable_is_read_only_when_it_is_named(monkeypatch, tmp_path):
    marker = ssl.create_default_context()
    monkeypatch.setattr(tls, "new_os_context", lambda **options: marker)
    monkeypatch.setenv("FIRST_CA_BUNDLE", str(tmp_path / "absent.pem"))
    assert tls.client_context() is marker
    with pytest.raises(FileNotFoundError, match="FIRST_CA_BUNDLE") as caught:
        tls.client_context(bundle_variables=VARIABLES)
    assert caught.value.filename == str(tmp_path / "absent.pem")


def test_the_first_variable_with_a_value_wins(server, trusting, monkeypatch, tmp_path):
    monkeypatch.setenv("FIRST_CA_BUNDLE", "")
    monkeypatch.setenv("SECOND_CA_BUNDLE", CA)
    assert _accepts(trusting(tls.client_context(bundle_variables=VARIABLES)), server)
    monkeypatch.setenv("FIRST_CA_BUNDLE", str(tmp_path / "absent.pem"))
    with pytest.raises(FileNotFoundError, match="FIRST_CA_BUNDLE"):
        tls.client_context(bundle_variables=VARIABLES)


def test_a_path_wins_over_the_variables(server, trusting, monkeypatch, tmp_path):
    monkeypatch.setenv("FIRST_CA_BUNDLE", str(tmp_path / "absent.pem"))
    assert _accepts(trusting(tls.client_context(DATA / "ca.pem", bundle_variables=VARIABLES)), server)


def test_a_directory_is_a_hashed_one(tmp_path):
    context = tls.client_context(tmp_path)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.get_ca_certs() == []


def test_a_missing_path_is_named(tmp_path):
    with pytest.raises(FileNotFoundError, match="verify") as caught:
        tls.client_context(str(tmp_path / "absent.pem"))
    assert caught.value.filename == str(tmp_path / "absent.pem")


def test_a_context_and_false_pass_through(monkeypatch):
    monkeypatch.setenv("FIRST_CA_BUNDLE", "absent.pem")
    mine = ssl.create_default_context()
    assert tls.client_context(mine, bundle_variables=VARIABLES) is mine
    assert tls.client_context(False, bundle_variables=VARIABLES) is None


@pytest.mark.parametrize("value", [None, 1, 0, b"ca.pem"])
def test_another_type_is_refused(value):
    with pytest.raises(TypeError, match="verify"):
        tls.client_context(value)


@pytest.mark.parametrize("build", [lambda: tls.new_os_context(cafile=CA), lambda: tls.client_context(CA)])
def test_a_bundle_is_checked_without_strict_rules(build):
    assert not build().verify_flags & ssl.VERIFY_X509_STRICT


# ---- trust_adapter -----------------------------------------------------------


def test_the_context_decides_and_certifi_does_not(server, trusting, monkeypatch):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", CA)
    with requests.Session() as stock:
        assert _accepts(stock, server)
    empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    assert not _accepts(trusting(empty), server)
    assert not _accepts(trusting(empty), server, verify=CA)
    assert empty.cert_store_stats()["x509"] == 0
    assert _accepts(trusting(tls.client_context(CA)), server)


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")
def test_an_unverified_request_leaves_the_context_verifying(server, trusting):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    session = trusting(context)
    assert _accepts(session, server, verify=False)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert not _accepts(session, server)


def test_an_adapter_in_use_is_changed_too(server, trusting):
    adapter = requests.adapters.HTTPAdapter()
    adapter.proxy_manager_for("http://proxy.invalid:3128")
    context = tls.client_context(CA)
    session = trusting(context, adapter)
    managers = [adapter.poolmanager, *adapter.proxy_manager.values()]
    managers.append(adapter.proxy_manager_for("http://other.invalid:3128"))
    assert [manager.connection_pool_kw["ssl_context"] for manager in managers] == [context] * 3
    assert _accepts(session, server)


@pytest.mark.parametrize("verify, expected", [(True, True), (CA, True), (False, False)])
def test_a_proxied_origin_is_verified_with_the_context(verify, expected):
    adapter = requests.adapters.HTTPAdapter()
    context = tls.client_context(CA)
    tls.trust_adapter(adapter, context)
    request = requests.Request("GET", "https://origin.invalid/").prepare()
    pool = adapter.get_connection_with_tls_context(request, verify, proxies={"https": "http://proxy.invalid:3128"})
    adapter.cert_verify(pool, request.url, verify, None)
    assert pool.proxy is not None
    assert (pool.conn_kw.get("ssl_context") is context) is expected
    assert (pool.cert_reqs, pool.ca_certs, pool.ca_cert_dir) == (
        "CERT_REQUIRED" if expected else "CERT_NONE",
        None,
        None,
    )


def test_the_newer_context_wins(server, trusting):
    adapter = requests.adapters.HTTPAdapter()
    session = trusting(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), adapter)
    assert not _accepts(session, server)
    tls.trust_adapter(adapter, tls.client_context(CA))
    assert _accepts(session, server)


def test_plain_http_is_left_alone():
    adapter = requests.adapters.HTTPAdapter()
    tls.trust_adapter(adapter, ssl.create_default_context())
    request = requests.Request("GET", "http://origin.invalid/").prepare()
    _, pool_kwargs = adapter.build_connection_pool_key_attributes(request, True)
    assert "ssl_context" not in pool_kwargs


def test_a_hidden_openssl_costs_only_the_store_certificate(monkeypatch):
    """On a Python whose built-in OpenSSL cannot be reached the default
    context still verifies; it only offers no client certificate."""
    real = sslcontext.system_context
    asked = []

    def system_context(*, selector=None):
        asked.append(selector)
        if selector is not False:
            raise sslcontext.UnsupportedOpenSSLError("hidden")
        return real(selector=False)

    monkeypatch.setattr(sslcontext, "system_context", system_context)
    context = tls.new_os_context()
    assert asked == [None, False]
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname
