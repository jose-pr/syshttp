"""syshttp.proxy.proxy_map: SYSHTTP_PROXY wins, then the *_PROXY variables by
the request's scheme (lowercase first), then the system (stubbed off here),
then DIRECT. No network."""

import types

import proxylib
import pytest

from syshttp import HTTPEnv
from syshttp import proxy as agent_proxy


def _urls(url, environ, **kwargs):
    """The answer's entries as proxy URLs (credentials included), None for DIRECT."""
    answer = proxylib.lookup(agent_proxy.proxy_map(env=HTTPEnv(environ=environ), **kwargs), url)
    return [None if entry is None else entry.uri() for entry in answer]


def test_syshttp_proxy_wins_over_everything():
    environ = {
        "SYSHTTP_PROXY": "http://agent:1/",
        "HTTPS_PROXY": "http://https:2/",
        "HTTP_PROXY": "http://http:3/",
        "ALL_PROXY": "http://all:4/",
    }
    assert _urls("https://example.com/", environ) == ["http://agent:1"]
    assert _urls("http://example.com/", environ) == ["http://agent:1"]


def test_each_scheme_takes_its_own_variable():
    environ = {"HTTPS_PROXY": "http://tls-proxy:1", "HTTP_PROXY": "http://plain-proxy:2"}
    assert _urls("https://example.com/", environ) == ["http://tls-proxy:1"]
    assert _urls("http://example.com/", environ) == ["http://plain-proxy:2"]


def test_all_proxy_is_the_fallback_and_a_scheme_without_one_is_direct():
    assert _urls("ftp://example.com/", {"ALL_PROXY": "http://all:4"}) == ["http://all:4"]
    assert _urls("http://example.com/", {"HTTPS_PROXY": "http://tls:1"}) == [None]


def test_lowercase_wins_over_uppercase():
    environ = {"https_proxy": "http://lower:9", "HTTPS_PROXY": "http://upper:8"}
    assert _urls("https://example.com/", environ) == ["http://lower:9"]


def _on(monkeypatch, name):
    """``syshttp.proxy`` sees ``name`` as ``os.name``."""
    monkeypatch.setattr(agent_proxy, "os", types.SimpleNamespace(name=name))


def test_curl_variables_leave_the_upper_case_http_proxy_alone_off_windows(monkeypatch):
    _on(monkeypatch, "posix")
    monkeypatch.setattr(agent_proxy, "system_map", lambda: proxylib.SimpleProxyMap("PROXY sys.example:8080"))
    upper = {"HTTP_PROXY": "http://upper:1"}
    assert _urls("http://example.com/", upper) == ["http://upper:1"], "the default reads it"
    assert _urls("http://example.com/", upper, curl_variables=True) == [None], "nor is the system asked"
    assert _urls("https://example.com/", upper, curl_variables=True) == [None]
    for other in ("http_proxy", "ALL_PROXY", "all_proxy"):
        environ = dict(upper, **{other: "http://other:2"})
        assert _urls("http://example.com/", environ, curl_variables=True) == ["http://other:2"], other
    environ = dict(upper, HTTPS_PROXY="http://tls:3")
    assert _urls("https://example.com/", environ, curl_variables=True) == ["http://tls:3"]


def test_curl_variables_read_a_prefixed_http_proxy_and_keep_the_system_from_the_plain_one(monkeypatch):
    _on(monkeypatch, "posix")
    monkeypatch.setattr(agent_proxy, "system_map", lambda: proxylib.SimpleProxyMap("PROXY sys.example:8080"))
    environ = {"SYSHTTP_PREFIX": "APP_", "APP_HTTP_PROXY": "http://own:1", "HTTP_PROXY": "http://cgi:2"}
    assert _urls("http://example.com/", environ, curl_variables=True) == ["http://own:1"]
    del environ["APP_HTTP_PROXY"]
    # A system lookup that reads the process's variables would hand it back.
    assert _urls("http://example.com/", environ, curl_variables=True) == [None]


def test_curl_variables_change_nothing_on_windows(monkeypatch):
    _on(monkeypatch, "nt")
    environ = {"HTTP_PROXY": "http://upper:1"}
    assert _urls("http://example.com/", environ, curl_variables=True) == ["http://upper:1"]


def test_noproxy_replaces_the_variables_own_no_proxy():
    environ = {"HTTP_PROXY": "http://p:1", "NO_PROXY": "q.example"}
    assert _urls("http://q.example/", environ) == [None]
    assert _urls("http://q.example/", environ, noproxy="r.example") == ["http://p:1"]
    assert _urls("http://127.0.0.1:5/", environ) == [None], "loopback: proxylib's implicit bypass"
    assert _urls("http://127.0.0.1:5/", environ, noproxy="<-loopback>") == ["http://p:1"]


def test_direct_when_nothing_is_set():
    assert _urls("https://example.com/", {}) == [None]


def test_a_prefix_list_without_the_empty_entry_never_reads_http_variables():
    # What a CGI program sets: request headers arrive as HTTP_* variables.
    environ = {
        "SYSHTTP_PREFIX": "APP_",
        "REQUEST_METHOD": "GET",
        "HTTP_PROXY": "http://attacker:8080",
        "HTTP_PROXY_AUTH": "Basic eA==",
        "APP_HTTPS_PROXY": "http://own:3128",
    }
    assert _urls("http://example.com/", environ) == [None]
    assert _urls("https://example.com/", environ) == ["http://own:3128"]


def test_each_proxy_variable_falls_back_through_the_prefixes_on_its_own():
    environ = {
        "SYSHTTP_PREFIX": "AGENTS_:",
        "AGENTS_HTTPS_PROXY": "http://agent:1",
        "HTTPS_PROXY": "http://corp:2",
        "HTTP_PROXY": "http://corp:3",
        "NO_PROXY": "corp.example",
    }
    assert _urls("https://a.example/", environ) == ["http://agent:1"]
    assert _urls("http://a.example/", environ) == ["http://corp:3"]
    assert _urls("https://git.corp.example/", environ) == [None]


def test_a_pac_result_in_a_variable_is_a_list_to_try():
    environ = {"HTTPS_PROXY": "PROXY a.example:3128; PROXY b.example:3128; DIRECT"}
    assert _urls("https://example.com/", environ) == ["http://a.example:3128", "http://b.example:3128", None]


def test_the_system_answers_when_no_variable_is_set(monkeypatch):
    monkeypatch.setattr(agent_proxy, "system_map", lambda: proxylib.SimpleProxyMap("PROXY sys.example:8080"))
    assert _urls("https://example.com/", {}) == ["http://sys.example:8080"]
    assert _urls("https://example.com/", {"SYSHTTP_SYSTEM_PROXY": "0"}) == [None]
    assert _urls("https://example.com/", {"HTTP_PROXY": "http://plain:2"}) == [None], "a variable set: env alone"


def test_a_system_that_fails_is_direct(monkeypatch):
    class Broken:
        def __getitem__(self, url):
            raise RuntimeError("PAC died")

    monkeypatch.setattr(agent_proxy, "system_map", lambda: agent_proxy._Quiet(Broken()))
    assert _urls("https://example.com/", {}) == [None]


def test_a_bad_system_proxy_setting_names_the_variable():
    with pytest.raises(ValueError, match="SYSHTTP_SYSTEM_PROXY"):
        _urls("https://example.com/", {"SYSHTTP_SYSTEM_PROXY": "maybe"})
