"""D61. DNS and sockets are stand-ins, including through both real HTTP stacks."""
from __future__ import annotations

import io
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from liminal_libs import apis, datasets, deployment, egress, instances, ports, publications, wsclient
from liminal_libs.apps import binding, login
from liminal_libs.assistants import verify
from liminal_libs.errors import Unauthorized
from liminal_libs.machines import builds, containerhost, endpoint, rest, world, wsl
from liminal_libs.machines.lookups import _get as rdap_get  # before no_real_hosts replaces it, under no_outside
from liminal_libs.sources.http import HttpClient

pytestmark = pytest.mark.usefixtures("no_outside")
PUBLIC = "8.8.8.8"
LOCAL = "https://127.0.0.1"
URL = "http://feed.example/item"


@pytest.fixture
def hosted(monkeypatch):
    monkeypatch.setattr(deployment, "hosted", lambda: True)


def answer(*addresses, port=80):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             (ip, port)) for ip in addresses]


@pytest.mark.parametrize("url", [
    "file:///tmp/item", "ftp://feed.example", "gopher://feed.example", "//feed.example", "http://",
    "http://user@feed.example", "http://feed.example:0", "http://feed.example:99999", "http://feed.example\n/",
    "http://localhost", "https://alias.localhost.", "http://[fe80::1%25eth0]", "http://0.0.0.0",
    "http://127.1.2.3", "http://169.254.169.254",
    "http://169.254.0.2", "http://10.0.0.1", "https://172.31.255.255", "https://192.168.1.1",
    "http://100.64.0.1", "https://224.0.0.1", "https://[::]", "https://[::1]", "http://[fe80::1]",
    "http://[fd00:ec2::254]", "https://[fc00::2]", "https://[::ffff:127.0.0.1]",
    "http://[64:ff9b::a9fe:a9fe]", "http://[2002:7f00:1::]", "http://[ff02::1]", "http://[fec0::1]",
])
def test_no_nonpublic_or_ambiguous_destination(url):
    with pytest.raises(egress.UnsafeURL):
        egress.check_url(url)


@pytest.mark.parametrize("ips", [(), ("127.0.0.1",), (PUBLIC, "192.168.0.1"), (PUBLIC, "fd00:ec2::254")])
def test_even_a_late_private_answer_refuses_the_whole_lookup(monkeypatch, ips):
    monkeypatch.setattr(socket, "getaddrinfo", Mock(return_value=answer(*ips)))
    with pytest.raises(egress.UnsafeURL):
        egress.check_url(URL)
    with pytest.raises(egress.UnsafeURL):
        egress.safe_fetch(URL)


def test_valid_public_destinations_and_ports(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", Mock(return_value=answer(PUBLIC, port=443)))
    assert egress.check_url("https://feed.example/") == (PUBLIC, 443)
    assert egress.check_url("http://[2001:4860:4860::8888]:8080") == ("2001:4860:4860::8888", 8080)


def test_pinned_https_verifies_the_original_name(monkeypatch):
    from urllib3 import connection

    sock = Mock()
    sock.getpeercert.return_value = {"subjectAltName": (("DNS", "feed.example"),)}
    sock.makefile.return_value = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    tls = Mock(return_value=sock)
    monkeypatch.setattr(socket, "getaddrinfo", Mock(return_value=answer(PUBLIC, port=443)))
    monkeypatch.setattr(endpoint, "_socket", Mock(return_value=sock))
    monkeypatch.setattr(connection, "ssl_wrap_socket", tls)
    with egress.safe_fetch("https://feed.example") as response:
        assert response.content == b"ok"
    sock.connect.assert_called_once_with((PUBLIC, 443))
    assert tls.call_args.kwargs["server_hostname"] == "feed.example"
    assert tls.call_args.kwargs["ssl_context"].verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize("stdlib", [True, False])
def test_one_resolution_pin_the_socket_keep_host_no_proxy_or_private_redirect(monkeypatch, hosted, stdlib):
    lookup = Mock(side_effect=[answer(PUBLIC), answer("127.0.0.1")])
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1")
    sock = Mock()
    sock.makefile.return_value = io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n"
                                          b"Content-Length: 0\r\n\r\n")
    monkeypatch.setattr(socket, "socket", Mock(return_value=sock))
    if stdlib:
        with pytest.raises(urllib.error.HTTPError) as result:
            egress.public_opener().open(URL)
        assert result.value.code == 302
        result.value.close()
    else:
        with egress.safe_fetch(URL) as response:
            assert response.status_code == 302
    assert lookup.call_count == 1 and lookup.call_args.args[:2] == ("feed.example", 80)
    sock.connect.assert_called_once_with((PUBLIC, 80))
    assert b"Host: feed.example\r\n" in b"".join(c.args[0] for c in sock.sendall.call_args_list)


def test_an_allowed_redirect_checks_again_before_connecting(monkeypatch, hosted):
    lookup = Mock(side_effect=[answer(PUBLIC), answer("127.0.0.1")])
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    sock = Mock()
    sock.makefile.return_value = io.BytesIO(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
    monkeypatch.setattr(socket, "socket", Mock(return_value=sock))
    with pytest.raises(urllib.error.URLError, match="public destination"):
        egress.public_opener(urllib.request.HTTPRedirectHandler()).open(URL)
    assert lookup.call_count == 2
    sock.connect.assert_called_once_with((PUBLIC, 80))


def test_requests_fetchers_and_clients_created_before_the_latch(monkeypatch):
    client = HttpClient(LOCAL)
    session = requests.Session()
    monkeypatch.setattr(deployment, "hosted", lambda: True)
    for ask in (client.get, client.post):
        with pytest.raises(Unauthorized):
            ask("/api")
    with pytest.raises(requests.exceptions.InvalidURL):
        verify.page_text(LOCAL, session=session)
    with pytest.raises(requests.exceptions.InvalidURL):
        rdap_get(LOCAL)
    with pytest.raises(egress.UnsafeURL):
        rest._requests_transport("GET", LOCAL, {}, None, 1)
    assert "InvalidURL" in apis.dead_links([apis.Api("a", "b", "c", links=(apis.Link("d", LOCAL),))])[0][1]
    for stream in (True, False):  # the streaming download has no deadline watchdog
        with pytest.raises(egress.UnsafeURL):
            endpoint.requests_transport("GET", LOCAL, {}, None, 1, stream)


def test_publisher_and_dataset_fetchers(monkeypatch, hosted):
    gdb = Mock()
    gdb.requests_on.return_value, gdb.robots_get.return_value = 0, None
    pub = SimpleNamespace(name="news", policy=SimpleNamespace(per_day=2))
    result, _, error = publications.Reader(gdb)._get(pub, LOCAL, {}, datetime.now(timezone.utc))
    assert result is None and isinstance(error, requests.exceptions.InvalidURL)
    with pytest.raises(requests.exceptions.InvalidURL):
        egress.fetch(URL, session=publications.Reader.for_view(gdb).session)
    monkeypatch.setattr(datasets, "refusal", lambda *args: None)
    monkeypatch.setattr(datasets, "FileQueue", Mock())
    log = []
    store = SimpleNamespace(dataset_files=lambda name: {})
    ds = SimpleNamespace(name="data", files=lambda day: [(LOCAL, True)])
    assert datasets.DatasetFetcher(store, log=log.append).files(ds) == 0
    assert "public unicast" in log[-1]


def test_urllib_downloads_and_configurable_app_targets(monkeypatch, hosted, tmp_path):
    with pytest.raises(urllib.error.URLError, match="public destination"):
        world.fetch_url(LOCAL)
    with pytest.raises(urllib.error.URLError, match="public destination"):
        wsl._download(LOCAL, tmp_path / "download")
    with pytest.raises(builds.Refusal, match="public destination"):
        list(builds.https_fetch(LOCAL, 10))
    with pytest.raises(login.LoginUnreachable, match="public destination"):
        login.LoginClient(LOCAL).status()
    assert binding.tray_of(LOCAL) is None
    assert not binding.Binding("app", LOCAL).reachable()
    reply = Mock()
    monkeypatch.setattr(binding.web, "send_json", reply)
    monkeypatch.setattr(binding.web, "read_body", lambda handler: b"")
    binding.forward(SimpleNamespace(headers={}), "GET", LOCAL, "/")
    assert reply.call_args.args[2] == 503


def test_socket_clients_do_not_reopen_the_same_destinations(hosted):
    with pytest.raises(OSError, match="public destination"):
        wsclient.WebSocket("wss://127.0.0.1/")
    with pytest.raises(OSError, match="public destination"):
        ports.connect("169.254.169.254", 80, 1)
    assert not containerhost._health_check("127.0.0.1", 80, "/")
    assert not instances.listening("10.0.0.1", 80)
    assert not instances.listening("127.0.0.1", 80, heard={("127.0.0.1", 80): (float("inf"), True)})
