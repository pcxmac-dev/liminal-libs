"""D61. Public HTTP destinations for hosted fetches.

Validate every answer before the first connect. Only the numeric socket address
goes to connect(), leaving the host for HTTP and TLS. Never check a name and then
hand it back to a normal opener. Do not change process-wide DNS or proxy settings.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from . import deployment


class UnsafeURL(ValueError):
    """A refusal that never repeats the URL (it may contain credentials)."""


def http_target(url: str) -> tuple[str, int]:
    """Parse an HTTP address. The dialer must still check the resolved addresses."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except (TypeError, ValueError):
        raise UnsafeURL("invalid HTTP address") from None
    if (parts.scheme not in ("http", "https") or not host or port == 0 or parts.username is not None
            or "%" in host or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        raise UnsafeURL("a public HTTP or HTTPS address without credentials is required")
    return host, port or (443 if parts.scheme == "https" else 80)


def _public(address: str) -> None:
    ip = ipaddress.ip_address(address)
    # Some Python releases report multicast, site-local and transition space as global.
    # Reject these as well as mapped IPv4, metadata, loopback, private and link-local.
    if (not ip.is_global or ip.is_multicast or ip.is_reserved
            or isinstance(ip, ipaddress.IPv6Address) and (
                ip.is_site_local or ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.scope_id)):
        raise UnsafeURL("the destination is not a public unicast address")


def addresses(host: str, port: int) -> list:
    """Public stream addresses, in resolver order. A mixed result fails as a whole."""
    if (not host or "%" in host or host.rstrip(".").lower().split(".")[-1] == "localhost"
            or not 1 <= port <= 65535):
        raise UnsafeURL("invalid host or port")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        found = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    else:
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        found = [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (str(literal), port))]
    if not found:
        raise UnsafeURL("no public destination found")
    for family, _, _, _, where in found:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise UnsafeURL("invalid address family")
        _public(where[0])
    return found


def check_url(url: str) -> tuple[str, int]:
    """Return a checked (numeric IP, port) for inspection. Use safe_fetch to send."""
    host, port = http_target(url)
    return addresses(host, port)[0][4][0], port


def connect(address, timeout):
    """socket.create_connection for a configurable TCP destination."""
    if deployment.hosted():
        return public_connect(address, timeout)
    return socket.create_connection(address, timeout=timeout)


def public_connect(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """The connection factory for http.client. TLS still sees the original host."""
    try:
        found = addresses(*address)
    except ValueError as e:
        raise OSError("a public destination is required") from e
    for family, kind, protocol, _, where in found:
        sock = socket.socket(family, kind, protocol)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(where)
            return sock
        except OSError as e:
            sock.close()
            last = e
    raise last


def safe_fetch(url: str, *, method: str = "GET", headers=None, params=None, data=None, json=None,
               timeout: float = 30.0, stream: bool = False, allow_redirects: bool = False):
    """One public request, even on desktop. Returns a requests.Response.

    No ambient proxy, credentials or CA overrides. A redirect is returned untouched
    (call again only if the new URL is authorized), or refused if the caller expects
    a final answer. Callers streaming an answer must close it.
    """
    import requests
    from .machines.endpoint import _session

    http_target(url)
    with _session(public=True) as session:
        request = session.prepare_request(requests.Request(method, url, headers=headers, params=params,
                                                          data=data, json=json))
        # Send through the adapter directly. Session.send prepares even a disabled
        # redirect and consumes the intermediate body without a size bound.
        response = session.get_adapter(request.url).send(request, stream=stream, timeout=timeout,
                                                         verify=True, cert=None, proxies={})
        if allow_redirects and response.is_redirect:
            response.close()
            raise UnsafeURL("automatic redirects are disabled")
        if not stream:
            _ = response.content  # consume the answer before releasing the connection pool
        return response


def fetch(url: str, *, session=None, method: str = "GET", **options):
    """A library GET or POST. Reconsider mode on every use of a long-lived client."""
    import requests

    if not deployment.hosted():
        client = session if session is not None else requests
        return (client.post if method == "POST" else client.get)(url, **options)
    if session is not None and not isinstance(session, requests.Session):
        # Never turn a view's no-network stand-in into a real request.
        raise requests.exceptions.InvalidURL("custom transports are unavailable in hosted mode")
    options.setdefault("allow_redirects", True)
    try:
        return safe_fetch(url, method=method, **options)
    except UnsafeURL as e:
        raise requests.exceptions.InvalidURL(str(e)) from None


def public_opener(*handlers):
    """urllib with public HTTP(S) only. No proxies or redirects by default.

    Callers with an existing redirect policy may pass its handler. Each allowed
    hop passes through this same opener and its own checked connection.
    """
    import http.client
    import urllib.request as request

    class Public(request.AbstractHTTPHandler):
        http_request = https_request = request.AbstractHTTPHandler.do_request_

        def http_open(self, req):
            http_target(req.full_url)
            cls = http.client.HTTPSConnection if req.type == "https" else http.client.HTTPConnection

            def connection(*args, **kwargs):
                conn = cls(*args, **kwargs)
                conn._create_connection = public_connect
                return conn

            return self.do_open(connection, req)

        https_open = http_open

    opener = request.OpenerDirector()
    for handler in (Public(), request.UnknownHandler(), request.HTTPDefaultErrorHandler(),
                    request.HTTPErrorProcessor(), *handlers):
        opener.add_handler(handler)
    return opener
