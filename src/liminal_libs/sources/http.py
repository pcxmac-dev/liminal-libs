"""The HTTP client every provider plugin's client builds on (plugin API 1.6): what each request is held
to whoever the provider is (its window, the request cap, the machine's daily cap, pauses, retries
with the server's Retry-After, a key never sent to another host), and its keyless form for the public
feeds (PublicClient, which identifies itself). 2.0: POST too (the AI assistants' answers: never sent
again after a transport failure, since a timed-out answer may have been billed), a subclass's own
error mapping (`_refusal`) and what is final (`_final`), and rate-limit headers kept by prefix.
1.64.0: while a pull is open (spool.py), a good answer's body goes to the pull's folder as it arrives
and is read back from there before anything parses it (`_to_cache`)."""
from __future__ import annotations

import email.utils
import math
import time
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import requests

from .. import egress, spool
from ..errors import BudgetExhausted, NotEntitled, Paused, RateLimited, SourceError, Unauthorized
from ..ratelimit import RateLimiter

USER_AGENT = "liminal/1 (personal research; historical archive)"
# A server's Retry-After longer than this is not waited out inside a run: the request fails there
# and then (a 429 stops the run and kills the feed's fetching for a while), never sooner than asked.
RETRY_WAIT_MAX = 300.0
WAIT_SLICE = 2.0  # a wait before trying again is slept in slices this long, so a pause ends it
# The rate-limit headers servers send (Alpaca's X-RateLimit-*: a minute's; the IETF draft's RateLimit-*)
LIMIT_HEADERS = ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset",
                 "RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset", "RateLimit-Policy")


class SameHostSession(requests.Session):
    """Follows a redirect only to the scheme and host the request was sent to. requests strips the
    Authorization header (Massive's key) on a redirect to another host, but not a source's own key
    headers (Alpaca's APCA-API-KEY-ID and secret): those must never reach another host. A redirect
    elsewhere is not followed; it comes back as the answer, and is an error."""

    def get_redirect_target(self, resp):
        target = super().get_redirect_target(resp)
        if target:
            to, at = urlparse(urljoin(resp.url, target)), urlparse(resp.url)
            if (to.scheme, to.netloc) != (at.scheme, at.netloc):
                return None
        return target


class HttpClient:
    """A provider's HTTP client (plugin API 1.6: every plugin's client builds on it): its headers
    (a key's), rate limiting (its own window, or a window per asset class: `class_of`), the request
    cap, the machine's daily cap, retries with the server's Retry-After, pauses, the rate-limit
    headers seen, and links followed only on its own host."""

    def __init__(
        self,
        base_url: str,
        headers: dict[str, str] | None = None,
        rate_limiter: RateLimiter | None = None,
        session: requests.Session | None = None,
        max_retries: int = 4,
        timeout: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
        request_budget: int | None = None,
        post_timeout: float | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self._host = urlparse(self.base_url).netloc
        self._limiter = rate_limiter or RateLimiter(None)
        # Asset classes on another plan, with that plan's rate (class_of: which a request is; Massive's).
        self.class_limiters: dict[str, RateLimiter] = {}
        self.class_of: Callable[[str], str] | None = None
        self._session = session or SameHostSession()
        self._headers = dict(headers or {})
        # Hosts that refused the key (401) this run, with the error: nothing more is sent to them.
        self._refused: dict[str, SourceError] = {}
        self._max_retries = max_retries
        self._timeout = timeout
        # What a POST waits for its answer (1.80.0): an AI assistant's (AssistantClient) is written as it is asked, a
        # reasoning model's for minutes, and one cut off at a GET's 30 s may still be billed. None: `timeout`.
        self._post_timeout = timeout if post_timeout is None else post_timeout
        self._sleep = sleep
        # Hard cap on requests this client may send, retries included.
        self.request_budget = request_budget
        self.requests_made = 0
        # Called with the running total after every request, so usage is recorded even if
        # the run is interrupted (the daily cap counts it).
        self.on_request: Callable[[int], None] | None = None
        # Called with (seconds, HTTP status) before waiting to retry a refused or failed request.
        self.on_retry: Callable[[float, int], None] | None = None
        # Asked before every request: a reason to stop (the user paused background fetching), or None.
        self.should_stop: Callable[[], str | None] | None = None
        # Asked as each request goes, counting it: False once the machine's requests on this key
        # today have reached the daily cap (every database on the machine counts: MachineLedger).
        self.take_day: Callable[[], bool] | None = None
        # Gives back a request take_day counted and that was not sent (paused in the window's wait), when set.
        self.give_day: Callable[[], None] | None = None
        # The rate-limit headers its server last sent (LIMIT_HEADERS, and any starting with one of
        # `limit_prefixes`: the AI vendors' own): the capability scan checks the rate kept against them.
        self.limits_seen: dict[str, str] = {}
        self.limit_prefixes: tuple[str, ...] = ()
        self.last_headers: dict[str, str] = {}  # the last answer's headers (a request id among them)

    def tighten(self, n: int | None, seconds: float) -> bool:
        """Keep a tighter window from now on (a capability scan found its server's lower limit while
        this client runs: it went on at the old one until the next run); never a looser one. Returns
        whether it changed. Looser by rate is refused, and a burst larger than the one kept is cut to it at the
        new rate (1.80.0; the review of 2026-11-21, item 26, its 13th: 9 a second replaced 200 a minute, its
        burst being smaller, so 540 a minute were sent)."""
        lim = self._limiter
        if n is None or not seconds or n < 1:
            return False
        if lim.max_calls:
            rate, kept = n / seconds, lim.max_calls / lim.period
            if rate > kept + 1e-9:
                return False  # a higher rate: looser, whatever its burst
            if n > lim.max_calls:  # a lower rate in a larger burst: the burst kept, at the new rate
                n, seconds = lim.max_calls, lim.max_calls / rate
            if n == lim.max_calls and abs(seconds - lim.period) < 1e-9:
                return False
        lim.max_calls, lim.period = n, float(seconds)
        return True

    def get(self, path_or_url: str, params: dict[str, Any] | None = None) -> dict:
        resp = self._request(path_or_url, params)
        try:
            return resp.json()
        except ValueError as e:  # an HTML error page, a cut-off body: this request's failure, not the run's
            raise SourceError(resp.status_code, f"not JSON: {e}") from e

    def get_bytes(self, url: str) -> tuple[bytes, str]:
        """A file on the API host (e.g. a company icon): (content, content type). Counts as a request."""
        resp = self._request(url, None)
        return resp.content, resp.headers.get("Content-Type", "application/octet-stream")

    def post(self, path_or_url: str, json: dict | None = None, params: dict[str, Any] | None = None) -> dict:
        """A POST's JSON answer (2.0). Counts as a request; not sent again after a transport failure."""
        resp = self._request(path_or_url, params, method="POST", json=json)
        try:
            return resp.json()
        except ValueError as e:
            raise SourceError(resp.status_code, f"not JSON: {e}") from e

    def _request(self, path_or_url: str, params: dict[str, Any] | None, *, method: str = "GET",
                 json: dict | None = None) -> requests.Response:
        if path_or_url.startswith("http"):
            # Only follow pagination links on the API host, so the key is never sent elsewhere.
            if urlparse(path_or_url).netloc != self._host:
                raise SourceError(0, f"refusing to follow link to another host: {path_or_url}")
            url = path_or_url
        else:
            url = self.base_url + path_or_url
        host = urlparse(url).netloc
        if host in self._refused:  # the key was refused here already: every request would be, so none is sent
            was = self._refused[host]
            raise type(was)(was.status, f"{was.message} (refused earlier this run; nothing sent)")

        for attempt in range(self._max_retries + 1):
            reason = self.should_stop() if self.should_stop else None
            if reason:
                raise Paused(reason)
            # A pull is open (1.64.0; spool.py): the answer goes to its folder and is read from there. From a real
            # session it is taken off the wire in pieces; a stand-in session (a test's) is asked as it always was.
            pull = spool.current()
            caching = pull is not None and getattr(pull, "spools", False) and not getattr(pull, "closed", False)
            streamed = caching and method == "GET" and isinstance(self._session, requests.Session)
            if caching and callable(getattr(pull, "room", None)):
                pull.room()  # the cache at its cap (spool.CacheFull): nothing is asked that it could not take
            if self.request_budget is not None and self.requests_made >= self.request_budget:
                raise BudgetExhausted(f"request cap of {self.request_budget} reached")
            # The daily cap is asked before the window: one it refuses takes no place there (1.81.0; the review of
            # 2026-11-21, Monday list item 4: the place was spent for nothing and slowed the next requests).
            if self.take_day is not None and not self.take_day():
                raise BudgetExhausted("the daily request cap is reached on this machine (all its databases together)")
            limiter = self.class_limiters.get(self.class_of(url), self._limiter) if self.class_of else self._limiter
            try:
                limiter.acquire(stop=self.should_stop)  # 1.87.0: a stop ends the window's wait, not after it
            except Paused:
                if self.take_day is not None and self.give_day is not None:
                    self.give_day()  # counted for the day, never sent
                raise
            reason = self.should_stop() if self.should_stop else None  # paused during the window's wait
            if reason:
                if self.take_day is not None and self.give_day is not None:
                    self.give_day()  # counted for the day, never sent
                raise Paused(reason)
            self.requests_made += 1  # counted before it goes: one that times out may have reached the server
            if self.on_request:
                self.on_request(self.requests_made)
            try:
                if method == "POST":
                    resp = egress.fetch(url, session=self._session, method=method, params=params, json=json,
                                        headers=self._headers, timeout=self._post_timeout)
                elif streamed:
                    resp = egress.fetch(url, session=self._session, params=params, headers=self._headers,
                                        timeout=self._timeout, stream=True)
                else:
                    resp = egress.fetch(url, session=self._session, params=params, headers=self._headers,
                                        timeout=self._timeout)
                if caching and 200 <= resp.status_code < 300:
                    self._to_cache(pull, url, resp, streamed, self.should_stop)  # (a body cut off: tried again)
            except (requests.exceptions.InvalidHeader, requests.exceptions.InvalidURL):
                # A key with a space or a line break in it: nothing can be sent, ever, and the error
                # repeats the header (the key) word for word, which went to the log and the kill's
                # reason. Not tried again; the message names the trouble, never the value.
                raise Unauthorized(0, "a key or address this feed sends holds a space, a line break or another "
                                      "character a request cannot carry: check its variable's value") from None
            except requests.RequestException as e:  # no answer (network down, a timeout): tried again like a 5xx
                if attempt == self._max_retries or method == "POST":  # a POST is not sent again: it may have been billed
                    raise SourceError(0, f"no answer: {type(e).__name__}: {e}") from e
                delay = retry_delay(None, attempt)
                if self.on_retry:
                    self.on_retry(delay, 0)
                self._wait(delay)
                continue
            sent = getattr(resp, "headers", None) or {}
            self.limits_seen.update({h: str(sent[h]) for h in LIMIT_HEADERS if sent.get(h)})
            if self.limit_prefixes:
                self.limits_seen.update({str(h): str(v) for h, v in sent.items() if str(h).lower().startswith(self.limit_prefixes)})
            self.last_headers = {str(h): str(v) for h, v in sent.items()}
            # A POST is not sent again on a 5xx either (1.80.0; the review of 2026-11-21, item 26, its 12th): a gateway's
            # 502 or 504 may come after the vendor ran it, and a second send is billed again. A 429 was refused before
            # anything was done: waited out and sent again, as a GET's.
            retryable = (resp.status_code == 429 or (resp.status_code >= 500 and method != "POST")) and not self._final(resp)
            if not retryable or attempt == self._max_retries:
                break
            delay = retry_delay(resp, attempt)
            if delay > RETRY_WAIT_MAX:  # longer than a run waits: it fails now (not tried again sooner)
                break
            if self.on_retry:
                self.on_retry(delay, resp.status_code)
            if streamed:
                _let_go(resp)  # its body is not read: the connection goes back before the wait
            self._wait(delay)

        if 300 <= resp.status_code < 400:  # a redirect to another host (SameHostSession): not followed
            where = urlparse(resp.headers.get("Location") or "").netloc or "elsewhere"
            if streamed:
                _let_go(resp)
            raise SourceError(resp.status_code, f"redirected to {where}; not followed (the key stays on {host})")
        if resp.status_code >= 400:
            message = error_message(resp)
            mapped = self._refusal(resp, message)  # a subclass's own reading of the vendor's error shape
            if mapped is not None:
                if isinstance(mapped, Unauthorized):
                    self._refused[host] = mapped
                raise mapped
            if resp.status_code == 401:  # the key itself: the run stops and the feed is killed, not symbol by symbol
                self._refused[host] = self._unauthorized(host, message)
                raise self._refused[host]
            if resp.status_code == 403:
                raise NotEntitled(resp.status_code, message)
            if resp.status_code == 429:  # the wait the server asked for: the kill that follows lasts at least that
                raise RateLimited(resp.status_code, message,
                                  retry_delay(resp, 0) if resp.headers.get("Retry-After") else None)
            raise SourceError(resp.status_code, message)
        return resp

    @staticmethod
    def _to_cache(pull, url: str, resp, streamed: bool, stop: Callable[[], object] | None = None) -> None:
        """A good answer's body into the pull that is open (1.64.0; spool.py, storage/pulls.py) and back out of
        its file: what is parsed afterwards is what the cache holds. From a real session the body comes off the
        wire in pieces and goes to disk as it comes (`streamed`); a stand-in's answer gives the body it holds, and
        one with no body to keep is left as it is. The request is kept by its path alone, never its query: a key
        may be in it. spool.CacheFailed when the disk or the cache's ledger refuses; a body cut off on its way is
        the transport's error, as it always was (the answer is then asked for again). Whatever goes wrong, an
        answer still on the wire is let go: its connection is not left out of the pool."""
        writer = None
        try:
            writer = pull.payload(urlparse(url).path, resp.status_code)
            if writer is None:
                return
            if streamed:
                for piece in resp.iter_content(spool.CHUNK):
                    reason = stop() if stop is not None else None  # 1.87.0: a stop between two pieces of a body
                    if reason:
                        raise Paused(reason if isinstance(reason, str) else "stopped during a download")
                    writer.write(piece)
            else:
                body = getattr(resp, "content", None)
                if not isinstance(body, (bytes, bytearray)):
                    writer.abandon()
                    return
                writer.write(bytes(body))
            body = writer.keep()
        except BaseException:
            if writer is not None:
                writer.abandon()
            if streamed:
                _let_go(resp)
            raise
        if streamed:  # what .json(), .text and .content give from here on: the file's bytes
            resp._content, resp._content_consumed = body, True

    def _unauthorized(self, host: str, message: str) -> SourceError:
        """The error a 401 from `host` is (and stays for the rest of the run)."""
        return Unauthorized(401, message)

    def _refusal(self, resp: requests.Response, message: str) -> SourceError | None:
        """The error a refused answer is, by a vendor's own shape (2.0; a subclass's); None: the
        defaults by status."""
        return None

    def _final(self, resp: requests.Response) -> bool:
        """Whether a 429 or 5xx is final (a quota, a spend cap: trying again changes nothing), so it
        is not tried again (2.0; a subclass's)."""
        return False

    def _wait(self, seconds: float) -> None:
        """Wait before trying again. With a pause to honour (should_stop), in slices of WAIT_SLICE,
        so a pause during a long wait (a server's Retry-After) takes effect then, not after it."""
        if self.should_stop is None:
            self._sleep(seconds)
            return
        left = seconds
        while left > 0:
            self._sleep(min(WAIT_SLICE, left))
            left -= WAIT_SLICE
            reason = self.should_stop()
            if reason:
                raise Paused(reason)

class PublicClient(HttpClient):
    """A public feed's client (registry.public_client): caps, rate limiting and retries as for the
    other feeds; it identifies itself (USER_AGENT), and sends no key unless a header is given."""

    def __init__(self, base_url: str, headers: dict | None = None, rate_limiter: RateLimiter | None = None,
                 session: requests.Session | None = None, sleep: Callable[[float], None] = time.sleep,
                 request_budget: int | None = None):
        super().__init__(base_url, {"User-Agent": USER_AGENT, **(headers or {})}, rate_limiter=rate_limiter,
                         session=session, sleep=sleep, request_budget=request_budget)

    def text(self, path_or_url: str, params: dict[str, Any] | None = None) -> str:
        return self._request(path_or_url, params).text



def _let_go(resp) -> None:
    """An answer asked for in pieces whose body will not be read: closed, so its connection is free again."""
    close = getattr(resp, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001 - the answer is dropped either way
            pass


def retry_delay(resp: requests.Response | None, attempt: int, now: datetime | None = None) -> float:
    """Seconds before trying again: the server's Retry-After (seconds, or an HTTP date), else 5 s
    doubling up to 60 s."""
    retry_after = (resp.headers.get("Retry-After") or "").strip() if resp is not None else ""
    if retry_after:
        try:
            seconds = float(retry_after)
            if math.isfinite(seconds):
                return max(0.0, seconds)
        except ValueError:
            try:
                when = email.utils.parsedate_to_datetime(retry_after)
            except (TypeError, ValueError, IndexError):
                when = None
            if when is not None:
                when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
                return max(0.0, (when - (now or datetime.now(timezone.utc))).total_seconds())
    return min(60.0, 5.0 * 2**attempt)


def error_message(resp: requests.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return resp.text[:200]
    if isinstance(body, dict):
        return body.get("message") or body.get("error") or str(body)[:200]
    if isinstance(body, list):  # Bitfinex: ["error", 11010, "ratelimit: error"] (a 429 read as a crash)
        return " ".join(map(str, body))[:200]
    return str(body)[:200]
