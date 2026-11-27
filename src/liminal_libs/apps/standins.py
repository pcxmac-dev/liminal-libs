"""Stand-ins for the login an app holds, for every app's tests (1.111.0; the user, 2026-11-27: "give tests a stand-in
login that shows a person, rather than keeping an open path for tests"). An app whose login is turned off shows no one,
so what is a person's at its page alone is refused there (App.present): a suite that asks such things gives its app
this login instead of turning the login off.

- `PersonLogin`: the login object an app makes for itself (App.make_login: log= and superclass=), standing in for
  liminal-login's. It opens no store, no file and no port, and holds no user. Whether a person is shown to be there is
  its class's word, the same for every app that holds one in the test: `PersonLogin.shown` True (everyone who asks, a
  test's request of None too: the default), False (no one), or COOKIE ("cookie": only a request that carries
  PersonLogin.COOKIE, so one test asks as a person and as a program).
- `use(monkeypatch, app_class, *variables)`: `app_class` makes PersonLogin as its login for this test, the variables
  that would turn its login off (or point it elsewhere) unset, a person shown; what it changed is undone with the
  test. Returns PersonLogin, whose `shown` the test sets through monkeypatch (or `nobody` and `by_cookie` below)."""
from __future__ import annotations

from .app import App

COOKIE = "cookie"


class PersonLogin(App):
    """A login that shows a person, or no one, as the test says (its module's words)."""

    NAME, TITLE, ICON = "login", "Login (a stand-in)", "lambda"
    COOKIE = "liminal_login_standin=person"
    shown: object = True  # True: everyone; False: no one; COOKIE: a request carrying COOKIE alone

    def __init__(self, log=print, superclass=None):
        super().__init__(log)
        self.superclass = superclass
        self.asked: list = []  # every request whose session was asked, in order

    def session(self, handler):
        """A session for a person shown to be there, None for anyone else (the frame's signed_in and present)."""
        self.asked.append(handler)
        shown = type(self).shown
        if shown == COOKIE:
            headers = getattr(handler, "headers", None)
            said = headers.get("Cookie") if headers is not None else ""
            return "a stand-in session" if self.COOKIE in (said or "") else None
        return "a stand-in session" if shown is True else None

    def api(self, handler, method: str, path: str, query: dict, body: dict | None):
        if method == "GET" and path == "/api/status":  # what an app's open page asks its login every minute
            return 200, {"signedIn": self.session(handler) is not None}
        return super().api(handler, method, path, query, body)


def use(monkeypatch, app_class, *variables: str):
    """`app_class` holds a PersonLogin in this test, and a person is shown; `variables` (its LOGIN_VAR, its
    LOGIN_URL_VAR, whatever else a suite sets to turn its login off) are unset for it."""
    monkeypatch.setattr(app_class, "LOGIN_CLASS", PersonLogin)
    monkeypatch.setattr(PersonLogin, "shown", True)
    for name in variables:
        monkeypatch.delenv(name, raising=False)
    return PersonLogin


def nobody(monkeypatch) -> None:
    """From here on in this test no one is shown to be there (signed out everywhere)."""
    monkeypatch.setattr(PersonLogin, "shown", False)


def by_cookie(monkeypatch) -> dict:
    """From here on a person is shown only by a request that carries the stand-in's cookie: the headers of one."""
    monkeypatch.setattr(PersonLogin, "shown", COOKIE)
    return {"Cookie": PersonLogin.COOKIE}
