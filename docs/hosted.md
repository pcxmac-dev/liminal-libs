# Serving clients with the D61 guards

These guards ship before hosted sessions. Keep public access off until Login
and Platform enforce them on every route and the host provides isolation.

## Startup

Call `deployment.start_serving(address=bind_ip, scope_kind=scope.kind, log=log)`
before constructing the app, opening stores, loading plugins or starting
background work. Pass the actual bind address and Login scope, including for a
login held by another app. The app frame and `web.Server` check again before
binding. Root is refused even for a loopback server. Native applications skip
server startup entirely and keep the launching account's permissions.

The process reads `LIMINAL_DEPLOYMENT` once. Set it to `hosted` for a service.
Missing, empty and unknown values select hosted too. Serving in desktop mode
requires all of the following.

* The operator explicitly selected `desktop`, Login is local, and every listener
  binds a numeric loopback address. Hostnames and wildcard binds fail closed.
* On Linux, logind reports an active local seat for the effective UID. On
  Windows, the process runs in the active console session and the shell window
  belongs to the same account. Missing proof selects hosted.
* No SSH session, tunnel token or proxy environment indicator is set.
  `deployment._REMOTE_ENV` lists the names, matched without regard to case.
  No known tunnel or proxy appears in the process snapshot. See
  `deployment._PROXIES` for the exact executable names, including ssh, socat,
  cloudflared, ngrok, tailscaled and Caddy. An unavailable snapshot fails closed.

The checks are deliberately conservative. An unrelated proxy or SSH client
can select hosted. A renamed or later unmarked TCP relay can evade detection.
Never expose the desktop listener through a tunnel. Treat the probes as
evidence of hosting, never as proof that an external front is authentic.

`X-Liminal-Front`, `Forwarded`, any `X-Forwarded-*`, `Via`, `X-Real-IP` or
`CF-Connecting-IP`, even empty, switches the process to hosted until restart.
The switch precedes any cached peer check. An untrusted sender can cause this
loss of availability. The local-only gate returns 403, including for marked
app-to-app forwards. A hosted receiver needs a separate authenticated ingress.
Do not strip the mark to get past the gate.

Read `deployment.mode()` or `deployment.hosted()` at each decision. Pages receive
`deployment` in `/api/app` and `/api/ui`. The theme exposes it as
`document.documentElement.dataset.deployment` and labels hosted tabs.

## Plugin and route contract

Declare tuples of hook names in `ROOT_HOOKS`, `ENGINE_HOOKS`,
`SPAWNS_USER_PROGRAM_HOOKS` and `FETCHES_URL_HOOKS`. They accumulate across
bases. Use `("*",)` when every hook needs that capability. Require admin on
reads, jobs, RPC and direct calls as well as writes. Keep existing audience
checks and confirmations inside the authorization block.

```python
with self.authorize_hook(handler, plugin, hook):
    with asking.asking(asking.PAGE):
        return self.ask(plugin.name, hook, *args)
```

For routes without a plugin call, require
`self.present(handler, flags=(asking.SPAWNS_USER_PROGRAM,)) is True` before
starting work. Only Login's verified admin session can authorize a flagged
action. The page marker and a bearer token cannot do this. Hosted servers
currently grant no root, engine or user program access, even to admins.

Bind a `machines.terminal.WorkRegistry` to each app. Obtain a request view with
`registry.for_user(user_id, is_admin=verified)` while Login still holds a live
session. A verified admin must explicitly name another `owner` to access that
user's work. Only trusted server code calls `registry.sign_out(user_id)` or
`registry.shutdown()`. Use a fresh output per operation and keep it out of
shared logs. Cancellation is cooperative and terminal close is graceful.

Use `Plugin.held_login()` inside the authenticated `as_user` scope. Hosted
settings use only that user's vault. Call `deployment.check_setting(field, value)`
at both validation and use for programs, paths, contexts, SQL, SSH targets and
URL settings that would act as the service. This raises `PermissionError` in
hosted mode even for empty defaults. Pass a fixed field label.

For a permitted public fetch use `egress.safe_fetch(url, timeout=...)`.
It returns a requests response, pins the numeric destination and retains the
original TLS name. Reject redirects or explicitly reauthorize each new URL and
fetch it separately without forwarding credentials. Close streamed responses.
`egress.check_url(url)` is for inspection only. Passing the original URL to a
different client after checking it would resolve the name again.
