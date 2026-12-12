BASE=2aa3daededd23bf1afbaf03887f8dd6abc2a792d

# T125b · D61 shared Python guards

## Reading

Read planning/AGENTS.md, the D61 decision and answers in liminal-project-plan.md,
DESIGN-hosted-isolation.md §§2 (T1–10, T23–27), 3.1, 3.3, 4 and 5 (1–4),
and CRITIQUE-hosted-isolation.md A1, A2, A6, A9–12.

The native executable keeps its OS account's access. A server must prove desktop
conditions at startup and can only lose trust thereafter. A forwarded browser and
a local socket are different evidence. Keep T124a's identity on internal hops.
Neither a same-account peer nor a federated session proves admin authority.

The hosted client brings its own authentication and has no host identity.
Until the per-user container and broker exist, refuse host terminals, command
servers, AI harnesses, installers and privileged engines. Keep page output and
cancellation with the authenticated owner through sign-out. Limit inheritance at
child creation, refuse environment credentials and client-selected execution
contexts, and pin public HTTP destinations at connection time. Application route
wiring, front authentication, service accounts, OS isolation and firewall policy
remain separate work. This change alone cannot make a hosted instance safe.

## Changes by file

Implementation commit `4baefd4`. Paths below are under `src/liminal_libs/` unless stated.

| Files | Change |
| --- | --- |
| `deployment.py`, `web.py`, `apps/app.py`, `ui/static/theme.js` | One process policy, effective UID check, listener and seat probes, forwarding latch before peer trust, app log, page metadata and hosted title. Sensitive settings use `deployment.check_setting(field, value)`. |
| `apps/authorization.py`, `config.py`, `sources/plugin.py` | Refuse environment reads and writes even on previously lent logins. No operator environment, file or shared login fills gaps in a hosted request vault. |
| `internal.py`, `apps/asking.py`, `apps/app.py`, `sources/plugin.py` | Inherited flags, admin proof, named hosted grants (none), direct and handed dispatch, hosted refusal of codebase fetch. |
| `assistants/plugin.py`, `sources/publisher.py`, `machines/{admin,containedservice,containerhost,firewall,harness,linuxadmin,modelserver,plans,plugin,protocol,segments,worldweb,wsl}.py` | Flag hook families, check MCP page and RPC paths, carry the approved asker to work threads. |
| `machines/terminal.py` | Server PTY requires admin and desktop. WorkRegistry scopes terminals and jobs by user and name, invalidates pending polls and discards buffered output on sign-out. |
| `child_env.py`, `console.py`, `dkim.py`, `dns.py`, `docker.py`, `host.py`, `lifecycle.py`, `netpath.py`, `proc.py`, `proctree.py`, `provenance.py`, `apps/codebase.py`, `ebpf/watch.py`, `linuxsys/__init__.py`, `storage/link.py` | Named environment bases for commands, probes and shutdown helpers. Refuse unbrokered programs in hosted mode. |
| `machines/{ai,autostart,children,download,gpu,harness,keep,linux,node,terminal,uv,wsl}.py` | Filter ambient copies and preserve explicit tool inputs on desktop, including second-hop console launches. |
| `egress.py`, `apis.py`, `datasets.py`, `instances.py`, `ports.py`, `publications.py`, `wsclient.py`, `apps/{binding,login}.py`, `assistants/verify.py`, `sources/http.py`, `machines/{builds,containerhost,endpoint,lookups,rest,world,wsl}.py` | Check every DNS result, connect by number with the original Host and TLS name, refuse unsafe redirects, guard configurable HTTP and socket callers. Fixed internal IPC such as stop signals is separate. |
| `tests/conftest.py`, `tests/test_*.py` | Isolate server policy per test, model verified admins for existing functionality tests, update inheritance and forwarding expectations. New cases below use stand-ins. |
| `pyproject.toml`, `__init__.py`, `tests/test_imports.py`, `CHANGELOG.md`, `docs/hosted.md`, `REPORT.md` | 1.121.0, migration and handoff. No new dependencies. |

## Undo table

Test names below are distinctive substrings. A grouped in-memory removal of checks in eight modules
produced 70 expected failures in 97 cases. A separate address-check and second-resolution mutation
produced 21 failures. No mutation was written to the worktree.

| Undo | Regression tests under `tests/` |
| --- | --- |
| Allow root, unknown mode, missing seat, domain scope, wildcard bind, known tunnel, later mode reset | `test_deployment.py` — `native_root`, `positive_opt_in`, `desktop_needs_proof`, `logind`, `domain_login`, `each_listener`, `known_unmarked`, `tunnel_environment`, `front_latches` |
| Trust hosted Host, peer or cached account, skip the front latch or page field | `test_deployment.py` — `hosted_without_a_mark`, `front_latches`. `test_web_front.py` — `cached_owner`, `only_until_a_front` |
| Drop admin, hosted or named-plugin gate, omit flags, let RPC or jobs bypass it | `test_hook_guards.py` — `admin_and_named`, `no_login`, `flags_accumulate`, `explicit_handoff`, `mcp_command`, `built_in_hook`, `explicit_route` |
| Share a name or buffer, impersonate an owner, leave work after sign-out or permit hosted PTYs | `test_user_work.py` — `same_names`, `explicit_admin`, `no_shared_job`, `long_poll`, `failed_close`, `server_terminal` |
| Leak ambient keys, add a raw start or allow hosted launches | `test_child_env.py` — `only_the_named`, `commands_filter`, `console_filters`, `every_raw_start`, `no_hosted_program`. Also `test_review_item26_p3.py` and `test_children.py` |
| Use process identity, saved settings or another vault | `test_deployment.py` — `old_logins_are_revoked`, `only_the_current_vault` |
| Trust a private or mixed DNS result, re-resolve, drop TLS verification or follow an unchecked redirect | `test_egress.py` — `no_nonpublic`, `late_private_answer`, `one_resolution`, `pinned_https`, `allowed_redirect`, `fetchers`, `urllib_downloads`, `socket_clients` |
| Allow a program, context, target, SQL or URL setting, including an implicit default | `test_deployment.py` — `setting_consumer` |

## T125c integration

Line numbers refer to the sibling sources inspected for this run. No edits were made there.
Use liminal-libs 1.121.0 in each environment. Require the new API rather than falling
back to older gates. The native executable does not call server startup.

### Platform

Paths relative to `platform/src/liminal_platform/`.

1. In `cli.py:183–195`, before `_app` and `serve_databases`, resolve the held Login scope
   (`apps.scope.Scope.find()` with Login's local fallback). Call
   `deployment.start_serving(address="127.0.0.1", scope_kind=scope.kind, log=log)`.
   Use the actual bind IP if changed. In `app.py:1130–1143,1767,2600` apply the same policy
   before plugin attachment, autostart or node setup for other serving entry points.
   Keep privileged plugins, host database nodes and install/update paths disabled hosted.
   Skip EnvironmentLogin, including the memory copy. Use the request vault through
   `asking_login()` at `app.py:1630,1693,1730–1732`. Never cache credentials on a shared plugin.
2. At `app.py:2193–2222` put the whole existing `_from_page` body, from the first
   `refusal` through `yield`, inside `with self.authorize_hook(handler, m, hook):`.
   This covers `2807,2855`. Keep the page and plugin audience checks at `2133–2184`.
   Apply the same context to RPC at `2344–2379`, retaining bearer validation, and
   authorize direct reads at `1585,1879–1891,2333,2394` before calling the plugin.
   Omit disallowed entries from aggregate views. Guard settings, enable and instance
   paths at `2747,2756,2759,2871` before their side effects. For setup, update and terminal
   routes at `2815–2849`, require `self.present(handler, flags=(asking.SPAWNS_USER_PROGRAM,)) is True`
   on every operation, plus the plugin's flags and existing confirmations. In
   `cli.py:239–264`, direct setup/run and flagged reads need equivalent verified Login
   admin proof. Refuse without it. A shell, page marker or local account is insufficient.
3. Replace both dictionaries at `app.py:1159,1171` with one
   `self.work = machines.terminal.WorkRegistry()`. Bind `work = self.work.for_user(uid, is_admin=login.is_admin(s))`
   while Login verifies the session is still live under its lock. Derive a canonical ID
   from Login's realm and authenticated user, never from a request field or token.
   Keep remote identities distinct and non-admin. Use `owner=other_uid` only for a deliberate
   admin action. Translate permission failures to 403 and missing resources to 404.
4. At `app.py:1372,1944,2419–2426,2449–2468,2485,2783–2799` use `work.job(name)`,
   `rollback = work.start_job(name, setup)` (it starts the thread), `rollback()` on immediate
   hook refusal, and `work.job(name, since=since, wait=_wait(query))` for polling.
   Preserve the startedAt and cancellability checks before calling the returned job's
   `cancel()`. Keep the existing `_handed` at `671–690,820`, which transfers the Login
   context and approved asker. At `161–210,814` remove shared output echo for personal
   jobs. Do not stream user output into plugin-wide logs or cache it in shared status.
5. At `app.py:2502–2512,2549–2592,2821–2843` use `work.open_terminal(name, argv, title, factory=self._terminal_of, keep=KEPT_SHOWN)`,
   `work.read(name, since, wait)`, `work.write(name, data)`, `work.close_terminal(name)`
   and `self.work.close_idle(now, TERMINAL_IDLE_S)`. At `2623,2650` stop admission,
   use `self.work.shutdown()` and retain the existing graceful worker waits with
   server-only thread tracking. Register `self.work.sign_out` with the held Login.

### Login

Paths relative to `login/src/liminal_login/`.

1. At `cli.py:140–147` resolve the scope once and make the same `start_serving` call
   before constructing LoginApp. Include held-login startup at `app.py:394–416`.
   Hosted startup must refuse if either active or own UserStore has
   `secret_kept() is not None` or `passwordless_kept()` (`users.py:467,511`).
   Check before opening plugins. Keep `is_admin` at `app.py:1026` false for remote
   sessions. Today's admin is the secret user, so hosted has no admin until an
   independent trusted provisioner exists. Never promote the first client.
2. At `app.py:1034` reject hosted secret sign-in with 403 before parsing any remote name.
   Also refuse passwordless creation, remote passwordless results and no-session user
   creation at `994,1056,1232–1247`. Keep `1074` in the away bucket. Wrap `881–893`
   with `self.authorize_hook(handler, p, "page")` or `"change"` as appropriate and
   preserve tab/admin checks. Flag sensitive login changes at the plugin.
3. Add an end-session callback for the containing app. At `app.py:645–650,700–713`
   call it for every removed session (idle sweep, password changes at `670–678`,
   explicit sign-out at `1258–1267`, shutdown). Remove from the live map first.
   Revoke the same canonical user ID as above outside the Login lock. Ensure vault
   close and remaining callbacks still run if one cleanup fails. At `userlogin.py:37–69,102–118`
   implement per-user `save` via the vault or refuse writes. Never fall back to service keys.
4. At `app.py:951–976,1437–1451` replace configurable opener calls with
   `egress.safe_fetch(url, method=method, headers=headers, data=payload, timeout=...)`
   in hosted mode. Refuse redirects, require authorized HTTPS origins, retain size limits
   and parse the response status explicitly. Use in-process IPC for local pairs.
   Keep service mail credentials outside all client/plugin interfaces.
5. At `login/docker/Dockerfile:20` select a non-root USER. At `login/docker/Caddyfile:20–21`
   preserve/validate Origin and replace the bare mark with authenticated forwarding.
   The desktop `web.local_only` gate rejects **all** hosted requests, including T124a's
   marked links. Add a separate verified ingress before enabling hosted routes.
   At `app.py:905–913,1001` use Secure host-only cookies and keep tokens out of browser JSON.
   Keep code read-only, refuse unsafe service accounts, restrict local IPC to protected
   pathname sockets and apply outbound firewall policy. No broker or container ships here.

### Plugins

Paths below abbreviate `incoming/plugin-platform-NAME/src/plugin_platform_NAME/__init__.py`
with underscores in Python package names.

* Verify inherited flags with `internal.hook_flags(plugin, hook)` on every hook.
  Admin Linux/Windows `256/148` inherit ROOT. Add `ROOT_HOOKS` covering all privileged
  extensions in firewall Linux/Windows `247/428` and eBPF `901`. Docker `277`, Kubernetes
  `214` and LXD `324` inherit ENGINE. Add `ENGINE_HOOKS = ("*",)` to libvirt `293`
  and Hyper-V `297`. At Docker `engines.py:232,319`, Kubernetes `kubectl.py:47,73,125–141`
  and `652`, libvirt `389,421`, LXD `448,493` call `deployment.check_setting(label, value)`
  before reading or acting on DOCKER_HOST, DOCKER_CONTEXT, KUBECONFIG, kube exec,
  SSH, engine or URI selections, even when defaulted. Apply the same refusal at
  DuckDB `76` and SQLite `80` for user paths and SQL. Never run client SQL in the service.
* At MCP `64–77,190–249` explicitly declare `SPAWNS_USER_PROGRAM_HOOKS` on command
  configuration, starts, tools, RPC and installers, plus `FETCHES_URL_HOOKS` on
  address, catalogue and network operations. Check command, folder and address values
  with `deployment.check_setting`. Use `egress.safe_fetch` for authorized public
  requests at `bridge.py:44,103,162`. Do the same for external feeds and API endpoints.
  A standalone `check_url` followed by an ordinary request would lose the pin.
* Verify Harness inheritance on aider `253`, codex-cli `110`, opencode `136`, goose
  `127`, pi `98` and continue `246`. Add spawn flags to continue's extra installation
  and editor hooks at `277–290`. Audit cursor `212` and copilot `223` separately.
  They derive from AssistantPlugin. Flag any command-capable actions explicitly.
  Test non-admin, federated, authorized desktop and hosted requests plus cross-user
  polls, sign-out and startup refusals with stand-ins.

## Checks and delivery

* `python -m pytest -q` passed twice with **4,584 passed, 20 skipped**. The last run
  took 245.21 seconds with skip reporting enabled. The supplied baseline was
  4,479 passed and 17 skipped. The project interpreter was inaccessible in the
  sandbox and the approval request failed. Used Python 3.12.14 on Windows with
  this checkout's `src` first, runtime packages and the app venv's site-packages.
  The skip list includes two Python 3.14+ checks and one optional Integrator
  import. The latter passed separately with `store/src` visible. No skips added.
* Focused guards and related regressions passed 166 tests. The final change to
  the HF test's stand-in value and newline passed its own rerun. The new tests
  use stand-ins. The pre-existing CI suite includes loopback server and socket
  tests. No external services or real client programs were used for validation.
* `git diff --check` and the planning secret scan passed on the implementation.
  No dependencies added. No public deployment, Linux console, broker, real
  sign-out integration or external plugin was exercised.
* Shared Git metadata refused `index.lock` and the approval request failed.
  Commits are in the authorized private copy at `target/T125b-private` on
  `codex/T125b-libs-guards`. The original worktree retains the edits. Patches
  and this report are in `target/T125b-handoff/`. Nothing was pushed.

The seat and process probes are conservative. Unknown or later unmarked relays
can escape detection on an opted-in desktop. Never expose it. Hosted ingress,
user store policy, job and terminal lifecycle wiring, external plugin adoption,
and operating-system enforcement remain with T125c and the later isolation work.
