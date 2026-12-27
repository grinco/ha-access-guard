# Access Guard for Home Assistant

See who is signed in to your Home Assistant and from where, and end a single session.
Built for households: a family member's phone, a browser left signed
in at a friend's, a token an add-on uses — all in one list, each one removable on its own.

**Sessions, never accounts.** Signing out ends one login (one app or browser) immediately;
the account stays active and its person can sign in again. Access Guard cannot disable an
account and cannot lock you out.

## Before you install: privacy and limits

Access Guard is **not in the HACS default list and will not be added to it**. The HACS review
([hacs/default#12876](https://github.com/hacs/default/pull/12876)) asked for three things to be
removed. The first, sensors that every account could read, is gone since 0.4.0. The other two are
part of how it works, so they stay, and it installs only as a custom repository. Decide whether this
is acceptable in your home:

1. **Only administrators can read what it knows, and it knows a lot.** `access_guard.get_details`
   returns each person's name, logins, IP addresses, countries, apps and last-used times, the banned
   addresses and the last 25 actions with who ran them. There is no sensor, because every Home
   Assistant account can read a sensor. Notifications and repairs, which every account can also
   read, say only that there is something to look at. The last actions and alerts are kept in
   Home Assistant's `.storage` folder, and so in your backups; removing the integration deletes them.
   Its events carry the same data, and the recorder stores them in its database. To keep them out,
   list `access_guard_new_login`, `access_guard_login_removed`, `access_guard_anomaly` and
   `access_guard_unbanned` under `event_types` in the recorder's `exclude:`.
2. **`access_guard.unban` rewrites Home Assistant's own `ip_bans.yaml`** and changes the internal
   ban list and failed-login counts of its `http` integration, because Home Assistant offers no way
   to lift a ban. The file is swapped in one step, lines you added by hand are kept, and it is checked
   again on the following polls until it matches. If Home Assistant stops within that first half
   minute, a ban added or lifted just before can still be lost or come back.
3. **Live camera views are noticed by wrapping Home Assistant's own commands** (`camera/stream` and
   `camera/webrtc/offer`) in its internal command table. The original commands still run, but a Home
   Assistant update can break this. The diagnostics' `camera_watch` lists the commands still
   watched: both when all is well, none when both are gone.

Home Assistant's own notification about a failed login shows the address to every account. It does
not come from Access Guard, which cannot change it.

## What you get

| | |
|---|---|
| `access_guard.get_details` | for administrators: returns everything below |
| … `sessions` | every person's login: `handle`, `user`, `user_id`, `client` (iOS app, Android app, `browser: host`, `token: name`), `created`, `last_used`, `active` (used in the last 35 minutes), `origin`, `ip` and `country` |
| … `activity` | the last 25 actions a person ran: when, who, which action, on what |
| … `alerts` | the last 25 alerts (below), newest first |
| … `bans` | the addresses Home Assistant has banned, newest first: `ip`, `banned_at`, `origin`, `country` |
| … `admins_without_mfa` | the administrators who sign in with a password alone |
| `access_guard_new_login` event | a login was created — a new phone, browser or token |
| `access_guard_login_removed` event | a login was removed; `removed_by` says whether Access Guard did it |
| `access_guard.sign_out` | end one login, by its `handle` |
| `access_guard.sign_out_user` | end all of one person's logins, by `user_id` |
| `access_guard.unban` | lift one IP ban, by `ip`: removed from `ip_bans.yaml` and its failed-login count reset |
| `access_guard_anomaly` event | an alert (below), with the login's fields plus `kind` and `message` |

`origin` is `home` (your LAN), `tailscale`, `add-on`, `home via internet` (your own public
address, e.g. through a tunnel), `internet`, `no address` or `never used`.

## Install

HACS → ⋮ → *Custom repositories* → `https://github.com/grinco/ha-access-guard`, category
*Integration* → install **Access Guard** → restart → *Settings → Devices & services → Add
integration → Access Guard*. Requires Home Assistant 2026.10 or newer.

### Options

- **Country database** (optional): download *IP to Country Lite* (CSV) from
  [db-ip.com](https://db-ip.com/db/download/ip-to-country-lite) and point the option at it
  (default `/config/access_guard/dbip-country-lite.csv.gz`). Lookups are offline; no
  address ever leaves your instance. IP geolocation by [DB-IP](https://db-ip.com), CC BY 4.0.
- **Home public IP sensor** (optional): a sensor holding your public address, so logins
  from it read `home via internet`.

## Alerts

Each alert fires `access_guard_anomaly`, is kept for `get_details` and, if you set one, goes in full
to a notify action such as `notify.mobile_app_pat_phone`. Home Assistant also shows a notification
(option) that says only that there is a new alert, because every account sees it. Alerts **only notify**:
Access Guard never signs anyone out by itself.

| Alert (`kind`) | When |
|---|---|
| `login_after_failures` | a login from an address that failed to sign in at least *N* times (option, default 1) in the 15 minutes before |
| `sensitive_first` | a new login from outside the home whose first move, within 5 minutes, is a live camera view or an action on a sensitive domain (option: `camera`, `lock`, `alarm_control_panel` by default). `attribution` says whether the exact login (`login`) or only the person (`person`) is known |
| `long_lived_token` | a long-lived access token was created |
| `non_admin_internet` | a person who is not an administrator signs in from the internet |
| `new_country` | a person uses a login from a country new for them (needs the country file; their first country is learnt silently; option: countries that never alert) |
| `failed_login_burst` | *B* failed sign-in attempts within 5 minutes (option, default 10) from one address, or from at least 3 addresses together; once an hour at most |

**Sign out this login.** With a mobile-app notify action, an alert about one exact login carries a
*Sign out this login* button (option, on). Tapping it ends that login, checked like the sign-out
action: the phone's person must be an administrator **and still have a signed-in Home Assistant
app**, so a phone you signed out cannot tap any more. The reply says what happened. Alerts about
failed logins never carry the button: anyone can type a household member's username.

**Administrators without MFA** raise one repairs issue (*Settings → Repairs*), which names nobody:
`get_details` does. It is gone by itself once they all enable multi-factor authentication. None is raised if Home Assistant has no MFA module set up.

Good to know:
- Failed logins are read from Home Assistant's own warning line. If you set
  `homeassistant.components.http.ban` to `error` in `logger:`, Access Guard sees none. Diagnostics
  show `failed_login_capture`.
- With *N* = 1, one mistyped password before a login alerts too. Raise it if that is noisy.
- Still camera pictures are fetched without a person's login, so only **live** views count. A
  dashboard that opens with a live camera card counts as watching it.
- A push to a phone leaves your instance through its provider (Google or Apple) with the person's
  name and address, and with the button the login's handle (not a credential). It is off unless you
  set a notify action.
- Behind a reverse proxy without `use_x_forwarded_for`, every login shows the proxy's (home) address,
  so `non_admin_internet` and `new_country` stay silent.

**Upgrading from 0.3.0:** the three sensors are removed. A dashboard or template that used them comes
up empty: read `access_guard.get_details` instead. The activity log starts again empty. **What the
sensors recorded before the upgrade stays in the history, where every account can read it**, until the
recorder purges it. To delete it now, run `recorder.purge_entities` for `sensor.access_guard_sessions`,
`sensor.access_guard_activity` and `sensor.access_guard_bans`.

**Upgrading from 0.2.0:** the three new alerts are on, also if you had saved the options form; a
phone alert now carries the sign-out button unless you turn it off.

## Security model

- **Only administrators** can read anything, sign anyone out or lift a ban, and only as a signed-in person: an
  automation or a script (no user) is refused. Any account can call an action through the
  API, so the integration checks the caller itself — hiding a button is not protection.
- **System accounts are never touched** (the Supervisor's login is how add-ons connect).
- **No credential ever leaves the auth store.** Logins are named by a *handle*, the first
  12 hex characters of a SHA-256 of the login's id. The tests plant secrets and fail if any
  appears in a state, an event or diagnostics.
- **Diagnostics are counts only** — no address, name or handle — because they get attached
  to public bug reports.
- A sign-out is **immediate**: Home Assistant drops the login, closes its open connection,
  and rejects its short-lived access tokens (they are checked against the login).

## Using it

In *Developer tools → Actions*, signed in as an administrator:

1. Run `access_guard.get_details`.
2. To end a login, run `access_guard.sign_out` with its `handle`:

```yaml
action: access_guard.sign_out
data:
  handle: 3f9a1c0b7d2e
```

A dashboard card cannot show the list: it reads sensors, and every account can read those. The
*Sign out this login* button on a phone alert works without either.

## Roadmap

Audit history, more detection rules (impossible travel per login, off-hours use) and automatic
response with a dry-run mode — see [docs/DESIGN.md](docs/DESIGN.md).

## Development

```bash
python3 tests/test_policy.py          # the security rules, plain Python
python3 -m pytest -q                  # against Home Assistant (pytest-homeassistant-custom-component)
tests/e2e/run.sh                      # docker: upgrade from the previous release in a real Home Assistant
```
