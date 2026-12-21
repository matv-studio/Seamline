# Seamline server — installation

One program, `seamline-server`, for Linux, Windows and macOS, or a container. The apps trust it by
the certificate pinned in each invitation code: any network works (VPN address, local network,
Internet), with no certificate authority and no domain name.

The server archive of a version (`Seamline-Server-<version>-<commit>.zip`) holds it for Linux
(`linux-x64`, `linux-arm64`, static: any distribution), Windows (`windows-x64`) and QNAP
(`qnap`): no need to install the app on the server. On Windows, unzip it, then run
`windows-x64\seamline-server.exe` from an administrator terminal (sections 1 and 2); `install` copies
it to `%ProgramFiles%\Seamline Server` and opens the port in the Windows firewall.

## 1. Create the organization

```
seamline-server init --data DATA --org "Example Studio" [--listen 0.0.0.0:8443]
```

It prints the first administrator's invitation code (valid 7 days). In Cleis: first launch →
*Join an organization*, or Settings › Organization, with the server's address and the code.

`DATA` holds `server.db` and `seamline-server.toml` (addresses, automatic backups, SMS, Google /
Microsoft sign-in). Without `--data`: `SEAMLINE_DATA`, else `/var/lib/seamline-server`
(Linux), `/Library/Application Support/Seamline Server` (macOS), `%ProgramData%\Seamline Server`
(Windows).

### More organizations on the same server

A server can host other organizations besides its own (a test company beside the real one), each
with its own members, spaces, counters and backups:

```
seamline-server org-add --data DATA --id essai --org "Example Test Company"
```

It prints the first administrator's invitation code. Restart the server; apps built on Seamline
0.5.1 or later join it at `<server address>/o/essai`. Its other commands (`invite`, `backup`,
`restore`, `status`) take `--data DATA/orgs/essai`. Automatic backups go to
`<backups>/orgs/essai`.

### A removed member

A member removed in the app keeps a line for the activity history; its vault can join again with
a new invitation. `seamline-server member-purge --data DATA --email EMAIL` erases the removed
members with that address (keys, accesses, codes, sessions); members still in the organization
are never erased.

## 2. Start it with the system

| System | Command (as administrator) |
| --- | --- |
| Linux (systemd) | `sudo seamline-server install --data DATA` |
| macOS (launchd) | `sudo seamline-server install --data DATA` |
| Windows (service) | `seamline-server install --data DATA` in an administrator terminal |
| Docker | `docker compose -f deploy/compose.yaml up -d` |

`--print` shows the service file without installing it. `seamline-server uninstall` removes the
service and keeps the data. Windows: the service runs a copy in `%ProgramFiles%\Seamline Server`,
and the data folder keeps only SYSTEM, the Administrators and the account that made it. Linux:
when the data folder belongs to root, the service runs as a `seamline-server` system account that
`install` creates. `seamline-server status --data DATA` fails when nothing answers on this computer
(Docker's health check).

To try without installing: `seamline-server run --data DATA`.

## 3. Network

Open the TCP port of `listen` (8443 by default) to the apps: on the VPN only, on the local
network, or to the Internet. A firewall rule or a port forward is enough; no reverse proxy (the
apps check the server's own certificate).

## 4. Backups

Automatic copies of the server file every 24 h in `DATA/backups` (30 kept), set in
`seamline-server.toml`. By hand: `seamline-server backup --data DATA [--to DIR]`. To put one back:
stop the server, `seamline-server restore --data DATA FILE`, start it again. Admins can also back up
and restore from the app (Settings › Sync & backups › the organization).

Items are sealed by the apps: the server and its copies never hold a key that opens them. The
server file and its copies hold the server's key and the members' authenticator keys, in clear:
the backups folder can be set anywhere in `seamline-server.toml`, so choose who can read it. From the app, a restore is refused when the copy's
activity log does not verify, and members removed since the copy stay removed.

## 5. Second sign-in step

The authenticator app always works. The other methods appear in Security policy once the server
can carry them out; add the section to `seamline-server.toml`, then restart the server.

- **SMS**: `[sms]` with the gateway's `url`, `method`, `headers` and `body`; `{to}`, `{code}` and
  `{text}` are replaced (JSON or form bodies are escaped). Any gateway reached by HTTPS works.
- **Google**: create an OAuth client of type *Desktop app* in Google Cloud, then
  `[[oidc]] name = "google"`, `issuer = "https://accounts.google.com"`, `client_id`,
  `client_secret` (a desktop client's secret is not secret: it is handed to the apps).
- **Microsoft**: register an application in Microsoft Entra (no secret), with the redirect
  address `http://127.0.0.1` as a public client: the portal refuses an `http` address in its
  box, so add it in the manifest (`"publicClient": { "redirectUris": ["http://127.0.0.1"] }`;
  the port Cleis picks is ignored). Then `[[oidc]] name = "microsoft"`,
  `issuer = "https://login.microsoftonline.com/<tenant id>/v2.0"`, `client_id`. With
  `{tenantid}` in place of the id, any account the registration accepts signs in through
  `common` (work or school accounts of any tenant, and personal Microsoft accounts when the
  registration allows them): then do not rely on `domains`, since Microsoft does not guarantee
  that a work account's address is verified.
- `domains = ["example-studio.com"]` in an `[[oidc]]` section accepts only those addresses.
- `max_token_age` (seconds, 600 by default): an ID token older than this is refused.

Codes last 10 minutes, five wrong tries cancel one, a new one goes out at most once a minute and
ten a day per member. An ID token is checked against the provider's published keys, must be
recent and issued to Cleis, and is used only once.

The server sends no e-mail (retired in 0.3.8): an `[smtp]` section left from an earlier version is
ignored. Invitation codes are passed on by the admin; Cleis opens the admin's own mail app with
the invitation written out.
