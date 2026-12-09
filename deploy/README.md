# Running Orbital

## Dev / E2E stack

```bash
deploy/e2e.sh          # builds images, starts the stack, runs the end-to-end checks, tears down
KEEP=1 deploy/e2e.sh   # same, but leaves the stack running
```

The stack (`deploy/docker-compose.yml`): two orchestrator replicas, Postgres, guacd (idle until RDP/VNC support lands),
Keycloak with the `orbital` realm (users `alice` / `carol` / `bob`, see `keycloak/orbital-realm.json`),
a Debian `host` running sshd, a `device` (sshd and a web app that only reach Orbital as network targets
of `host`), and a `client` with OpenSSH + the `orbital` CLI.

## Orchestrator configuration

All settings are flags or `ORBITAL_*` env vars (`orbital-orchestrator --help`). The important ones:

| Variable | Meaning |
|---|---|
| `ORBITAL_DATABASE_URL` | Postgres URL (migrations run at startup) |
| `ORBITAL_PUBLIC_URL` | Base URL users and the IdP redirect reach, e.g. `https://orbital.example.com` |
| `ORBITAL_AGENT_URL` | `host:port` agents dial for **this** replica (advertised to agents) |
| `ORBITAL_TLS_SANS` | Names for the self-issued certs (agent listener, and the portal when no BYO cert) |
| `ORBITAL_TLS_CERT` / `ORBITAL_TLS_KEY` | BYO portal certificate (PEM files) |
| `ORBITAL_KEK_FILE` | 32-byte key (64 hex chars) that seals CA keys in Postgres. Mount as a Docker secret. Every replica needs the same one |
| `ORBITAL_CA_ALGORITHM` | Agent-channel CA: `ml-dsa-65` (default) or `ecdsa-p256`. Applies when the CA is first created; an existing CA keeps its algorithm. Agents generate matching keys. The self-issued portal cert always uses a separate ECDSA CA (browsers don't accept ML-DSA yet), so `ca.pem` is ECDSA |
| `ORBITAL_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_GROUPS_CLAIM` | OIDC provider. Redirect URI: `<PUBLIC_URL>/v1/auth/callback` |
| `ORBITAL_OIDC_SCOPES` | Scopes requested besides `openid` (default `email,profile,offline_access`). `offline_access` gets the refresh token that live revocation needs from Okta, Entra and most others; remove it for an IdP that rejects it (Google) or doesn't need it (Keycloak refuses it, failing every login, for users without the `offline_access` role). The log warns when a login returns no refresh token |
| `ORBITAL_CLIENT_IP_HEADER` | Behind a reverse proxy: the header with the real client address, e.g. `x-forwarded-for` (last entry is used). Used for the break-glass throttle and audit. Leave unset if clients can reach the orchestrator directly |
| `ORBITAL_RETENTION_DAYS` | Delete ended sessions, their recordings, old grants and audit events after this many days. Default `0` keeps everything |
| `ORBITAL_ADMIN_GROUP` | OIDC group bound to the built-in `admin` role |
| `ORBITAL_ADMIN_PASSWORD` | Enables the break-glass local admin (`orbital login --local`) |
| `ORBITAL_WEBHOOK_URL`, `ORBITAL_WEBHOOK_SECRET` | Every audit event is POSTed as JSON, signed `X-Orbital-Signature: sha256=<hmac>` |
| `ORBITAL_AGENT_DIR` | Agent binaries `orbital-agent-<arch>` and their release signatures `orbital-agent-<arch>.sig` (default `/usr/share/orbital/agents`, where the image puts them) |
| `ORBITAL_AUTO_UPDATE_LABELS` | Opt-in auto-update: nodes carrying all of these labels (`k=v,k=v`, e.g. `auto_update=true`) are moved to the bundled agent release. Unset = off |
| `ORBITAL_AUTO_UPDATE_HOURS` | UTC hours in which auto-update may start a rollout: `2-4` (default) is 02:00-03:59, `22-2` wraps past midnight |
| `ORBITAL_APPS_DOMAIN` | Base domain for HTTPS apps, e.g. `apps.orbital.example.com` (unset = off). See below |
| `ORBITAL_APPS_TLS_UPSTREAMS` | App services whose upstream speaks HTTPS, comma separated (e.g. `proxmox`). Others get plain HTTP. See below |

Every audit event is also written to stdout as one JSON line (`{"audit": {...}}`) for your log shipper.
Recordings (`*.cast`, asciicast v2) live in `$ORBITAL_DATA_DIR/recordings`; each session row stores the file's SHA-256.

`/healthz` returns 200 only while Postgres answers. On SIGTERM the orchestrator ends its live sessions with a
visible reason and waits up to 10 seconds for their recordings to be finalized, so give it at least that long to stop.

## Agent updates

The image bundles the agent it was built with, signed with a release key (see
[installation](../docs/installation.md#release-signing)). Nodes show their agent version, and
`update available` when they run an older one. `orbital node update <name>`, `orbital node update --label k=v`,
or the portal's Agent updates page start a rollout: one node first, then the next 10%, then the rest, each
wave only after the one before it succeeded. The first failure halts the rollout. Needs `nodes:update` on
every node involved and a fresh sign-in.

The orchestrator sends the agent the version, hash and signature; the agent checks the signature against
the release key compiled into it, refuses downgrades, downloads the binary over its tunnel, checks it runs,
keeps the old one as `orbital-agent.prev` and re-execs. If the new binary does not get a tunnel up within
120 seconds the agent puts the old one back. The orchestrator marks a node failed when the agent reports an
error or does not reconnect on the new version within 180 seconds. Every step is an audit event
(`rollout.started`, `node.update_sent`, `node.updated`, `node.update_failed`, `rollout.succeeded`,
`rollout.failed`, `rollout.cancelled`).

Auto-update uses the same rollouts, started by `auto-update` inside `ORBITAL_AUTO_UPDATE_HOURS`, one at a
time. A node whose update to a release failed is not retried automatically for a day.

When the portal uses its self-issued certificate, hand users `$ORBITAL_DATA_DIR/ca.pem` and have them run
`orbital login https://orbital.example.com --ca ca.pem`.

## Policy

`orbital policy rules.json` replaces the policy; `orbital policy` prints it. Default deny. Example: `e2e/policy.json`.

```json
{
  "name": "dba-prod",
  "groups": ["dba"],
  "node_labels": { "env": "prod" },
  "services": ["ssh"],
  "logins": ["{{user.username}}", "postgres"],
  "require_approval": true,
  "emergency": true,
  "max_ttl_secs": 3600
}
```

`services` names the node's own services and its network targets alike. `logins` apply to SSH: the
service `ssh` and SSH network targets. `root` is only reachable when a rule lists `"root"` literally. `emergency: true` lets the requester
self-approve with `orbital ssh --emergency` (high-severity audit + webhook, session flagged).

## Portal sessions and roles

Portal sign-in sets an HttpOnly, `SameSite=Strict` session cookie (8h max, 30 min idle); every
state-changing request carries the session's CSRF token. Approving or denying, break-glass, and
policy or role changes need a fresh SSO login: the portal sends the user back to the IdP with
`max_age=300` first. CLI tokens get the same check: the CLI reopens the browser for a fresh sign-in and retries.

Permissions: `nodes:read nodes:write nodes:update policy:read policy:write audit:read recordings:view
sessions:kill approvals:decide devices:write rbac:write`. The built-in roles `admin`, `team-admin`,
`auditor` and `read-only` are seeded rows (`nodes:update`, remote agent updates, is in `admin` and `team-admin`); add custom roles and bind roles to OIDC groups on the
portal's Roles page. A binding can be scoped to a team: its permissions then cover only nodes
labelled `team=<team>` (`policy:write`, `devices:write` and `rbac:write` are never team-scoped).
A team admin's join tokens must pin `team=<team>`; token labels override what the installer reports.
Adding, changing or removing a node's network targets and rotating its node SSH key need `nodes:write`
on that node, so a team admin manages the targets of their team's nodes only.

## Network targets

A node's network targets (portal: **Nodes → Targets**; API: `/v1/nodes/{name}/targets/{target}`) are
devices on its network it proxies to. The orchestrator stores them in `nodes.targets` and every replica
pushes the list over each agent's control channel when the agent connects, after any change
(`LISTEN/NOTIFY`) and every `ORBITAL_RECHECK_SECS`. Agents that predate network targets are never sent
the list (the portal says so).

Trust stays with the node: its agent dials a target only if the address lies inside the
`allow_networks` it was installed with (see [installation](../docs/installation.md#network-targets)).
The orchestrator also refuses target addresses outside them, but that check is only a convenience.

SSH targets authenticate the relay with the **node SSH key**. It is generated on the node and never
leaves it: for each login the relay sends the SSH userauth request to the agent with a grant for that
target, and the agent signs it if it is a login request for its own key and the grant's service is an
SSH target. The key is not stored on the orchestrator, so a database and KEK leak exposes no device
credentials. Rotation (`POST /v1/nodes/{name}/ssh-key/rotate`) is done by the agent, which reports the
new public key. The device's host key is not pinned (the hop runs inside the agent's tunnel).

Web targets (`http`, `https`) are HTTPS apps like a node's own services. `https` targets get TLS without
certificate verification, as `ORBITAL_APPS_TLS_UPSTREAMS` gives local services.

## Automation and service accounts

Everything the CLI and the portal do goes through the HTTPS API ([`docs/openapi.yaml`](../docs/openapi.yaml)),
so scripts can drive all of it. For callers without a browser, an admin with `rbac:write` creates a
service account (fresh sign-in required):

```bash
curl -X POST https://orbital.example.com/v1/service-accounts   -H "authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json'   -d '{"name": "ci", "groups": ["ci-bots"], "ttl_days": 90}'
# {"username": "svc-ci", "token": "orbs_...", ...}  the token is shown once
```

The account is the user `svc-ci`; it gets permissions through role bindings on its groups, like any user.
Its token passes step-up checks (policy and role changes, approvals, rollouts, disabling users) only if it
was created with `"sensitive": true`. Every non-GET request a service token makes is audited as
`service_token.used` (`warn` for sensitive tokens). `POST /v1/service-accounts/svc-ci/token` replaces its
token, `DELETE /v1/service-accounts/svc-ci` removes it, and `/v1/users/svc-ci/disable` suspends it.
Service accounts manage Orbital; they cannot open SSH sessions, which need a device-bound user certificate.

Live view streams a running SSH session read-only to users with `recordings:view`; the user is told
who is watching. It attaches on the replica that holds the session.

## HTTPS apps

With `ORBITAL_APPS_DOMAIN=apps.orbital.example.com`, a service a node exposes (`orbital-agent install --expose
grafana=3000`) is reachable at `https://grafana.apps.orbital.example.com`. If several nodes expose the same
name, use `https://<service>--<node>.apps.orbital.example.com`. The upstream speaks HTTP/1.1 on the
node's localhost; WebSockets and streamed bodies pass through. Service names in host names are lowercase.

Upstreams are plain HTTP unless the service is listed in `ORBITAL_APPS_TLS_UPSTREAMS` (e.g. `proxmox`, whose
web UI on :8006 only speaks HTTPS). The upstream certificate is not verified: the hop is from the agent to
the node's own localhost, inside the agent's mTLS tunnel, and such services usually carry a self-signed
certificate. The setting is by service name, for every node. Network targets say it themselves (kind
`https`; see below). A plain-HTTP upstream that redirects to `https://` on the app's own host gets a 502
naming this setting, rather than a redirect loop.

DNS: point a wildcard record at the orchestrator (or its load balancer), next to the portal's record:

```
orbital.example.com.         A      203.0.113.10
*.apps.orbital.example.com.  CNAME  orbital.example.com.
```

TLS: the self-issued certificate adds `*.<ORBITAL_APPS_DOMAIN>` automatically (clients trust `ca.pem`).
A BYO certificate (`ORBITAL_TLS_CERT`) must cover both the portal name and `*.<ORBITAL_APPS_DOMAIN>`.
Prefer an apps domain that is not a parent of the portal's name; a separate registrable domain
(e.g. `*.orbital-apps.example.net`) also keeps apps from setting cookies for the portal's domain.

Access works like SSH: a rule must list the service (`"services": ["grafana"]`; `logins` don't apply),
and the first visit sends the browser through the portal's SSO to ask for a reason. Approval-required
and break-glass rules behave as for SSH. The portal then hands the browser back with a single-use,
60-second code that the app host trades for its own host-only cookie (the portal cookie never reaches
an app). Every request re-checks the grant and the policy: a revoked grant, a policy change or a
removed group (re-read from the IdP at most every `ORBITAL_RECHECK_SECS`) gets the next request a 403,
and the session is closed. Each request is an `http.request` audit event (user, app, method, path
without the query string, status, bytes, duration; no bodies) on the same Postgres/stdout/webhook pipeline.

The app receives, on every request (any client-sent `X-Orbital-*` header is dropped first, and so are
Orbital's own cookies):

| Header | Value |
|---|---|
| `X-Orbital-User` | Orbital username |
| `X-Orbital-Email` | email from the IdP (may be empty) |
| `X-Orbital-JWT` | EdDSA (Ed25519) JWT, 60 s: `iss` (portal URL), `aud` (app host), `sub` (IdP subject), `preferred_username`, `email`, `groups`, `iat`, `exp` |

Verify the JWT against `<PUBLIC_URL>/.well-known/jwks.json` (`kid` in the header). The signing key is sealed
with the KEK in Postgres, like the CA keys.
