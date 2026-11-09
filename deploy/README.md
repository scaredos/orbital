# Running Orbital

## Dev / E2E stack

```bash
deploy/e2e.sh          # builds images, starts the stack, runs the end-to-end checks, tears down
KEEP=1 deploy/e2e.sh   # same, but leaves the stack running
```

The stack (`deploy/docker-compose.yml`): two orchestrator replicas, Postgres, guacd (idle until RDP/VNC support lands),
Keycloak with the `orbital` realm (users `alice` / `carol` / `bob`, see `keycloak/orbital-realm.json`),
a Debian `host` running sshd, and a `client` with OpenSSH + the `orbital` CLI.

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
| `ORBITAL_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_GROUPS_CLAIM` | OIDC provider. Redirect URI: `<PUBLIC_URL>/v1/auth/callback` |
| `ORBITAL_ADMIN_GROUP` | OIDC group bound to the built-in `admin` role |
| `ORBITAL_ADMIN_PASSWORD` | Enables the break-glass local admin (`orbital login --local`) |
| `ORBITAL_WEBHOOK_URL`, `ORBITAL_WEBHOOK_SECRET` | Every audit event is POSTed as JSON, signed `X-Orbital-Signature: sha256=<hmac>` |
| `ORBITAL_APPS_DOMAIN` | Base domain for HTTPS apps, e.g. `apps.orbital.example.com` (unset = off). See below |

Every audit event is also written to stdout as one JSON line (`{"audit": {...}}`) for your log shipper.
Recordings (`*.cast`, asciicast v2) live in `$ORBITAL_DATA_DIR/recordings`; each session row stores the file's SHA-256.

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

`root` is only reachable when a rule lists `"root"` literally. `emergency: true` lets the requester
self-approve with `orbital ssh --emergency` (high-severity audit + webhook, session flagged).

## Portal sessions and roles

Portal sign-in sets an HttpOnly, `SameSite=Strict` session cookie (8h max, 30 min idle); every
state-changing request carries the session's CSRF token. Approving or denying, break-glass, and
policy or role changes need a fresh SSO login: the portal sends the user back to the IdP with
`max_age=300` first. CLI tokens are device-bound and skip that step.

Permissions: `nodes:read nodes:write policy:read policy:write audit:read recordings:view
sessions:kill approvals:decide devices:write rbac:write`. The built-in roles `admin`, `team-admin`,
`auditor` and `read-only` are seeded rows; add custom roles and bind roles to OIDC groups on the
portal's Roles page. A binding can be scoped to a team: its permissions then cover only nodes
labelled `team=<team>` (`policy:write`, `devices:write` and `rbac:write` are never team-scoped).
A team admin's join tokens must pin `team=<team>`; token labels override what the installer reports.

Live view streams a running SSH session read-only to users with `recordings:view`; the user is told
who is watching. It attaches on the replica that holds the session.

## HTTPS apps

With `ORBITAL_APPS_DOMAIN=apps.orbital.example.com`, a service a node exposes (`orbital-agent install --expose
grafana=3000`) is reachable at `https://grafana.apps.orbital.example.com`. If several nodes expose the same
name, use `https://<service>--<node>.apps.orbital.example.com`. The upstream speaks plain HTTP/1.1 on the
node's localhost; WebSockets and streamed bodies pass through. Service names in host names are lowercase.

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
