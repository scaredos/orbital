# Usage

Day-to-day use of the `orbital` CLI and the portal. Setup is in [installation](installation.md); every
command here maps onto the [API](openapi.yaml).

## Signing in

```bash
orbital login https://orbital.example.com   # the URL is remembered; later just `orbital login`
```

Your browser opens for SSO. The CLI keeps a device key in `~/.orbital` and receives an API token and an
SSH certificate for that key, both valid for eight hours. When they expire, the next command signs you
in again by itself.

| | |
|---|---|
| `--ca ca.pem` | Trust this CA for the orchestrator (when it uses its self-issued certificate) |
| `--local` | Break-glass local admin; the password comes from `ORBITAL_ADMIN_PASSWORD` or a prompt |

## Connecting

```bash
orbital ls                                  # nodes you can see: name, online/offline/stale, labels, services, targets
orbital ssh web-01                          # log in as your own username
orbital ssh deploy@web-01                   # or as another login your rules allow
orbital ssh deploy@web-01 -- systemctl status app
orbital ssh admin@switch1--web-01           # SSH network target "switch1" behind node web-01
```

Every connection needs a reason. The CLI asks for it, or takes `--reason "..."` / `ORBITAL_REASON`.
What happens next depends on the rule that matches:

- **Allowed**: you are connected. The grant lasts for the rule's time limit and is reused for further
  connections to the same `login@node` (or `login@target--node`) until it expires.
- **Needs approval**: the CLI waits, up to 30 minutes, until an approver decides.
- **Denied**: the CLI says why (no matching rule, login not allowed, ...).

Sessions are recorded, and end by themselves when the grant expires, is revoked, your device is
revoked, or you lose the group that allowed them.

### Plain ssh, scp, sftp, rsync

```bash
orbital setup            # once: adds a `Host *.orbital` block to ~/.ssh/config
ssh deploy@web-01.orbital
scp build.tar.gz deploy@web-01.orbital:/srv/
ssh admin@switch1--web-01.orbital         # a network target behind web-01
```

Anything that uses OpenSSH now works through Orbital, including VS Code Remote-SSH. A terminal prompt
asks for the reason; for tools without a terminal, set `ORBITAL_REASON`. SFTP uploads, downloads,
renames and deletes are logged per file with the session.

### Emergency access

```bash
orbital ssh deploy@db-01 --emergency --reason "prod down, on-call"
```

On rules marked `emergency`, this approves your own request without waiting. It needs a fresh sign-in,
raises a high-severity audit event and webhook, flags the session, and stays in the approval queue
until someone else reviews it.

## Approving

Needs `approvals:decide`, and a sign-in from the last five minutes (the CLI reopens the browser when
needed). Nobody can approve or review their own request.

```bash
orbital approvals        # pending requests, then unreviewed emergency grants
orbital approve <id>
orbital deny <id>
orbital revoke <id>      # withdraw a grant, yours or (with sessions:kill) anyone's; ends its sessions
```

## Oversight

```bash
orbital sessions                       # live and recent sessions, with reason and file transfers
orbital kill <session id>              # end a live session; the user sees who did it
orbital audit --limit 50               # newest audit events
orbital audit --kind session.          # filter by kind prefix
```

Recordings are replayed in the portal's Audit page, and live sessions can be watched there read-only;
the user is shown who is watching. Audit event kinds include `user.login`, `grant.requested`,
`grant.approved`, `grant.denied`, `grant.emergency`, `session.started`, `session.ended`,
`session.killed`, `policy.updated`, `node.enrolled`, `node.removed`, `node.target_set`,
`node.target_removed`, `node.ssh_key_rotation_requested`, `node.ssh_key_rotated`, `device.revoked`,
`auth.breakglass` and `recording.viewed`.

## Administration

### Policy

```bash
orbital policy                # print the current rules
orbital policy rules.json     # replace them all (policy:write, fresh sign-in)
```

A policy is a JSON array of rules, default deny. Rule fields and an example are in
[`deploy/README.md`](../deploy/README.md#policy). Replacing the policy re-checks live sessions against
it at once.

### Nodes

```bash
orbital node add              # print a one-time install command (see installation)
orbital node rm <name>        # revoke the node's certificate and outstanding grants
orbital node update <name>    # update its agent to the release bundled with the orchestrator
orbital node update --label env=dev --label team=web   # staged rollout to every matching node
orbital node update <name> --force                     # reinstall even if already on that version
orbital node rollouts                                  # recent rollouts and per-node status
orbital node rollouts --cancel <id>
```

`orbital ls` lists nodes; `orbital node update` with no name and no label targets every node you hold
`nodes:update` for. Updates need a fresh sign-in. How rollouts are staged and rolled back:
[`deploy/README.md`](../deploy/README.md#agent-updates).

### Network targets

A node can also expose devices on its network that cannot run an agent: a switch at `10.0.0.5:22`, a
BMC at `10.0.0.9:443`. They are managed per node on the portal's **Nodes → Targets** page (or the
[API](openapi.yaml), `PUT`/`DELETE /v1/nodes/{name}/targets/{target}`), with `nodes:write` on the node.
Each target has a name, a kind (`ssh`, `http` or `https`) and a `host:port`. The name works like a
service name everywhere: in policy `services`, in grants, in `orbital ssh login@<target>--<node>`, and
as `https://<target>.<apps domain>` for web targets (`https`: the proxy speaks TLS to the device and
does not verify its certificate).

The node only dials targets inside the networks it was installed with (`--allow-network`, see
[installation](installation.md#network-targets)); the portal shows them, and refuses addresses outside.
Removing a target revokes its grants and ends its sessions.

SSH targets don't trust the Orbital SSH CA. They accept the **node SSH key** instead, shown on the
Targets page with a copy button and an `authorized_keys` line: add it to the login's
`~/.ssh/authorized_keys` on each device. The key is generated on the node and never leaves it; the
agent signs each login for the relay. **Rotate key** replaces it (the old key stops working at once),
after which the new key must be installed on the devices.

### Devices and users

```bash
orbital devices                       # your devices (all devices with devices:write)
orbital devices --revoke <id>         # a lost laptop: its token and sessions end now
orbital user <username>               # disable a user now, without waiting for the IdP
orbital user <username> --enable
```

### Roles

Roles, their permissions and which OIDC groups hold them are managed on the portal's Roles page; see
[`deploy/README.md`](../deploy/README.md#portal-sessions-and-roles).

### Automation

Node labels, join tokens, users, service accounts, replicas and the full grant history are managed
through the API rather than CLI commands; see
[`deploy/README.md`](../deploy/README.md#automation-and-service-accounts) and the
[API reference](openapi.yaml).

## The portal

Open the orchestrator's URL in a browser and sign in with SSO. It offers everything above plus a
browser SSH terminal: nodes, their network targets and node SSH keys, add-node, agent updates, access requests, the approval queue, audit with session
replay, live view, the policy editor and roles. Browser sessions go through the same relay as
`orbital ssh`, so they are approved, recorded and revocable in the same way.

When the orchestrator has `ORBITAL_APPS_DOMAIN` set, a node's web services open in the browser at
`https://<service>.<apps domain>` (or `<service>--<node>.<apps domain>` when several nodes expose the
same name); web network targets open the same way. The first visit sends you to the portal to give a reason, and approval rules apply as for
SSH. Every request is logged.

## Environment variables

| Variable | Effect |
|---|---|
| `ORBITAL_URL` | Orchestrator URL, overriding the remembered one |
| `ORBITAL_REASON` | Reason for access, instead of the prompt |
| `ORBITAL_HOME` | Where the CLI keeps its state (default `~/.orbital`) |
| `ORBITAL_ADMIN_PASSWORD` | Password for `orbital login --local` |
| `ORBITAL_BROWSER=none` | Print the sign-in URL instead of opening a browser |
| `ORBITAL_NO_RELOGIN` | Fail instead of signing in again when the session has expired (for scripts) |
