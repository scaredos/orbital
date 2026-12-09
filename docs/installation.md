# Installation

How to run Orbital against your own identity provider and hosts. For a throwaway local stack, see the
[quickstart](quickstart.md).

> Orbital is pre-alpha. There are no release binaries or published images yet, so you build from this
> repository, and it has not been hardened for production. Known gaps include key rotation and backup,
> recording storage shared between replicas, and metrics.

## What you need

| | |
|---|---|
| Orchestrator | A Linux container or host, reachable by users on one port (default 8443, HTTPS: API and portal) and by agents on another (default 8444, mTLS) |
| Database | PostgreSQL (the dev stack uses 16). Migrations run at startup |
| Identity provider | Any OIDC provider that can put the user's groups in the ID token |
| Nodes | Linux, x86_64 or aarch64, running sshd. Outbound access to the orchestrator's agent port; no inbound ports |
| Workstations | OpenSSH client and the `orbital` CLI (Linux, macOS, Windows) |

## 1. Build

The [`Dockerfile`](../Dockerfile) builds the portal and all three binaries as static musl executables:

```bash
docker build --target orchestrator -t orbital/orchestrator .
```

The image contains `orbital-orchestrator` and one stock agent binary for the architecture it was built
on, in `/usr/share/orbital/agents/orbital-agent-<arch>`, with its release signature next to it
(`orbital-agent-<arch>.sig`). To enroll and update nodes of the other architecture, build and sign the
agent for it with the same release key and add both files to that directory (`ORBITAL_AGENT_DIR`).

### Release signing

Agents install remote updates only when they are signed by the release key whose public half was
compiled into them, so a compromised orchestrator cannot push its own code to your hosts. Create the
key once, keep it offline, and pass it to every build as a build secret:

```bash
od -An -tx1 -N32 /dev/urandom | tr -d ' 
' > release.key      # hex ed25519 seed
docker build --secret id=orbital_release_key,src=release.key --target orchestrator -t orbital/orchestrator .
```

Without the secret the build prints a warning and signs with a throwaway key: its agents then accept
updates only from that same build, so a later image cannot update them. Agents built outside Docker
without `ORBITAL_RELEASE_PUBKEY` accept no remote updates at all. To sign an agent built elsewhere:

```bash
export ORBITAL_RELEASE_PUBKEY=$(cargo run -q -p orbital-proto --bin orbital-release -- pubkey release.key)
cargo build --release -p orbital-agent --target aarch64-unknown-linux-musl
cargo run -q -p orbital-proto --bin orbital-release -- sign release.key   target/aarch64-unknown-linux-musl/release/orbital-agent 0.1.0 aarch64 > orbital-agent-aarch64.sig
```

To build the CLI for a workstation, with a Rust toolchain:

```bash
cargo build --release -p orbital-cli   # produces target/release/orbital
```

Building the orchestrator outside Docker needs the portal first, because it is embedded at compile time:
`cd web && npm ci && npm run build`, then `cargo build --release -p orbital-orchestrator`.

## 2. Register Orbital with your identity provider

Create an OIDC client (confidential, authorization-code flow) with:

- Redirect URI: `<public URL>/v1/auth/callback`
- A claim listing the user's groups in the ID token. Orbital reads `groups` by default
  (`ORBITAL_OIDC_GROUPS_CLAIM`); a leading `/` on a group name is dropped.
- Refresh tokens enabled. Orbital re-reads each user's groups every minute through the refresh token,
  which is how removing someone from a group ends their open sessions. By default Orbital requests the
  `offline_access` scope for this; see `ORBITAL_OIDC_SCOPES` in the
  [configuration reference](../deploy/README.md#orchestrator-configuration) for providers that reject
  it (Google) or do not need it (Keycloak).

Decide which group administers Orbital. Members of `ORBITAL_ADMIN_GROUP` (default `orbital-admins`) get
the built-in `admin` role.

## 3. Run the orchestrator

Generate the key-encryption key once and keep it safe: it seals the CA keys stored in Postgres, and
every replica needs the same one. Losing it means re-enrolling every node.

```bash
openssl rand -hex 32 > kek
```

```bash
docker run -d --name orbital \
  -p 8443:8443 -p 8444:8444 \
  -v orbital-data:/var/lib/orbital \
  -v "$PWD/kek:/run/secrets/orbital_kek:ro" \
  -e ORBITAL_DATABASE_URL=postgres://orbital:<password>@db.example.com/orbital \
  -e ORBITAL_PUBLIC_URL=https://orbital.example.com:8443 \
  -e ORBITAL_AGENT_URL=orbital.example.com:8444 \
  -e ORBITAL_TLS_SANS=orbital.example.com \
  -e ORBITAL_KEK_FILE=/run/secrets/orbital_kek \
  -e ORBITAL_OIDC_ISSUER=https://idp.example.com/realms/main \
  -e ORBITAL_OIDC_CLIENT_ID=orbital \
  -e ORBITAL_OIDC_CLIENT_SECRET=<client secret> \
  -e ORBITAL_ADMIN_GROUP=orbital-admins \
  orbital/orchestrator
```

The container runs as uid 10001, which must be able to read the mounted `kek` file.

Every setting is a flag or an `ORBITAL_*` variable; `orbital-orchestrator --help` lists them and
[`deploy/README.md`](../deploy/README.md#orchestrator-configuration) explains the important ones. Points
that are easy to get wrong:

- `ORBITAL_PUBLIC_URL` must be exactly what users type in the browser. The OIDC redirect, agent
  download links and the portal's WebSocket origin check all use it.
- **TLS.** Without `ORBITAL_TLS_CERT`/`ORBITAL_TLS_KEY` the portal serves a certificate from Orbital's
  own CA, covering `ORBITAL_TLS_SANS`. Users then need `<data dir>/ca.pem` (see step 4). With your own
  certificate they need nothing. The agent port always uses Orbital's CA; agents pin it at enrollment.
- **HTTPS apps.** Set `ORBITAL_APPS_DOMAIN` (e.g. `apps.orbital.example.com`) and a wildcard DNS record
  for it pointing at the orchestrator; a service `grafana` is then served at `https://grafana.<apps domain>`.
  A BYO certificate must also cover `*.<apps domain>`. Upstreams are plain HTTP unless listed in
  `ORBITAL_APPS_TLS_UPSTREAMS` (e.g. `proxmox`). See
  [`deploy/README.md`](../deploy/README.md#https-apps).
- **Behind a reverse proxy**, set `ORBITAL_CLIENT_IP_HEADER`, or every break-glass attempt appears to
  come from the proxy and the throttle locks everyone out together.
- **Break-glass.** `ORBITAL_ADMIN_PASSWORD` enables a local `admin` account for when the IdP is down.
  Each use raises a high-severity audit event. Leave it unset to disable the account.
- **Health and shutdown.** Probe `/healthz`. Allow at least 10 seconds for a stop, so live sessions are
  closed and their recordings finalized.

### More than one replica

Run each replica with the same database and KEK, and its own `ORBITAL_REPLICA_ID`, `ORBITAL_AGENT_URL`
and, if users reach replicas directly, `ORBITAL_PUBLIC_URL`. Agents learn the replica list and keep a
tunnel to each. A session needs a replica holding a tunnel to the node; a replica without one answers
503. Recordings are written to the data directory of the replica that relayed the session, so mount
the same volume on every replica, as the dev compose file does.

## 4. Install the CLI and sign in

Put the `orbital` binary on your `PATH`, then:

```bash
orbital login https://orbital.example.com:8443
```

Add `--ca ca.pem` if the portal uses Orbital's self-issued certificate. The first member of the admin
group to sign in can then write a policy (see [usage](usage.md#policy)); until one exists, nobody can
reach anything.

## 5. Add a node

With `nodes:write`, run `orbital node add` (or use **Add node** in the portal). It prints a one-liner:

```bash
curl -fsSL 'https://orbital.example.com:8443/dl/join_...?arch='$(uname -m) -o orbital-agent && chmod +x orbital-agent && sudo ./orbital-agent install
```

Run it on the host within the hour; the token is single use. The downloaded binary already carries the
orchestrator addresses, the CA fingerprint and the token. The installer asks for a node name, labels,
which listening ports to expose and which networks network targets may point into, then:

- enrolls and stores a 30-day client certificate, renewed automatically,
- creates an unprivileged `orbital` user and installs `/opt/orbital/orbital-agent`,
- adds Orbital's SSH CA to sshd's trusted user CAs (skip with `--no-sshd`),
- installs and starts a systemd service (skip with `--no-service`, then start `orbital-agent run` yourself).

For unattended installs every prompt has a flag:

```bash
sudo ./orbital-agent install -y --name db-prod-02 --label env=prod --label team=data --expose ssh=22   --allow-network 10.0.0.0/24
```

| Flag | Meaning |
|---|---|
| `-y`, `--yes` | Accept defaults, never prompt |
| `--name <name>` | Node name (default: the hostname) |
| `--label k=v` | Node label, repeatable. Labels pinned on the join token win |
| `--expose name=port` | Service to expose, repeatable (default with `-y`: `ssh=22`). Names are stored lowercase; policy rules match them exactly, and SSH access needs the service named `ssh` |
| `--allow-network <cidr>` | Network that network targets may point into, repeatable (`10.0.0.0/24`, `fd00::/8`, or one address). None = network targets off |
| `--no-service` | Do not install the systemd unit |
| `--no-sshd` | Do not touch sshd's configuration |
| `--config-dir`, `--state-dir` | Default `/etc/orbital` and `/var/lib/orbital` |

The agent only ever forwards to the ports chosen here and to network targets inside the networks
allowed here, and verifies an orchestrator-signed grant on every stream.

### Network targets

Network targets are devices the node can reach on its network (switches, BMCs, appliances) that admins
add per node in the portal. The orchestrator pushes the list to the agent, but the agent decides what
it dials: `allow_networks` in `/etc/orbital/config.toml`, set by `--allow-network`, is authoritative. The
agent resolves a target's host name, and dials only an address inside one of those networks; anything
else is refused and logged in `/var/lib/orbital/access.log`. A local service of the same name always
wins over a pushed target. So a compromised orchestrator can reach what the node was set up to reach,
never arbitrary hosts. With no `allow_networks` the feature is off.

To change the networks later, edit the list and restart the agent:

```toml
allow_networks = ["10.0.0.0/24", "192.168.10.9"]
```

```bash
sudo systemctl restart orbital-agent
```

Each node also holds a **node SSH key**, which SSH network targets accept instead of the Orbital SSH CA.
The agent generates it on first start in `/etc/orbital/ssh_target_key` (readable only by the `orbital`
user) and reports only the public half. The orchestrator relay asks the agent to sign each login to an
SSH target, with a grant for that target; the agent signs nothing but an SSH login request for its own
key. The portal shows the public key and rotates it.

To take a node out: `orbital node rm <name>` revokes its certificate and outstanding grants, and
`sudo /opt/orbital/orbital-agent uninstall` on the host removes the agent, its service, its
configuration and the sshd change.

## Upgrading

Rebuild the image (with the same release key) and restart the orchestrator; database migrations apply
at startup. Then update the agents from the orchestrator: `orbital node update --label env=dev` (or the
portal's Agent updates page) rolls the new bundled agent out in stages, and nodes labelled with
`ORBITAL_AUTO_UPDATE_LABELS` update themselves in the configured window. See
[`deploy/README.md`](../deploy/README.md#agent-updates). Agents installed before remote updates existed
must be reinstalled once. Agents from before network targets show up without `allow_networks`; after
updating them, add `allow_networks` to their `config.toml` (as above) to use network targets.
