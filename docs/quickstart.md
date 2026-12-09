# Quickstart

Bring up a complete Orbital on one machine with Docker, enroll a host, and open a recorded SSH session
through it. About ten minutes, most of it the first image build.

You need Docker with Compose v2 and a bash shell. On Windows use Git Bash and run
`export MSYS_NO_PATHCONV=1` first, so paths such as `/ca.pem` reach the containers unchanged.

The stack in [`deploy/docker-compose.yml`](../deploy/docker-compose.yml) runs two orchestrator replicas,
Postgres, Keycloak as the identity provider, a Debian `host` to protect, a `device` the end-to-end test
reaches as a network target behind the host, and a `client` container with OpenSSH and the `orbital` CLI. It publishes no ports: every command below runs inside a container.

> To watch every feature run unattended instead, use `deploy/e2e.sh`. It starts the same stack, signs
> in three Keycloak users and checks SSO, approvals, the portal, live view, network targets, SFTP audit,
> failover and revocation. This walkthrough uses the local break-glass admin so that no browser is needed.

## 1. Start the stack

```bash
cd deploy
mkdir -p secrets
[ -s secrets/kek ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/kek
export ORBITAL_ADMIN_PASSWORD='choose-a-password'
docker compose up -d --build
```

`secrets/kek` is the key that seals Orbital's CA keys in Postgres. `ORBITAL_ADMIN_PASSWORD` enables the
local `admin` account.

Wait until the orchestrator answers (it waits for Keycloak, which takes a minute to boot):

```bash
until docker compose exec -T client curl -sfk https://orchestrator:8443/healthz; do sleep 3; done
```

## 2. Trust the orchestrator's certificate

The dev stack uses a certificate Orbital issued for itself. Copy its CA into the two test containers:

```bash
docker compose exec -T orchestrator cat /var/lib/orbital/ca.pem > secrets/ca.pem
for c in client host; do docker compose exec -T $c sh -c 'cat > /ca.pem' < secrets/ca.pem; done
```

## 3. Sign in

Open a shell on the client, passing the admin password through:

```bash
docker compose exec -e ORBITAL_ADMIN_PASSWORD client bash
```

Inside it:

```bash
orbital login https://orchestrator:8443 --ca /ca.pem --local
```

This creates a device key under `~/.orbital`, and the orchestrator returns an API token and an SSH
certificate for that key, both valid for eight hours.

## 4. Write a policy

Orbital denies everything until a rule allows it. Still in the client shell, allow the local admin to
log in as `deploy` on nodes labelled `env=dev`:

```bash
cat > /tmp/policy.json <<'EOF'
[
  {
    "name": "quickstart",
    "groups": ["orbital-local-admin"],
    "node_labels": { "env": "dev" },
    "logins": ["deploy"],
    "max_ttl_secs": 900
  }
]
EOF
orbital policy /tmp/policy.json
```

Changing the policy needs a sign-in from the last five minutes. If the CLI says it needs a fresh
sign-in and then waits for a browser, press Ctrl-C, repeat the `orbital login ... --local` command and
upload again.

## 5. Enroll the host

Mint a join token:

```bash
orbital node add
```

It prints a one-line install command containing a download URL (`https://orchestrator:8443/dl/join_...`).
Copy the URL. In a second terminal, open a shell on the host with `docker compose exec host bash` (from
`deploy/`) and install the agent, replacing `<URL>`:

```bash
curl -fsS --cacert /ca.pem "<URL>?arch=$(uname -m)" -o /tmp/orbital-agent
chmod +x /tmp/orbital-agent
/tmp/orbital-agent install -y --name test --label env=dev --expose ssh=22
runuser -u orbital -- /opt/orbital/orbital-agent run &
```

The installer enrolls the host, creates an unprivileged `orbital` user and makes sshd trust Orbital's
SSH CA. On a real host it also installs a systemd service; this container has no systemd, so the last
line starts the agent by hand.

Back in the client shell, the node shows as online within a few seconds:

```bash
orbital ls
```

## 6. Connect

```bash
orbital ssh deploy@test --reason "trying orbital" -- whoami
```

It prints `deploy`. Leave out `-- whoami` for an interactive shell. The session went from the client to
the orchestrator, through the agent's outbound tunnel to sshd, and was recorded on the way.

## 7. See what was recorded

```bash
orbital sessions          # who, where, why, how long, and the recording's SHA-256
orbital audit --limit 10  # the login, the policy change, the enrollment, the grant, the session
```

The terminal recording is an asciicast file in the orchestrator's data directory:

```bash
docker compose exec orchestrator ls /var/lib/orbital/recordings
```

## Clean up

```bash
docker compose down -v
```

## Next

- [Installation](installation.md): run Orbital against your own identity provider and hosts.
- [Usage](usage.md): approvals, break-glass, plain `ssh`/`scp` through `orbital setup`, the portal.
- [API reference](openapi.yaml).
