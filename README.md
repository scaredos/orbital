<div align="center">

# 🛰️ orbital

**Self-hosted zero trust access to your infrastructure.**

SSH, HTTPS, RDP and VNC to any host without a VPN, without open inbound ports, and with every session justified, approved and recorded.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status](https://img.shields.io/badge/status-pre--alpha-orange)
![Rust](https://img.shields.io/badge/built%20with-Rust-dea584)

</div>

> [!WARNING]
> Orbital is pre-alpha. SSH access (CLI and browser), HTTPS apps, approvals, recording and the portal work end to end; RDP/VNC and generic TCP are not built yet, and nothing here is production-ready. Star or watch the repo to follow along.

---

## Why Orbital?

Traditional VPNs hand out network access. Orbital hands out **access to one service, for one person, for one reason, for a limited time**, and keeps a record of what happened.

- **No inbound ports on your hosts.** A small agent dials *out* to your orchestrator over mTLS. Firewalls stay closed.
- **Identity first.** Users sign in with your existing SSO (any OIDC provider: Okta, Google, Keycloak, Authentik…).
- **Every session has a reason.** Users say why they need access. Sensitive rules require an approver; emergencies get a loud break-glass path.
- **Everything is audited.** SSH sessions are recorded and replayable, HTTPS requests are logged, RDP/VNC sessions are recorded, file transfers are tracked.
- **Deploying a node takes one command.** Download a pre-configured agent from the portal, run it, answer a few prompts. Done.
- **Self-hosted.** Your keys, your logs, your infrastructure. Apache-2.0.

## How it works

```
                        ┌───────────────────────────────┐
  engineer ── CLI ──TLS─┤                               │──mTLS (outbound)── agent ── sshd / app ports
                        │   orchestrator (1..n)         │
  browser ──── HTTPS ───┤   SSO · policy · approvals    │──mTLS (outbound)── agent ── RDP / VNC
                        │   recording · audit           │
                        └──────┬──────────────┬─────────┘
                               │              │
                           Postgres        guacd (RDP/VNC)
```

1. **Agents** run on each host as an unprivileged, sandboxed systemd service and keep an outbound mTLS tunnel to every orchestrator replica.
2. **Users** authenticate with SSO, pick a target, and give a reason. If the matching rule requires approval, an approver signs off in the portal.
3. **The orchestrator** issues a short-lived, signed grant and relays the session through the agent's tunnel. The agent independently verifies every grant and only exposes the services you chose at install time, plus network targets inside the networks you allowed.
4. **Everything is logged**: who, what, when, why, how long, and for SSH, exactly what was typed and printed.

## Documentation

- [Quickstart](docs/quickstart.md): a full stack on your machine and a first recorded session
- [Installation](docs/installation.md): orchestrator, identity provider, nodes
- [Usage](docs/usage.md): the CLI and the portal, day to day
- [Configuration, policy and roles](deploy/README.md)
- [API reference](docs/openapi.yaml) (OpenAPI 3.1)

## Features

What Orbital is designed to do. The [roadmap](#roadmap) says which parts exist today.

### Access
| | |
|---|---|
| **SSH** | Native `ssh`, `scp`, `rsync` and VS Code Remote-SSH via `orbital setup`, plus a browser terminal |
| **HTTPS apps** | Internal web apps on `app.apps.example.com`, behind SSO, with a signed identity JWT passed to the app |
| **Network targets** | Devices a node can reach but can't run an agent (switches, BMCs, appliances): SSH and web access through the node, configured per node in the portal |
| **RDP / VNC** | Full desktops in the browser via Apache Guacamole |
| **Any TCP** | `orbital proxy db-01:5432` for databases and everything else |

### Security
- Label-based, **default-deny** policy: *"group `dba` may reach `postgres` on nodes labeled `env=prod`"*
- Explicit allowed logins per rule. No `root` unless a rule says so
- **Short-lived certificates** everywhere: Orbital SSH CA certs live for minutes, not months
- **Device-bound credentials** using TPM / Secure Enclave keys where available
- **Live revocation**: remove someone from an SSO group and their open sessions end within a minute
- Agents verify an orchestrator-signed grant on every stream, so a compromised orchestrator can't reach ports a host never exposed
- Network targets stay inside the networks each node allows at install (`--allow-network`), so a compromised orchestrator can't turn a node into an open proxy
- Devices behind a node trust a per-node SSH key that is generated on the node and never leaves it; the agent signs each login, and the key rotates from the portal
- CA keys encrypted at rest; agent updates signed with an offline release key and verified by the agent itself
- Post-quantum ready: hybrid **X25519MLKEM768** key exchange and **ML-DSA** for the agent channel

### Audit & oversight
- Session recording with replay for SSH (asciicast) and RDP/VNC
- Per-request HTTPS logs and SFTP/SCP file transfer logs
- **Watch live** sessions read-only, and kill them instantly
- Approval queue, break-glass alerts, signed webhooks, JSON audit stream for your SIEM
- Fine-grained RBAC with built-in admin, team-admin, auditor and read-only roles
- Everything is an HTTPS API ([OpenAPI](docs/openapi.yaml)); service accounts let automation drive all of it

### Fleet
- See every node's agent version, and which ones are behind the release the orchestrator ships
- **Remote agent updates** per node or by label, staged (one node, 10%, the rest) and halted on the first failure
- Agents roll themselves back if a new build can't reconnect; opt-in auto-update by label in a maintenance window

## Adding a node

`orbital node add` (or **Add node** in the portal) prints a one-time command to run on the host:

```bash
curl -fsSL 'https://orbital.example.com/dl/<one-time-token>?arch='$(uname -m) -o orbital-agent && chmod +x orbital-agent && sudo ./orbital-agent install
```

The installer asks for a node name, labels and which listening ports to expose, enrolls the host, makes
sshd trust the Orbital SSH CA and installs a systemd service. Every prompt has a flag
(`-y --name … --label … --expose ssh=22 --allow-network 10.0.0.0/24`) for Ansible, cloud-init and friends.
Devices on the node's network are then added as network targets from the node's **Targets** page. Details in
[installation](docs/installation.md#5-add-a-node).

## Connecting

```bash
orbital login https://orbital.example.com   # SSO in your browser; lasts 8 hours
orbital setup                               # one-time: wires *.orbital into ~/.ssh/config

ssh deploy@web-01.orbital
# Reason for accessing deploy@web-01: Deploy hotfix 4.12.1
# deploy@web-01:~$

orbital ssh admin@switch1--web-01            # a network target behind web-01
```

More in [usage](docs/usage.md).

## Portal

The orchestrator serves the web portal at its public URL: nodes and their network targets and node SSH keys, add-node with a customized agent download, access requests (reason, approval, break-glass), agent versions and staged updates, the approval queue, audit with session replay, live view of running sessions, the policy editor, roles, and a browser SSH terminal that goes through the same recorded relay as `orbital ssh`. Dark and light themes.

To work on it: `cd web && npm ci && ORBITAL_URL=https://localhost:8443 npm run dev`. `npm run build` writes `web/dist`, which the orchestrator embeds at compile time. [`web/samples/portal.html`](web/samples/portal.html) is the original static mockup.

## Project layout

```
crates/
  proto/          wire protocol shared by agent and orchestrator
  agent/          host daemon + interactive installer (orbital-agent)
  orchestrator/   API, portal, tunnels, SSH recording proxy, policy, CA
  cli/            user CLI (orbital login | ssh | proxy | setup | admin commands)
web/              portal (React + TypeScript), embedded into the orchestrator
deploy/           docker-compose stack, end-to-end test, configuration reference
docs/             quickstart, installation, usage, OpenAPI spec
```

## Roadmap

- [x] **Core.** Enrollment, tunnels, SSO, policy, approvals, recorded SSH via CLI, docker-compose
- [x] **Portal.** Full web UI, browser SSH terminal, live view, roles
- [x] **HTTPS apps.** Wildcard app proxy with request logs, plain-HTTP or HTTPS upstreams
- [x] **Network targets.** SSH and web devices behind a node, agent-side CIDR allowlist, per-node SSH key kept on the node
- [ ] **Desktops.** RDP/VNC through guacd with recording
- [ ] **Any TCP.** `orbital proxy` for databases and other TCP services
- [x] **Agent updates.** Version reporting, signed remote updates with staged rollouts and rollback, opt-in auto-update
- [ ] **Production readiness.** Key rotation and backup, shared recording storage, release binaries and images, metrics, TPM / Secure Enclave device keys
- [ ] **Later.** ACME DNS-01 certificates, direct peer-to-peer data path, Windows & macOS agents

## Contributing

Orbital is early, and design feedback is just as valuable as code right now. Open an issue to discuss ideas, threat-model concerns or use cases before starting larger changes.

For security issues, please **do not** open a public issue. Contact the maintainer privately instead.

## License

[Apache License 2.0](LICENSE)
