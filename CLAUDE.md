# Orbital

Self-hosted zero-trust access (SSH today; HTTPS apps, RDP/VNC planned). Rust workspace in `crates/`
(`proto`, `agent`, `orchestrator`, `cli`), React portal in `web/`, compose stack and e2e in `deploy/`.

## Keep the docs true, every turn

Before finishing any turn that changed behaviour, check each of these and update the ones the change
made wrong or incomplete, in the same change. If nothing needs updating, leave them alone; do not
rewrite for style.

| When you change | Update |
|---|---|
| A route, its parameters, body, response, status codes or required permission (`crates/orchestrator/src/{api,auth,rbac,web}.rs`) | `docs/openapi.yaml` |
| A CLI command, flag or environment variable (`crates/cli`) | `docs/usage.md` |
| The agent installer, its flags, the Dockerfile, build steps or requirements | `docs/installation.md` |
| An orchestrator setting (`Config` in `crates/orchestrator/src/main.rs`), policy rule fields, permissions or roles | `deploy/README.md` |
| The compose stack or anything the walkthrough's commands rely on | `docs/quickstart.md` |
| A feature became real, was dropped, or changed shape | `README.md`: feature tables, the sections still marked "(planned UX)", project layout |
| A roadmap item was finished or started, or new work was planned | `README.md` Roadmap: tick what is done, add what is new |

Rules for those documents:

- Describe only what the code does now. Planned work belongs in the Roadmap, or is labelled as planned.
- Verify against the code before writing: read the handler, the flag definition, the migration.
- Commands in the docs must be ones that work. Say so in your summary when you could not run one.
- `python3 docs/check_openapi.py` must pass; CI runs it. It compares the spec's paths with the router.
- New documentation goes in `docs/` and is linked from the README's Documentation section.

## Never mention Claude

Nothing written to this repository or its history may mention Claude, Anthropic, or that an AI assistant
was involved. That covers commit messages (no `Co-Authored-By` or "Generated with" trailers), pull
request titles and descriptions, issues, code comments, documentation and changelogs. Write everything
as the maintainer's own work. This file and the `.claude/` directory are the only exceptions.

## Working here

- Check before finishing: `cargo clippy --workspace --all-targets --locked -- -D warnings -A clippy::type_complexity`,
  `cargo test --workspace --locked`, `python3 docs/check_openapi.py`. For changes to sessions, auth,
  enrollment or the portal, also `deploy/e2e.sh` (needs Docker running).
- Schema changes are new files in `crates/orchestrator/migrations/`; never edit an applied migration.
- Security checks (policy, RBAC, step-up, CSRF, audit, recording) are never simplified away. A deliberate
  shortcut elsewhere gets a `ponytail:` comment naming its ceiling and the upgrade path.
- Commit only when asked.
