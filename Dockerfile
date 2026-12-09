# syntax=docker/dockerfile:1.7
# Builds the portal (web/) and all Orbital binaries as static musl executables.
FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev cmake make perl clang g++ linux-headers
WORKDIR /src
COPY . .
# embedded into the orchestrator by rust-embed
COPY --from=web /web/dist web/dist
# Release signing: agents accept remote updates only when signed by the key whose public half is compiled
# into them. Pass a hex 32-byte ed25519 seed as the build secret orbital_release_key and keep it offline;
# without it the build signs with a throwaway key, so its agents accept updates only from this same build.
RUN --mount=type=secret,id=orbital_release_key \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p orbital-proto --bin orbital-release \
 && if [ -s /run/secrets/orbital_release_key ]; then cp /run/secrets/orbital_release_key /tmp/release.key; \
    else echo "WARNING: no orbital_release_key build secret, signing agents with a throwaway key"; \
         od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > /tmp/release.key; fi \
 && export ORBITAL_RELEASE_PUBKEY=$(target/release/orbital-release pubkey /tmp/release.key) \
 && cargo build --release --workspace --locked \
 && mkdir /out \
 && cp target/release/orbital-orchestrator target/release/orbital-agent target/release/orbital /out/ \
 && target/release/orbital-release sign /tmp/release.key /out/orbital-agent \
      "$(/out/orbital-agent --version | awk '{print $2}')" "$(uname -m)" > /out/orbital-agent.sig \
 && rm /tmp/release.key \
 && size=$(stat -c %s /out/orbital-agent) \
 && echo "orbital-agent: $size bytes" \
 && test "$size" -lt 10485760 || { echo "agent size gate failed: >= 10MB"; exit 1; }

FROM alpine:3.20 AS orchestrator
RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 orbital \
 && mkdir -p /var/lib/orbital/recordings /usr/share/orbital/agents && chown -R orbital /var/lib/orbital
COPY --from=builder /out/orbital-orchestrator /usr/local/bin/
COPY --from=builder /out/orbital-agent /out/orbital-agent.sig /tmp/
RUN a=/usr/share/orbital/agents/orbital-agent-$(uname -m) && mv /tmp/orbital-agent $a && mv /tmp/orbital-agent.sig $a.sig
USER orbital
VOLUME /var/lib/orbital
EXPOSE 8443 8444
ENTRYPOINT ["/usr/local/bin/orbital-orchestrator"]

# Debian box with sshd + OpenSSH client + the CLI: plays the "host" and the "client" in the E2E.
FROM debian:bookworm-slim AS testbox
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client curl ca-certificates procps python3 python3-cryptography \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd && ssh-keygen -A \
 && for u in alice carol deploy; do useradd -m -s /bin/bash $u && usermod -p '*' $u; done
COPY --from=builder /out/orbital /usr/local/bin/orbital
CMD ["/usr/sbin/sshd", "-D", "-e"]
