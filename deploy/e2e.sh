#!/usr/bin/env bash
# End-to-end check against the docker compose stack.
# usage: deploy/e2e.sh            (builds + starts the stack, then runs every check)
#        KEEP=1 deploy/e2e.sh     (leave the stack running afterwards)
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: don't rewrite /paths passed to docker
DC="docker compose"
pass() { printf '\033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
as() { local u=$1; shift; $DC exec -T -e ORBITAL_HOME=/root/.orb-$u -e ORBITAL_NO_RELOGIN=1 client "$@"; }
retry() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 2; done; return 1; }

mkdir -p secrets
[ -s secrets/kek ] || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/kek

echo "== starting stack"
$DC up -d --build
healthy() { $DC exec -T client curl -sfk https://orchestrator:8443/healthz >/dev/null && $DC exec -T client curl -sfk https://orchestrator2:8443/healthz >/dev/null; }
retry 90 healthy || { $DC logs orchestrator | tail -50; fail "orchestrators not healthy"; }
$DC exec -T orchestrator cat /var/lib/orbital/ca.pem > secrets/ca.pem
for c in client host; do $DC exec -T $c sh -c 'cat > /ca.pem' < secrets/ca.pem; done
pass "stack up (2 replicas)"

echo "== logins (OIDC via Keycloak)"
for u in alice:alice-dev-pw carol:carol-dev-pw bob:bob-dev-pw; do
  as "${u%%:*}" sh /e2e/kc-login.sh "${u%%:*}" "${u#*:}" >/dev/null || fail "login ${u%%:*}"
done
pass "alice, carol, bob signed in"

echo "== policy"
as alice orbital policy /e2e/policy.json >/dev/null || fail "policy upload"
pass "policy uploaded"

echo "== enroll node"
cmd=$(as alice orbital node add 2>/dev/null)
dl=$(printf '%s' "$cmd" | grep -o "https://[^'?]*/dl/[^'?]*" | head -1)
[ -n "$dl" ] || fail "no download url in: $cmd"
dev_ip=$($DC exec -T host getent hosts device | awk '{print $1}')
[ -n "$dev_ip" ] || fail "cannot resolve the device container"
# network targets may point at the device only
$DC exec -T host sh -c "curl -fsS --cacert /ca.pem \"$dl?arch=\$(uname -m)\" -o /tmp/orbital-agent && chmod +x /tmp/orbital-agent && /tmp/orbital-agent install -y --name test --label env=dev --expose ssh=22 --expose web=8080 --expose tlsweb=8444 --allow-network $dev_ip/32" \
  || fail "agent install"
$DC exec -d host runuser -u orbital -- /opt/orbital/orbital-agent run
online() { as alice orbital ls | grep -E '^test +online'; }
retry 20 online >/dev/null || fail "node never came online"
pass "node 'test' enrolled and online"
$DC logs orchestrator 2>&1 | grep -q "agent CA: ml-dsa-65" || fail "agent CA is not ML-DSA-65"
$DC exec -T host grep -q 'key_alg = "ml-dsa-65"' /etc/orbital/config.toml || fail "agent did not use an ML-DSA key"
pass "agent channel uses an ML-DSA-65 CA and agent key"

echo "== orbital ssh"
out=$(as alice orbital ssh test --reason "e2e" -- whoami)
[ "$(echo "$out" | tr -d '\r')" = "alice" ] || fail "whoami returned: $out"
pass "orbital ssh test whoami -> alice"
sleep 1
sid=$(as alice orbital sessions | grep -o '"id": "[^"]*"' | head -1 | cut -d'"' -f4)
as alice orbital sessions | grep -q '"recording_sha256": "[0-9a-f]\{64\}"' || fail "no recording hash in session row"
$DC exec -T orchestrator test -s "/var/lib/orbital/recordings/$sid.cast" || fail "no asciicast file for $sid"
$DC exec -T orchestrator grep -q alice "/var/lib/orbital/recordings/$sid.cast" || fail "recording lacks output"
pass "audit row + asciicast recording ($sid.cast)"

echo "== denials"
if as bob orbital ssh test --reason "e2e" -- whoami 2>/tmp/orb-err; then fail "bob was allowed"; fi
pass "user without a matching group is denied"
if as alice orbital ssh root@test --reason "e2e" -- whoami 2>/dev/null; then fail "root allowed without explicit rule"; fi
pass "ssh root@test denied without explicit rule"

echo "== approval flow"
as alice sh -c 'orbital ssh deploy@test --reason "deploy hotfix" -- whoami > /tmp/deploy.out 2>/tmp/deploy.err' &
bg=$!
pending() { as carol orbital approvals | grep -o '"id": "[^"]*"' | head -1 | cut -d'"' -f4; }
gid=""; for _ in $(seq 20); do gid=$(pending || true); [ -n "$gid" ] && break; sleep 1; done
[ -n "$gid" ] || fail "approval request never appeared"
kill -0 $bg 2>/dev/null || fail "client did not block on approval"
if as alice orbital approve "$gid" >/dev/null 2>&1; then fail "self-approval allowed"; fi
as carol orbital approve "$gid" >/dev/null || fail "carol approve"
wait $bg || fail "approved ssh failed: $(as alice cat /tmp/deploy.err)"
[ "$(as alice cat /tmp/deploy.out | tr -d '\r')" = "deploy" ] || fail "deploy whoami: $(as alice cat /tmp/deploy.out)"
pass "approval-required rule blocked until carol approved (self-approval refused)"

echo "== portal"
ORCH=https://orchestrator:8443
# pc <user> <curl args>: curl as that user's portal session (cookie jar from portal-login.sh)
pc() { local u=$1; shift; $DC exec -T client curl -sS --cacert /ca.pem -b "/tmp/jar-$u" "$@"; }
jq() { $DC exec -T client python3 /e2e/jq.py "$1"; }
LIVE_WEB='next((s["id"] for s in d if s["protocol"] == "ssh-web" and not s["ended_at"]), None)'
$DC exec -T client curl -sS -D /tmp/h --cacert /ca.pem $ORCH/ | grep -q '<div id="root">' || fail "portal index not served"
$DC exec -T client grep -qi '^content-security-policy:' /tmp/h || fail "portal index has no CSP header"
csrf_alice=$($DC exec -T client sh /e2e/portal-login.sh alice alice-dev-pw) && [ -n "$csrf_alice" ] || fail "portal login alice"
csrf_carol=$($DC exec -T client sh /e2e/portal-login.sh carol carol-dev-pw) && [ -n "$csrf_carol" ] || fail "portal login carol"
pc carol $ORCH/v1/me | grep -q '"username":"carol"' || fail "/v1/me with the session cookie"
$DC exec -T client grep -q 'orbital_session' /tmp/jar-carol || fail "no session cookie"
pass "portal served with CSP; alice and carol signed in via SSO (HttpOnly session cookie)"

as alice orbital revoke "$gid" >/dev/null || fail "revoke cached deploy grant" # else the CLI reuses it
as alice sh -c 'orbital ssh deploy@test --reason "portal approval" -- whoami > /tmp/deploy2.out 2>/tmp/deploy2.err' &
bg=$!
pgid=""; for _ in $(seq 20); do pgid=$(pc carol $ORCH/v1/approvals | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4 || true); [ -n "$pgid" ] && break; sleep 1; done
[ -n "$pgid" ] || fail "portal approval queue stayed empty"
code=$(pc carol -o /dev/null -w '%{http_code}' -X POST $ORCH/v1/grants/$pgid/approve)
[ "$code" = 403 ] || fail "approve without CSRF token returned $code"
code=$(pc carol -o /dev/null -w '%{http_code}' -X POST -H "x-orbital-csrf: wrong" $ORCH/v1/grants/$pgid/approve)
[ "$code" = 403 ] || fail "approve with a wrong CSRF token returned $code"
pc carol -f -X POST -H "x-orbital-csrf: $csrf_carol" $ORCH/v1/grants/$pgid/approve >/dev/null || fail "portal approve"
wait $bg || fail "portal-approved ssh failed: $(as alice cat /tmp/deploy2.err)"
[ "$(as alice cat /tmp/deploy2.out | tr -d '\r')" = "deploy" ] || fail "deploy whoami: $(as alice cat /tmp/deploy2.out)"
pass "carol approved from the portal (requests without the CSRF token refused)"

# browser SSH: same relay as the CLI, so it's recorded and audited the same way
grant() { pc alice -f -X POST -H "x-orbital-csrf: $csrf_alice" -H 'content-type: application/json' \
  -d "{\"node\":\"test\",\"reason\":\"$1\"}" $ORCH/v1/grants | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4; }
wg=$(grant "browser e2e") && [ -n "$wg" ] || fail "portal grant"
if $DC exec -T -e WS_ORIGIN=https://evil.example -e WS_SECS=5 client python3 /e2e/ws.py "/v1/terminal?grant=$wg" /tmp/jar-alice >/dev/null 2>&1; then
  fail "terminal websocket accepted a foreign Origin"
fi
$DC exec -T -e WS_SEND='echo hi-$((6*7)); sleep 8; echo done-$((40+2)); exit' -e WS_SECS=40 client \
  sh -c "python3 /e2e/ws.py '/v1/terminal?grant=$wg' /tmp/jar-alice > /tmp/term.out 2> /tmp/term.ctl" &
bg=$!
wsid=""; for _ in $(seq 20); do
  wsid=$(pc carol $ORCH/v1/sessions | jq "$LIVE_WEB" || true)
  [ -n "$wsid" ] && $DC exec -T client grep -q 'hi-42' /tmp/term.out && break; sleep 1
done
[ -n "$wsid" ] || fail "browser session never showed up as live (ctl: $($DC exec -T client cat /tmp/term.ctl))"
# live view: carol watches read-only
$DC exec -T -e WS_SECS=20 client python3 /e2e/ws.py "/v1/sessions/$wsid/live" /tmp/jar-carol > /tmp/live.out 2>/dev/null || true
wait $bg || fail "browser terminal client failed"
$DC exec -T client grep -q 'done-42' /tmp/term.out || fail "browser terminal output: $($DC exec -T client cat /tmp/term.out)"
grep -q 'done-42' /tmp/live.out || fail "live view did not stream the session: $(cat /tmp/live.out)"
$DC exec -T client grep -q '"viewers":\["carol"\]' /tmp/term.ctl || fail "alice was not told carol is watching"
$DC exec -T client grep -q 'carol is watching this session' /tmp/term.out || fail "no 'being viewed' notice in the terminal"
pass "browser SSH session; carol watched it live and alice saw the 'being viewed' banner"
sleep 1
sha=$(pc carol "$ORCH/v1/sessions" | jq "next(s['recording_sha256'] for s in d if s['id'] == '$wsid')" || true)
printf '%s' "$sha" | grep -qx '[0-9a-f]\{64\}' || fail "browser session has no recording hash: $sha"
$DC exec -T orchestrator grep -q 'done-42' "/var/lib/orbital/recordings/$wsid.cast" || fail "browser session recording lacks output"
pc carol "$ORCH/v1/audit?session=$wsid" | grep -q '"kind":"session.viewed_live"' || fail "no session.viewed_live audit event"
pass "browser session recorded ($wsid.cast) and the live view audited"

wg=$(grant "browser kill e2e") && [ -n "$wg" ] || fail "portal grant 2"
$DC exec -T -e WS_SEND='sleep 120' -e WS_SECS=60 client \
  sh -c "python3 /e2e/ws.py '/v1/terminal?grant=$wg' /tmp/jar-alice > /tmp/term2.out 2> /tmp/term2.ctl" &
bg=$!
ksid=""; for _ in $(seq 20); do
  ksid=$(pc carol $ORCH/v1/sessions | jq "$LIVE_WEB" || true)
  [ -n "$ksid" ] && break; sleep 1
done
[ -n "$ksid" ] || fail "second browser session never went live"
pc carol -f -X POST -H "x-orbital-csrf: $csrf_carol" "$ORCH/v1/sessions/$ksid/kill" >/dev/null || fail "kill from portal"
start=$(date +%s)
wait $bg || true
elapsed=$(( $(date +%s) - start ))
[ "$elapsed" -lt 15 ] || fail "killed browser session lingered ${elapsed}s"
$DC exec -T client grep -q 'killed by carol' /tmp/term2.out || fail "terminal did not show the kill reason: $($DC exec -T client cat /tmp/term2.out)"
pass "carol killed the live browser session from the portal (${elapsed}s)"

echo "== HTTPS apps"
APP=https://web.apps.orbital.test:8443
# ac <user> <curl args>: curl an app host through the orchestrator, with that user's app cookie jar
ac() { local u=$1; shift; $DC exec -T client curl -sS --cacert /ca.pem --connect-to ::orchestrator:8443 -c "/tmp/appjar-$u" -b "/tmp/appjar-$u" "$@"; }
# json <user> <csrf> <path> <body> [curl args]: POST JSON with the user's portal session
json() { local u=$1 c=$2 p=$3 d=$4; shift 4; pc "$u" -X POST -H "x-orbital-csrf: $c" -H 'content-type: application/json' -d "$d" "$@" "$ORCH$p"; }
$DC exec -d host python3 /e2e/app.py 8080
loc=$(ac alice -o /dev/null -w '%{http_code} %{redirect_url}' "$APP/echo?from=e2e")
[ "$loc" = "302 https://orchestrator:8443/#app/web" ] || fail "app without a session went to: $loc"
json alice "$csrf_alice" /v1/apps/open '{"app":"web"}' | grep -q '"need_grant":true' || fail "first visit did not ask for a reason"
json alice "$csrf_alice" /v1/grants '{"node":"test","service":"web","reason":"app e2e"}' | grep -q '"status":"approved"' || fail "web grant"
url=$(json alice "$csrf_alice" /v1/apps/open '{"app":"web"}' | jq 'd["url"]') || fail "no handoff url after the grant"
loc=$(ac alice -o /dev/null -w '%{http_code} %{redirect_url}' "$url")
[ "$loc" = "302 $APP/echo?from=e2e" ] || fail "handoff did not land back on the app: $loc"
[ "$(ac alice -o /dev/null -w '%{redirect_url}' "$url")" = "https://orchestrator:8443/#app/web" ] || fail "handoff code was accepted twice"
$DC exec -T client grep -q 'web.apps.orbital.test.*orbital_app' /tmp/appjar-alice || fail "no app cookie"
$DC exec -T client grep -q 'orbital_session' /tmp/appjar-alice && fail "portal cookie present on the app host"
pass "unauthenticated visit -> portal (reason prompt) -> grant -> single-use handoff -> back on the app"

pc alice $ORCH/.well-known/jwks.json | $DC exec -T client sh -c 'cat > /tmp/jwks.json'
echo=$(ac alice -H 'X-Orbital-User: mallory' -H 'X-Orbital-Email: mallory@evil.test' -H 'X-Orbital-JWT: forged' \
  -H 'X-Orbital-Groups: orbital-admins' "$APP/echo?from=e2e") || fail "app request"
printf '%s' "$echo" | $DC exec -T client python3 /e2e/appcheck.py jwt /tmp/jwks.json alice >/dev/null || fail "identity headers: $echo"
pass "app got X-Orbital-User/-Email and an X-Orbital-JWT that verifies against JWKS; spoofed X-Orbital-* headers stripped"
$DC exec -T client python3 /e2e/appcheck.py upgrade /tmp/appjar-alice web.apps.orbital.test >/dev/null || fail "upgrade through the app proxy"
pass "Upgrade (WebSocket-style) request piped through to the app"
$DC exec -d host python3 /e2e/app.py 8444 tls
TLSAPP=https://tlsweb.apps.orbital.test:8443
json alice "$csrf_alice" /v1/grants '{"node":"test","service":"tlsweb","reason":"https upstream e2e"}' | grep -q '"status":"approved"' || fail "tlsweb grant"
url=$(json alice "$csrf_alice" /v1/apps/open '{"app":"tlsweb"}' | jq 'd["url"]') || fail "no handoff url for tlsweb"
ac alice -o /dev/null "$url" || fail "tlsweb handoff"
echo=$(ac alice "$TLSAPP/echo?from=tls") || fail "tlsweb request"
printf '%s' "$echo" | grep -q '"x-orbital-user": "alice"' || fail "HTTPS upstream app: $echo"
pass "HTTPS upstream with a self-signed certificate reached through the app proxy"

csrf_bob=$($DC exec -T client sh /e2e/portal-login.sh bob bob-dev-pw) && [ -n "$csrf_bob" ] || fail "portal login bob"
code=$(json bob "$csrf_bob" /v1/apps/open '{"app":"web"}' -o /dev/null -w '%{http_code}')
[ "$code" = 403 ] || fail "bob opening the app returned $code"
code=$(json bob "$csrf_bob" /v1/grants '{"node":"test","service":"web","reason":"let me in"}' -o /dev/null -w '%{http_code}')
[ "$code" = 403 ] || fail "bob's app grant returned $code"
pass "user without a matching rule gets 403 for the app"

sleep 1
pc carol "$ORCH/v1/audit?kind=http.request&limit=50" | jq "next(e for e in d if e['actor'] == 'alice' and e['data']['path'] == '/echo' and e['data']['status'] == 200 and e['data']['bytes'] > 0 and e['data']['method'] == 'GET')" >/dev/null \
  || fail "no http.request audit row for alice's GET /echo"
pc carol "$ORCH/v1/audit?kind=http.request&limit=50" | grep -q 'from=e2e' && fail "query string leaked into the request log"
reqs=$(pc carol $ORCH/v1/sessions | jq "next(s['requests'] for s in d if s['protocol'] == 'https' and s['service'] == 'web' and not s['ended_at'])") || fail "no live https session row"
[ "$reqs" -ge 2 ] || fail "https session counts $reqs requests"
pass "each app request is an audit row (method, path, status, bytes, duration); session lists $reqs requests"

as alice orbital policy | jq '[r for r in d if r["name"] != "devs-web"]' | $DC exec -T client sh -c 'cat > /tmp/noweb.json'
as alice orbital policy /tmp/noweb.json >/dev/null || fail "policy without the app rule"
code=$(ac alice -o /tmp/revoked.out -w '%{http_code}' "$APP/echo")
as alice orbital policy /e2e/policy.json >/dev/null || fail "restore policy"
[ "$code" = 403 ] || fail "app request after the rule was removed returned $code"
$DC exec -T client grep -q 'access revoked' /tmp/revoked.out || fail "403 without a reason: $($DC exec -T client cat /tmp/revoked.out)"
pass "live revocation: the next app request after the policy change got 403"

echo "== network targets (devices behind the node)"
# tgt <method> <target> [json]: manage node test's targets as alice; prints the status, body in the client's /tmp/tgt.out
tgt() { pc alice -o /tmp/tgt.out -w '%{http_code}' -X "$1" -H "x-orbital-csrf: $csrf_alice" -H 'content-type: application/json' ${3:+-d "$3"} "$ORCH/v1/nodes/test/targets/$2"; }
tbody() { $DC exec -T client cat /tmp/tgt.out; }
$DC exec -d -e BIND=0.0.0.0 device python3 /e2e/app.py 8080
[ "$(tgt PUT switch '{"kind":"ssh","host":"device","port":22}')" = 200 ] || fail "add ssh target: $(tbody)"
[ "$(tgt PUT devweb "{\"kind\":\"http\",\"host\":\"$dev_ip\",\"port\":8080}")" = 200 ] || fail "add http target: $(tbody)"
[ "$(tgt PUT pg '{"kind":"http","host":"postgres","port":5432}')" = 200 ] || fail "add a target by name: $(tbody)"
[ "$(tgt PUT outside '{"kind":"http","host":"10.255.0.1","port":80}')" = 400 ] && tbody | grep -q allow_networks || fail "address outside allow_networks accepted: $(tbody)"
[ "$(tgt PUT web '{"kind":"http","host":"device","port":80}')" = 409 ] || fail "target shadowing a local service accepted"
pass "targets added over the API; an address outside the node's allow_networks and a name clash are refused"

key=$(pc alice "$ORCH/v1/nodes/test" | jq "d['ssh_key']")
printf '%s' "$key" | grep -q '^ssh-ed25519 ' || fail "node has no SSH key: $key"
$DC exec -T host test -s /etc/orbital/ssh_target_key || fail "node key file missing on the node"
install_key() { $DC exec -T device sh -c "mkdir -p /home/alice/.ssh && echo 'restrict,pty $1' > /home/alice/.ssh/authorized_keys && chown -R alice /home/alice/.ssh && chmod 700 /home/alice/.ssh && chmod 600 /home/alice/.ssh/authorized_keys"; }
install_key "$key"
viatarget() { as alice orbital ssh alice@switch--test --reason "network target e2e" -- hostname 2>/tmp/tgt-ssh.err; }
out=$(retry 10 viatarget) || fail "ssh to the target: $(cat /tmp/tgt-ssh.err)"
[ "$(echo "$out" | tr -d '\r')" = device ] || fail "ssh switch--test reached: $out"
as alice orbital audit --kind session.started --limit 5 | grep -q '"service": "switch"' || fail "no session.started audit event for the target"
sleep 1
tsid=$(as alice orbital sessions | jq "next(s['id'] for s in d if s['service'] == 'switch')") || fail "no session row for the target"
{ $DC exec -T orchestrator cat "/var/lib/orbital/recordings/$tsid.cast" 2>/dev/null || $DC exec -T orchestrator2 cat "/var/lib/orbital/recordings/$tsid.cast"; } | grep -q device \
  || fail "target session not recorded"
pass "orbital ssh alice@switch--test reached the device with the node key (signed on the agent), recorded and audited"

DEVAPP=https://devweb.apps.orbital.test:8443
json alice "$csrf_alice" /v1/grants '{"node":"test","service":"devweb","reason":"device web e2e"}' | grep -q '"status":"approved"' || fail "devweb grant"
url=$(json alice "$csrf_alice" /v1/apps/open '{"app":"devweb"}' | jq 'd["url"]') || fail "no handoff url for devweb"
ac alice -o /dev/null "$url" || fail "devweb handoff"
echo=$(ac alice "$DEVAPP/echo?from=target") || fail "devweb request"
printf '%s' "$echo" | grep -q '"x-orbital-user": "alice"' || fail "HTTP target: $echo"
sleep 1
pc carol "$ORCH/v1/audit?kind=http.request&limit=20" | jq "next(e for e in d if e['data']['app'].startswith('devweb.') and e['data']['status'] == 200)" >/dev/null \
  || fail "no http.request audit row for the HTTP target"
pass "HTTP target reached through the app proxy, request audited"

json alice "$csrf_alice" /v1/grants '{"node":"test","service":"pg","reason":"outside e2e"}' | grep -q '"status":"approved"' || fail "pg grant"
url=$(json alice "$csrf_alice" /v1/apps/open '{"app":"pg"}' | jq 'd["url"]') || fail "no handoff url for pg"
ac alice -o /dev/null "$url" || fail "pg handoff"
code=$(ac alice -o /tmp/pg.out -w '%{http_code}' "https://pg.apps.orbital.test:8443/")
[ "$code" = 502 ] && $DC exec -T client grep -q "allow_networks" /tmp/pg.out || fail "agent dialed a target outside allow_networks: $code $($DC exec -T client cat /tmp/pg.out)"
pass "the agent refused a target that resolves outside its allow_networks"

[ "$(pc alice -o /dev/null -w '%{http_code}' -X POST -H "x-orbital-csrf: $csrf_alice" "$ORCH/v1/nodes/test/ssh-key/rotate")" = 202 ] || fail "rotate node key"
rotated() { [ "$(pc alice "$ORCH/v1/nodes/test" | jq "d['ssh_key']")" != "$key" ]; }
retry 10 rotated || fail "node key did not change"
as alice orbital audit --kind node.ssh_key_rotated --limit 1 | grep -q '"node": "test"' || fail "no node.ssh_key_rotated audit event"
if as alice orbital ssh alice@switch--test --reason "old key" -- true 2>/dev/null; then fail "device accepted the old key after rotation"; fi
install_key "$(pc alice "$ORCH/v1/nodes/test" | jq "d['ssh_key']")"
out=$(as alice orbital ssh alice@switch--test --reason "new key" -- hostname) && [ "$(echo "$out" | tr -d '\r')" = device ] || fail "ssh with the rotated key"
pass "node key rotated on the agent: the old key stops working, the new one works"

[ "$(tgt DELETE pg)" = 200 ] || fail "remove target: $(tbody)"
[ "$(tgt DELETE pg)" = 404 ] || fail "removed target still there"
pc carol "$ORCH/v1/audit?kind=node.target&limit=20" | grep -q '"kind":"node.target_removed"' || fail "no node.target_removed audit event"
pc carol "$ORCH/v1/audit?kind=node.target&limit=20" | grep -q '"kind":"node.target_set"' || fail "no node.target_set audit event"
pass "target removed; target changes audited"

echo "== sftp audit via orbital setup"
as alice sh -c 'HOME=/root orbital setup >/dev/null; printf "put /etc/os-release /tmp/uploaded.txt\nget /etc/hostname /tmp/got\n" > /tmp/batch'
as alice env ORBITAL_REASON="sftp e2e" sftp -q -b /tmp/batch alice@test.orbital >/dev/null || fail "sftp through Orbital"
sleep 1
as alice orbital sessions | grep -q '"path": "/tmp/uploaded.txt"' || fail "no file_ops row for the upload"
pass "sftp upload recorded as a file op"

echo "== agent budget"
size=$($DC exec -T host stat -c %s /opt/orbital/orbital-agent)
rss=$($DC exec -T host ps -o rss= -C orbital-agent | head -1 | tr -d ' ')
[ "$size" -lt 10485760 ] || fail "agent binary $size bytes"
[ "$rss" -lt 20480 ] || fail "agent RSS ${rss}KB"
pass "agent binary ${size}B (<10MB), RSS ${rss}KB (<20MB)"

echo "== remote agent update"
as alice orbital ls | grep -q '^test ' || fail "node test missing"
as alice sh /e2e/kc-login.sh alice alice-dev-pw >/dev/null || fail "alice re-login (step-up)"
as alice orbital node update test --force >/dev/null || fail "start rollout"
updated() { as alice orbital node rollouts | grep -q '"status": "succeeded"'; }
retry 60 updated || { as alice orbital node rollouts; fail "update did not succeed"; }
$DC exec -T host test -x /opt/orbital/orbital-agent.prev || fail "previous binary not kept for rollback"
$DC exec -T host test ! -e /var/lib/orbital/update-pending || fail "update was never confirmed"
as alice orbital audit --kind node.updated --limit 1 | grep -q '"node": "test"' || fail "no node.updated audit event"
pass "signed release fetched, agent re-exec'd and reconnected (rollout succeeded)"

echo "== API: service accounts, node labels, join tokens, trust material"
API=https://orchestrator:8443
# call <token|-> <method> <path> [curl args]: prints the status; the body is left in the client's /tmp/out
call() { local t=$1 m=$2 p=$3; shift 3; local h=(); [ "$t" = - ] || h=(-H "authorization: Bearer $t")
  $DC exec -T client curl -sS --cacert /ca.pem -o /tmp/out -w '%{http_code}' -X "$m" "${h[@]}" -H 'content-type: application/json' "$@" "$API$p"; }
body() { $DC exec -T client cat /tmp/out; }
as alice sh /e2e/kc-login.sh alice alice-dev-pw >/dev/null || fail "alice re-login (step-up)"
atok=$(as alice python3 -c 'import json; print(json.load(open("/root/.orb-alice/config.json"))["token"])')
[ "$(call "$atok" POST /v1/service-accounts -d '{"name":"ci","groups":["orbital-admins"],"ttl_days":1}')" = 200 ] || fail "create service account: $(body)"
plain=$(body | jq "d['token']")
[ "$(call "$plain" GET /v1/nodes)" = 200 ] || fail "service token cannot list nodes: $(body)"
[ "$(call "$plain" GET /v1/policy)" = 200 ] || fail "service token cannot read policy"
policy=$(body)
[ "$(call "$plain" PUT /v1/policy -d "$policy")" = 401 ] && body | grep -q step_up_required || fail "plain service token passed step-up"
[ "$(call "$atok" POST /v1/service-accounts/svc-ci/token -d '{"ttl_days":1,"sensitive":true}')" = 200 ] || fail "rotate token: $(body)"
sens=$(body | jq "d['token']")
[ "$(call "$plain" GET /v1/nodes)" = 401 ] || fail "rotated-out token still works"
[ "$(call "$sens" PUT /v1/policy -d "$policy")" = 200 ] || fail "sensitive service token refused at step-up: $(body)"
as alice orbital audit --kind service_token.used --limit 1 | grep -q svc-ci || fail "no service_token.used audit event"
pass "service account: plain token stops at step-up, sensitive token passes and is audited, rotation revokes"
[ "$(call "$sens" PATCH /v1/nodes/test -d '{"labels":{"env":"dev","e2e":"yes"}}')" = 200 ] || fail "set labels: $(body)"
[ "$(call "$sens" GET /v1/nodes/test)" = 200 ] && body | grep -q '"e2e": *"yes"' || fail "label change not visible: $(body)"
[ "$(call "$sens" PATCH /v1/nodes/test -d '{"labels":{"env":"dev"}}')" = 200 ] || fail "restore labels"
as alice orbital node add >/dev/null 2>&1 || fail "mint join token"
[ "$(call "$sens" GET /v1/join-tokens)" = 200 ] || fail "list join tokens"
jid=$(body | jq "d[0]['id']") || fail "no outstanding join token listed"
[ "$(call "$sens" DELETE "/v1/join-tokens/$jid")" = 200 ] || fail "revoke join token: $(body)"
[ "$(call "$sens" DELETE "/v1/join-tokens/$jid")" = 404 ] || fail "revoked join token still there"
[ "$(call - GET /v1/ca)" = 200 ] && body | grep -q '"ssh_node_ca": *"ssh-' || fail "trust material: $(body)"
[ "$(call "$sens" GET /v1/replicas)" = 200 ] && [ "$(body | jq "len(d)")" = 2 ] || fail "replicas: $(body)"
[ "$(call "$sens" GET '/v1/grants?all=true&limit=5')" = 200 ] && body | jq "d[0]['id']" >/dev/null || fail "grants?all: $(body)"
[ "$(call "$sens" GET /v1/users)" = 200 ] && body | grep -q '"svc-ci"' || fail "users list: $(body)"
[ "$(call "$atok" DELETE /v1/service-accounts/svc-ci)" = 200 ] || fail "delete service account: $(body)"
[ "$(call "$sens" GET /v1/nodes)" = 401 ] || fail "deleted service account's token still works"
pass "node labels edited, join token listed and revoked, replicas, grants, users and CA served over the API"

echo "== HA: stop replica 1, ssh through replica 2"
$DC stop orchestrator >/dev/null
out=$(as alice env ORBITAL_URL=https://orchestrator2:8443 orbital ssh test --reason "ha" -- whoami) || fail "ssh via orchestrator2"
[ "$(echo "$out" | tr -d '\r')" = "alice" ] || fail "ha whoami: $out"
$DC start orchestrator >/dev/null
retry 30 healthy || fail "orchestrator did not come back"
pass "replica 2 served the session while replica 1 was down"

echo "== live revocation: remove alice from 'devs' mid-session"
redialed() { as alice orbital ssh test --reason "e2e" -- true; }
retry 20 redialed || fail "agent never re-dialed replica 1"
as alice sh -c 'orbital ssh test --reason "long running" -- sleep 300 > /tmp/long.out 2>&1' &
bg=$!
sleep 5
kc="$DC exec -T keycloak /opt/keycloak/bin/kcadm.sh"
$kc config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null
uid=$($kc get users -r orbital -q username=alice --fields id --format csv --noquotes)
gid=$($kc get groups -r orbital -q search=devs --fields id --format csv --noquotes | head -1)
$kc delete "users/$uid/groups/$gid" -r orbital
start=$(date +%s)
for _ in $(seq 90); do kill -0 $bg 2>/dev/null || break; sleep 1; done
elapsed=$(( $(date +%s) - start ))
kill -0 $bg 2>/dev/null && fail "session still alive after ${elapsed}s"
as alice orbital audit --kind session.killed --limit 1 | grep -q "access revoked" || fail "no session.killed audit event"
$kc update "users/$uid/groups/$gid" -r orbital -s realm=orbital -s userId="$uid" -s groupId="$gid" -n
pass "session killed ${elapsed}s after group removal"

echo "== node removal"
as carol orbital node rm test >/dev/null || fail "node rm"
rejected() { as carol orbital audit --kind node.handshake_rejected --limit 1 | grep -q serial; }
retry 15 rejected || fail "agent handshake was not rejected after removal"
pass "removed node's agent is rejected at handshake (cert serial on deny list)"

echo "== forged stream"
echo "(covered by orbital-agent unit test forged_stream_is_refused_and_logged)"

echo
pass "E2E complete"
[ -n "${KEEP:-}" ] || $DC down -v >/dev/null
