#!/usr/bin/env bash
# PreClick v2 chat servers on a separate remote host, safely:
#   * every container binds to the server's 127.0.0.1 only (no public exposure, no firewall edits)
#   * hard limits: synapse 0.5 CPU / 512 MB, prosody 0.25 CPU / 128 MB, greenmail 0.25 CPU / 384 MB
#   * low scheduling priority (--cpu-shares 128) so the host's own services always win
#   * everything lives under /opt/preclick; `down` removes containers, `purge` removes data too
# The Mac reaches the servers through an SSH tunnel (`tunnel`), which forwards the same ports to
# the Mac's 127.0.0.1, which the emulator sees as 10.0.2.2.
#
# Usage: pc2/servers/remote.sh deploy|up|down|purge|status|tunnel
set -euo pipefail
HOST="${PC2_REMOTE:?set PC2_REMOTE=user@host of the machine that runs the chat servers}"
RDIR=/opt/preclick
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PORTS=(8008 5222 5280 5281 3025 3143)
SSH=(ssh -o BatchMode=yes -o ServerAliveInterval=30 "$HOST")
cmd="${1:-status}"

remote_up() {
"${SSH[@]}" bash -s <<'EOF'
set -euo pipefail
R=/opt/preclick/servers
LIM="--restart unless-stopped --cpu-shares 128 --pids-limit 256 --log-opt max-size=10m --log-opt max-file=2"
# --- Synapse
if ! docker ps --format '{{.Names}}' | grep -qx pc2-synapse; then
  docker rm -f pc2-synapse >/dev/null 2>&1 || true
  docker run -d --name pc2-synapse $LIM --cpus 0.5 --memory 512m --memory-swap 512m \
    -p 127.0.0.1:8008:8008 -v $R/synapse:/data matrixdotorg/synapse:latest >/dev/null
fi
# --- Prosody (XMPP + XEP-0363 upload)
if ! docker ps --format '{{.Names}}' | grep -qx pc2-xmpp; then
  docker rm -f pc2-xmpp >/dev/null 2>&1 || true
  docker run -d --name pc2-xmpp $LIM --cpus 0.25 --memory 128m --memory-swap 128m \
    -p 127.0.0.1:5222:5222 -p 127.0.0.1:5280:5280 -p 127.0.0.1:5281:5281 \
    -v $R/xmpp/prosody.cfg.lua:/etc/prosody/prosody.cfg.lua:ro \
    -v $R/xmpp/certs:/etc/prosody/certs:ro -v $R/xmpp/data:/var/lib/prosody \
    prosodyim/prosody:13.0 >/dev/null
fi
# --- GreenMail (SMTP 3025 / IMAP 3143, plain, test accounts)
if ! docker ps --format '{{.Names}}' | grep -qx pc2-mail; then
  docker rm -f pc2-mail >/dev/null 2>&1 || true
  docker run -d --name pc2-mail $LIM --cpus 0.25 --memory 384m --memory-swap 384m \
    -e JAVA_OPTS="-Xmx200m" \
    -e GREENMAIL_OPTS="-Dgreenmail.setup.test.smtp -Dgreenmail.setup.test.imap -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=rx:pc2pass-rx@pc2.test,alice:pc2pass-alice@pc2.test,mallory:pc2pass-mallory@pc2.test -Dgreenmail.users.login=email" \
    -p 127.0.0.1:3025:3025 -p 127.0.0.1:3143:3143 greenmail/standalone:2.1.2 >/dev/null
fi
sleep 8
for u in rx alice mallory; do
  docker exec pc2-xmpp prosodyctl register "$u" pc2.test "pc2pass-$u" >/dev/null 2>&1 || true
done
docker ps --filter name=pc2- --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
EOF
}

case "$cmd" in
  deploy)
    "${SSH[@]}" "mkdir -p $RDIR/servers && chmod 700 $RDIR"
    rsync -a --delete -e "ssh -o BatchMode=yes" "$ROOT/runs/_servers/synapse" "$ROOT/runs/_servers/xmpp" "$HOST:$RDIR/servers/"
    # synapse runs as uid 991 inside the container
    "${SSH[@]}" "chown -R 991:991 $RDIR/servers/synapse; chmod 644 $RDIR/servers/xmpp/certs/*"
    echo deployed ;;
  up) remote_up ;;
  down) "${SSH[@]}" "docker rm -f pc2-synapse pc2-xmpp pc2-mail >/dev/null 2>&1; echo down" ;;
  purge) "${SSH[@]}" "docker rm -f pc2-synapse pc2-xmpp pc2-mail >/dev/null 2>&1; rm -rf $RDIR; echo purged" ;;
  status) "${SSH[@]}" "docker ps --filter name=pc2- --format '{{.Names}}\t{{.Status}}'; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' pc2-synapse pc2-xmpp pc2-mail 2>/dev/null; free -m | head -2" ;;
  tunnel)
    args=(); for p in "${PORTS[@]}"; do args+=(-L "127.0.0.1:$p:127.0.0.1:$p"); done
    exec ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 \
         -o ServerAliveCountMax=3 "${args[@]}" "$HOST" ;;
  *) echo "usage: $0 deploy|up|down|purge|status|tunnel" >&2; exit 2 ;;
esac
