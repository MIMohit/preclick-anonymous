#!/usr/bin/env bash
# PreClick v2: Matrix homeserver (Synapse) for the matrix channel.
#
# Synapse runs on the REMOTE host, managed by pc2/servers/remote.sh (container pc2-synapse,
# bound to the remote 127.0.0.1:8008). An SSH tunnel forwards it to the Mac's
# 127.0.0.1:8008, which the emulator reaches as http://10.0.2.2:8008.
#
# `start` (idempotent) only:
#   1. verifies the server through the tunnel,
#   2. registers rx / alice / mallory if missing (password = <user>-pc2-pass; alice is admin)
#      via `ssh <remote> docker exec pc2-synapse register_new_matrix_user ...`,
#   3. runs bootstrap_server(): admin ratelimit overrides (messages_per_second=0) for all
#      three users and the joined, unencrypted alice<->rx DM room (m.direct for both).
# Rate limits are also raised globally in homeserver.yaml (rc_* block written when the config
# was generated; see runs/_servers/synapse/homeserver.yaml).
# Nothing else on the remote server is touched.
#
# Usage: pc2/channels/matrix_server.sh [start|status]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOST="${PC2_REMOTE:?set PC2_REMOTE=user@host of the machine that runs the chat servers}"
URL="http://127.0.0.1:8008"
PY="$ROOT/.venv/bin/python"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST")
cmd="${1:-start}"

up() { curl -sf -m 10 "$URL/_matrix/client/versions" >/dev/null; }

case "$cmd" in
  status)
    if up; then echo "synapse reachable via tunnel: $(curl -s -m 10 $URL/_synapse/admin/v1/server_version)"
    else echo "synapse NOT reachable at $URL (tunnel down? see pc2/servers/remote.sh status|tunnel)"; exit 1; fi
    exit 0 ;;
  start) ;;
  *) echo "usage: $0 [start|status]" >&2; exit 2 ;;
esac

if ! up; then
  echo "synapse NOT reachable at $URL. Check: pc2/servers/remote.sh status / tunnel" >&2
  exit 1
fi

# Register users only if their login fails (avoids touching the remote server needlessly).
# PC2_RX (default rx) selects the receiver account; bootstrap_server() reads it too.
users="rx alice mallory"; [ "${PC2_RX:-rx}" != rx ] && users="$users ${PC2_RX}"
for u in $users; do
  resp=$(curl -s -m 10 -w '\n%{http_code}' -X POST "$URL/_matrix/client/v3/login" \
    -H 'Content-Type: application/json' \
    -d "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"$u\"},\"password\":\"$u-pc2-pass\",\"initial_device_display_name\":\"pc2-probe\"}")
  code=$(echo "$resp" | tail -1)
  if [ "$code" = "200" ]; then
    tok=$(echo "$resp" | head -1 | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
    curl -s -m 10 -o /dev/null -X POST -H "Authorization: Bearer $tok" "$URL/_matrix/client/v3/logout"
    continue
  fi
  echo "registering $u (login returned $code)"
  admin_flag="--no-admin"; [ "$u" = alice ] && admin_flag="-a"
  "${SSH[@]}" "docker exec pc2-synapse register_new_matrix_user -u $u -p $u-pc2-pass $admin_flag -c /data/homeserver.yaml http://localhost:8008" || true
done

"$PY" -c "
import sys; sys.path.insert(0, '$ROOT')
from pc2.channels.matrix import bootstrap_server
print(bootstrap_server('$URL'))
"
echo "synapse ok: $URL (emulator: http://10.0.2.2:8008)"
