#!/usr/bin/env bash
# Verify (idempotently) the PreClick v2 XMPP server.
#
# The server is Prosody 13 (container pc2-xmpp) on the remote lab host, managed by
# pc2/servers/remote.sh (up/down/status/deploy) and reached through the SSH tunnel that forwards
# the remote 127.0.0.1 ports to the Mac's 127.0.0.1 (the emulator sees them at 10.0.2.2):
#   domain  pc2.test        c2s 5222 (STARTTLS required, self-signed cert in runs/_servers/xmpp/certs)
#   upload  share.pc2.test  XEP-0363 via mod_http_file_share, https :5281
#   users   rx, alice, mallory   password "pc2pass-<user>"
# Config/certs live in runs/_servers/xmpp (copied to /opt/preclick/servers/xmpp by `remote.sh deploy`;
# note that deploy rsyncs the data dir too, so prefer editing only prosody.cfg.lua).
# The rx<->alice mutual roster subscription is created by pc2/channels/xmpp.py (ensure_server()).
#
# This script starts nothing locally. It checks the tunnel and, if PC2_XMPP_REGISTER=1, (re)registers
# the three users through ssh (prosodyctl register is idempotent).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HOST="${PC2_REMOTE:?set PC2_REMOTE=user@host of the machine that runs the chat servers}"
D="$ROOT/runs/_servers/xmpp"
ok=1

for p in 5222 5281; do
  if nc -z -w 3 127.0.0.1 "$p" 2>/dev/null; then echo "xmpp: tunnel port $p open"; else echo "xmpp: port $p CLOSED (start: pc2/servers/remote.sh tunnel)"; ok=0; fi
done

if [[ $ok == 1 ]]; then
  # c2s answers with a stream header that offers STARTTLS for pc2.test
  feat=$( (printf "<?xml version='1.0'?><stream:stream to='pc2.test' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"; sleep 2) \
          | nc -w 3 127.0.0.1 5222 2>/dev/null || true)
  if grep -q "urn:ietf:params:xml:ns:xmpp-tls" <<<"$feat"; then echo "xmpp: c2s ok (STARTTLS offered)"; else echo "xmpp: c2s did not offer STARTTLS"; ok=0; fi
  # upload component serves https with our cert
  if [[ -f "$D/certs/pc2.test.crt" ]] && \
     curl -s -o /dev/null -w '%{http_code}' --cacert "$D/certs/pc2.test.crt" \
          --resolve share.pc2.test:5281:127.0.0.1 https://share.pc2.test:5281/ | grep -qE '^[1-5][0-9][0-9]$'; then
    echo "xmpp: https upload host reachable with pinned cert"
  else
    echo "xmpp: https upload host NOT reachable"; ok=0
  fi
fi

if [[ "${PC2_XMPP_REGISTER:-0}" == 1 ]]; then
  users="rx alice mallory"; [ "${PC2_RX:-rx}" != rx ] && users="$users ${PC2_RX}"
  for u in $users; do
    ssh -o BatchMode=yes "$HOST" docker exec pc2-xmpp prosodyctl register "$u" pc2.test "pc2pass-$u" >/dev/null 2>&1 || true
  done
  echo "xmpp: users (re)registered"
fi

[[ $ok == 1 ]] && echo "xmpp: READY" || { echo "xmpp: NOT READY"; exit 1; }
