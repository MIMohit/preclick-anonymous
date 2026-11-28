# Chat-server configuration

`pc2/servers/remote.sh deploy` copies this directory to the server host. Secrets, keys and
certificates are not included; create them before deploying:

- `synapse/homeserver.yaml`: replace each `CHANGE_ME` with a random string, and create the
  signing key, for example with
  `docker run --rm -v "$PWD/synapse:/data" -e SYNAPSE_SERVER_NAME=preclick.local matrixdotorg/synapse generate`
  (keep this `homeserver.yaml`, which carries the raised rate limits).
- `xmpp/certs/`: a self-signed certificate and key for `pc2.test` and `share.pc2.test`
  (`pc2.test.crt`, `pc2.test.key`, `share.pc2.test.crt`, `share.pc2.test.key`), for example with
  `openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=pc2.test -keyout pc2.test.key -out pc2.test.crt`.

GreenMail needs no configuration.
