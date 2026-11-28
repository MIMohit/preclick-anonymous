admins = { }
plugin_paths = { }
modules_enabled = {
  "disco"; "roster"; "saslauth"; "tls"; "blocklist"; "bookmarks"; "carbons"; "pep";
  "private"; "smacks"; "vcard4"; "vcard_legacy"; "csi_simple"; "ping"; "time";
  "uptime"; "version"; "mam"; "offline"; "admin_shell";
}
modules_disabled = { "s2s" }
allow_registration = false
c2s_require_encryption = true
authentication = "internal_hashed"
storage = "internal"
archive_expires_after = "never"
default_archive_policy = true
log = { info = "*console" }
pidfile = "/var/run/prosody/prosody.pid"
certificates = "/etc/prosody/certs"
http_ports = { 5280 }
https_ports = { 5281 }
http_interfaces = { "*" }
https_interfaces = { "*" }
https_ssl = { certificate = "/etc/prosody/certs/pc2.test.crt"; key = "/etc/prosody/certs/pc2.test.key" }

VirtualHost "pc2.test"
  ssl = { certificate = "/etc/prosody/certs/pc2.test.crt"; key = "/etc/prosody/certs/pc2.test.key" }
  disco_items = { { "share.pc2.test", "file share" } }

Component "share.pc2.test" "http_file_share"
  ssl = { certificate = "/etc/prosody/certs/pc2.test.crt"; key = "/etc/prosody/certs/pc2.test.key" }
  http_host = "share.pc2.test"
  http_external_url = "https://share.pc2.test:5281/"
  http_file_share_size_limit = 100*1024*1024
  http_file_share_daily_quota = 10*1024*1024*1024
  http_file_share_expires_after = -1
  http_file_share_access = { "pc2.test" }
