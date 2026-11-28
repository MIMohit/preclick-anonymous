"""PC2_RX selects the receiver account; the default must stay exactly the original "rx" setup."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PROBE = r"""
import json
from pc2.channels import matrix, xmpp, email
print(json.dumps({
    "matrix_rx": matrix.RX, "matrix_users": matrix.USERS, "dm_key": matrix.dm_key(),
    "seeded_key": matrix.seeded_key(), "matrix_rx_mxid": matrix.mxid(matrix.RX),
    "xmpp_rx": xmpp.RX, "xmpp_jid": xmpp.jid(xmpp.RX), "xmpp_pw": xmpp.pw(xmpp.RX),
    "roster_key": xmpp.roster_state_key(), "roster_expected": xmpp.roster_expected(),
    "email_rx": email.RX, "email_addr": email.addr(email.RX), "email_pw": email.pw(email.RX),
}))
"""


def _probe(rx=None):
    env = {k: v for k, v in os.environ.items() if k != "PC2_RX"}
    if rx is not None:
        env["PC2_RX"] = rx
    out = subprocess.run([sys.executable, "-c", PROBE], cwd=ROOT, env=env, capture_output=True,
                         text=True, check=True).stdout
    return json.loads(out.strip().splitlines()[-1])


def test_default_receiver_unchanged():
    d = _probe()
    assert d["matrix_rx"] == d["xmpp_rx"] == d["email_rx"] == "rx"
    assert d["matrix_users"] == {"rx": "rx-pc2-pass", "alice": "alice-pc2-pass",
                                 "mallory": "mallory-pc2-pass"}
    assert list(d["matrix_users"]) == ["rx", "alice", "mallory"]
    assert d["dm_key"] == "dm_alice_rx" and d["seeded_key"] == "dm_seeded"
    assert d["matrix_rx_mxid"] == "@rx:preclick.local"
    assert d["xmpp_jid"] == "rx@pc2.test" and d["xmpp_pw"] == "pc2pass-rx"
    assert d["roster_key"] == "roster"
    assert d["roster_expected"] == {"rx->alice": "both", "alice->rx": "both",
                                    "mallory_in_rx_roster": False}
    assert d["email_addr"] == "rx@pc2.test" and d["email_pw"] == "pc2pass-rx"


def test_pc2_rx_override():
    d = _probe("rx2")
    assert d["matrix_rx"] == d["xmpp_rx"] == d["email_rx"] == "rx2"
    assert d["matrix_users"] == {"rx2": "rx2-pc2-pass", "alice": "alice-pc2-pass",
                                 "mallory": "mallory-pc2-pass"}   # rx is not touched
    assert d["dm_key"] == "dm_alice_rx2" and d["seeded_key"] == "dm_seeded_rx2"
    assert d["xmpp_jid"] == "rx2@pc2.test" and d["xmpp_pw"] == "pc2pass-rx2"
    assert d["roster_key"] == "roster_rx2"
    assert d["email_addr"] == "rx2@pc2.test" and d["email_pw"] == "pc2pass-rx2"
