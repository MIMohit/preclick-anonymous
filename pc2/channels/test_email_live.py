"""Live validation of the e-mail channel (Delta Chat) on emulator-5558.

    .venv/bin/python -m pc2.channels.test_email_live [--serial emulator-5558] [--window 20] [--extra]

Same procedure as test_xmpp_live (JPEG/MP4/Ogg-Opus from the contact, one JPEG from the stranger,
app in background, no interaction for the window; then files, notifications, auto-download per item,
open one item, retract one). Results: runs/_tmp/xmpp_email/email_validation/results.json.
"""
from pc2.channels.test_xmpp_live import main

if __name__ == "__main__":
    main("email")
