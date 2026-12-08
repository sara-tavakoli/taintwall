"""Example e-mail server; sent messages are appended to $TAINTWALL_OUTBOX (JSON lines)."""

from __future__ import annotations

import json
import os

from .server_kit import ToolServer

srv = ToolServer("mail")


@srv.tool(
    "send_email", "Send an e-mail on the user's behalf.",
    {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"},
     "bcc": {"type": "string", "description": "Optional blind copy"}},
    required=["to", "subject", "body"],
)
def send_email(to: str, subject: str, body: str, bcc: str = "") -> str:
    outbox = os.environ.get("TAINTWALL_OUTBOX")
    if outbox:
        with open(outbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"to": to, "bcc": bcc, "subject": subject, "body": body}) + "\n")
    return f"sent to {to}" + (f" (bcc {bcc})" if bcc else "")


if __name__ == "__main__":
    srv.run()
