from __future__ import annotations

import os
import re
import socketserver

from .db import init_db, insert_raw_event

SYSLOG_RE = re.compile(
    r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(?P<host>[^\s]+)\s+(?P<msg>.*)$"
)


class SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request[0].strip()
        text = data.decode("utf-8", errors="replace")
        host = None
        msg = text
        m = SYSLOG_RE.match(text)
        if m:
            host = m.group("host")
            msg = m.group("msg")

        insert_raw_event(
            source_type="syslog",
            source_host=host,
            event_type="syslog",
            message=msg,
            raw_payload=text,
        )


def run_server():
    host = os.getenv("IDS_SYSLOG_HOST", "0.0.0.0")
    port = int(os.getenv("IDS_SYSLOG_PORT", "5514"))
    init_db()
    with socketserver.UDPServer((host, port), SyslogUDPHandler) as server:
        print(f"[SYSLOG] listening on udp://{host}:{port}")
        server.serve_forever()


if __name__ == "__main__":
    run_server()