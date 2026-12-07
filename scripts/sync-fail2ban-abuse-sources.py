#!/usr/bin/env python3
"""Write DATA_PATH/abuse-sources.json from the local fail2ban database.

The file stays on the server. It is gitignored. Addresses are published as
draft NIP-1B reports. They are not added to the relay HTTP block list.
User names from the ban log are not copied.
"""

import json
import sqlite3
import sys
from pathlib import Path

JAIL_LABEL = {
    "sshd": ("T1110", "cpe:/a:openbsd:openssh"),
    "nginx-http-auth": ("T1110", "cpe:/a:nginx:http_server"),
    "nginx-botsearch": ("T1595", "cpe:/a:nginx:http_server"),
    "recidive": ("T1110", ""),
}

DB = Path("/var/lib/fail2ban/fail2ban.sqlite3")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: sync-fail2ban-abuse-sources.py DATA_PATH", file=sys.stderr)
        return 2
    data = Path(sys.argv[1])
    if not DB.is_file():
        print("no fail2ban database", file=sys.stderr)
        return 1
    conn = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    rows = []
    for jail, ip, when in conn.execute("SELECT jail, ip, timeofban FROM bans"):
        label, app = JAIL_LABEL.get(jail, ("T1595", ""))
        item = {"ip": ip, "reason": label, "at": int(when)}
        if app:
            item["app"] = app
        rows.append(item)
    extra = data / "abuse-sources.extra.json"
    if extra.is_file():
        added = json.loads(extra.read_text() or "[]")
        if isinstance(added, list):
            rows.extend(added)
    out = data / "abuse-sources.json"
    out.write_text(json.dumps(rows, indent=2) + "\n")
    print(f"wrote {len(rows)} sources")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
