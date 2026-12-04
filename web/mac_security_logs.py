"""Read a bounded selection of records from the local macOS unified log."""

import json
import subprocess
from datetime import datetime
from pathlib import PurePosixPath


WINDOW_MINUTES = 15
RECORD_LIMIT = 1_000
FIREWALL_SOURCE = "com.apple.alf"
FIREWALL_SUBSYSTEMS = (FIREWALL_SOURCE, "com.apple.ALF.ApplicationFirewall")
PREDICATE = " OR ".join(['process == "syspolicyd"',
                         *(f'subsystem == "{name}"' for name in FIREWALL_SUBSYSTEMS)])


class LogReadError(RuntimeError):
    pass


def read_recent():
    try:
        result = subprocess.run(
            ["/usr/bin/log", "show", "--last", f"{WINDOW_MINUTES}m",
             "--style", "json", "--info", "--predicate", PREDICATE],
            capture_output=True, encoding="utf-8", errors="replace", timeout=8, check=True,
        )
        entries = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise LogReadError("macOS günlüğü okunamadı. Panelin çalıştığı hesabın günlük erişimini kontrol et.") from exc
    if not isinstance(entries, list):
        raise LogReadError("macOS günlüğü beklenen biçimde dönmedi.")

    records = []
    for entry in reversed(entries):
        if not isinstance(entry, dict) or not entry.get("timestamp") or not entry.get("eventMessage"):
            continue
        process = PurePosixPath(entry.get("processImagePath") or "").name
        if process == "syspolicyd":
            source = "syspolicyd"
        elif entry.get("subsystem") in FIREWALL_SUBSYSTEMS:
            source = FIREWALL_SOURCE
        else:
            continue
        try:
            timestamp = datetime.fromisoformat(entry["timestamp"]).astimezone().isoformat()
        except (TypeError, ValueError):
            continue
        records.append({
            "timestamp": timestamp,
            "event_id": str(entry.get("machTimestamp") or ""),
            "source": source,
            "category": entry.get("category") or "",
            "level": entry.get("messageType") or "",
            "message": entry["eventMessage"][:400],
        })
        if len(records) == RECORD_LIMIT:
            break
    return {"window_minutes": WINDOW_MINUTES, "records": records, "truncated": len(records) >= RECORD_LIMIT}
