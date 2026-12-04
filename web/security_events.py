"""Local, account-scoped security log history and evidence-based correlation."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from tempfile import TemporaryDirectory
import unicodedata
from urllib.parse import unquote

from web.account_store import AccountStore

FIREWALL = "com.apple.alf"
GATEKEEPER = "syspolicyd"
SOURCES = {FIREWALL: "Güvenlik duvarı", GATEKEEPER: "Uygulama güvenliği"}
RETENTION_DAYS = 30
HISTORY_LIMIT = 20_000
VIEW_LIMIT = 50
RULE_WINDOW = timedelta(minutes=5)
RULE_THRESHOLD = 3
BLOCKED_APP_FLOW = re.compile(
    r"^KNOWN APP FLOW:\s+(?P<application_path>.+),\s+return known verdict:\s*2\s+\(BlockAll set:\s*[01]\)\s*$", re.I,
)
RULES = {
    FIREWALL: ("LOG-FW-01", "Tekrarlanan gelen bağlantı engelleri",
               re.compile(r"\b(?:deny|denied|block|blocked|reject|rejected)\s+inbound\b|"
                          r"\binbound\s+(?:connection\s+)?(?:denied|blocked|rejected)\b|"
                          r"\b(?:deny|denied|block|blocked|reject|rejected)\s+(?:an?\s+)?connection\s+from\b", re.I),
               "APPLE-FW-SEC", "macOS güvenlik duvarı",
               "https://support.apple.com/guide/security/firewall-security-in-macos-seca0e83763f/web"),
    GATEKEEPER: ("LOG-GK-01", "Tekrarlanan uygulama değerlendirmesi retleri",
                 re.compile(r"\b(?:assessment|execution)\s+(?:(?:was|is)\s+)?(?:denied|rejected)\b|"
                            r"\b(?:assessment|execution)\s+(?:result|outcome)\s*[:=]\s*(?:denied|rejected)\b", re.I),
                 "APPLE-GK", "Gatekeeper ve çalışma zamanı koruması",
                 "https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web"),
}


def initialize(store):
    with store.connect() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS security_log_records (
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                outcome INTEGER NOT NULL,
                PRIMARY KEY (account_id, device_id, id)
            );
            CREATE INDEX IF NOT EXISTS security_log_recent
                ON security_log_records(account_id, timestamp DESC, id);
            CREATE INDEX IF NOT EXISTS security_log_correlation
                ON security_log_records(account_id, device_id, source, outcome, timestamp, id);
            CREATE TABLE IF NOT EXISTS security_log_alerts (
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL,
                id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                details TEXT NOT NULL,
                PRIMARY KEY (account_id, device_id, id)
            );
            CREATE INDEX IF NOT EXISTS security_alert_recent
                ON security_log_alerts(account_id, timestamp DESC, id);
        """)


def utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def record_fields(row):
    return {key: row[key] for key in ("id", "device_id", "timestamp", "source", "category", "level", "message")}


def prune(db, owner, now):
    cutoff = utc(now - timedelta(days=RETENTION_DAYS))
    for table in ("security_log_records", "security_log_alerts"):
        db.execute(f"DELETE FROM {table} WHERE account_id = ? AND timestamp < ?", (owner, cutoff))
        db.execute(f"""DELETE FROM {table} WHERE rowid IN (
                   SELECT rowid FROM {table} WHERE account_id = ?
                   ORDER BY timestamp DESC, id LIMIT -1 OFFSET ?)""", (owner, HISTORY_LIMIT))


def save_records(store, owner, device, records, now):
    values = []
    for record in records:
        stamp = utc(datetime.fromisoformat(record["timestamp"]))
        source = record["source"]
        category, level, message = (record[key] for key in ("category", "level", "message"))
        identity = json.dumps([stamp, source, category, level, record.get("event_id") or message], ensure_ascii=False)
        record_id = sha256(identity.encode()).hexdigest()
        explicit_denial = RULES[source][2].search(message)
        blocked_app_flow = source == FIREWALL and category == "fw" and BLOCKED_APP_FLOW.fullmatch(message)
        outcome = int(bool(explicit_denial or blocked_app_flow))
        values.append((owner, device, record_id, stamp, source, category, level, message, outcome))
    with store.connect() as db:
        db.executemany("""
            INSERT INTO security_log_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id, device_id, id) DO UPDATE SET outcome = excluded.outcome
            WHERE security_log_records.outcome <> excluded.outcome
        """, values)
        prune(db, owner, now)
        for source in sorted({row[4] for row in values}):
            correlate(db, owner, device, source, now)


def correlate(db, owner, device, source, now):
    rule, title, _, reference_id, reference_title, reference_url = RULES[source]
    start = utc(now - timedelta(minutes=15) - RULE_WINDOW)
    candidates = db.execute("""
        SELECT * FROM security_log_records WHERE account_id = ? AND device_id = ?
        AND source = ? AND outcome = 1 AND timestamp >= ? AND timestamp <= ?
        ORDER BY timestamp, id
    """, (owner, device, source, start, utc(now))).fetchall()
    last_alert = db.execute("""
        SELECT timestamp FROM security_log_alerts WHERE account_id = ? AND device_id = ?
        AND source = ? ORDER BY timestamp DESC, id LIMIT 1
    """, (owner, device, source)).fetchone()
    window = []
    previous = last_alert["timestamp"] if last_alert else ""
    for row in candidates:
        if row["timestamp"] <= previous:
            continue
        stamp = datetime.fromisoformat(row["timestamp"])
        cutoff = utc(stamp - RULE_WINDOW)
        window = [item for item in window if item["timestamp"] >= cutoff]
        window.append(row)
        if len(window) == RULE_THRESHOLD:
            alert = {
                "id": row["id"], "device_id": device, "timestamp": row["timestamp"], "source": source,
                "rule_id": rule, "title": title,
                "reason": "Aynı cihazda 5 dakika içinde 3 ayrı engelleme kaydı eşleşti.",
                "records": [record_fields(item) for item in window],
                "reference": {"id": reference_id, "title": reference_title, "url": reference_url},
            }
            db.execute("INSERT OR IGNORE INTO security_log_alerts VALUES (?, ?, ?, ?, ?, ?)",
                       (owner, device, alert["id"], alert["timestamp"], source, json.dumps(alert, ensure_ascii=False)))
            window.clear()


def history(store, owner, now, minutes=None, source=None, alerts_only=False):
    cutoff = utc(now - timedelta(minutes=minutes) if minutes is not None else now - timedelta(days=RETENTION_DAYS))
    where = "account_id = ? AND timestamp BETWEEN ? AND ?"
    parameters = (owner, cutoff, utc(now))
    if source:
        where += " AND source = ?"
        parameters += (source,)
    with store.connect() as db:
        db.execute("BEGIN")
        def read(table):
            total = db.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", parameters).fetchone()[0]
            rows = db.execute(f"SELECT * FROM {table} WHERE {where} ORDER BY timestamp DESC, id LIMIT ?",
                              (*parameters, VIEW_LIMIT)).fetchall()
            return total, rows

        record_total, records = (0, []) if alerts_only else read("security_log_records")
        alert_total, alerts = read("security_log_alerts")
    return {"record_total": record_total, "records": [record_fields(row) for row in records],
            "alert_total": alert_total, "alerts": [json.loads(row["details"]) for row in alerts]}


def load_alert(store, owner, device, alert_id):
    with store.connect() as db:
        row = db.execute("""SELECT details FROM security_log_alerts
                            WHERE account_id = ? AND device_id = ? AND id = ?""",
                         (owner, device, alert_id)).fetchone()
    return json.loads(row["details"]) if row else None


def summarize_alert_evidence(alert):
    records = alert["records"]
    times = sorted(datetime.fromisoformat(record["timestamp"]) for record in records)
    summary = {
        "record_count": len(records),
        "first_record_at": utc(times[0]),
        "last_record_at": utc(times[-1]),
        "record_span_ms": round((times[-1] - times[0]).total_seconds() * 1000, 3),
    }
    if alert["source"] == FIREWALL:
        flows = [BLOCKED_APP_FLOW.fullmatch(record["message"]) if record["category"] == "fw" else None
                 for record in records]
        if all(flows):
            paths = {flow["application_path"] for flow in flows}
            if len(paths) == 1:
                summary["common_executable_name"] = PurePosixPath(unquote(next(iter(paths)))).name
            summary["recorded_verdict"] = "macOS uygulama güvenlik duvarı bağlantıyı engelledi"
    return summary


def firewall_demo(now):
    """Exercise the production rule with synthetic records in a disposable database."""
    owner, device = "demo-account", "demo-mac"
    observations = [
        (0, "deny inbound connection · örnek A"),
        (45, "inbound connection allowed · örnek izin"),
        (90, "deny inbound connection · örnek B"),
        (180, "deny inbound connection · örnek C"),
    ]
    start = now - timedelta(minutes=4)
    records = [{"timestamp": utc(start + timedelta(seconds=seconds)), "source": FIREWALL,
                "message": message, "level": "Info", "category": "Demo"}
               for seconds, message in observations]
    with TemporaryDirectory(prefix="mitre-log-demo-") as directory:
        store = AccountStore(Path(directory) / "demo.sqlite3")
        store.initialize()
        initialize(store)
        with store.connect() as db:
            db.execute("INSERT INTO accounts (id, name, email, salt, password_digest) VALUES (?, ?, ?, ?, ?)",
                       (owner, "Demo", "demo@example.test", b"", b""))
        stages = []
        for count in (3, 4):
            save_records(store, owner, device, records[:count], now)
            stage = history(store, owner, now)
            for alert in stage["alerts"]:
                alert["demo"] = True
            stages.append(stage)
    return {"stages": stages}


def query_filters(question):
    plain = "".join(char for char in unicodedata.normalize("NFKD", question.casefold().replace("ı", "i"))
                    if not unicodedata.combining(char))
    source = FIREWALL if re.search(r"guvenlik duvari|firewall|com\.apple\.alf", plain) else None
    if re.search(r"gatekeeper|syspolicyd|uygulama guvenligi", plain):
        source = GATEKEEPER if source is None else None
    alerts_only = bool(re.search(r"uyari|supheli|alarm", plain))
    if not (source or alerts_only or re.search(r"gunluk|\blog\b|kayit|olay", plain)):
        raise ValueError("Günlükler, güvenlik duvarı, uygulama güvenliği veya şüpheli olaylar hakkında sor.")
    if re.search(r"\b(?:sil|silin|temizle|degistir|calistir|kapat|etkinlestir|sql|komut)\b", plain):
        raise ValueError("Günlük sorgusu kaynak, süre ve şüpheli olay filtreleriyle sınırlıdır.")
    durations = re.findall(r"(\d+)\s*(dakika\w*|dk\b|saat\w*|gun\w*|hafta\w*)", plain)
    if re.search(r"\b(?:dun|bugun|onceki|gecen)\b|\d{1,2}[./:]\d{1,2}", plain) or len(durations) > 1:
        raise ValueError("Tek bir göreli süre kullan. Örneğin son 15 dakika ya da son 7 gün.")
    if not durations:
        if re.search(r"\bson\s+\d", plain):
            raise ValueError("Süreyi dakika, saat, gün veya hafta olarak yaz.")
        return 1440, source, alerts_only
    amount, unit = durations[0]
    factor = 1 if unit.startswith(("dakika", "dk")) else 60 if unit.startswith("saat") else 10080 if unit.startswith("hafta") else 1440
    minutes = int(amount) * factor
    if not 1 <= minutes <= RETENTION_DAYS * 1440:
        raise ValueError("Süre 1 dakika ile 30 gün arasında olmalı.")
    return minutes, source, alerts_only
