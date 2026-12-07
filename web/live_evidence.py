"""Account-scoped live events from the macOS companion on the same machine."""

from collections import deque
from base64 import b64decode
from binascii import Error as Base64Error
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
import logging
import secrets
import sqlite3
from threading import Lock
from time import monotonic
from typing import Literal
from uuid import UUID
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, field_validator

from web.accounts import Account, SameOrigin, same_origin
from web import mac_security_logs, security_audit, security_events
from mitre_final import rag, service

ARCHIVE = Path(__file__).resolve().parent / "static" / "downloads" / "MITRE-RAG-Canli-Kanit-Mac.zip"
LOOPBACK = {"127.0.0.1", "::1"}
PAIR_SECONDS = 300
ONLINE_SECONDS = 12
MAX_WATCHED_FILES = 20
MAX_WATCHED_APPS = 100
EVENT_LIMIT = 200
CALCULATOR_ID = "com.apple.calculator"
log = logging.getLogger(__name__)


def local_only(request: Request):
    if not request.client or request.client.host not in LOOPBACK or request.url.hostname not in LOOPBACK | {"localhost"}:
        raise HTTPException(403, "Canlı Kanıt için paneli bu Mac’te localhost üzerinden aç.")


router = APIRouter(prefix="/api/live-evidence", dependencies=[Depends(local_only)])


class PairRequest(BaseModel):
    code: str = Field(min_length=20, max_length=80)
    audit_device_id: UUID | None = None


class DemoSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tema: Literal["açık", "koyu"]
    audit_enabled: StrictBool


class DemoTransition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    before: DemoSettings
    after: DemoSettings

    def comparison(self):
        before, after = self.before.model_dump(), self.after.model_dump()
        changes = [{"key": key, "before": before[key], "after": after[key]}
                   for key in before if before[key] != after[key]]
        return {"changes": changes, "audit_enabled": self.after.audit_enabled,
                "origin": "mac_agent"} if changes else None


class FileLabel(BaseModel):
    filename: str = Field(min_length=1, max_length=255)

    @field_validator("filename")
    @classmethod
    def basename_only(cls, value):
        if value in {".", ".."} or any(c in "/\\" or not c.isprintable() for c in value):
            raise ValueError("Yalnızca dosya adı gönderilebilir.")
        return value


class WatchedFile(FileLabel):
    id: UUID


class Change(FileLabel):
    id: UUID
    file_id: UUID | None = None
    demo_settings: DemoTransition | None = None


class AppLabel(BaseModel):
    bundle_id: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    app_name: str | None = Field(default=None, min_length=1, max_length=100)

    @field_validator("app_name")
    @classmethod
    def printable_app_name(cls, value):
        if value is not None and (not value.strip() or not value.isprintable()):
            raise ValueError("Geçerli bir uygulama adı gönder.")
        return value

    def display_name(self):
        if self.bundle_id == CALCULATOR_ID:
            return "Hesap Makinesi"
        return self.app_name or self.bundle_id


class AppLaunch(AppLabel):
    id: UUID
    observed_at: AwareDatetime


class NetworkProcess(BaseModel):
    process: str = Field(min_length=1, max_length=80)
    pid: int = Field(ge=0, le=10_000_000)
    rx_bps: int = Field(ge=0, le=100_000_000_000)
    tx_bps: int = Field(ge=0, le=100_000_000_000)
    endpoints: list[str] = Field(default_factory=list, max_length=5)


class NetworkSpike(BaseModel):
    id: UUID
    observed_at: AwareDatetime
    direction: Literal["upload", "download"]
    rate_bps: int = Field(ge=1, le=100_000_000_000)
    baseline_bps: int = Field(ge=0, le=100_000_000_000)
    ratio: float = Field(ge=1.0, le=100_000.0)
    duration_seconds: int = Field(ge=1, le=3600)
    interface: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    top_processes: list[NetworkProcess] = Field(default_factory=list, max_length=5)


class SystemTelemetry(BaseModel):
    sampled_at: AwareDatetime
    memory_used_bytes: int | None = Field(default=None, ge=0, le=10_000_000_000_000)
    memory_total_bytes: int = Field(ge=1, le=10_000_000_000_000)
    memory_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    cpu_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    disk_available_bytes: int | None = Field(default=None, ge=0, le=1_000_000_000_000_000)
    disk_total_bytes: int | None = Field(default=None, ge=1, le=1_000_000_000_000_000)
    disk_used_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    network_rx_bps: int = Field(ge=0, le=100_000_000_000)
    network_tx_bps: int = Field(ge=0, le=100_000_000_000)
    network_baseline_rx_bps: int = Field(default=0, ge=0, le=100_000_000_000)
    network_baseline_tx_bps: int = Field(default=0, ge=0, le=100_000_000_000)
    network_interface: str = Field(default="en0", min_length=1, max_length=32, pattern=r"^[A-Za-z0-9._-]+$")
    active_spike_direction: Literal["upload", "download"] | None = None
    thermal_label: str = Field(min_length=1, max_length=32)
    uptime_label: str = Field(min_length=1, max_length=32)


class WatchedApp(AppLabel):
    icon_png: str | None = Field(default=None, max_length=40_000)

    @field_validator("icon_png")
    @classmethod
    def small_png(cls, value):
        if value is None:
            return None
        try:
            png = b64decode(value, validate=True)
        except (Base64Error, ValueError) as exc:
            raise ValueError("Geçerli bir PNG uygulama simgesi gönder.") from exc
        if not png.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR") or len(png) < 33:
            raise ValueError("Geçerli bir PNG uygulama simgesi gönder.")
        if any(not 1 <= int.from_bytes(field, "big") <= 96 for field in (png[16:20], png[20:24])):
            raise ValueError("Uygulama simgesi en fazla 96 × 96 piksel olabilir.")
        return value


class Report(BaseModel):
    change: Change | None = None
    changes: list[Change] = Field(default_factory=list, max_length=MAX_WATCHED_FILES)
    watched_files: list[WatchedFile] | None = Field(default=None, max_length=MAX_WATCHED_FILES)
    watched_apps: list[WatchedApp] | None = Field(default=None, max_length=MAX_WATCHED_APPS)
    app_launches: list[AppLaunch] = Field(default_factory=list, max_length=EVENT_LIMIT)
    network_spikes: list[NetworkSpike] = Field(default_factory=list, max_length=50)
    system_telemetry: SystemTelemetry | None = None
    security_scan: security_audit.Scan | None = None


@dataclass
class Device:
    token: str
    last_seen: float
    events: deque = field(default_factory=lambda: deque(maxlen=EVENT_LIMIT))
    watched_files: list[dict] = field(default_factory=list)
    watched_apps: list[dict] = field(default_factory=list)
    app_inventory_revision: UUID = field(default_factory=uuid4)
    audit_device_id: str | None = None
    scan_request: UUID | None = None
    last_report_at: str | None = None
    log_checked_at: str | None = None
    log_error: str | None = None
    log_truncated: bool = False
    system_telemetry: dict | None = None
    telemetry_history: deque = field(default_factory=lambda: deque(maxlen=60))


class LiveEvidence:
    def __init__(self):
        self.lock = Lock()
        self.log_lock = Lock()
        self.codes = {}
        self.devices = {}

    def discard_expired_codes(self, now):
        self.codes = {account: pair for account, pair in self.codes.items() if pair[1] > now}


def state_for(request):
    return request.app.state.live_evidence


@router.get("/download")
def download():
    # The shared installer contains no account or device data.
    if not ARCHIVE.is_file():
        raise HTTPException(404, "Mac paketi henüz hazırlanmadı.")
    return FileResponse(ARCHIVE, media_type="application/zip", filename=ARCHIVE.name)


@router.get("")
def live_status(request: Request, response: Response, account: Account, app_inventory: UUID | None = None):
    response.headers["Cache-Control"] = "no-store"
    state = state_for(request)
    with state.lock:
        device = state.devices.get(account["id"])
        code = state.codes.get(account["id"])
        apps = None if device and app_inventory == device.app_inventory_revision else device.watched_apps if device else []
        return {
            "paired": device is not None,
            "code_pending": code is not None and monotonic() < code[1],
            "online": device is not None and monotonic() - device.last_seen < ONLINE_SECONDS,
            "download_ready": ARCHIVE.is_file(),
            "events": list(device.events) if device else [],
            "watched_files": device.watched_files if device else [],
            "watched_apps": apps,
            "app_inventory_revision": device.app_inventory_revision if device else None,
            "telemetry": device.system_telemetry if device else None,
            "telemetry_history": list(device.telemetry_history) if device else [],
        }


@router.post("/code", dependencies=SameOrigin)
def new_code(request: Request, response: Response, account: Account):
    response.headers["Cache-Control"] = "no-store"
    state = state_for(request)
    with state.lock:
        now = monotonic()
        state.discard_expired_codes(now)
        code = secrets.token_urlsafe(18)
        state.codes[account["id"]] = (code, now + PAIR_SECONDS)
    return {"code": code, "expires_in": PAIR_SECONDS}


@router.post("/pair", dependencies=[Depends(same_origin)])
def pair(body: PairRequest, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    state = state_for(request)
    with state.lock:
        now = monotonic()
        state.discard_expired_codes(now)
        if not body.code.isascii():
            raise HTTPException(401, "Eşleştirme kodu geçersiz veya süresi doldu.")
        account_id = next((account for account, (code, _) in state.codes.items()
                           if secrets.compare_digest(code, body.code)), None)
        if account_id is None:
            raise HTTPException(401, "Eşleştirme kodu geçersiz veya süresi doldu.")
        del state.codes[account_id]
        token = secrets.token_urlsafe(32)
        previous = state.devices.get(account_id)
        device = Device(token, now, audit_device_id=str(body.audit_device_id) if body.audit_device_id else None)
        if previous:
            device.events = previous.events
        state.devices[account_id] = device
    return {"token": token, "demo_comparison": True, "multi_file": True, "app_launches": True,
            "selected_app_launches": True, "max_watched_apps": MAX_WATCHED_APPS, "security_audit": True,
            "network_spikes": True}


@router.post("/report", status_code=204, dependencies=[Depends(same_origin)])
def report(body: Report, request: Request, response: Response):
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.isascii() or len(token) != 43:
        raise HTTPException(401, "Cihazı yeniden eşleştir.")
    state = state_for(request)
    with state.lock:
        pair = next(((owner, item) for owner, item in state.devices.items()
                     if secrets.compare_digest(item.token, token)), None)
        if pair is None:
            raise HTTPException(401, "Cihazı yeniden eşleştir.")
        owner, device = pair
        received = datetime.now(timezone.utc)
        if body.security_scan is not None:
            if not device.audit_device_id:
                raise HTTPException(400, "Bu cihazda güvenlik denetimi etkin değil.")
            security_audit.save_scan(request.app.state.account_store, owner, device.audit_device_id, body.security_scan)
            if body.security_scan.request_id == device.scan_request:
                device.scan_request = None
        if device.scan_request:
            response.headers["X-MITRE-Audit-Request"] = str(device.scan_request)
        if body.watched_files is not None:
            device.watched_files = [file.model_dump(mode="json") for file in body.watched_files]
        if body.watched_apps is not None:
            apps = [
                {**app.model_dump(exclude_none=True), "app_name": app.display_name()} for app in body.watched_apps
            ]
            if apps != device.watched_apps:
                device.watched_apps = apps
                device.app_inventory_revision = uuid4()
        device.last_seen = monotonic()
        device.last_report_at = received.isoformat()
        if body.system_telemetry is not None:
            snapshot = body.system_telemetry.model_dump(mode="json")
            device.system_telemetry = snapshot
            device.telemetry_history.append({
                "sampled_at": snapshot["sampled_at"],
                "rx_bps": snapshot["network_rx_bps"],
                "tx_bps": snapshot["network_tx_bps"],
                "base_rx_bps": snapshot["network_baseline_rx_bps"],
                "base_tx_bps": snapshot["network_baseline_tx_bps"],
                "spike": snapshot["active_spike_direction"],
            })
        seen = {event["id"] for event in device.events}
        changes = [body.change, *body.changes] if body.change else body.changes
        for change in changes:
            event_id = str(change.id)
            if event_id in seen:
                continue
            event = {
                "id": event_id,
                "filename": change.filename,
                "received_at": datetime.now(timezone.utc).isoformat(),
            }
            if change.file_id:
                event["file_id"] = str(change.file_id)
            comparison = change.demo_settings.comparison() if change.demo_settings else None
            if comparison:
                event["comparison"] = comparison
            device.events.appendleft(event)
            seen.add(event_id)
        for launch in body.app_launches:
            event_id = str(launch.id)
            if event_id in seen:
                continue
            device.events.appendleft({
                "id": event_id,
                "kind": "app_launch",
                "app_name": launch.display_name(),
                "bundle_id": launch.bundle_id,
                "observed_at": launch.observed_at.isoformat(),
                "received_at": datetime.now(timezone.utc).isoformat(),
            })
            seen.add(event_id)
        for spike in body.network_spikes:
            event_id = str(spike.id)
            if event_id in seen:
                continue
            payload = {
                "id": event_id,
                "kind": "network_spike",
                "direction": spike.direction,
                "rate_bps": spike.rate_bps,
                "baseline_bps": spike.baseline_bps,
                "ratio": round(spike.ratio, 1),
                "duration_seconds": spike.duration_seconds,
                "interface": spike.interface,
                "top_processes": [proc.model_dump(mode="json") for proc in spike.top_processes],
                "observed_at": spike.observed_at.isoformat(),
                "received_at": datetime.now(timezone.utc).isoformat(),
            }
            payload["classification"] = service.classify_network_spike(payload)
            device.events.appendleft(payload)
            seen.add(event_id)


@router.get("/audit")
def audit_status(request: Request, response: Response, account: Account):
    response.headers["Cache-Control"] = "no-store"
    state = state_for(request)
    with state.lock:
        device = state.devices.get(account["id"])
        device_id = device.audit_device_id if device else None
        status = {"paired": device is not None,
                  "online": bool(device and monotonic() - device.last_seen < ONLINE_SECONDS),
                  "audit_enabled": bool(device_id), "scan_pending": bool(device and device.scan_request),
                  "last_report_at": device.last_report_at if device else None}
    saved = security_audit.load_audit(request.app.state.account_store, account["id"], device_id)
    return {**saved, **status}


@router.post("/audit/scan", dependencies=SameOrigin, status_code=202)
def request_audit(request: Request, account: Account):
    state = state_for(request)
    with state.lock:
        device = state.devices.get(account["id"])
        if not device or not device.audit_device_id or monotonic() - device.last_seen >= ONLINE_SECONDS:
            raise HTTPException(409, "Güvenlik denetimini seçip Mac ajanını bağla.")
        device.scan_request = device.scan_request or uuid4()
        return {"request_id": device.scan_request}


@router.post("/audit/logs", dependencies=SameOrigin)
def read_audit_logs(request: Request, response: Response, account: Account):
    state = state_for(request)
    owner = account["id"]
    with state.lock:
        device = state.devices.get(owner)
        if not can_collect_logs(device):
            raise HTTPException(409, "Güvenlik denetimini seçip Mac ajanını bağla.")
    error = collect_logs(state, request.app.state.account_store, owner)
    if error:
        raise HTTPException(503, error)
    response.headers["Cache-Control"] = "no-store"
    return {"window_minutes": mac_security_logs.WINDOW_MINUTES,
            **security_events.history(request.app.state.account_store, owner, datetime.now(timezone.utc),
                                      minutes=mac_security_logs.WINDOW_MINUTES)}


def can_collect_logs(device):
    return bool(device and device.audit_device_id and monotonic() - device.last_seen < ONLINE_SECONDS)


def collect_logs(state, store, owner=None):
    """Use one bounded OS read for all currently eligible accounts."""
    if not state.log_lock.acquire(blocking=False):
        return "Günlükler şu anda toplanıyor. Birkaç saniye sonra tekrar dene."
    try:
        with state.lock:
            targets = [(key, device) for key, device in state.devices.items()
                       if (owner is None or key == owner) and can_collect_logs(device)]
        if not targets:
            return "Güvenlik denetimini seçip Mac ajanını bağla." if owner else None
        try:
            result = mac_security_logs.read_recent()
        except mac_security_logs.LogReadError as exc:
            result = None
            failure = str(exc)
        else:
            failure = None
        now = datetime.now(timezone.utc)
        with state.lock:
            for key, device in targets:
                if state.devices.get(key) is not device or not can_collect_logs(device):
                    continue
                if result is not None:
                    try:
                        security_events.save_records(store, key, device.audit_device_id, result["records"], now)
                    except (KeyError, ValueError, sqlite3.Error):
                        log.exception("Security log history could not be saved")
                        failure = "Güvenlik günlükleri kaydedilemedi. Toplama tekrar denenecek."
                    else:
                        device.log_checked_at = now.isoformat()
                        device.log_truncated = bool(result.get("truncated"))
                        device.log_error = None
                        continue
                device.log_error = failure
        return failure
    finally:
        state.log_lock.release()


@router.get("/audit/logs")
def saved_audit_logs(request: Request, response: Response, account: Account):
    state = state_for(request)
    with state.lock:
        device = state.devices.get(account["id"])
        collection = {"active": can_collect_logs(device), "last_read": device.log_checked_at if device else None,
                      "error": device.log_error if device else None, "truncated": bool(device and device.log_truncated)}
    response.headers["Cache-Control"] = "no-store"
    return {"collection": collection,
            **security_events.history(request.app.state.account_store, account["id"], datetime.now(timezone.utc))}


class LogQuestion(BaseModel):
    question: str = Field(min_length=1, max_length=500)


class ConversationTurn(BaseModel):
    question: str = Field(min_length=1, max_length=500)
    answer: str = Field(min_length=1, max_length=800)


class LogReviewQuestion(LogQuestion):
    alert_id: str = Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64)
    device_id: UUID | Literal["demo-mac"]
    demo_at: AwareDatetime | None = None
    history: list[ConversationTurn] = Field(default_factory=list, max_length=3)


@router.post("/audit/logs/demo", dependencies=SameOrigin)
def test_firewall_rule(response: Response, account: Account):
    response.headers["Cache-Control"] = "no-store"
    return security_events.firewall_demo(datetime.now(timezone.utc))


@router.post("/audit/logs/ask", dependencies=SameOrigin)
def ask_log_alert(body: LogReviewQuestion, request: Request, response: Response, account: Account):
    question = body.question.strip()
    if not question:
        raise HTTPException(422, "Bir inceleme sorusu yaz.")
    if body.device_id == "demo-mac":
        if body.demo_at is None or not 2000 <= body.demo_at.year <= 2100:
            raise HTTPException(422, "Demo uyarısının zamanı geçersiz.")
        # The third demo record is one minute before the demo was generated.
        demo = security_events.firewall_demo(body.demo_at + timedelta(minutes=1))["stages"][-1]
        alert = next((item for item in demo["alerts"] if item["id"] == body.alert_id), None)
    else:
        alert = security_events.load_alert(request.app.state.account_store, account["id"],
                                           str(body.device_id), body.alert_id)
    if alert is None:
        raise HTTPException(404, "Bu hesaba ait günlük uyarısı bulunamadı. Günlükler ekranından güncel kaydı aç.")
    response.headers["Cache-Control"] = "no-store"
    try:
        return security_audit.answer_log_review(alert, question, [turn.model_dump() for turn in body.history])
    except rag.RagError as exc:
        raise HTTPException(503, str(exc)) from exc


@router.post("/audit/logs/query", dependencies=SameOrigin)
def query_audit_logs(body: LogQuestion, request: Request, response: Response, account: Account):
    try:
        minutes, source, alerts_only = security_events.query_filters(body.question)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    response.headers["Cache-Control"] = "no-store"
    return {"minutes": minutes, "source": source, "alerts_only": alerts_only,
            **security_events.history(request.app.state.account_store, account["id"], datetime.now(timezone.utc),
                                      minutes=minutes, source=source, alerts_only=alerts_only)}


@router.post("/audit/ask", dependencies=SameOrigin)
def ask_audit(body: security_audit.ReviewQuestion, request: Request, account: Account):
    saved = security_audit.load_audit(request.app.state.account_store, account["id"], str(body.device_id))
    control = next((item for item in saved["controls"] if item["id"] == body.check_id), None)
    if not control:
        raise HTTPException(404, "Bu hesaba ait güvenlik kontrolü bulunamadı.")
    if body.expected_status and control["status"] != body.expected_status:
        raise HTTPException(409, "Kontrolün durumu değişti. Denetim sekmesinden güncel kaydı aç.")
    if not body.question.strip():
        raise HTTPException(422, "Bir inceleme sorusu yaz.")
    try:
        return security_audit.answer_review(control, body.question.strip())
    except rag.RagError as exc:
        raise HTTPException(503, str(exc)) from exc


@router.delete("/device", status_code=204, dependencies=SameOrigin)
def disconnect(request: Request, account: Account):
    state = state_for(request)
    with state.lock:
        state.codes.pop(account["id"], None)
        state.devices.pop(account["id"], None)
