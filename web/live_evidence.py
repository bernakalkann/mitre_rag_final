"""Account-scoped live events from the macOS companion on the same machine."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import secrets
from threading import Lock
from time import monotonic
from typing import Literal
from uuid import UUID
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, field_validator

from web.accounts import Account, SameOrigin, same_origin
from web import security_audit
from mitre_final import rag

ARCHIVE = Path(__file__).resolve().parent / "static" / "downloads" / "MITRE-RAG-Canli-Kanit-Mac.zip"
LOOPBACK = {"127.0.0.1", "::1"}
PAIR_SECONDS = 300
ONLINE_SECONDS = 12
MAX_WATCHED_FILES = 20
EVENT_LIMIT = 200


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


class AppLaunch(BaseModel):
    id: UUID
    bundle_id: Literal["com.apple.calculator"]
    observed_at: AwareDatetime


class Report(BaseModel):
    change: Change | None = None
    changes: list[Change] = Field(default_factory=list, max_length=MAX_WATCHED_FILES)
    watched_files: list[WatchedFile] | None = Field(default=None, max_length=MAX_WATCHED_FILES)
    app_launches: list[AppLaunch] = Field(default_factory=list, max_length=EVENT_LIMIT)
    security_scan: security_audit.Scan | None = None


@dataclass
class Device:
    token: str
    last_seen: float
    events: deque = field(default_factory=lambda: deque(maxlen=EVENT_LIMIT))
    watched_files: list[dict] = field(default_factory=list)
    audit_device_id: str | None = None
    scan_request: UUID | None = None
    last_report_at: str | None = None


class LiveEvidence:
    def __init__(self):
        self.lock = Lock()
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
def live_status(request: Request, response: Response, account: Account):
    response.headers["Cache-Control"] = "no-store"
    state = state_for(request)
    with state.lock:
        device = state.devices.get(account["id"])
        code = state.codes.get(account["id"])
        return {
            "paired": device is not None,
            "code_pending": code is not None and monotonic() < code[1],
            "online": device is not None and monotonic() - device.last_seen < ONLINE_SECONDS,
            "download_ready": ARCHIVE.is_file(),
            "events": list(device.events) if device else [],
            "watched_files": device.watched_files if device else [],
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
    return {"token": token, "demo_comparison": True, "multi_file": True, "app_launches": True, "security_audit": True}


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
        device.last_seen = monotonic()
        device.last_report_at = received.isoformat()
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
                "app_name": "Hesap Makinesi",
                "bundle_id": launch.bundle_id,
                "observed_at": launch.observed_at.isoformat(),
                "received_at": datetime.now(timezone.utc).isoformat(),
            })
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
