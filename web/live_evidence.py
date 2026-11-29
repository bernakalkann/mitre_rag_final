"""Account-scoped live events from the macOS companion on the same machine."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import secrets
from threading import Lock
from time import monotonic
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from web.accounts import Account, SameOrigin, same_origin

ARCHIVE = Path(__file__).resolve().parent / "static" / "downloads" / "MITRE-RAG-Canli-Kanit-Mac.zip"
LOOPBACK = {"127.0.0.1", "::1"}
PAIR_SECONDS = 300
ONLINE_SECONDS = 12


def local_only(request: Request):
    if not request.client or request.client.host not in LOOPBACK or request.url.hostname not in LOOPBACK | {"localhost"}:
        raise HTTPException(403, "Canlı Kanıt için paneli bu Mac’te localhost üzerinden aç.")


router = APIRouter(prefix="/api/live-evidence", dependencies=[Depends(local_only)])


class PairRequest(BaseModel):
    code: str = Field(min_length=20, max_length=80)


class Change(BaseModel):
    id: UUID
    filename: str = Field(min_length=1, max_length=255)

    @field_validator("filename")
    @classmethod
    def basename_only(cls, value):
        if value in {".", ".."} or any(c in "/\\" or not c.isprintable() for c in value):
            raise ValueError("Yalnızca dosya adı gönderilebilir.")
        return value


class Report(BaseModel):
    change: Change | None = None


@dataclass
class Device:
    token: str
    last_seen: float
    events: deque = field(default_factory=lambda: deque(maxlen=30))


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
        state.devices[account_id] = Device(token, now, previous.events if previous else deque(maxlen=30))
    return {"token": token}


@router.post("/report", status_code=204, dependencies=[Depends(same_origin)])
def report(body: Report, request: Request):
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.isascii() or len(token) != 43:
        raise HTTPException(401, "Cihazı yeniden eşleştir.")
    state = state_for(request)
    with state.lock:
        device = next((item for item in state.devices.values()
                       if secrets.compare_digest(item.token, token)), None)
        if device is None:
            raise HTTPException(401, "Cihazı yeniden eşleştir.")
        device.last_seen = monotonic()
        change = body.change
        if change and not any(event["id"] == str(change.id) for event in device.events):
            device.events.appendleft({
                "id": str(change.id),
                "filename": change.filename,
                "received_at": datetime.now(timezone.utc).isoformat(),
            })


@router.delete("/device", status_code=204, dependencies=SameOrigin)
def disconnect(request: Request, account: Account):
    state = state_for(request)
    with state.lock:
        state.codes.pop(account["id"], None)
        state.devices.pop(account["id"], None)
