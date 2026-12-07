"""Serve the local, build-free MITRE-RAG interface."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, Field, StrictBool

from mitre_final import rag, service
from web import accounts, live_evidence, security_audit, security_events

STATIC = Path(__file__).resolve().parent / "static"
LOG_POLL_SECONDS = 30

async def collect_security_logs(app, stop):
    while not stop.is_set():
        await run_in_threadpool(live_evidence.collect_logs, app.state.live_evidence, app.state.account_store)
        try:
            await asyncio.wait_for(stop.wait(), timeout=LOG_POLL_SECONDS)
        except TimeoutError:
            continue


@asynccontextmanager
async def lifespan(app):
    app.state.account_store = accounts.make_store()
    app.state.live_evidence = live_evidence.LiveEvidence()
    await run_in_threadpool(app.state.account_store.initialize)
    await run_in_threadpool(security_audit.initialize, app.state.account_store)
    await run_in_threadpool(security_events.initialize, app.state.account_store)
    app.state.warmed = await run_in_threadpool(service.warm_up)
    stop = asyncio.Event()
    collector = asyncio.create_task(collect_security_logs(app, stop))
    try:
        yield
    finally:
        stop.set()
        await collector


app = FastAPI(title="MITRE-RAG", lifespan=lifespan)
app.include_router(accounts.router)
app.include_router(live_evidence.router)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class AnalysisRequest(BaseModel):
    text: str
    mode: Literal["semantic", "bm25", "hybrid", "rag"] = "semantic"
    k: int = Field(default=service.DEFAULT_K, strict=True, ge=1, le=10)
    attack_method: Literal["semantic", "bm25", "hybrid"] = "semantic"


class QuestionRequest(BaseModel):
    incident: str = Field(min_length=1, max_length=4000)
    question: str = Field(min_length=1, max_length=500)
    history: list[live_evidence.ConversationTurn] = Field(default_factory=list, max_length=3)
    method: Literal["semantic", "bm25", "hybrid"] = "semantic"
    k: int = Field(default=service.DEFAULT_K, strict=True, ge=1, le=10)


class AuditDiff(BaseModel):
    key: Literal["audit_enabled"]
    before: StrictBool
    after: StrictBool


class ThemeDiff(BaseModel):
    key: Literal["tema"]
    before: Literal["açık", "koyu"]
    after: Literal["açık", "koyu"]


class LiveComparison(BaseModel):
    changes: list[AuditDiff | ThemeDiff] = Field(max_length=2)


class LiveFileEvent(live_evidence.FileLabel):
    kind: Literal["file_change"] = "file_change"
    comparison: LiveComparison | None = None
    received_at: AwareDatetime | None = None


class LiveAppEvent(live_evidence.AppLaunch):
    kind: Literal["app_launch"]
    app_name: str = Field(min_length=1, max_length=100)


class LiveNetworkSpikeEvent(live_evidence.NetworkSpike):
    kind: Literal["network_spike"]


class LiveQuestionRequest(QuestionRequest):
    event: LiveFileEvent | LiveAppEvent | LiveNetworkSpikeEvent | None = None


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health(request: Request):
    return service.health(request.app.state.warmed)


@app.get("/api/examples")
def examples():
    return {"examples": service.EXAMPLES, "default_k": service.DEFAULT_K}


@app.post("/api/analyze")
def analyze(body: AnalysisRequest):
    if not body.text.strip():
        raise HTTPException(status_code=422, detail="Analiz için bir olay açıklaması yazın.")
    return service.analyze(body.text, body.mode, body.k, attack_method=body.attack_method)


@app.post("/api/ask")
def ask(body: QuestionRequest):
    if not body.incident.strip() or not body.question.strip():
        raise HTTPException(status_code=422, detail="Olay metni ve takip sorusu gerekli.")
    try:
        return service.answer_question(body.incident, body.question.strip(),
                                       [turn.model_dump() for turn in body.history], body.method, body.k)
    except rag.RagError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/review/live")
def review_live(event: LiveFileEvent | LiveAppEvent | LiveNetworkSpikeEvent):
    try:
        return service.review_live_event(event.model_dump(mode="json"))
    except rag.RagError as exc:
        raise HTTPException(503, str(exc)) from exc


@app.post("/api/ask/live-file")
def ask_live_file(body: LiveQuestionRequest):
    if not body.incident.strip() or not body.question.strip():
        raise HTTPException(status_code=422, detail="Olay metni ve takip sorusu gerekli.")
    try:
        return service.answer_live_file(body.incident, body.question.strip(),
                                        [turn.model_dump() for turn in body.history],
                                        event=body.event.model_dump(mode="json") if body.event else None)
    except rag.RagError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
