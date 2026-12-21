"""The AI service: an internal HTTP API used only by the Secapper API server.

    uvicorn secapper_ai.app:app --port 8000

Settings (environment):
  AI_SERVICE_TOKEN   shared secret; the API server sends it as the X-AI-Token header.
                     Without it the service accepts requests only from this machine.
"""
from __future__ import annotations

import hmac
import os
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from . import anomaly

VERSION = "1.0.0"
app = FastAPI(title="Secapper AI service", version=VERSION, docs_url=None, redoc_url=None)


def check_token(request: Request, x_ai_token: str | None = Header(default=None)) -> None:
    expected = os.environ.get("AI_SERVICE_TOKEN", "")
    if expected:
        if not x_ai_token or not hmac.compare_digest(x_ai_token, expected):
            raise HTTPException(status_code=401, detail="unauthorized")
    elif request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=401, detail="AI_SERVICE_TOKEN is not set; only local requests are accepted")


class Window(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hour: int = Field(ge=0, le=23)
    weekday: int = Field(ge=0, le=6)
    newDevice: bool = False
    newCountry: bool = False
    country: str | None = Field(default=None, max_length=2)
    failedUnlocks: int = Field(default=0, ge=0)
    downloads: int = Field(default=0, ge=0)
    downloadBytes: int = Field(default=0, ge=0)
    deletes: int = Field(default=0, ge=0)
    uploads: int = Field(default=0, ge=0)
    deviceActiveDays: int = Field(default=0, ge=0)


class ScoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    userKey: str = Field(max_length=128, description="Opaque per-user key (a hash, not the user ID)")
    current: Window
    history: list[Window] = Field(default_factory=list, max_length=5000)
    historyDays: int = Field(ge=0)


class ScoreResponse(BaseModel):
    score: float
    severity: str | None
    reasons: list[str]
    method: str
    requirePassphrase: bool
    details: dict
    tookMs: int


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": VERSION}


@app.post("/v1/anomaly/score", response_model=ScoreResponse, dependencies=[Depends(check_token)])
def score_window(body: ScoreRequest) -> ScoreResponse:
    started = time.perf_counter()
    result = anomaly.score(
        anomaly.ActivityWindow(**body.current.model_dump()),
        [anomaly.ActivityWindow(**w.model_dump()) for w in body.history],
        body.historyDays,
        body.userKey,
    )
    return ScoreResponse(**result.__dict__, tookMs=int((time.perf_counter() - started) * 1000))
