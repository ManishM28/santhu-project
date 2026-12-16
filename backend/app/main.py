import hmac
import json
import os
import secrets
import time
from collections import deque

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .analysis import analyze, metrics, root, status
from .report import report

load_dotenv(root / ".env")
app = FastAPI(title="PhishGuard AI")
frontend_origin = os.getenv("FRONTEND_ORIGIN", "").strip().rstrip("/")
hosts = ["localhost", "127.0.0.1", "testserver"]
if os.getenv("RENDER_EXTERNAL_HOSTNAME"):
    hosts.append(os.environ["RENDER_EXTERNAL_HOSTNAME"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
times = deque()
active = 0
key = secrets.token_bytes(32)


def error(s, n):
    return JSONResponse({"detail": s}, status_code=n)


@app.middleware("http")
async def guard(r: Request, call_next):
    global active
    if r.headers.get("origin") not in (
        None,
        frontend_origin,
        "http://localhost:15173",
        "http://127.0.0.1:15173",
        "http://localhost:18082",
        "http://127.0.0.1:18082",
    ):
        return error("Origin blocked", 403)
    if r.method == "POST":
        size = r.headers.get("content-length", "")
        if (
            not size.isdigit()
            or len(size) > 8
            or int(size) > 5000000
            or "transfer-encoding" in r.headers
        ):
            return error("Provide a body under 5 MB", 413)
        while times and time.monotonic() - times[0] > 60:
            times.popleft()
        if len(times) >= 40 or active >= 4:
            return error("Busy. Retry later.", 429)
        times.append(time.monotonic())
    active += 1
    try:
        res = await call_next(r)
    except Exception:
        return error("Processing failed. Check input format.", 422)
    finally:
        active -= 1
    res.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        }
    )
    return res


if frontend_origin:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[frontend_origin],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )


@app.exception_handler(RequestValidationError)
async def invalid(r, e):
    return error("Invalid input or length", 422)


class Input(BaseModel):
    value: str = Field(min_length=1, max_length=150000)
    subject: str = Field(default="", max_length=400)
    sender: str = Field(default="", max_length=320)


class Result(BaseModel):
    id: str
    time: str
    type: str
    state: str
    score: int | None
    level: str
    findings: dict
    details: dict
    advice: str
    limits: str
    signature: str


def sign(d):
    return hmac.digest(key, json.dumps(d, sort_keys=True).encode(), "sha256").hex()


def run(mode, **kwargs):
    try:
        d = analyze(mode, **kwargs)
    except Exception:
        raise HTTPException(
            422,
            "Check the input. Use a full HTTP(S) URL, readable message or clear QR image. Intelligence accepts only a bare site origin.",
        ) from None
    return Result(**d, signature=sign(d))


@app.get("/api/health")
def health():
    return {"ok": True}


app.get("/api/system/status")(status)


@app.get("/api/models/status")
def model_status():
    return status()["models"]


app.get("/api/models/metrics")(metrics)


def route(path):
    def scan(body: Input) -> Result:
        return run(path.split("/")[-1], **body.model_dump())

    app.post("/api/" + path)(scan)


for path in [
    "scan/url",
    "scan/website",
    "scan/email",
    "analyze/domain",
    "analyze/dns",
    "analyze/ssl",
    "threat-intelligence/check",
]:
    route(path)


@app.post("/api/scan/email-file")
def email_file(file: UploadFile) -> Result:
    raw = file.file.read()
    if (
        not file.filename.lower().endswith((".eml", ".txt"))
        or b"\0" in raw
        or len(raw) > 1000000
    ):
        raise HTTPException(422, "Use EML or TXT up to 1 MB")
    if file.filename.lower().endswith(".txt"):
        raw = b"\n" + raw
    elif not raw or b":" not in raw.splitlines()[0]:
        raise HTTPException(422, "Invalid EML")
    return run("email-file", raw=raw)


@app.post("/api/scan/qr")
def qr(file: UploadFile) -> Result:
    return run("qr", raw=file.file.read())


@app.post("/api/reports/generate")
def pdf(body: Result):
    d = body.model_dump()
    sig = d.pop("signature")
    if not hmac.compare_digest(sign(d), sig):
        raise HTTPException(400, "Invalid report or server restarted")
    return Response(
        report(d),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=PhishGuard.pdf"},
    )
