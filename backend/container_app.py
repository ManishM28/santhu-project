"""Serve the compiled hash-router UI after registering API routes."""

from pathlib import Path

from app.main import app
from fastapi.staticfiles import StaticFiles

dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
app.mount("/", StaticFiles(directory=dist, html=True), name="dashboard")
