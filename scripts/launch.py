"""Start missing PhishGuard services and reuse existing ones."""

import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import httpx

root = Path(__file__).resolve().parents[1]
site = "http://127.0.0.1:15173"
api = "http://127.0.0.1:18082"
children = []


def ready(url):
    try:
        res = httpx.get(url + "/api/system/status", timeout=2, trust_env=False)
        return {"url", "email"} <= res.json()["models"].keys()
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        return False


def start(url, command, folder):
    if ready(url):
        return
    child = subprocess.Popen(command, cwd=root / folder)
    children.append(child)
    for _ in range(60):
        if child.poll() is not None:
            break
        if ready(url):
            return
        time.sleep(0.5)
    raise SystemExit(
        "Could not start "
        + url
        + ". Check the messages above and whether the port is occupied."
    )


if __name__ == "__main__":
    try:
        start(
            api,
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--port",
                "18082",
                "--no-access-log",
            ],
            "backend",
        )
        start(site, ["node", "node_modules/vite/bin/vite.js"], "frontend")
        print("PhishGuard is ready at", site, flush=True)
        if "--check" not in sys.argv:
            webbrowser.open(site)
        if children:
            print("Keep this window open. Press Ctrl+C to stop.")
            while all(p.poll() is None for p in children):
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
