# Installation and operation
Open this folder in VS Code. Install 64-bit Python 3.11 from python.org and Node 24 from nodejs.org with PATH enabled. Reopen the terminal. Use PowerShell at the project root. On Windows use npm.cmd if execution policy blocks npm.ps1.

    ./scripts/setup.ps1
    ./scripts/start.ps1

On Linux or macOS use sh scripts/setup.sh then sh scripts/start.sh from the root. For manual Windows setup from the root run

    python -m venv .venv
    .venv/Scripts/python -m pip install -r backend/requirements.txt
    npm.cmd --prefix frontend ci

The two trusted model files are already included. To retrain, stop the backend and run from the root

    .venv/Scripts/python machine_learning/download_datasets.py
    .venv/Scripts/python machine_learning/train.py

Compare source SHA-256 hashes in backend/url.json and backend/email.json before interpreting changed metrics. Do not follow any corpus links. The trainer reads only local data. Start in separate terminals from the root

    .venv/Scripts/python -m uvicorn app.main:app --app-dir backend --port 18082 --no-access-log
    npm.cmd --prefix frontend run dev

Visit http://127.0.0.1:15173 and http://127.0.0.1:18082/docs. The requested default ports were already occupied. If busy, check for a running copy first. Keep Vite proxy, allowed origins and the browser test in sync when changing ports. Stop with Ctrl+C. Optional Docker Compose from root uses docker compose up --build and requires modern Compose with optional env_file support. Linux, macOS and containers were not exercised.

For optional noncommercial reputation use, copy backend/.env.example to backend/.env. Supply only keys you are licensed to use. VIRUSTOTAL_API_KEY reads existing URL statistics, GOOGLE_SAFE_BROWSING_API_KEY enables the v4 lookup and URLHAUS_KEY enables URLhaus. Restart after changes. Set RISK_THRESHOLDS to a JSON list of three increasing integer upper bounds within 0 to 99. Missing keys leave local analysis usable.

Run checks from the root with the servers up for the Edge test

    .venv/Scripts/python -m pytest backend
    npm.cmd --prefix frontend test
    npm.cmd --prefix frontend run build
    .venv/Scripts/python documentation/browser.py
    .venv/Scripts/python documentation/generate_documentation.py

On Unix replace .venv/Scripts with .venv/bin and npm.cmd with npm. If a model fails to load, reinstall pinned dependencies and retrain locally. A missing dashboard connection usually means an API or proxy port mismatch. Camera use requires browser permission. API docs need access to Swagger UI assets.
