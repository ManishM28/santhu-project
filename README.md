# PhishGuard AI

**Inspect suspicious links, websites, emails and QR codes before interacting with them.** PhishGuard AI runs locally and combines two trained classifiers with explainable security checks. Each result shows the evidence behind its score, which checks were unavailable and what to do next.

[Installation](#installation) · [First scan](#first-scan) · [Models](#machine-learning) · [API](documentation/API_DOCUMENTATION.md) · [Project guide (PDF)](documentation/PhishGuard_Complete_Project_Guide.pdf)

![PhishGuard AI dashboard with session statistics and four scanning tools](documentation/screenshots/Dashboard.png)

## What you can scan

| Tool | Input | What it checks |
| --- | --- | --- |
| URL Scanner | Domain or HTTP(S) link | Hostname patterns, lookalikes, embedded credentials, encoding, keywords and unusual ports |
| Website Scanner | Public website | DNS, RDAP registration, TLS certificates, redirects, HTTP headers and static HTML forms |
| Email Analyzer | Pasted message, TXT or EML | Social engineering language, sender mismatches, reported authentication, links and attachment metadata |
| QR Scanner | PNG, JPEG, WebP or camera capture | Decodes QR codes, masks sensitive content and checks URL payloads locally |
| Threat Intelligence | Public site origin | Optional reputation lookups through VirusTotal, Google Safe Browsing and URLhaus |

The dashboard tracks scans during the current browser session. Open **Reports** to download an investigation PDF. Refreshing the page or clearing the session removes the history. Download reports before restarting the API because the signing key changes on restart.

## Installation

### Netlify frontend and Render API

For a hosted deployment, review [security limitations](SECURITY.md) first. The API has no authentication. Restrict access and outbound traffic before accepting public requests. Hosted scans transmit inputs to the backend.

1. Import this GitHub repository into Netlify. Use the committed netlify.toml settings (base `frontend`, build `npm run build`, publish `dist` relative to base). Copy the production site URL.
2. In Render create a Web Service from the same repository. Choose Docker, leave the root directory blank, use the root Dockerfile and set the health check path to `/api/health`. Set `PORT=18082` and `FRONTEND_ORIGIN=https://your-site.netlify.app` using your actual Netlify origin. Render supplies RENDER_EXTERNAL_HOSTNAME. Deploy and check `/api/system/status` on the Render URL.
3. In Netlify set the build environment variable `VITE_API_URL=https://your-service.onrender.com` using your actual Render address without /api. Redeploy Netlify. Never put provider keys in VITE variables. Keep them on Render only.
4. Check the dashboard connection and try an offline URL scan with example.com. A custom domain or preview URL needs a matching FRONTEND_ORIGIN. The Netlify site alone cannot run the Python scanners.

### Quick start with Docker

Install Docker Desktop on Windows or macOS, or Docker Engine with the Compose plugin on Linux. Start Docker and use Linux containers. Docker builds the frontend and packages the API with both trained models. You do not need Python, Node.js or API keys on the host.

Download and extract the project ZIP, then open a terminal in the folder containing `docker-compose.yml`. Alternatively, clone the repository first.

```bash
git clone https://github.com/ManishM28/santhu-project.git
cd santhu-project
```

From that folder, run

```bash
docker compose up --build -d
docker compose ps
```

The first build requires internet access and may take several minutes. Once healthy, open the [dashboard](http://127.0.0.1:15173) or [API docs](http://127.0.0.1:15173/docs). Docker serves both on **15173**. Port 18082 is internal. Stop any existing local dashboard before starting Docker.

Use `docker compose logs --tail=100 phishguard` to diagnose startup errors. To enable optional reputation providers, copy `backend/.env.example` to `backend/.env`, fill in your own keys and run `docker compose --env-file backend/.env up -d`. Never share your .env file.

Stop the container with `docker compose down`. Start again with `docker compose up -d`. Repeat the build command after changing source code or trained models.

### Run directly without Docker

Use **Python 3.11**, **Node.js 24** with npm and **Git**. Windows is the tested platform. The trained models are included, so you can start without downloading datasets, configuring API keys or setting up a database.

Copy the HTTPS clone URL from GitHub's **Code** menu. Replace `YOUR_REPOSITORY_URL` below with that URL.

```bash
git clone YOUR_REPOSITORY_URL PhishGuard-AI
cd PhishGuard-AI
```

Run all commands from the project root, the folder containing this README.

### Windows

Open PowerShell in the project folder. Install dependencies once.

```powershell
.\scripts\setup.ps1
```

Double-click **Start PhishGuard.cmd** or run the following command. The launcher starts missing services and opens the dashboard.

```powershell
& ".\Start PhishGuard.cmd"
```

Keep the launcher window open while using the app. Press **Ctrl+C** to stop services started by that launcher. For later runs, just open **Start PhishGuard.cmd** again.

<details>
<summary>Manual Windows setup and startup</summary>

If PowerShell blocks the setup script, install dependencies directly.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
npm.cmd --prefix frontend ci
```

For development, use two terminals instead of the launcher. Start the API in the first terminal.

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --port 18082 --no-access-log
```

Start the frontend in the second terminal.

```powershell
npm.cmd --prefix frontend run dev
```

</details>

### Linux and macOS

The setup script expects `python3.11` on your PATH. These scripts have not been verified on Linux or macOS.

```bash
sh scripts/setup.sh
sh scripts/start.sh
```

### Local addresses

| Service | URL |
| --- | --- |
| Dashboard | [http://127.0.0.1:15173](http://127.0.0.1:15173) |
| Interactive API documentation | [http://127.0.0.1:18082/docs](http://127.0.0.1:18082/docs) |
| API health | [http://127.0.0.1:18082/api/health](http://127.0.0.1:18082/api/health) |
| Model and provider status | [http://127.0.0.1:18082/api/system/status](http://127.0.0.1:18082/api/system/status) |

## First scan

1. Open **URL Scanner** and enter `https://example.com`.
2. Select **Analyze**. This checks the URL locally without visiting the site.
3. Expand **Features** to review the extracted evidence. Compare it with `https://example.com/login` to see how a path keyword affects scoring.
4. Select **Download PDF** to save the result.

| Score | Band | Suggested response |
| --- | --- | --- |
| 0–25 | Low | Verify the destination before sharing information. |
| 26–50 | Suspicious | Confirm the request through a known contact. |
| 51–75 | High | Avoid interaction and report the request. |
| 76–100 | Critical | Stop and escalate for investigation. |

**A score is a sum of evidence weights capped at 100.** It is not a probability. Zero means no scored indicators were found. A partial result means some checks could not finish. Unrated results have insufficient applicable evidence. Similar links can receive identical scores.

## Privacy and optional integrations

URL, email and QR analysis run locally. Website scanning contacts the target, redirect destinations, DNS and registration services. Use only public URLs you have permission to inspect. Never submit passwords, private links or access tokens.

For reputation checks, copy the environment template once if you do not already have a local configuration.

```powershell
Copy-Item backend/.env.example backend/.env
```

Edit `backend/.env` and restart the API. Leave unused keys blank. **Never commit this file.**

| Variable | Purpose |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | Existing URL reputation statistics |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing threat matches |
| `URLHAUS_KEY` | URLhaus lookup |
| `RISK_THRESHOLDS` | Three increasing upper bounds, default `[25,50,75]` |

Submitting a reputation check shares the public origin with configured providers. Check their usage terms first. Missing provider results do not establish safety. Keep the unauthenticated app on loopback. Read [SECURITY.md](SECURITY.md) before considering deployment.

## Machine learning

| Model | Training corpus after cleaning | Holdout accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| URL · Random Forest | 219,035 hosts | 83.37% | 93.60% | 62.85% | 75.20% |
| Email · TF-IDF + Logistic Regression | 200 messages | 92.50% | 100% | 85.71% | 92.31% |

These metrics describe the classifiers on held-out data. The URL model missed about 37% of phishing examples in its test set. The email test set contained only 40 messages. Neither benchmark measures the accuracy of the combined risk score.

The URL pipeline strips the leading www label and excludes paths and queries from model training to reduce dataset bias. Separate rules inspect the full link. A positive hostname model signal contributes up to 20 points only when another URL indicator is present.

See the [training methodology and dataset credits](documentation/MODEL_DOCUMENTATION.md), [URL metrics](backend/url.json) and [email metrics](backend/email.json).

### Optional retraining

Stop the API first. The following commands download the corpora and replace the local model artifacts and evaluation files. Treat dataset links as untrusted and never open them. Only load trusted Joblib files.

```powershell
.\.venv\Scripts\python.exe machine_learning/download_datasets.py
.\.venv\Scripts\python.exe machine_learning/train.py
```

Append `url` or `email` to the training command to retrain one model. Restart the application afterward.

## Architecture

The React and TypeScript frontend uses Vite, Tailwind CSS, React Router and Recharts. Vite proxies API calls to FastAPI. The backend validates inputs, runs the selected analysis, combines findings and returns a signed result. ReportLab renders that result as a PDF in memory.

```text
frontend/           Dashboard, scanning forms and session reports
backend/app/        FastAPI routes, feature extraction, scoring and network checks
backend/            Trained models, metrics, requirements and backend tests
machine_learning/   Dataset acquisition, training and evaluation
scripts/            Windows and Unix setup and startup tools
documentation/      Guides, screenshots, browser tests and PDF generator
```

## Testing and build

Run from the root in PowerShell. The browser test requires Microsoft Edge and both servers running. It refreshes the documentation screenshots.

```powershell
.\.venv\Scripts\python.exe -m pytest backend -q
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run build
.\.venv\Scripts\python.exe documentation/browser.py
```

On Unix, use `.venv/bin/python` and `npm`. See the [test report](documentation/TEST_REPORT.md) for coverage and limitations.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Dashboard cannot reach the API | Open the health link above. Check ports 15173 and 18082 and restart the launcher. |
| Model unavailable | Confirm both Joblib files exist in backend and reinstall the pinned Python dependencies. |
| Website scan is partial | Expand Connections and Network error. DNS, registration data or certificate checks may be unavailable. |
| No reputation results | Check provider credentials and restart the API. Local scans work without keys. |
| Report download fails after restart | Run the scan again to obtain a newly signed result. |

For deeper investigation, see the [installation guide](documentation/INSTALLATION_GUIDE.md), [API reference](documentation/API_DOCUMENTATION.md) and [complete project guide](documentation/PhishGuard_Complete_Project_Guide.pdf).
