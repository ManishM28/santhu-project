FROM node:24-bookworm-slim AS ui
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
WORKDIR /opt/phishguard
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 libglib2.0-0 ca-certificates && rm -rf /var/lib/apt/lists/* && useradd --create-home scanner
COPY backend/requirements.txt backend/runtime.txt ./
RUN python -m pip install --no-cache-dir -c requirements.txt -r runtime.txt
COPY backend/app/ ./backend/app/
COPY backend/*.joblib backend/*.json backend/container_app.py ./backend/
COPY --from=ui /ui/dist/ ./frontend/dist/
WORKDIR /opt/phishguard/backend
USER scanner
RUN python -c "from container_app import app; from app.analysis import status; assert all(status()['models'].values()), 'Model loading failed'"
EXPOSE 18082
HEALTHCHECK --interval=15s --timeout=5s --start-period=45s --retries=3 CMD ["python","-c","import http.client; c=http.client.HTTPConnection('127.0.0.1',18082,timeout=4); c.request('GET','/api/health'); assert c.getresponse().status==200"]
CMD ["python","-m","uvicorn","container_app:app","--host","0.0.0.0","--port","18082","--no-access-log"]
