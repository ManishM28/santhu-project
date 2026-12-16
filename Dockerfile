FROM node:24-bookworm AS node
FROM python:3.11-bookworm
COPY --from=node /usr/local/ /usr/local/
WORKDIR /opt/app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY frontend ./frontend
RUN npm --prefix frontend ci
COPY backend ./backend
RUN useradd -m scanner && chown -R scanner /opt/app
USER scanner
CMD ["sh","-c","uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 18082 --no-access-log & npm --prefix frontend run dev -- --host 0.0.0.0"]
