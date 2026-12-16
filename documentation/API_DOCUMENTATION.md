# Local API
Base http://127.0.0.1:18082. Interactive schemas at /docs and /openapi.json. Browser requests use the matching Vite origin and /api proxy. POST requires Content-Length at most 5,000,000 bytes. Shared budget of 40 POSTs per minute and four active requests at admission.

GET /api/health returns ok. GET /api/system/status returns models and provider key presence. GET /api/models/status returns availability by model. GET /api/models/metrics returns locally saved evaluation objects.

Send JSON with value (required string up to 150000 characters), optional sender (320) and subject (400). URLs must include HTTP or HTTPS and fit 4096 characters.
POST /api/scan/url performs offline scoring.
POST /api/scan/website requests passive inspection.
POST /api/scan/email accepts body text.
POST /api/analyze/domain adds registration to DNS.
POST /api/analyze/dns returns records.
POST /api/analyze/ssl checks TLS on 443.
POST /api/threat-intelligence/check transmits a public origin only.

Send multipart field file to POST /api/scan/email-file (TXT or EML, 1 MB) or POST /api/scan/qr (JPEG, PNG, WebP, up to 8 million pixels).

Scan responses have id, time, type, state, score (integer or null), level, findings, details, advice, limits and signature. Inspect state even after HTTP 200. POST the unchanged object to /api/reports/generate for application/pdf. Errors use detail. Codes include 400 invalid signature, 403 denied origin, 413 request size, 422 malformed input and 429 busy. Network failures can return partial results.
