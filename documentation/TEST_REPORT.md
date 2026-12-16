# Verification on Windows
Python 3.11.9 and Node 24.18.0. Pytest passed 23 cases including hostname scoring and system DNS fallback after fixing a mocked TLS certificate that returned a non-serializable mock. One Starlette TestClient HTTPX deprecation warning. Coverage includes public address filtering, mixed DNS answers, mocked redirect rejection, pinned address and SNI, URL validation, domain handling, both model loads, signed PDF tamper rejection, redaction, email and inert HTML, generated Wi-Fi QR, invalid upload, oversized input, origin and reputation restrictions.

Vitest and Testing Library passed one combined navigation, form, history and clearing test. Playwright with Edge completed the offline example.org flow, PDF signature-byte check, reports, 390px dashboard width, clearing and API documentation capture. Ten PNGs are in screenshots. TypeScript, ESLint, Ruff and Bandit checks passed. Vite built with dependency directive warnings. npm audit and pip-audit reported no known vulnerabilities for the checked dependencies. This is a point-in-time result.

No live provider keys, real camera session, third-party website scan, prolonged load, full browser matrix, independent penetration test or container build were verified. Security tests use controlled mocks. Model holdouts are distinct from application tests.

