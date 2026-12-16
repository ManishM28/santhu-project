from io import BytesIO
from unittest.mock import patch

import pytest
import zxingcpp
from app.features import domain, features
from app.main import app
from app.network import public, resolve
from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader

c = TestClient(app)


def scan(path, value):
    return c.post("/api/scan/" + path, json={"value": value})


@pytest.mark.parametrize(
    "v",
    [
        "127.0.0.1",
        "::1",
        "10.1.2.3",
        "169.254.169.254",
        "::ffff:127.0.0.1",
        "ff02::1",
        "192.0.2.3",
    ],
)
def test_public(v):
    with pytest.raises(ValueError):
        public(v)


@pytest.mark.parametrize(
    "v",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://",
        "http://x:99999",
        "ftp://host",
    ],
)
def test_invalid(v):
    assert scan("url", v).status_code == 422


def test_features():
    assert domain("a.example.co.uk") == "example.co.uk"
    assert features("https://foo@paypal.fake.org/login")["brand"] == 1


def test_models():
    assert all(c.get("/api/models/status").json().values())
    assert len(c.get("/api/models/metrics").json()) == 2


def test_score_depends_on_evidence():
    simple = scan("url", "https://example.com").json()
    path = scan("url", "https://www.example.com/articles/123").json()
    assert simple["score"] == path["score"] == 0
    assert simple["details"]["Model"] == path["details"]["Model"]
    assert "Unavailable" not in simple["details"]["Model"]
    keyword = scan("url", "https://example.com/login").json()
    warning = scan("url", "http://paypal.example.org/verify").json()
    assert 0 < keyword["score"] < warning["score"]
    assert warning["score"] == sum(warning["findings"].values())


def test_report():
    r = scan("url", "https://example.org/?secret=neverprint").json()
    assert "neverprint" not in str(r)
    assert r["score"] == min(100, sum(r["findings"].values()))
    url = "/api/reports/generate"
    assert PdfReader(BytesIO(c.post(url, json=r).content)).pages
    r["level"] = "changed"
    assert c.post(url, json=r).status_code == 400


def test_mail():
    r = scan("email", "URGENT verify your password immediately").json()
    assert r["score"] > 25
    raw = b"From: x@example.com\nReply-To: a@test.org\nContent-Type: text/html\n\n<script>alert(1)</script>hello"
    r = c.post("/api/scan/email-file", files={"file": ("../../mail.eml", raw)}).json()
    assert "Reply-To mismatch" in r["findings"] and "<script>" not in str(r)


def test_upload():
    assert (
        c.post("/api/scan/qr", files={"file": ("a.jpg", b"invalid")}).status_code == 422
    )
    assert c.post("/api/scan/url", content=b"x" * 5000001).status_code == 413


def test_qr():
    buf = BytesIO()
    code = zxingcpp.create_barcode(
        "WIFI:S:test;P:secret;;", zxingcpp.BarcodeFormat.QRCode
    )
    Image.fromarray(
        __import__("numpy").asarray(zxingcpp.write_barcode_to_image(code, scale=5))
    ).save(buf, "PNG")
    r = c.post("/api/scan/qr", files={"file": ("a.png", buf.getvalue())}).json()
    assert r["score"] is None and "secret" not in str(r)


def test_mixed():
    with (
        patch("dns.resolver.resolve", return_value=["8.8.8.8", "127.0.0.1"]),
        pytest.raises(ValueError),
    ):
        resolve("example.com", {"A": None, "AAAA": None})


def test_system_dns_fallback():
    import socket

    records = dict.fromkeys(["A", "AAAA", "TXT"])
    answers = [(socket.AF_INET, 1, 6, "", ("8.8.8.8", 0))]
    with (
        patch("app.network.lookup", return_value=None),
        patch("socket.getaddrinfo", return_value=answers),
    ):
        assert resolve("example.com", records) == "8.8.8.8"
        assert records["TXT"] == "Unavailable"
        answers.append((socket.AF_INET6, 1, 6, "", ("::1", 0, 0, 0)))
        with pytest.raises(ValueError):
            resolve("example.com", records)


def test_redirect():
    with (
        patch("app.network.resolve", side_effect=["8.8.8.8", ValueError()]),
        patch("app.network.registration", return_value={}),
        patch("socket.create_connection") as connect,
        patch("ssl.create_default_context") as tls,
        patch("http.client.HTTPConnection") as http,
    ):
        response = http.return_value.getresponse.return_value.__enter__.return_value
        tls.return_value.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {}
        response.status = 302
        response.headers = {"Location": "https://internal.local/"}
        assert scan("website", "https://example.org").json()["state"] == "Partial"
        connect.assert_called_once_with(("8.8.8.8", 443), timeout=3)
        assert (
            tls.return_value.wrap_socket.call_args.kwargs["server_hostname"]
            == "example.org"
        )


def test_privacy():
    assert (
        c.post(
            "/api/threat-intelligence/check",
            json={"value": "https://example.com/token"},
        ).status_code
        == 422
    )
    assert (
        c.post(
            "/api/scan/url", headers={"origin": "https://example.com"}, json={}
        ).status_code
        == 403
    )
