import io
import json
import os
import re
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from uuid import uuid4

import cv2
import joblib
import zxingcpp
from bs4 import BeautifulSoup
from PIL import Image

from .features import domain, features, host_features, normalize, parse
from .network import inspect, keys, reputation

root = Path(__file__).resolve().parents[1]
models = {}
for name in ("url", "email"):
    try:
        models[name] = joblib.load(root / (name + ".joblib"))
    except Exception:
        models[name] = None


def status():
    return dict(
        models={k: v is not None for k, v in models.items()},
        providers={k: bool(os.getenv(v)) for k, v in keys.items()},
    )


def metrics():
    return {
        k: json.loads((root / (k + ".json")).read_text())
        for k in models
        if (root / (k + ".json")).exists()
    }


def predict(kind, x, d, f):
    if models[kind] is None:
        d["Model"] = "Unavailable"
        return
    if kind == "url":
        model = models[kind]
        if model.n_features_in_ != len(x):
            d["Model"] = "Unavailable (retrain URL model)"
            return
        support = float(model.predict_proba([x])[0, 1])
        points = round(40 * max(0, support - 0.5))
        d["Model"] = (
            "Hostname resembles phishing samples"
            if support > 0.5
            else "No strong hostname model signal"
        )
        d["Model scoring"] = (
            "Up to 20 points for model support above 50%, only with a separate URL indicator. This is not a phishing probability."
        )
        if points and f:
            f["Hostname model"] = points
        return
    hit = models[kind].predict([x])[0]
    d["Model"] = "Phishing pattern" if hit else "Benign pattern"
    if hit:
        f[kind + " classifier"] = 20


def lexical(u, d, findings):
    f = {}
    _, h = parse(u)
    d["Domain"] = domain(h)
    skeleton = h.translate(str.maketrans("аесорхуі", "aecopxyi"))
    if "xn--" in h:
        try:
            skeleton = (
                h.encode()
                .decode("idna")
                .translate(str.maketrans("аесорхуі", "aecopxyi"))
            )
        except UnicodeError:
            skeleton = h
    if skeleton != h and any(
        b in skeleton for b in ("paypal", "google", "apple", "amazon", "microsoft")
    ):
        f["Possible brand lookalike"] = 28
    x = d["Features"] = features(u)
    for k, n, w in [
        ("length", 120, 5),
        ("subdomains", 2, 12),
        ("hyphens", 3, 6),
        ("IP", 0, 20),
        ("encoding", 2, 10),
        ("keywords", 0, 10),
        ("IDN", 0, 15),
        ("parameters", 6, 5),
        ("userinfo", 0, 35),
        ("port", 0, 10),
        ("shortener", 0, 12),
        ("brand", 0, 28),
        ("HTTP", 0, 6),
    ]:
        if x[k] > n:
            f[k + " indicator"] = w
    predict("url", list(host_features(u).values()), d, f)
    for reason, weight in f.items():
        findings[reason] = max(findings.get(reason, 0), weight)


def mail(raw, subject, sender, d, f):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = str(msg.get("from", sender))
    subject = str(msg.get("subject", subject))

    def host(s):
        return parseaddr(str(s))[1].rpartition("@")[2].lower()

    h = host(sender)
    d["Sender domain"] = h
    if sender and not h:
        f["Malformed sender"] = 8
    for field in ("Reply-To", "Return-Path"):
        if msg.get(field):
            other = d[field] = host(msg[field])
            if domain(other) != domain(h):
                f[field + " mismatch"] = 18
    if any(
        b in parseaddr(sender)[0].lower() and domain(h) != b + ".com"
        for b in ["paypal", "amazon", "microsoft", "google"]
    ):
        f["Display brand mismatch"] = 24
    d["Recipient and Message-ID present"] = [
        bool(msg.get(k)) for k in ("to", "message-id")
    ]
    auth = " ".join(map(str, msg.get_all("Authentication-Results", []))).lower()
    d["Reported only · unverified"] = re.findall(r"(?:spf|dkim|dmarc)=\w+", auth) or [
        "Missing"
    ]
    if "=fail" in auth:
        f["Reported authentication failure"] = 12
    text = subject
    links = []
    d["Attachments"] = []
    d["MIME"] = []
    for i, part in enumerate(msg.walk()):
        if i > 80:
            raise ValueError
        typ = part.get_content_type()
        d["MIME"].append(typ)
        if part.get_filename() or part.get_content_disposition() == "attachment":
            filename = (part.get_filename() or "").lower()
            ext = filename.split(".")[-1]
            d["Attachments"].append(ext[:12] if "." in filename else "unnamed")
            if (
                ext in "exe scr js vbs bat cmd lnk docm xlsm iso zip rar".split()
                or filename.count(".") > 1
            ):
                f["Risky attachment or double extension"] = 24
            if ext in ("png", "jpg", "pdf") and typ not in (
                "image/png",
                "image/jpeg",
                "application/pdf",
            ):
                f["Attachment type mismatch"] = 12
        elif typ in ("text/plain", "text/html"):
            t = part.get_content()
            if typ == "text/html":
                soup = BeautifulSoup(t, "html.parser")
                for a in soup.select("a[href]")[:50]:
                    href = a["href"]
                    links.append(href)
                    try:
                        if domain(parse(a.get_text(strip=True))[1]) != domain(
                            parse(href)[1]
                        ):
                            f["Misleading link label"] = 30
                    except ValueError:
                        pass
                t = soup.get_text(" ", strip=True)
            text += " " + t
    if not text.strip():
        raise ValueError
    for pattern, w in [
        ("urgent|immediately|within 24 hours|act now", 12),
        ("suspend|locked|unauthorized|unusual activity", 15),
        ("password|verify your|sign in|one.time|otp", 22),
        ("lottery|prize|winner|reward|job offer", 15),
        ("wire transfer|gift card|invoice|payment|bank details", 18),
        ("support team|confidential|ceo", 8),
    ]:
        m = re.search(pattern, text, re.I)
        if m:
            f["Phrase · " + m[0]] = w
    predict("email", normalize(text), d, f)
    d["Links"] = []
    for u in list(dict.fromkeys(links + re.findall(r'https?://[^\s<>"]+', text)))[:8]:
        a, b = {}, {}
        try:
            lexical(u, a, b)
        except ValueError:
            continue
        d["Links"].append([a["Domain"], b])
        if b:
            f["Strongest link"] = max(
                f.get("Strongest link", 0), min(55, sum(b.values()))
            )


def qr(raw, d, f):
    im = Image.open(io.BytesIO(raw))
    if im.format not in ("JPEG", "PNG", "WEBP") or im.width * im.height > 8000000:
        raise ValueError
    im = im.convert("RGB")
    payloads = [
        r.text
        for r in zxingcpp.read_barcodes(im, formats=zxingcpp.BarcodeFormat.QRCode)
    ]
    if not payloads:
        import numpy as np

        payloads = list(cv2.QRCodeDetector().detectAndDecodeMulti(np.asarray(im))[1])
    codes = d["Codes"] = []
    scored = False
    for t in filter(bool, payloads):
        a = {}
        codes.append(a)
        scheme = t.partition(":")[0].lower()
        if scheme in ("http", "https"):
            lexical(t, a, f)
            scored = True
        else:
            a["Type"] = {
                "wifi": "Wi-Fi",
                "upi": "UPI payment",
                "tel": "Telephone",
                "mailto": "Email",
                "sms": "SMS",
            }.get(scheme, "Other URI" if ":" in t else "Email" if "@" in t else "Text")
            a["Masked content"] = "•••• (" + str(len(t)) + " characters)"
            a["Advice"] = (
                "Verify payee and amount independently"
                if scheme == "upi"
                else "Confirm the source before acting"
            )
    if not codes:
        raise ValueError
    return scored


def analyze(mode, value="", subject="", sender="", raw=b""):
    d, f = {}, {}
    scored = True
    state = "Complete"
    if mode == "qr":
        scored = qr(raw, d, f)
    elif mode.startswith("email"):
        mail(raw or ("\n" + value).encode(), subject, sender, d, f)
    elif mode == "check":
        reputation(value, d, f)
        scored = any(
            not str(x).startswith(("Unavailable", "Not configured")) for x in d.values()
        )
    else:
        lexical(value, d, f)
        if mode != "url":
            try:
                inspect(value, mode, d, f)
            except Exception as e:
                state = "Partial"
                d["Network error"] = (
                    str(e)[:90] if type(e) is ValueError else type(e).__name__
                )
    if not scored:
        state = "Inconclusive"
    elif "Unavailable" in str(d):
        state = "Partial"
    score = min(100, sum(f.values())) if scored else None
    level = (
        ["Low", "Suspicious", "High", "Critical"][
            sum(
                (score or 0) > n
                for n in json.loads(os.getenv("RISK_THRESHOLDS", "[25,50,75]"))
            )
        ]
        if scored
        else "Unrated"
    )
    return dict(
        id=str(uuid4()),
        time=datetime.now(timezone.utc).isoformat(),
        type=mode,
        state=state,
        score=score,
        level=level,
        findings=f,
        details=d,
        advice="Avoid interaction and report to security."
        if (score or 0) > 50
        else "Verify independently using a known contact. Never share passwords or codes.",
        limits="No safety guarantee. Static checks only. Model votes are uncalibrated. Attachment metadata only. Links limited to eight.",
    )
