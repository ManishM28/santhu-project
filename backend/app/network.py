import base64
import http.client
import ipaddress
import os
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

import certifi
import dns.resolver
import httpx
from bs4 import BeautifulSoup

from .features import domain, extract, parse


def public(address):
    ip = ipaddress.ip_address(address)
    if (
        not ip.is_global
        or ip.is_reserved
        or ip.is_multicast
        or getattr(ip, "ipv4_mapped", None)
        or getattr(ip, "sixtofour", None)
        or ip in ipaddress.ip_network("64:ff9b::/96")
    ):
        raise ValueError("Non-public destination")
    return address


def lookup(h, kind):
    try:
        return [
            str(v)
            for v in dns.resolver.resolve(h + ".", kind, lifetime=2, search=False)
        ]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []
    except dns.exception.DNSException:
        return None


def resolve(h, records):
    try:
        literal = ipaddress.ip_address(h)
    except ValueError:
        literal = None
    if literal is not None:
        public(h)
        raise ValueError("Use a public domain for network checks")
    if "." not in h or h.endswith((".local", ".internal", ".localhost", ".home.arpa")):
        raise ValueError("Public domain required")
    with ThreadPoolExecutor(max_workers=6) as pool:
        queries = {k: pool.submit(lookup, h, k) for k in records}
        for k, future in queries.items():
            values = future.result()
            if k in ("A", "AAAA"):
                for value in values or []:
                    public(value)
            records[k] = values[:40] if values is not None else "Unavailable"
    if any(records[k] == "Unavailable" for k in ("A", "AAAA")):
        records["A"], records["AAAA"] = [], []
        try:
            answers = socket.getaddrinfo(h + ".", None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(
                "DNS failed. Check the public domain and network connection."
            ) from exc
        for family, _, _, _, address in answers:
            ip = public(address[0])
            bucket = records["A" if family == socket.AF_INET else "AAAA"]
            if ip not in bucket:
                bucket.append(ip)
        records["Address source"] = "System resolver"
    ips = records["A"] + records["AAAA"]
    if not ips:
        raise ValueError("DNS resolution failed")
    return ips[0]


def registration(h):
    r = httpx.get("https://rdap.org/domain/" + domain(h), timeout=4)
    if r.is_redirect:
        dest = r.headers["location"]
        if not dest.startswith("https://") or urlsplit(dest).netloc not in {
            "rdap.verisign.com",
            "rdap.publicinterestregistry.org",
            "rdap.identitydigital.services",
        }:
            raise ValueError
        r = httpx.get(dest, timeout=4)
    j = r.raise_for_status().json()
    dates = {e["eventAction"]: e["eventDate"] for e in j.get("events", [])}
    if "registration" in dates:
        dates["age days"] = (
            datetime.now(timezone.utc) - datetime.fromisoformat(dates["registration"])
        ).days
    return dict(
        events=dates,
        status=j.get("status"),
        nameservers=[x.get("ldhName") for x in j.get("nameservers", [])],
        registrar=[
            x.get("handle")
            for x in j.get("entities", [])
            if "registrar" in x.get("roles", [])
        ],
    )


def inspect(u, mode, details, flags):
    chain = details["Connections"] = []
    seen = set()
    for i in range(5):
        p, h = parse(u)
        if p.username is not None or p.port not in (
            None,
            443 if p.scheme == "https" else 80,
        ):
            raise ValueError("Credentials or port blocked")
        if u in seen:
            raise ValueError("Redirect loop")
        seen.add(u)
        dnsinfo = dict.fromkeys(
            "A AAAA MX NS TXT CNAME".split() if not i else ["A", "AAAA"]
        )
        item = {"host": h, "DNS": dnsinfo}
        chain.append(item)
        ip = resolve(h, dnsinfo)
        if mode == "dns":
            return
        if not i and mode in ("website", "domain"):
            try:
                item["RDAP"] = registration(h)
            except Exception as e:
                item["RDAP"] = "Unavailable " + type(e).__name__
            if mode == "domain":
                return
        tls = p.scheme == "https" or mode == "ssl"
        if tls:
            context = ssl.create_default_context()
            context.load_verify_locations(cafile=certifi.where())
        with socket.create_connection((ip, 443 if tls else 80), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=h) if tls else raw as sock:
                if tls:
                    cert = sock.getpeercert()
                    item["Verified TLS"] = {
                        k: cert.get(k)
                        for k in ("subject", "issuer", "notBefore", "notAfter")
                    }
                if mode == "ssl":
                    return
                conn = http.client.HTTPConnection(h)
                conn.sock = sock
                conn.request(
                    "GET",
                    quote(p.path or "/", safe="/%:@-._~")
                    + ("?" + quote(p.query, safe="=&%+:/") if p.query else ""),
                    headers={"Accept": "text/html", "Connection": "close"},
                )
                with conn.getresponse() as r:
                    item["status"] = r.status
                    if r.status in (301, 302, 303, 307, 308):
                        u = urljoin(u, r.headers["Location"])
                        if domain(parse(u)[1]) != domain(h):
                            flags["Cross-domain redirect"] = 10
                        continue
                    item["Headers present (configuration only)"] = {
                        k: k in r.headers
                        for k in "Content-Security-Policy Strict-Transport-Security X-Content-Type-Options X-Frame-Options Referrer-Policy Permissions-Policy".split()
                    }
                    if (
                        r.status >= 400
                        or r.headers.get_content_type() != "text/html"
                        or r.headers.get("Content-Encoding", "identity") != "identity"
                    ):
                        raise ValueError("HTML unavailable")
                    body = r.read(400001)
                    if len(body) > 400000:
                        raise ValueError("HTML exceeds limit")
        soup = BeautifulSoup(body, "html.parser")

        def external(v, u=u, h=h):
            return domain(urlsplit(urljoin(u, v)).hostname or "") != domain(h)

        actions = [urljoin(u, f.get("action", "")) for f in soup.select("form")]
        passwords = len(soup.select("input[type=password]"))
        if any(external(a) for a in actions):
            flags["External form destination"] = 30 if passwords else 12
        if passwords and not tls:
            flags["Password over HTTP"] = 35
        if soup.select("meta[http-equiv=refresh]"):
            flags["Meta refresh"] = 8
        if re.search(rb"atob\(|eval\(", body):
            flags["Encoded or dynamic script"] = 5
        details["HTML"] = dict(
            forms=len(actions),
            destinations=[urlsplit(a).hostname for a in actions[:30]],
            passwords=passwords,
            hidden=len(soup.select("input[type=hidden]")),
            iframes=len(soup.select("iframe")),
            external=sum(external(x["src"]) for x in soup.select("[src]")[:500]),
            downloads=len(soup.select('a[download],a[href$=".exe"]')),
            requests=list(
                set(
                    re.findall(
                        "password|otp|payment|credit card", soup.get_text().lower()
                    )
                )
            ),
        )
        title = soup.title.get_text().lower() if soup.title else ""
        if any(
            b in title and b not in h
            for b in ["paypal", "microsoft", "google", "amazon"]
        ):
            flags["Brand in title differs from host"] = 20
        return
    raise ValueError("Redirect limit")


keys = {
    "VirusTotal": "VIRUSTOTAL_API_KEY",
    "Google": "GOOGLE_SAFE_BROWSING_API_KEY",
    "URLhaus": "URLHAUS_KEY",
}


def reputation(u, details, flags):
    p, h = parse(u)
    if (
        p.netloc != h
        or p.path not in ("", "/")
        or p.query
        or p.fragment
        or not extract(h).suffix
    ):
        raise ValueError("Public origin only")
    u = p.scheme + "://" + h + "/"
    for provider, key in keys.items():
        k = os.getenv(key)
        if not k:
            details[provider] = "Not configured"
            continue
        try:
            if provider == "VirusTotal":
                r = httpx.get(
                    "https://www.virustotal.com/api/v3/urls/"
                    + base64.urlsafe_b64encode(u.encode()).decode().rstrip("="),
                    headers={"x-apikey": k},
                    timeout=4,
                )
                result = r.raise_for_status().json()["data"]["attributes"][
                    "last_analysis_stats"
                ]
                hit = result["malicious"] >= 2
            elif provider == "Google":
                r = httpx.post(
                    "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                    params={"key": k},
                    json={
                        "client": {"clientId": "phishguard", "clientVersion": "1.0"},
                        "threatInfo": {
                            "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"],
                            "platformTypes": ["ANY_PLATFORM"],
                            "threatEntryTypes": ["URL"],
                            "threatEntries": [{"url": u}],
                        },
                    },
                    timeout=4,
                )
                result = [
                    x["threatType"]
                    for x in r.raise_for_status().json().get("matches", [])
                ]
                hit = bool(result)
            else:
                r = httpx.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    headers={"Auth-Key": k},
                    data={"url": u},
                    timeout=4,
                )
                result = r.raise_for_status().json()["query_status"]
                if result not in ("ok", "no_results"):
                    raise ValueError
                hit = result == "ok"
            details[provider] = result
            if hit:
                flags[provider + " listed"] = 80
        except Exception as e:
            details[provider] = "Unavailable " + (
                str(e.response.status_code)
                if isinstance(e, httpx.HTTPStatusError)
                else type(e).__name__
            )
