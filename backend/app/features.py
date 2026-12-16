import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

extract = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


def domain(h):
    return extract(h).top_domain_under_public_suffix or h


def parse(u):
    if len(u) > 4096 or re.search(r"[\s\\\x00-\x1f\x7f]", u):
        raise ValueError
    p = urlsplit(u)
    h = (p.hostname or "").encode("idna").decode().lower().rstrip(".")
    if not h or p.scheme not in ("http", "https") or p.port == 0:
        raise ValueError
    try:
        ipaddress.ip_address(h)
    except ValueError:
        if len(h) > 253 or not all(
            re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
            for x in h.split(".")
        ):
            raise ValueError
    return p, h


def features(u):
    p, h = parse(u)
    try:
        ipaddress.ip_address(h)
        ip = 1
    except ValueError:
        ip = 0
    d = domain(h)
    return dict(
        length=len(u),
        host_length=len(h),
        subdomains=h.count(".") - d.count("."),
        dots=u.count("."),
        hyphens=u.count("-"),
        digits=sum(c.isdigit() for c in u),
        symbols=sum(not c.isalnum() for c in u),
        IP=ip,
        encoding=u.count("%"),
        keywords=len(
            re.findall(
                "login|verify|secure|account|password|update|wallet|bank", u.lower()
            )
        ),
        IDN=int("xn--" in h),
        parameters=p.query.count("&") + bool(p.query),
        userinfo=int("@" in p.netloc),
        port=int(p.port not in (None, 80, 443)),
        shortener=int(d in ("bit.ly", "t.co", "tinyurl.com", "is.gd", "goo.gl")),
        brand=int(
            any(
                b in h.translate(str.maketrans("01", "ol")) and d != b + ".com"
                for b in ("paypal", "microsoft", "apple", "amazon", "google", "netflix")
            )
        ),
        HTTP=int(p.scheme == "http"),
    )


def host_features(u):
    # Exclude dataset-specific URL formatting and keep path checks in rules.
    _, h = parse(u)
    h = h.removeprefix("www.")
    label = domain(h).split(".")[0]
    return dict(
        host_length=len(h),
        label_length=len(label),
        depth=h.count(".") - domain(h).count("."),
        hyphens=h.count("-"),
        digits=sum(c.isdigit() for c in h),
        longest_digits=max(map(len, re.findall(r"[0-9]+", h)), default=0),
        letter_changes=sum(a.isdigit() != b.isdigit() for a, b in zip(h, h[1:])),
        vowels=sum(c in "aeiou" for c in label) / len(label),
        diversity=len(set(label)) / len(label),
        terms=len(
            re.findall("login|verify|secure|account|password|update|wallet|bank", h)
        ),
        idn=int("xn--" in h),
    )


def normalize(t):
    return " ".join(re.sub(r"https?://\S+|\d+", " token ", t.lower()).split())
