import json
import sys
import textwrap
from pathlib import Path

from PIL import Image
from pypdf import PdfReader
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas

D = Path(__file__).resolve().parent
R = D.parent
sys.path.insert(0, str(R / "backend"))
from app.main import app  # noqa: E402

out = D / "PhishGuard_Complete_Project_Guide.pdf"
chapters = "Introduction|Security fundamentals|Requirements|System design|Technology stack|Machine learning|Module implementation|Source walkthrough|API reference|Application security|Installation|Application screens|Tests and results|Applications|Limits and future work|Viva questions|Conclusion and references".split(
    "|"
)
pages = []


def page(ch, title, body="", art=None):
    pages.append((ch, title, body, art))


def read(p):
    return (D / p).read_text(encoding="utf-8-sig")


page(
    1,
    "PhishGuard AI",
    "A local decision aid for suspicious links, websites, messages and QR images. The system combines transparent rules with two supervised classifiers. It preserves uncertainty when evidence is incomplete and produces a portable investigation report.\n\nA familiar logo, a padlock or an urgent demand can persuade someone to act before checking the sender. A bare blacklist answer also leaves the user guessing about a newly registered site. PhishGuard brings the underlying signals together so the user can decide whether to pause, verify or report.\n\nStart with an offline check. Review each weighted finding and the available evidence. Request online analysis only when the destination is public and permitted. If a message asks for payment or a code, verify through a contact channel obtained independently.\n\nThis edition runs locally without accounts or a database. The trade-off is deliberate. A refresh removes the session and a server restart invalidates outstanding report signatures. No service monitors the inbox in the background.",
)
qa = """What is phishing?|A deceptive request designed to make someone disclose information or take a harmful action.
What is spear phishing?|A message tailored to a particular person or team using relevant context.
What is whaling?|Targeted deception aimed at executives or other high-authority staff.
What is smishing?|Phishing delivered through text messages.
What is quishing?|A QR code hides the destination until the recipient decodes it.
How does social engineering work?|Pressure, authority or promised rewards can short-circuit normal verification.
What is credential harvesting?|A deceptive request collects passwords or codes. This app never submits forms.
How can a brand be imitated?|A familiar word can appear in a subdomain controlled by an unrelated registrant.
What is URL obfuscation?|Encoding or misleading user information obscures a Uniform Resource Locator.
What does DNS provide?|The Domain Name System maps names to records including addresses and mail routes.
How does RDAP differ from WHOIS?|Registration Data Access Protocol returns structured registration data. The older WHOIS query service often returns text.
What does HTTPS protect?|Hypertext Transfer Protocol over Transport Layer Security protects the connection. The operator may still be deceptive.
Why is SSL mentioned?|Secure Sockets Layer is the historic name. The ssl module here negotiates modern TLS with verification enabled.
What is SPF?|Sender Policy Framework lets a domain publish authorized sending hosts.
What is DKIM?|DomainKeys Identified Mail signs selected message fields for domain-based verification.
What is DMARC?|Domain-based Message Authentication, Reporting and Conformance checks alignment with the visible From domain.
What does threat intelligence contribute?|External observations can corroborate suspicion. Coverage and update delays matter.
Why use two models?|URL structure and human language require different representations.
What is NLP?|Natural language processing turns message text into features a classifier can use.
How does TF-IDF work?|Term frequency and inverse document frequency reduce the weight of common terms relative to distinctive ones.
Why use bigrams?|Pairs retain local context lost in individual words.
What is logistic regression?|A linear combination of features passes through a sigmoid to estimate a class score.
How does a random forest decide?|Many trees trained with sampling and feature variation combine their class estimates.
Why group by domain?|A model could otherwise see closely related pages during training and testing.
What does precision measure?|The fraction of positive predictions that are truly positive.
What does recall measure?|The fraction of actual phishing cases detected.
Why select on F1?|The harmonic mean penalizes low precision or low recall.
What does ROC AUC summarize?|How well the model ranks positives above negatives across thresholds.
Why avoid a probability display?|The deployed scores have no separate representative calibration study.
What is model drift?|New campaigns change the relationship between features and labels.
What does FastAPI supply?|Typed HTTP routing, validation integration and an OpenAPI schema.
What is React state used for?|The component holds completed assessments and derives the current session counts.
Why avoid a database?|Local ephemeral processing reduces retained material at the cost of long-term history.
What is SSRF?|Server-side request forgery tricks a server into contacting unintended destinations.
How is DNS rebinding limited?|The socket connects to the approved numeric answer without resolving the hostname again.
Why retain the TLS hostname?|Certificate verification must match the requested name even when dialing a numeric address.
Why validate redirects again?|A public first hop does not establish the next destination's safety.
Why restrict upload dimensions?|A small compressed image can demand substantial memory after decoding.
How is a QR payment handled?|The URI scheme identifies a payment request. The interface masks it and never initiates payment.
Why inspect MIME types?|Multipurpose Internet Mail Extensions distinguish text, HTML and attachments.
Are reported authentication headers trustworthy?|A copied message can contain forged results. No independent signature check occurs here.
Why bound link analysis?|Large messages could otherwise trigger excessive local inference.
How are risk points combined?|Named weights add up to a maximum of 100. Correlated signals can inflate scores.
What happens without keys?|Provider checks show unavailable configuration. Local classifiers still run.
What does a partial result mean?|Some evidence is usable but an expected check failed or was unavailable.
Why sign the response?|A keyed digest prevents edited assessments from being submitted as authentic reports.
What if a model is missing?|Rules still run and the result records unavailable inference.
What can a false positive cost?|A legitimate workflow can be delayed while the recipient verifies the sender.
What does accuracy omit?|Class prevalence and the separate costs of false positives and missed threats.
Why block remote scripts?|A static parser avoids executing untrusted page behavior but misses dynamically generated content.
How can this system improve?|Measure new campaigns on a time-separated holdout before changing scoring policy.""".splitlines()


def questions(items):
    return "\n\n".join(
        str(i + 1).zfill(2) + "   " + q.replace("|", "\n")
        for i, q in enumerate(qa)
        if i in items
    )


for a, b in [(0, 9), (9, 17)]:
    page(
        2,
        "Deception and identity" if not a else "Protocols and trust",
        questions(range(a, b)),
    )
page(
    3,
    "Operating requirements",
    "Use a desktop with a current browser, a writable project folder and sufficient memory for Python, Node and image decoding. Training holds the feature matrix and model candidates in RAM. No hardware minimum was benchmarked. Camera capture needs a permitted browser and camera.\n\nRuntime dependencies are pinned in backend/requirements.txt and frontend/package-lock.json. The installed environment used Python 3.11 and Node 24. Package setup and corpus acquisition need internet access. Offline scans use the packaged suffix snapshot and model artifacts.\n\nFunctional scope covers explicit submission, explanation, in-session review, clearing and PDF export. No scheduled collection or persistent index exists. Maintain confidentiality by keeping the service on loopback, minimizing inputs and avoiding shared machines.\n\nA scan may be complete, partial or inconclusive. Invalid inputs return request errors. A complete state means the selected checks ran. It makes no assertion about future behavior.",
)
flows = [
    (
        "Architecture",
        "Browser|Vite proxy|FastAPI|Analysis|Result",
        "The browser owns session history. The API processes one assessment at a time per worker thread.",
    ),
    (
        "Use case",
        "Recipient|Select tool|Submit|Review|Export",
        "The user decides whether to contact a public site. A download requires a completed response.",
    ),
    (
        "Data flow / level 0",
        "User input|Local service|Evidence|Recipient",
        "External services receive restricted data only on the selected network paths.",
    ),
    (
        "Data flow / level 1",
        "Body|Validation|Extraction|Inference|Findings",
        "Files become text or pixels. No database write occurs between stages.",
    ),
    (
        "Components",
        "App.tsx|main.py|analysis.py|features.py",
        "The analysis module also calls network.py for network checks. Report requests call report.py.",
    ),
    (
        "Sequence / report",
        "Results|Signed POST|Verify|Canvas|PDF bytes",
        "The client returns the original signed object. A changed payload fails before PDF rendering.",
    ),
    (
        "Activity / website",
        "Parse|Resolve|Check IP|Connect|Read HTML",
        "Reject non-public answers. A redirect loops back to parsing, up to five total hops.",
    ),
    (
        "Deployment",
        "Local Edge|15173|18082|Python modules",
        "Vite proxies API calls to loopback. The optional container publishes both ports on loopback.",
    ),
    (
        "Learning workflow",
        "Corpus|Group split|Fit|Validate|Holdout",
        "The winning candidate is refit on development data. A compressed Joblib artifact supports inference.",
    ),
    (
        "Risk workflow",
        "Indicators|Weights|Cap at 100|Band|Advice",
        "If there is no scorable QR URL or reputation evidence, the outcome can remain unrated.",
    ),
]
for j in range(0, 10, 2):
    page(
        4,
        flows[j][0] + " and " + flows[j + 1][0].lower(),
        "",
        ("flow", flows[j : j + 2]),
    )
page(
    5,
    "Technology decisions",
    "React and TypeScript express the dashboard as a function of current state. HashRouter avoids server path rewrites. Vite compiles TSX and proxies API calls. Tailwind supplies the base styles, CSS defines responsive grids, Lucide supplies icons, Motion handles transitions and Recharts draws the distribution.\n\nUvicorn serves FastAPI. Pydantic validates JSON. Synchronous routes execute in worker threads, allowing blocking DNS and parsing operations without running them directly on the event loop. Admission limits constrain concurrent work.\n\nHTTPX handles provider calls. dnspython returns typed records. The socket, ssl and http.client modules keep the validated destination separate from the HTTP Host name. BeautifulSoup parses a bounded HTML body without a browser engine.\n\nPillow checks image dimensions. ZXing reads multiple codes with OpenCV as fallback. Python email extracts MIME parts. Pandas and NumPy organize training data. Scikit-learn fits pipelines and Joblib stores their fitted state. ReportLab writes PDFs, and pypdf checks generated pages.\n\nPytest and TestClient isolate backend cases. Testing Library exercises user interaction in Vitest. Playwright covers a real browser. Static checks and vulnerability audits complement these tests.",
)
page(6, "Data and selection", read("MODEL_DOCUMENTATION.md"))
for kind in ["url", "email"]:
    stats = json.loads(read("../backend/" + kind + ".json"))
    page(
        6,
        kind.upper() + " / holdout evaluation",
        "Rows used   "
        + str(stats["size"])
        + "     |     Benign and phishing   "
        + str(stats["classes"])
        + "\nValidation F1 in candidate order   "
        + str([round(x, 5) for x in stats["validation_F1"]])
        + "\nSelected candidate   "
        + str(stats["selected"] + 1)
        + "\n\nRows show actual classes. Columns show predictions. The upper-right cell counts false alarms. The lower-left cell counts missed phishing cases.",
        ("metrics", stats),
    )
modules = [
    (
        "Dashboard",
        "frontend/App.tsx",
        "function App",
        "React stores signed responses in an array. Each render derives risk totals and scan counts. A clear action empties the array. An empty history uses a neutral ring.",
    ),
    (
        "URL features",
        "backend/app/features.py",
        "def features",
        "The parser validates scheme, hostname and port. A packaged suffix list separates registrable domains from subdomains. Numeric features must retain training order. Retrain after changing them.",
    ),
    (
        "Website inspection",
        "backend/app/network.py",
        "def inspect",
        "The first connection includes registration and record checks. Only standard ports are eligible. The parser records form destinations, resources, inputs, scripts, refresh hints and header presence. A password form by itself has no points.",
    ),
    (
        "DNS and TLS",
        "backend/app/network.py",
        "def resolve",
        "Reject the entire address set on any nonpublic answer. Connect to one validated address. The default TLS context checks trust and name. A failed check leaves a partial result.",
    ),
    (
        "Registration",
        "backend/app/network.py",
        "def registration",
        "A domain lookup retrieves events and registrar handles. A restricted registry allowlist limits RDAP redirects. Missing dates and hidden fields are unknown.",
    ),
    (
        "Email parsing",
        "backend/app/analysis.py",
        "def mail",
        "Read sender, subject and MIME parts. Inspect reply domains, reported authentication and attachment extensions. Body text feeds the model. English phrase matches contribute points. The report omits the raw message.",
    ),
    (
        "QR decoding",
        "backend/app/analysis.py",
        "def qr",
        "Image type and pixel count are checked before conversion. Each decoded HTTP link enters lexical analysis. Other content is masked. Multiple codes share a findings map so repeated indicator names count once.",
    ),
    (
        "Reputation",
        "backend/app/network.py",
        "def reputation",
        "Use the bare public origin and a configured server-side key. Two or more malicious VirusTotal votes or an eligible positive provider match contribute 80 points. Service errors remain visible.",
    ),
    (
        "Inference and scoring",
        "backend/app/analysis.py",
        "def lexical",
        "Email model hits add 20 points. Hostname model support adds up to 20 only alongside a URL indicator. The strongest embedded email link contributes at most 55. Default bands are Low through 25, Suspicious through 50, High through 75 and Critical above 75. These are provisional rules.",
    ),
    (
        "PDF rendering",
        "backend/app/report.py",
        "def report",
        "The API verifies the signed response. A canvas renders text, wraps findings and repeats the identifier and page number. No embedded URL is activated. Standard PDF fonts have limited Unicode coverage.",
    ),
    (
        "Request admission",
        "backend/app/main.py",
        "async def guard",
        "Check origins and request length before parsing. A monotonic sliding window removes old timestamps. No-store headers discourage browser caching of returned results.",
    ),
    (
        "Training selection",
        "machine_learning/train.py",
        "scores =",
        "Validation F1 determines which model to refit. Predicted labels yield the confusion matrix. Continuous scores are used only for ranking evaluation.",
    ),
]
for j, (title, path, start, body) in enumerate(modules):
    src = read("../" + path)
    page(
        7 if j < 10 else 8,
        title,
        body + "\n\n" + path,
        ("code", src[src.index(start) :].splitlines()[:27]),
    )
page(
    8,
    "Project map",
    "\n".join(
        str(p.relative_to(R))
        for folder in [
            R,
            R / "backend",
            R / "backend/app",
            R / "frontend",
            R / "machine_learning",
            R / "scripts",
            D,
        ]
        for p in sorted(folder.glob("*"))
        if p.is_file()
        and p.suffix not in [".zip", ".jsonl"]
        and p.name not in ["metadata.json", ".env"]
    ),
)
page(9, "Request and response contract", read("API_DOCUMENTATION.md"))
page(
    9,
    "Registered operations",
    "\n\n".join(
        m.upper()
        + "   "
        + url
        + "    /    "
        + op.get("requestBody", {}).get("content", {}).__iter__().__next__()
        if "requestBody" in op
        else m.upper() + "   " + url
        for url, v in app.openapi()["paths"].items()
        for m, op in v.items()
    ),
)
page(10, "Threat model and safeguards", read("../SECURITY.md"))
page(11, "Setup and recovery", read("INSTALLATION_GUIDE.md"))
for p in sorted((D / "screenshots").glob("*.png")):
    page(
        12,
        p.stem,
        "Local Edge capture   /   Controlled offline URL workflow   /   " + p.name,
        ("image", p),
    )
page(13, "Verification record", read("TEST_REPORT.md"))
page(
    13,
    "Automated checks",
    "The test client runs directly against the application. Network calls in the redirect case are mocked. Each invalid address and malformed URL is a separate parameterized case.\n\nbackend/test_app.py",
    (
        "code",
        read("../backend/test_app.py")
        .split("def test_mixed")[1]
        .replace("():", "def test_mixed():", 1)
        .splitlines()[:31],
    ),
)
page(
    14,
    "Using the evidence",
    "Personal use and digital fraud prevention\nInspect a suspicious link without opening it. If a sender requests urgent payment, call a known number and confirm the amount and beneficiary. No model result overrides that verification.\n\nEducation and awareness\nCompare a visible brand to the registrable domain. Ask learners to explain every risk point and identify missing evidence. Use consented materials only. Refresh the session between participants.\n\nEmail review\nUse a sanitized message or an authorized EML export. Compare the reply destination and linked domains. Ask a mail administrator to verify authentication against trusted gateway records.\n\nQR payment awareness\nPreview the image and inspect the payload type before interacting with any payment app. Avoid sharing a code containing Wi-Fi credentials or financial identifiers.\n\nEnterprise and security operations centers\nConsider a locally isolated triage station for authorized evidence. Review any report before exporting it to an approved case system. The application has no organization-wide correlation or incident response automation.",
)
page(
    15,
    "What remains uncertain",
    "A new site can imitate a familiar service without matching a keyword. A legitimate internationalized domain may be flagged. Shared hosting and shortened links complicate attribution. Neither HTTPS nor an empty reputation response proves legitimacy.\n\nStatic HTML misses script-created content. The first public address may be unreachable even if another works. Header checks test presence only. RDAP coverage is restricted. MIME analysis cannot determine whether an attachment contains malware. Languages other than English receive little coverage.\n\nThe email sample is particularly small. The URL benchmark may encode collection artifacts. Neither result predicts operational accuracy. Similar subjects and campaigns may cross groups. Scoring weights require separate calibration against analyst outcomes.\n\nFuture evaluation should collect independently labeled recent samples, assess subgroup performance, compare time windows and monitor drift. Candidate extensions include multilingual models, visual brand comparison, privacy-preserving inbox integration and a browser extension. These features are outside this release.",
)
for i in range(0, len(qa), 9):
    page(
        16,
        "Oral examination   /   " + str(i + 1) + " to " + str(min(i + 9, len(qa))),
        questions(range(i, i + 9)),
    )
page(
    17,
    "Conclusion and sources",
    "Local scans, session reporting and model training were exercised with controlled inputs. The principal lesson is that evidence quality and coverage matter as much as a classification. Keep data local by default and distinguish a missing check from a negative result.\n\nSelect a reference to open the source.",
    (
        "refs",
        [
            "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
            "https://huggingface.co/datasets/Teddyha/phishing_benign_email_dataset",
            "https://scikit-learn.org/stable/",
            "https://fastapi.tiangolo.com/",
            "https://react.dev/",
            "https://vite.dev/",
            "https://docs.python.org/3/library/ssl.html",
            "https://publicsuffix.org/",
            "https://www.rfc-editor.org/rfc/rfc9083",
            "https://docs.virustotal.com/reference/url-info",
            "https://developers.google.com/safe-browsing/v4/",
            "https://urlhaus.abuse.ch/api/",
            "https://docs.opencv.org/",
            "https://docs.reportlab.com/",
        ],
    ),
)
c = Canvas(str(out), pagesize=A4)
c.setTitle("PhishGuard AI | Complete project guide")


def line(x, y, s, n=11, font="Helvetica", color="#193049"):
    c.setFont(font, n)
    c.setFillColor(HexColor(color))
    c.drawString(x, y, s)


def box(x, y, w, h, col):
    c.setFillColor(HexColor(col))
    c.roundRect(x, y, w, h, 5, stroke=0, fill=1)


def wrap(s, n, width=490, font="Helvetica"):
    return [
        v for row in s.splitlines() for v in (simpleSplit(row, font, n, width) or [""])
    ]


box(0, 0, 596, 842, "#091426")
line(52, 702, "SECURITY ENGINEERING     /     2026", 12, color="#00e5ff")
line(50, 526, "PhishGuard AI", 51, "Helvetica-Bold", "#ffffff")
line(52, 479, "Intelligent phishing and cyber threat detection", 19, color="#a7e9ff")
line(
    52,
    128,
    "PROJECT GUIDE     /     IMPLEMENTATION AND EVALUATION",
    12,
    color="#00e5ff",
)
c.showPage()
line(50, 758, "Contents", 30, "Helvetica-Bold")
for k, name in enumerate(chapters, 1):
    y = 735 - 36 * k
    line(50, y, f"{k:02}", 12, color="#00859c")
    line(95, y, name, 13)
    line(510, y, str(next(j + 3 for j, p in enumerate(pages) if p[0] == k)))
c.showPage()
for ch, title, body, art in pages:
    line(
        50,
        795,
        "PHISHGUARD AI     /     TECHNICAL GUIDE",
        10,
        "Helvetica-Bold",
        "#007895",
    )
    line(50, 750, f"{ch:02}   " + chapters[ch - 1].upper(), 11, color="#007895")
    line(50, 712, title, min(23, 880 / len(title)), "Helvetica-Bold")
    line(50, 31, "LOCAL EDITION     /     DEC 2026", 9)
    line(515, 31, str(c.getPageNumber()))
    y = 675
    n = 11.5
    while len(wrap(body, n)) * n * 1.32 > 610:
        n -= 0.25
    for row in wrap(body, n):
        line(50, y, row, n)
        y -= 1.32 * n
    if art:
        kind, v = art
        if kind == "image":
            w, h = Image.open(v).size
            scale = min(495 / w, (y - 76) / h)
            c.drawImage(
                str(v), (595 - w * scale) / 2, y - h * scale - 10, w * scale, h * scale
            )
        if kind == "flow":
            for label, steps, desc in v:
                line(50, y, label, 16, "Helvetica-Bold")
                parts = steps.split("|")
                w = 495 / len(parts)
                for j, step in enumerate(parts):
                    x = 50 + j * w
                    box(x, y - 96, w - 12, 54, "#102742")
                    line(x + 6, y - 72, step, 9, "Helvetica-Bold", "#66ecfc")
                    if j < len(parts) - 1:
                        line(x + w - 12, y - 72, ">")
                for j, s in enumerate(wrap(desc, 11)):
                    line(50, y - 132 - j * 16, s)
                y -= 282
        if kind == "metrics":
            for j, key in enumerate(
                [
                    "accuracy_score",
                    "precision_score",
                    "recall_score",
                    "f1_score",
                    "AUC",
                    "FPR",
                    "FNR",
                ]
            ):
                y -= 31
                line(50, y, key)
                box(178, y - 2, 290, 13, "#eaf0f5")
                if v[key] > 0.003:
                    box(178, y - 2, 290 * v[key], 13, "#0399af")
                line(481, y, f"{v[key]:.4f}")
            for j, row in enumerate(v["matrix"]):
                y -= 72
                line(50, y, ["Benign", "Phishing"][j])
                for i, num in enumerate(row):
                    box(
                        180 + i * 155,
                        y - 17,
                        145,
                        50,
                        "#d4f4ef" if i == j else "#ffe3d6",
                    )
                    line(193 + i * 155, y, str(num), 15, "Helvetica-Bold")
            line(
                182,
                y - 44,
                "Predicted benign                             Predicted phishing",
                10,
            )
        if kind == "code":
            rows = [
                r
                for s in v
                for r in textwrap.wrap(
                    s.expandtabs(4), 91, replace_whitespace=False, drop_whitespace=False
                )
                or [""]
            ]
            n = min(8.9, (y - 90) / (len(rows) * 1.4))
            box(45, 66, 505, y - 62, "#102039")
            for s in rows:
                y -= 1.4 * n
                line(
                    55,
                    y - 7,
                    s,
                    n,
                    "Courier",
                    "#66ecfc"
                    if s.strip().startswith(
                        ("def ", "if ", "return", "for ", "function ")
                    )
                    else "#eff6ff",
                )
        if kind == "refs":
            for link in v:
                y -= 30
                line(50, y, link, 10, color="#007895")
                c.linkURL(link, (50, y - 2, 540, y + 12))
    c.showPage()
c.save()
pdf = PdfReader(out)
assert len(pdf.pages) == len(pages) + 2
assert all(p.extract_text().strip() for p in pdf.pages)
print(len(pdf.pages), "pages verified", out.stat().st_size, "bytes")

