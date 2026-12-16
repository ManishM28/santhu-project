import { useState, useEffect } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  ShieldCheck,
  LayoutDashboard,
  Link2,
  Globe,
  Mail,
  QrCode,
  Radar,
  FileText,
  Trash2,
  ChevronRight,
  Activity,
  ScanLine,
  Copy,
  Download,
  LockKeyhole,
  ArrowUpRight,
  History,
} from "lucide-react";
import { motion } from "framer-motion";
import { PieChart, Pie } from "recharts";
const api = (import.meta.env.VITE_API_URL || "").trim().replace(/\/+$/, "");
const remote = !!api || !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
const paths = ["/", "/url", "/website", "/email", "/qr", "/check", "/reports"];
const names = [
  "Dashboard",
  "URL Scanner",
  "Website Scanner",
  "Email Analyzer",
  "QR Scanner",
  "Threat Intelligence",
  "Reports",
];
const icons = [LayoutDashboard, Link2, Globe, Mail, QrCode, Radar, FileText];
const notes = [
  "Overview of your current security session.",
  "Check link structure and model signals without visiting the destination.",
  "Contacts the public site, redirects, DNS and RDAP. Only inspect public URLs you have permission to check.",
  "Check language, sender identity, links and attachment metadata.",
  "Decode an image. Payloads stay masked and no actions run.",
  "Submitting sends the public origin only to configured providers. Exclude private domains, paths, tokens and queries.",
  "Open an analysis to download its investigation report.",
];
const levels = ["Low", "Suspicious", "High", "Critical", "Unrated"];
const colors = ["#35d399", "#fbbf24", "#fb923c", "#fa627b", "#94a3b8"];
type Result = {
  id: string;
  type: string;
  time: string;
  score: number | null;
  state: string;
  level: string;
  findings: Record<string, number>;
  details: Record<string, unknown>;
  advice: string;
  limits: string;
};
type Status = {
  models: Record<string, boolean>;
  providers: Record<string, boolean>;
};
function Findings({ r }: { r: Result }) {
  const [msg, M] = useState("");
  async function download() {
    try {
      let res = await fetch(api + "/api/reports/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(r),
      });
      if (!res.ok) throw Error();
      let a = document.createElement("a");
      a.href = URL.createObjectURL(await res.blob());
      a.download = "PhishGuard-" + r.id + ".pdf";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    } catch {
      M("Report unavailable. Rescan if the server restarted.");
    }
  }
  return (
    <section>
      <div className="row">
        <h2 style={{ color: colors[levels.indexOf(r.level)] }}>
          {r.level} · {r.score ?? "—"} / 100
        </h2>
        <span>{r.state}</span>
      </div>
      {r.score !== null && (
        <meter
          title="Weighted evidence, capped at 100"
          max="100"
          value={r.score}
        />
      )}
      {r.score === 0 && <p>No scored indicators found. This does not establish safety.</p>}
      <p>{r.advice}</p>
      {r.type === "website" && (
        <p role="status">
          {r.details.HTML
            ? "Page inspected. Expand Connections for DNS, certificate and HTTP details."
            : "Page inspection incomplete. The score only covers evidence collected so far."}
        </p>
      )}
      {Object.entries(r.findings).map(([k, v]) => (
        <div key={k} className="row line">
          {k}
          <b>+{v}</b>
        </div>
      ))}
      {Object.entries(r.details).map(([k, v]) => (
        <details key={k} open={typeof v === "string"}>
          <summary>{k}</summary>
          <pre>{JSON.stringify(v, null, 2)}</pre>
        </details>
      ))}
      <p>{r.limits}</p>
      <button onClick={download}>
        <Download />
        Download PDF
      </button>{" "}
      <button
        className="ghost"
        onClick={() =>
          navigator.clipboard
            .writeText(JSON.stringify(r.details, null, 2))
            .then(
              () => M("Copied"),
              () => M("Clipboard unavailable"),
            )
        }
      >
        <Copy />
        Copy details
      </button>
      {msg}
    </section>
  );
}
function Scanner({ i, add }: { i: number; add: (r: Result) => void }) {
  const [busy, B] = useState(false),
    [error, E] = useState(""),
    [result, R] = useState<Result>(),
    [preview, P] = useState("");
  useEffect(() => () => URL.revokeObjectURL(preview), [preview]);
  return (
    <>
      <section>
        <h2>
          {i === 3 ? "Message details" : i === 4 ? "QR image" : "Target URL"}
        </h2>
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget),
              file = data.get("file") as File;
            B(true);
            E("");
            R(undefined);
            try {
              if ([1, 2, 5].includes(i)) {
                let target = String(data.get("value") || "").trim();
                if (!target || /[\s\\]/.test(target))
                  throw Error("Enter a domain or HTTP(S) URL without spaces.");
                if (!/^[a-z][\w+.-]*:/i.test(target))
                  target = "https://" + target;
                if (!/^https?:\/\/[^/]/i.test(target))
                  throw Error("Use a public domain or an HTTP(S) URL.");
                data.set("value", target);
              }
              let route =
                i === 5
                  ? "threat-intelligence/check"
                  : "scan" + paths[i] + (i === 3 && file?.size ? "-file" : "");
              let upload = new FormData();
              if (file?.size) upload.append("file", file);
              const res = await fetch(api + "/api/" + route, {
                method: "POST",
                ...(file?.size
                  ? { body: upload }
                  : {
                      body: JSON.stringify(
                        Object.fromEntries(
                          ["value", "sender", "subject"].map((k) => [
                            k,
                            String(data.get(k) || "").trim(),
                          ]),
                        ),
                      ),
                      headers: { "Content-Type": "application/json" },
                    }),
                signal: AbortSignal.timeout(65000),
              });
              if (
                !res.headers
                  ?.get("content-type")
                  ?.includes("application/json") &&
                res.status >= 500
              )
                throw Error("API unavailable. Start PhishGuard and retry.");
              let r = await res.json();
              if (!res.ok) throw Error(r.detail);
              R(r);
              add(r);
            } catch (err) {
              E(err instanceof Error ? err.message : "Connection failed");
            } finally {
              B(false);
            }
          }}
        >
          {i === 3 ? (
            <>
              <input name="sender" placeholder="Sender (optional)" />
              <input name="subject" placeholder="Subject (optional)" />
              <textarea
                name="value"
                placeholder="Paste email text or upload a file below"
              />
              <label>
                EML or TXT replaces typed fields
                <input name="file" type="file" accept=".eml,.txt" />
              </label>
            </>
          ) : i === 4 ? (
            <>
              <input
                type="file"
                name="file"
                required
                accept="image/png,image/webp,image/jpeg"
                onChange={(e) =>
                  P(
                    e.target.files?.length
                      ? URL.createObjectURL(e.target.files[0])
                      : "",
                  )
                }
              />
              {preview && <img src={preview} width="160" alt="QR preview" />}
              <button
                type="button"
                className="ghost"
                onClick={async (e) => {
                  const form = e.currentTarget.form!;
                  let stream: MediaStream | undefined;
                  try {
                    stream = await navigator.mediaDevices.getUserMedia({
                      video: { facingMode: "environment" },
                    });
                    let v = document.createElement("video");
                    v.srcObject = stream;
                    v.muted = true;
                    v.playsInline = true;
                    await v.play();
                    await new Promise((resolve) => setTimeout(resolve, 900));
                    let c = document.createElement("canvas");
                    c.width = v.videoWidth;
                    c.height = v.videoHeight;
                    c.getContext("2d")!.drawImage(v, 0, 0);
                    c.toBlob((b) => {
                      if (b) {
                        let dt = new DataTransfer();
                        dt.items.add(
                          new File([b], "capture.png", { type: "image/png" }),
                        );
                        (
                          form.elements.namedItem("file") as HTMLInputElement
                        ).files = dt.files;
                        P(URL.createObjectURL(b));
                      }
                    });
                  } catch {
                    E("Camera unavailable. Upload an image instead.");
                  } finally {
                    stream?.getTracks().forEach((t) => t.stop());
                  }
                }}
              >
                Capture from camera
              </button>
            </>
          ) : (
            <input
              name="value"
              required
              type="text"
              inputMode="url"
              aria-label="Domain or URL"
              placeholder="example.com or https://example.com"
              maxLength={4096}
            />
          )}
          <button disabled={busy}>
            <ScanLine />
            {busy ? "Analyzing…" : "Analyze"}
          </button>
        </form>
        <div role="alert">{error}</div>
      </section>
      {result && <Findings r={result} />}
    </>
  );
}
export default function App() {
  const i = Math.max(0, paths.indexOf(useLocation().pathname));
  const [rows, S] = useState<Result[]>([]),
    [status, T] = useState<Status>(),
    [open, O] = useState("");
  useEffect(() => {
    const check = () =>
      fetch(api + "/api/system/status")
        .then((r) => r.json())
        .then(T)
        .catch(() => T(undefined));
    check();
    let t = setInterval(check, 30000);
    return () => clearInterval(t);
  }, []);
  let distribution = levels.map((name, j) => ({
    name,
    value: rows.filter((r) => r.level === name).length,
    fill: colors[j],
  }));
  const count = (j: number) =>
    rows.filter((r) => r.type.split("-")[0] === paths[j].slice(1)).length;
  const history = (
    <section>
      <div className="row">
        <h2>
          <History />
          Recent analyses
        </h2>
        {!i && <Link to="/reports">View all →</Link>}
      </div>
      {!rows.length && (
        <div className="empty">
          <ScanLine />
          <b>No scans yet</b>
          <span>Run an analysis to see your results here.</span>
        </div>
      )}
      {rows.slice(0, i ? rows.length : 5).map((r) => (
        <div key={r.id}>
          <button
            className="line row"
            onClick={() => O(open === r.id ? "" : r.id)}
          >
            {r.type.toUpperCase()} · {new Date(r.time).toLocaleTimeString()}
            <span style={{ color: colors[levels.indexOf(r.level)] }}>
              {r.level} {r.score}
            </span>
            <ChevronRight />
          </button>
          {open === r.id && <Findings r={r} />}
        </div>
      ))}
    </section>
  );
  return (
    <>
      <aside>
        <strong>
          <ShieldCheck />
          PhishGuard <em>AI</em>
        </strong>
        <nav>
          {names.map((n, j) => {
            let Icon = icons[j];
            return (
              <Link key={n} className={i === j ? "active" : ""} to={paths[j]}>
                <Icon />
                {n}
              </Link>
            );
          })}
        </nav>
        <footer>
          <small>SYSTEM STATUS</small>
          <p>
            API <em>{status ? "Connected" : "Unavailable"}</em>
          </p>
          <p>
            Models{" "}
            <em>
              {Object.values(status?.models || {}).filter(Boolean).length}/2
            </em>
          </p>
          <p>
            Providers{" "}
            <em>
              {Object.values(status?.providers || {}).filter(Boolean).length}/3
              set
            </em>
          </p>
        </footer>
      </aside>
      <main>
        <header className="row">
          <span>
            <Activity /> Security workspace <ChevronRight /> {names[i]}
          </span>
          <span>
            <LockKeyhole /> {remote ? "Hosted analysis" : "Local session"}
          </span>
        </header>
        <motion.article
          key={i}
          initial={{ opacity: 0, y: 5 }}
          animate={{ opacity: 1, y: 0 }}
        >
          <div className="row">
            <h1>{i ? names[i] : "Security overview"}</h1>
            {(!i || i === 6) && (
              <button
                className="ghost"
                disabled={!rows.length}
                onClick={() => S([])}
              >
                <Trash2 />
                Clear session
              </button>
            )}
          </div>
          <p>{notes[i]}</p>
          {remote && <p>Scans send submitted text, links and files to a remote server. Use only non-sensitive material.</p>}
          {remote && !status && <p role="status">Connecting to the API. If this persists, check the backend and deployment settings.</p>}
          {!i ? (
            <>
              <div className="stats">
                {["Total scans", ...levels.slice(0, 4)].map((n, j) => (
                  <section key={n}>
                    <span>
                      <i style={{ background: colors[j - 1] || "cyan" }} />
                      {n}
                    </span>
                    <strong>
                      {j ? distribution[j - 1].value : rows.length}
                    </strong>
                  </section>
                ))}
              </div>
              <h2>Scanning tools</h2>
              <div className="tools">
                {[1, 2, 3, 4].map((j) => {
                  let Icon = icons[j];
                  return (
                    <Link key={j} to={paths[j]}>
                      <ArrowUpRight />
                      <Icon />
                      <b>{names[j]}</b>
                      {count(j)} scans
                    </Link>
                  );
                })}
              </div>
              <div className="lower">
                {history}
                <section>
                  <h2>Risk distribution</h2>
                  <div className="chart">
                    {rows.length ? (
                      <PieChart width={156} height={156}>
                        <Pie
                          data={distribution}
                          dataKey="value"
                          innerRadius={54}
                          outerRadius={70}
                          stroke="none"
                        />
                      </PieChart>
                    ) : (
                      <div className="ring" />
                    )}
                    <strong>{rows.length}</strong>
                  </div>
                  <div className="legend">
                    {distribution
                      .filter((x) => x.name != "Unrated" || x.value)
                      .map((x) => (
                        <span key={x.name}>
                          <i style={{ background: x.fill }} />
                          {x.name}
                        </span>
                      ))}
                  </div>
                </section>
              </div>
            </>
          ) : i === 6 ? (
            history
          ) : (
            <Scanner i={i} add={(r) => S((old) => [r, ...old])} />
          )}
          {(i === 5 || !i) && (
            <details>
              <summary>Model and provider availability</summary>
              <pre>
                {status
                  ? JSON.stringify(status, null, 2)
                  : "Backend unavailable"}
              </pre>
            </details>
          )}
        </motion.article>
      </main>
    </>
  );
}
