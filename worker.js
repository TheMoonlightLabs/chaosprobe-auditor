const MAX_BODY_BYTES = 2048;
const PROBE_TIMEOUT_MS = 5000;
const MAX_BURST = 6;

const SKILL_MD = `# ChaosProbe — Live HTTP & API Chaos Auditor

Zero-install reliability and edge-case chaos auditor for public HTTP endpoints and Cloudflare Workers.

## Endpoints
- \`GET /\` — Interactive Chaos Audit UI
- \`POST /api/probe\` — Run bounded chaos & edge-case probes against a public URL
  - Body: \`{"url": "https://example.com/api", "burst": 4}\` (burst: 1..6)
  - Returns: \`{score, grade, five_hundred_count, p95_ms, stack_leak_detected, evidence_sha256, probes[]}\`
- \`GET /openapi.json\` — OpenAPI 3.1 specification
- \`GET /health\` — Liveness check
`;

const OPENAPI_JSON = {
  openapi: "3.1.0",
  info: {
    title: "ChaosProbe API",
    version: "0.2.1",
    description: "Bounded, SSRF-safe live HTTP/API chaos & edge-case reliability auditor."
  },
  paths: {
    "/api/probe": {
      post: {
        summary: "Run bounded chaos & edge-case probes against a public URL",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["url"],
                properties: {
                  url: { type: "string", format: "uri" },
                  burst: { type: "integer", minimum: 1, maximum: 6, default: 4 }
                }
              }
            }
          }
        },
        responses: {
          "200": { description: "Structured chaos audit scorecard with SHA-256 evidence digest" },
          "400": { description: "Invalid URL, malformed JSON, or SSRF-blocked target" },
          "413": { description: "Request body exceeds 2048 bytes" }
        }
      }
    },
    "/health": {
      get: { summary: "Liveness check", responses: { "200": { description: "OK" } } }
    }
  }
};

export function isBlockedHost(hostname) {
  const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return true;
  if (
    h === "localhost" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "::1" ||
    h === "0.0.0.0"
  ) {
    return true;
  }
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [, a, b] = ipv4.map(Number);
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

export function validateTargetUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length < 8 || rawUrl.length > 512) {
    return { ok: false, error: "invalid_url", message: "url must be a string between 8 and 512 chars" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "invalid_url", message: "Malformed URL" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: "invalid_scheme", message: "Only http:// and https:// URLs are allowed" };
  }
  if (isBlockedHost(parsed.hostname)) {
    return { ok: false, error: "ssrf_blocked", message: "Private, loopback, or internal hosts are blocked" };
  }
  return { ok: true, url: parsed.toString() };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type"
    }
  });
}

function detectStackLeak(text) {
  if (!text) return false;
  return /at\s+\S+\s+\(\S+:\d+:\d+\)|Traceback \(most recent call last\)|SyntaxError:|ReferenceError:|TypeError:/i.test(
    text.slice(0, 2000)
  );
}

async function timedFetch(url, init = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  const t0 = Date.now();
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
    const text = await res.text();
    return {
      ok: true,
      status: res.status,
      ms: Date.now() - t0,
      bytes: text.length,
      stack_leak: detectStackLeak(text),
      snippet: text.slice(0, 160)
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      ms: Date.now() - t0,
      bytes: 0,
      stack_leak: false,
      error: err?.name === "AbortError" ? "timeout_5000ms" : String(err?.message || err).slice(0, 120)
    };
  } finally {
    clearTimeout(timer);
  }
}

export function scoreProbes(probes, burstResults) {
  let score = 100;
  let fiveHundreds = 0;
  let stackLeaks = false;
  let baselineUnreachable = false;

  for (const p of probes) {
    if (!p.ok) {
      score -= 15;
    } else if (p.status >= 500) {
      fiveHundreds += 1;
      score -= 22;
    } else if (p.name === "baseline_get" && (p.status === 404 || /error code:\s*1042/i.test(p.snippet || ""))) {
      baselineUnreachable = true;
      score -= 35;
    }
    if (p.stack_leak) {
      stackLeaks = true;
      score -= 15;
    }
  }

  for (const b of burstResults) {
    if (!b.ok) {
      score -= 8;
    } else if (b.status >= 500) {
      fiveHundreds += 1;
      score -= 12;
    }
  }

  const allMs = [...probes, ...burstResults].map((x) => x.ms).sort((a, b) => a - b);
  const p95 = allMs.length ? allMs[Math.min(allMs.length - 1, Math.floor(allMs.length * 0.95))] : 0;
  if (p95 > 2500) score -= 10;

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return {
    score,
    grade,
    five_hundred_count: fiveHundreds,
    p95_ms: p95,
    stack_leak_detected: stackLeaks,
    baseline_unreachable: baselineUnreachable
  };
}

async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function renderHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ChaosProbe — Live HTTP & API Reliability Auditor</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Plus+Jakarta+Sans:wght@400;600;700&display=swap" rel="stylesheet" />
  <style>
    :root { --bg:#FAFAFA; --card:#FFFFFF; --ink:#0F172A; --muted:#475569; --line:#E5E7EB; --accent:#0F766E; --danger:#DC2626; }
    * { box-sizing: border-box; }
    body { margin:0; background:var(--bg); color:var(--ink); font-family:"Plus Jakarta Sans",sans-serif; line-height:1.5; }
    .wrap { max-width:860px; margin:0 auto; padding:32px 20px 56px; }
    h1 { font-size:1.75rem; margin:0 0 6px; letter-spacing:-0.02em; }
    .sub { color:var(--muted); margin:0 0 24px; font-size:0.98rem; }
    .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:20px; margin-bottom:18px; }
    .row { display:flex; gap:10px; flex-wrap:wrap; }
    input[type="url"] { flex:1; min-width:240px; padding:11px 14px; border:1px solid var(--line); border-radius:8px; font-family:"JetBrains Mono",monospace; font-size:0.9rem; }
    select { padding:11px 12px; border:1px solid var(--line); border-radius:8px; background:#fff; font-family:"Plus Jakarta Sans",sans-serif; }
    button { padding:11px 18px; border:0; border-radius:8px; background:var(--accent); color:#fff; font-weight:600; cursor:pointer; }
    button:disabled { opacity:0.6; cursor:wait; }
    .metrics { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-top:16px; }
    .metric { border:1px solid var(--line); border-radius:8px; padding:12px; }
    .metric .k { font-size:0.78rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }
    .metric .v { font-size:1.35rem; font-weight:700; font-family:"JetBrains Mono",monospace; margin-top:4px; }
    table { width:100%; border-collapse:collapse; margin-top:14px; font-size:0.88rem; }
    th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--line); font-family:"JetBrains Mono",monospace; }
    th { font-family:"Plus Jakarta Sans",sans-serif; color:var(--muted); font-weight:600; }
    .bad { color:var(--danger); font-weight:600; }
    .ok { color:var(--accent); font-weight:600; }
    .links { font-size:0.85rem; color:var(--muted); margin-top:12px; }
    .links a { color:var(--accent); text-decoration:none; margin-right:14px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>ChaosProbe</h1>
    <p class="sub">Zero-install live HTTP &amp; API chaos auditor. Sends malformed JSON, oversize payloads, unknown-route probes, and a bounded concurrency burst in &lt;10s.</p>
    <div class="card">
      <div class="row">
        <input id="url" type="url" value="https://httpbin.org/anything" placeholder="https://your-api.example.com" />
        <select id="burst">
          <option value="4" selected>Burst: 4x</option>
          <option value="2">Burst: 2x</option>
          <option value="6">Burst: 6x</option>
        </select>
        <button id="runBtn" onclick="runAudit()">Run Chaos Audit</button>
      </div>
      <div class="links">
        <a href="/SKILL.md">/SKILL.md</a>
        <a href="/openapi.json">/openapi.json</a>
        <a href="/health">/health</a>
      </div>
    </div>
    <div id="out" class="card" style="display:none"></div>
  </div>
  <script>
    async function runAudit() {
      const btn = document.getElementById('runBtn');
      const out = document.getElementById('out');
      const url = document.getElementById('url').value.trim();
      const burst = Number(document.getElementById('burst').value);
      btn.disabled = true;
      btn.textContent = 'Probing...';
      out.style.display = 'block';
      out.innerHTML = '<p>Running 5 edge-case probes + ' + burst + 'x concurrency burst...</p>';
      try {
        const res = await fetch('/api/probe', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url, burst })
        });
        const data = await res.json();
        if (!res.ok) {
          out.innerHTML = '<p class="bad">Error ' + res.status + ': ' + (data.message || data.error) + '</p>';
          return;
        }
        const rows = data.probes.map(p =>
          '<tr><td>' + p.name + '</td><td class="' + (p.status >= 500 || !p.ok ? 'bad' : 'ok') + '">' +
          (p.ok ? p.status : p.error) + '</td><td>' + p.ms + ' ms</td><td>' + (p.stack_leak ? 'LEAK' : 'clean') + '</td></tr>'
        ).join('');
        out.innerHTML =
          '<div class="metrics">' +
            '<div class="metric"><div class="k">Score</div><div class="v">' + data.score + ' / 100 (' + data.grade + ')</div></div>' +
            '<div class="metric"><div class="k">5xx Crashes</div><div class="v ' + (data.five_hundred_count ? 'bad' : 'ok') + '">' + data.five_hundred_count + '</div></div>' +
            '<div class="metric"><div class="k">p95 Latency</div><div class="v">' + data.p95_ms + ' ms</div></div>' +
            '<div class="metric"><div class="k">Stack Leaks</div><div class="v">' + (data.stack_leak_detected ? 'YES' : 'NO') + '</div></div>' +
          '</div>' +
          '<table><thead><tr><th>Probe</th><th>Result</th><th>Latency</th><th>Trace</th></tr></thead><tbody>' + rows + '</tbody></table>' +
          '<p class="links">Evidence SHA-256: <code>' + data.evidence_sha256 + '</code></p>';
      } catch (e) {
        out.innerHTML = '<p class="bad">Request failed: ' + e.message + '</p>';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Run Chaos Audit';
      }
    }
  </script>
</body>
</html>`;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type"
        }
      });
    }

    if (request.method === "GET" && url.pathname === "/") {
      return new Response(renderHtml(), {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" }
      });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ status: "ok", service: "chaosprobe", version: "0.2.1" });
    }
    if (request.method === "GET" && url.pathname === "/SKILL.md") {
      return new Response(SKILL_MD, {
        status: 200,
        headers: { "content-type": "text/markdown; charset=utf-8" }
      });
    }
    if (request.method === "GET" && url.pathname === "/openapi.json") {
      return jsonResponse(OPENAPI_JSON);
    }

    if (request.method === "POST" && url.pathname === "/api/probe") {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "payload_too_large", message: "Max body 2048 bytes" }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw || "{}");
      } catch {
        return jsonResponse({ ok: false, error: "invalid_json", message: "Malformed JSON body" }, 400);
      }

      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonResponse({ ok: false, error: "invalid_json", message: "JSON body must be an object" }, 400);
      }

      const check = validateTargetUrl(body.url);
      if (!check.ok) {
        return jsonResponse({ ok: false, error: check.error, message: check.message }, 400);
      }

      const burstCount = Math.max(1, Math.min(MAX_BURST, Number.isInteger(body.burst) ? body.burst : 4));
      const target = check.url;
      const baseOrigin = new URL(target).origin;

      const [baseline, malformed, oversize, unknownRoute, emptyPost, ...burstResults] = await Promise.all([
        timedFetch(target, { method: "GET" }),
        timedFetch(target, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: '{"broken_json": '
        }),
        timedFetch(target, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ pad: "x".repeat(131072) })
        }),
        timedFetch(`${baseOrigin}/__chaos_nonexistent_route_9f8a`, { method: "GET" }),
        timedFetch(target, { method: "POST", body: "" }),
        ...Array.from({ length: burstCount }, () => timedFetch(target, { method: "GET" }))
      ]);

      const probes = [
        { name: "baseline_get", ...baseline },
        { name: "malformed_json_post", ...malformed },
        { name: "oversize_128kb_post", ...oversize },
        { name: "unknown_route_404", ...unknownRoute },
        { name: "empty_body_post", ...emptyPost }
      ];

      const summary = scoreProbes(probes, burstResults);
      const evidence_sha256 = await sha256Hex(JSON.stringify({ target, probes, burstCount, summary }));

      return jsonResponse({
        ok: true,
        target,
        burst_count: burstCount,
        ...summary,
        probes,
        burst_results: burstResults,
        evidence_sha256
      });
    }

    return jsonResponse({ ok: false, error: "not_found", message: "Route not found" }, 404);
  }
};
