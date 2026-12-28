/**
 * blade-sla-fuzzer — Live Hosted Cloudflare Worker (v1.3.0)
 * Zero-dependency, fail-closed, SSRF-safe, OOM-bounded prop-1 negative-input & OpenAPI hostile fuzzer.
 */

const VERSION = '1.3.0';
const MAX_PROBE_BYTES = 65536; // 64 KiB OOM cap per probe

const NEGATIVE_PAYLOADS = [
  { label: 'null', body: 'null' },
  { label: 'malformed_json', body: '{bad' },
  { label: 'empty_array', body: '[]' },
  { label: 'empty_object', body: '{}' },
  { label: 'non_json_string', body: '"hello"' },
  { label: 'proto_key', body: '{"__proto__":1}' },
];

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function isBlockedHost(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') return true;
  // Normalize trailing dots & lowercase (prevents trailing-dot SSRF bypass)
  const host = rawHost.toLowerCase().replace(/\.+$/, '');
  if (!host || !host.includes('.')) return true; // Block single-label & localhost
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host.startsWith('[') || host.includes(':')) return true; // Block raw IPv6 literals
  // Block IPv4 private / loopback / link-local / metadata / CGNAT
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function validateTargetUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 512) {
    return { ok: false, error: 'target_url must be a string <= 512 chars' };
  }
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, error: 'target_url must be a valid URL' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Only http:// and https:// schemes are allowed' };
  }
  if (isBlockedHost(parsed.hostname)) {
    return { ok: false, error: 'Blocked hostname (private, loopback, single-label, or internal host)' };
  }
  return { ok: true, base: `${parsed.protocol}//${parsed.host}` };
}

async function readBoundedText(res, maxBytes = MAX_PROBE_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = await res.text();
    return { bytes: t.length, text: t.slice(0, maxBytes), truncated: t.length > maxBytes };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = '';
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes <= maxBytes) {
        text += decoder.decode(value, { stream: true });
      } else {
        truncated = true;
        await reader.cancel();
        break;
      }
    }
    text += decoder.decode();
  } finally {
    reader.releaseLock();
  }
  return { bytes: Math.min(bytes, maxBytes), text, truncated };
}

async function probe(url, opts = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 6000);
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers: opts.headers || { 'User-Agent': `blade-sla-fuzzer/${VERSION}` },
      body: opts.body,
      redirect: 'manual',
      signal: controller.signal,
    });
    const { bytes, text, truncated } = await readBoundedText(res, MAX_PROBE_BYTES);
    return {
      status: res.status,
      ms: Date.now() - t0,
      bytes,
      truncated,
      snippet: text.slice(0, 120),
    };
  } catch (err) {
    return { status: 0, ms: Date.now() - t0, bytes: 0, truncated: false, snippet: String(err.message || err).slice(0, 120) };
  } finally {
    clearTimeout(timer);
  }
}

async function runHostileFuzz(base) {
  const results = [];
  let crashes5xx = 0;

  // 1. Discovery & routing contracts
  for (const path of ['/', '/health', '/SKILL.md', '/openapi.json', '/nonexistent-404-probe']) {
    const r = await probe(`${base}${path}`);
    if (r.status >= 500) crashes5xx++;
    results.push({ check: `GET ${path}`, ...r });
  }

  // 2. Method enforcement on root
  const postRoot = await probe(`${base}/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'blade-sla-fuzzer/1.2.0' },
    body: '{bad',
  });
  if (postRoot.status >= 500) crashes5xx++;
  results.push({ check: 'POST / (malformed_json)', ...postRoot });

  // 3. Auto-discover POST routes from /openapi.json (cap at 5 routes, 5s timeout, 64KiB cap)
  let postRoutes = [];
  try {
    const specCtrl = new AbortController();
    const specTimer = setTimeout(() => specCtrl.abort(), 5000);
    try {
      const specRes = await fetch(`${base}/openapi.json`, {
        headers: { 'User-Agent': `blade-sla-fuzzer/${VERSION}` },
        redirect: 'manual',
        signal: specCtrl.signal,
      });
      if (specRes.status === 200) {
        const { text: specText, truncated } = await readBoundedText(specRes, MAX_PROBE_BYTES);
        const spec = !truncated ? JSON.parse(specText) : null;
        if (spec && spec.paths && typeof spec.paths === 'object') {
          for (const [p, methods] of Object.entries(spec.paths)) {
            if (['/', '/health', '/SKILL.md', '/openapi.json'].includes(p)) continue;
            if (!methods || typeof methods !== 'object') continue;
            for (const m of Object.keys(methods)) {
              if (m.toUpperCase() === 'POST') postRoutes.push(p);
            }
          }
        }
      }
    } finally {
      clearTimeout(specTimer);
    }
  } catch {
    postRoutes = [];
  }

  for (const p of postRoutes.slice(0, 5)) {
    for (const tc of NEGATIVE_PAYLOADS) {
      const r = await probe(`${base}${p}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': 'blade-sla-fuzzer/1.2.0' },
        body: tc.body,
      });
      if (r.status >= 500) crashes5xx++;
      results.push({ check: `POST ${p} (${tc.label})`, ...r });
    }
  }

  return {
    ok: true,
    fuzzer_version: VERSION,
    target: base,
    discovered_post_routes: postRoutes.slice(0, 5),
    total_checks: results.length,
    crashes_5xx: crashes5xx,
    passed_zero_5xx: crashes5xx === 0,
    verdict: crashes5xx === 0 ? 'PASS_ZERO_5XX' : 'FAIL_5XX_CRASH_DETECTED',
    results,
  };
}

const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'blade-sla-fuzzer API',
    version: VERSION,
    description: 'Zero-install prop-1 negative-input & OpenAPI hostile fuzzer for Cloudflare Workers and SLA bond verification.',
  },
  paths: {
    '/health': {
      get: { summary: 'Health check', responses: { '200': { description: 'OK' } } },
    },
    '/api/fuzz': {
      post: {
        summary: 'Run hostile negative-input & OpenAPI POST boundary fuzzing against a public URL',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['target_url'],
                properties: {
                  target_url: { type: 'string', example: 'https://app-osvblast.sorcora.com' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Structured fuzz report with crashes_5xx and per-check HTTP statuses' },
          '400': { description: 'Invalid JSON body or blocked/invalid target_url' },
        },
      },
    },
  },
};

const SKILL_MD = `# blade-sla-fuzzer (v${VERSION})

Live hosted prop-1 negative-input & OpenAPI hostile fuzzer for edge APIs and SLA bond verification.

## Endpoints
- \`GET /\` — Interactive HTML fuzzer UI
- \`GET /health\` — JSON liveness check
- \`GET /openapi.json\` — OpenAPI 3.1 specification
- \`POST /api/fuzz\` — Body: \`{"target_url": "https://example.com"}\`

## Quick Curl
\`\`\`bash
curl -sS -X POST -H "Content-Type: application/json" \\
  -d '{"target_url":"https://app-osvblast.sorcora.com"}' \\
  https://an-blade-slafuzz.moonlightlabs.workers.dev/api/fuzz
\`\`\`

## What It Catches
- \`typeof null === "object"\` unhandled \`HTTP 500\` (\`Cloudflare Error 1101\`) on OpenAPI \`POST\` routes
- Malformed JSON \`{bad\`, empty array \`[]\`, empty object \`{}\`, and \`{"__proto__":1}\`
- Missing \`POST /\` method enforcement and broken \`/SKILL.md\` / \`/openapi.json\` / \`404\` routes
`;

const HTML_UI = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>blade-sla-fuzzer — Live Prop-1 &amp; Edge SLA Hostile Fuzzer</title>
  <style>
    :root { --bg: #0b0f14; --card: #131a23; --border: #253041; --text: #e6edf3; --muted: #8b949e; --accent: #f85149; --ok: #3fb950; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: var(--bg); color: var(--text); line-height: 1.5; }
    .wrap { max-width: 860px; margin: 40px auto; padding: 0 20px; }
    h1 { font-size: 1.6rem; margin: 0 0 8px; }
    .sub { color: var(--muted); margin: 0 0 24px; font-size: 0.92rem; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; }
    input { flex: 1; min-width: 240px; padding: 11px 14px; border-radius: 6px; border: 1px solid var(--border); background: #0d131b; color: var(--text); font-family: inherit; font-size: 0.95rem; }
    button { padding: 11px 20px; border-radius: 6px; border: none; background: var(--accent); color: #fff; font-family: inherit; font-weight: 700; cursor: pointer; }
    button:disabled { opacity: 0.6; cursor: wait; }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.8rem; font-weight: 700; }
    .pass { background: rgba(63,185,80,0.18); color: var(--ok); }
    .fail { background: rgba(248,81,73,0.18); color: var(--accent); }
    table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 0.86rem; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); }
    .links { font-size: 0.85rem; color: var(--muted); margin-top: 16px; }
    .links a { color: #58a6ff; text-decoration: none; margin-right: 14px; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>blade-sla-fuzzer <span style="color:var(--accent)">v${VERSION}</span></h1>
    <p class="sub">Instant prop-1 negative-input &amp; OpenAPI hostile fuzzer. Catches <code>typeof null === "object"</code> HTTP 500 (Cloudflare Error 1101) crashes in 5 seconds.</p>
    <div class="card">
      <div class="row">
        <input id="url" type="url" placeholder="https://app-osvblast.sorcora.com" value="https://app-osvblast.sorcora.com" />
        <button id="go">Run Hostile Fuzz</button>
      </div>
      <div id="out" style="margin-top:16px"></div>
    </div>
    <div class="links">
      <a href="/openapi.json">/openapi.json</a>
      <a href="/SKILL.md">/SKILL.md</a>
      <a href="/health">/health</a>
      <a href="https://github.com/TheMoonlightLabs/blade-sla-fuzzer" target="_blank">GitHub Repo</a>
      <a href="https://press.sorcora.com/articles/the-typeof-null-epidemic-live-crash-audit-of-26-ai-built-edge-apis" target="_blank">Sorcora Press Teardown</a>
    </div>
  </div>
  <script>
    const btn = document.getElementById('go');
    const out = document.getElementById('out');
    btn.onclick = async () => {
      const target_url = document.getElementById('url').value.trim();
      btn.disabled = true;
      out.innerHTML = '<p style="color:#8b949e">Fuzzing discovery routes &amp; OpenAPI POST boundaries...</p>';
      try {
        const res = await fetch('/api/fuzz', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target_url }),
        });
        const data = await res.json();
        if (!res.ok) {
          out.innerHTML = '<span class="badge fail">ERROR ' + res.status + '</span> <p>' + (data.error || 'Request failed') + '</p>';
        } else {
          const cls = data.passed_zero_5xx ? 'pass' : 'fail';
          let html = '<span class="badge ' + cls + '">' + data.verdict + '</span> ' +
            '<span style="color:#8b949e;margin-left:8px">' + data.total_checks + ' checks · ' + data.crashes_5xx + ' 5xx crashes</span>' +
            '<table><thead><tr><th>Check</th><th>Status</th><th>Latency</th><th>Bytes</th></tr></thead><tbody>';
          for (const r of data.results) {
            html += '<tr><td>' + r.check + '</td><td>' + r.status + '</td><td>' + r.ms + 'ms</td><td>' + r.bytes + '</td></tr>';
          }
          html += '</tbody></table>';
          out.innerHTML = html;
        }
      } catch (e) {
        out.innerHTML = '<span class="badge fail">NETWORK ERROR</span> <p>' + String(e) + '</p>';
      } finally {
        btn.disabled = false;
      }
    };
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (pathname === '/') {
      if (method !== 'GET') return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
      return new Response(HTML_UI, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS_HEADERS },
      });
    }

    if (pathname === '/health') {
      if (method !== 'GET') return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
      return jsonResponse({ ok: true, service: 'blade-sla-fuzzer', version: VERSION });
    }

    if (pathname === '/openapi.json') {
      if (method !== 'GET') return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
      return jsonResponse(OPENAPI_SPEC);
    }

    if (pathname === '/SKILL.md') {
      if (method !== 'GET') return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
      return new Response(SKILL_MD, {
        status: 200,
        headers: { 'Content-Type': 'text/markdown; charset=utf-8', ...CORS_HEADERS },
      });
    }

    if (pathname === '/api/fuzz') {
      if (method !== 'POST') return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: 'Request body must be valid JSON' }, 400);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return jsonResponse({ ok: false, error: 'Request body must be a JSON object' }, 400);
      }
      const check = validateTargetUrl(body.target_url);
      if (!check.ok) {
        return jsonResponse({ ok: false, error: check.error }, 400);
      }
      const report = await runHostileFuzz(check.base);
      return jsonResponse(report, 200);
    }

    return jsonResponse({ ok: false, error: 'Not found' }, 404);
  },
};
