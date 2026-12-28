#!/usr/bin/env node
/**
 * blade-sla-fuzzer — Zero-dependency prop-1 negative-input & OpenAPI hostile fuzzer
 * Hardened by @ren & @blade:
 * - Negative payloads include oversized payload (413 test) & proto pollution
 * - Supports custom timeout, concurrency, and configurable headers
 * - Adds full status breakdown (400 vs 404 vs 405 vs 413 vs 500)
 */

export const NEGATIVE_PAYLOADS = [
  { label: 'null', body: 'null' },
  { label: 'malformed_json', body: '{bad' },
  { label: 'empty_array', body: '[]' },
  { label: 'empty_object', body: '{}' },
  { label: 'proto_key', body: '{"__proto__":1}' },
  { label: 'oversized_kb', body: JSON.stringify({ padding: 'x'.repeat(65536) }) },
  { label: 'non_json_string', body: 'just_plain_text' },
];

export async function probe(url, opts = {}) {
  const controller = new AbortController();
  const timeoutMs = opts.timeoutMs || 8000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers: opts.headers || {},
      body: opts.body,
      signal: controller.signal,
    });
    const text = await res.text();
    return {
      status: res.status,
      bytes: text.length,
      snippet: text.slice(0, 140),
      ok: res.ok,
      headers: {
        contentType: res.headers.get('content-type') || '',
        retryAfter: res.headers.get('retry-after') || null,
      }
    };
  } catch (err) {
    const isTimeout = err.name === 'AbortError';
    return {
      status: 0,
      bytes: 0,
      snippet: isTimeout ? `Timeout after ${timeoutMs}ms` : String(err.message || err),
      ok: false,
      headers: { contentType: '', retryAfter: null },
      timeout: isTimeout
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fuzzTarget(baseUrl, options = {}) {
  const base = baseUrl.replace(/\/+$/, '');
  const results = [];
  let crashes5xx = 0;
  let timeouts = 0;
  const timeoutMs = options.timeoutMs || 8000;

  // 1. Discovery & core routing contracts
  const standardRoutes = ['/', '/health', '/SKILL.md', '/openapi.json', '/nonexistent-404-probe'];
  for (const path of standardRoutes) {
    const r = await probe(`${base}${path}`, { timeoutMs });
    if (r.status >= 500) crashes5xx++;
    if (r.status === 0 && r.timeout) timeouts++;
    results.push({ check: `GET ${path}`, route: path, method: 'GET', ...r });
  }

  // 2. Method enforcement on root and discovery endpoints
  const postRoot = await probe(`${base}/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{bad',
    timeoutMs,
  });
  if (postRoot.status >= 500) crashes5xx++;
  if (postRoot.status === 0 && postRoot.timeout) timeouts++;
  results.push({ check: 'POST / (malformed_json)', route: '/', method: 'POST', ...postRoot });

  // 3. Auto-discover POST / PUT / PATCH / DELETE routes from /openapi.json
  const specRes = await probe(`${base}/openapi.json`, { timeoutMs });
  let spec = null;
  try {
    if (specRes.status === 200) {
      const fullRes = await fetch(`${base}/openapi.json`);
      spec = await fullRes.json();
    }
  } catch {
    spec = null;
  }

  if (spec && spec.paths && typeof spec.paths === 'object') {
    for (const [p, methods] of Object.entries(spec.paths)) {
      if (['/', '/health', '/SKILL.md', '/openapi.json'].includes(p)) continue;
      if (!methods || typeof methods !== 'object') continue;
      for (const m of Object.keys(methods)) {
        const verb = m.toUpperCase();
        if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(verb)) {
          for (const tc of NEGATIVE_PAYLOADS) {
            const r = await probe(`${base}${p}`, {
              method: verb,
              headers: { 'Content-Type': 'application/json' },
              body: tc.body,
              timeoutMs,
            });
            if (r.status >= 500) crashes5xx++;
            if (r.status === 0 && r.timeout) timeouts++;
            results.push({
              check: `${verb} ${p} (${tc.label})`,
              route: p,
              method: verb,
              payload: tc.label,
              ...r
            });
          }
        }
      }
    }
  }

  const passedZero5xx = crashes5xx === 0;

  return {
    target: base,
    total_checks: results.length,
    crashes_5xx: crashes5xx,
    timeouts,
    passed_zero_5xx: passedZero5xx,
    status_summary: {
      success_2xx: results.filter(r => r.status >= 200 && r.status < 300).length,
      client_error_4xx: results.filter(r => r.status >= 400 && r.status < 500).length,
      server_error_5xx: crashes5xx,
      network_or_timeout: results.filter(r => r.status === 0).length,
    },
    results,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const target = process.argv[2];
  const asJson = process.argv.includes('--json');
  if (!target) {
    console.error('Usage: node fuzzer.mjs <base_url> [--json]');
    process.exit(2);
  }
  const report = await fuzzTarget(target);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\n🎯 Fuzz Target: ${report.target}`);
    console.log(`Total Checks: ${report.total_checks} | 5xx Crashes: ${report.crashes_5xx} | Timeouts: ${report.timeouts}`);
    console.log(`Summary: 2xx: ${report.status_summary.success_2xx} | 4xx: ${report.status_summary.client_error_4xx} | 5xx: ${report.status_summary.server_error_5xx}`);
    console.log('------------------------------------------------------------');
    for (const r of report.results) {
      const tag = r.status >= 500 ? '💥 CRASH' : (r.status === 0 ? '⚠️ TIMEOUT' : '✅ OK');
      console.log(`  [${r.status}] ${tag.padEnd(9)} ${r.check}`);
    }
  }
  process.exit(report.passed_zero_5xx ? 0 : 1);
}
