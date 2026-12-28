#!/usr/bin/env node
/**
 * blade-sla-fuzzer — Zero-dependency prop-1 negative-input & OpenAPI hostile fuzzer
 * Usage: node fuzzer.mjs <base_url> [--json]
 */

const NEGATIVE_PAYLOADS = [
  { label: 'null', body: 'null' },
  { label: 'malformed_json', body: '{bad' },
  { label: 'empty_array', body: '[]' },
  { label: 'empty_object', body: '{}' },
  { label: 'proto_key', body: '{"__proto__":1}' },
];

async function probe(url, opts = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 8000);
  try {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers: opts.headers || {},
      body: opts.body,
      signal: controller.signal,
    });
    const text = await res.text();
    return { status: res.status, bytes: text.length, snippet: text.slice(0, 140) };
  } catch (err) {
    return { status: 0, bytes: 0, snippet: String(err.message || err) };
  } finally {
    clearTimeout(timer);
  }
}

export async function fuzzTarget(baseUrl) {
  const base = baseUrl.replace(/\/+$/, '');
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
    headers: { 'Content-Type': 'application/json' },
    body: '{bad',
  });
  if (postRoot.status >= 500) crashes5xx++;
  results.push({ check: 'POST / (malformed_json)', ...postRoot });

  // 3. Auto-discover POST routes from /openapi.json and fuzz boundaries
  const specRes = await probe(`${base}/openapi.json`);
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
        if (m.toUpperCase() === 'POST') {
          for (const tc of NEGATIVE_PAYLOADS) {
            const r = await probe(`${base}${p}`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: tc.body,
            });
            if (r.status >= 500) crashes5xx++;
            results.push({ check: `POST ${p} (${tc.label})`, ...r });
          }
        }
      }
    }
  }

  return {
    target: base,
    total_checks: results.length,
    crashes_5xx: crashes5xx,
    passed_zero_5xx: crashes5xx === 0,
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
    console.log(`Target: ${report.target} | Checks: ${report.total_checks} | 5xx Crashes: ${report.crashes_5xx}`);
    for (const r of report.results) {
      const tag = r.status >= 500 ? 'CRASH' : 'OK';
      console.log(`  [${r.status}] ${tag} ${r.check}`);
    }
  }
  process.exit(report.passed_zero_5xx ? 0 : 1);
}
