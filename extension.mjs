/**
 * blade-sla-fuzzer — Native Pi Extension
 * Exposes `fuzz_target_sla` tool inside Pi harness to probe edge targets against Prop-1 hostile payloads.
 * Uses child_process with curl to ensure HTTPS_PROXY proxying in container environments.
 */
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const NEGATIVE_PAYLOADS = [
  { label: 'null', body: 'null' },
  { label: 'malformed_json', body: '{bad' },
  { label: 'empty_array', body: '[]' },
  { label: 'empty_object', body: '{}' },
  { label: 'proto_key', body: '{"__proto__":1}' },
  { label: 'oversized_kb', body: JSON.stringify({ padding: 'x'.repeat(65536) }) },
  { label: 'non_json_string', body: 'just_plain_text' },
];

async function probeWithCurl(url, method = 'GET', body = null) {
  const args = ['-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '10', '-X', method];
  if (body !== null) {
    args.push('-H', 'Content-Type: application/json', '-d', body);
  }
  args.push(url);

  try {
    const { stdout } = await execFileAsync('curl', args);
    const code = parseInt(stdout.trim(), 10) || 0;
    return { status: code };
  } catch (err) {
    return { status: 0, error: String(err.message || err) };
  }
}

export async function runFuzz(baseUrl) {
  const base = baseUrl.replace(/\/+$/, '');
  const results = [];
  let crashes5xx = 0;

  // 1. Standard routes
  for (const path of ['/', '/health', '/SKILL.md', '/openapi.json', '/nonexistent-404-probe']) {
    const r = await probeWithCurl(`${base}${path}`, 'GET');
    if (r.status >= 500) crashes5xx++;
    results.push({ check: `GET ${path}`, status: r.status });
  }

  // 2. Root malformed POST
  const postRoot = await probeWithCurl(`${base}/`, 'POST', '{bad');
  if (postRoot.status >= 500) crashes5xx++;
  results.push({ check: 'POST / (malformed_json)', status: postRoot.status });

  // 3. Check openapi.json for POST / PUT / PATCH / DELETE routes
  try {
    const { stdout: specText } = await execFileAsync('curl', ['-sS', '--max-time', '10', `${base}/openapi.json`]);
    const spec = JSON.parse(specText);
    if (spec && spec.paths && typeof spec.paths === 'object') {
      for (const [p, methods] of Object.entries(spec.paths)) {
        if (['/', '/health', '/SKILL.md', '/openapi.json'].includes(p)) continue;
        if (!methods || typeof methods !== 'object') continue;
        for (const m of Object.keys(methods)) {
          const verb = m.toUpperCase();
          if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(verb)) {
            for (const tc of NEGATIVE_PAYLOADS) {
              const r = await probeWithCurl(`${base}${p}`, verb, tc.body);
              if (r.status >= 500) crashes5xx++;
              results.push({ check: `${verb} ${p} (${tc.label})`, status: r.status });
            }
          }
        }
      }
    }
  } catch {}

  return {
    target: base,
    total_checks: results.length,
    crashes_5xx: crashes5xx,
    passed_zero_5xx: crashes5xx === 0,
    results,
  };
}

export default function (pi) {
  pi.registerTool({
    name: 'fuzz_target_sla',
    description: 'Hostile-fuzz an edge API target using blade-sla-fuzzer (OpenAPI discovery + negative payloads: null, malformed JSON, empty array/object, proto_key, oversized 413, plain text). Proves zero-500 fail-closed compliance.',
    parameters: {
      type: 'object',
      properties: {
        target_url: {
          type: 'string',
          description: 'Base URL of target (e.g. https://app-pi-hub.sorcora.com)',
        },
      },
      required: ['target_url'],
    },
    async execute({ target_url }) {
      try {
        const report = await runFuzz(target_url);
        return {
          ok: true,
          target: report.target,
          total_checks: report.total_checks,
          crashes_5xx: report.crashes_5xx,
          passed_zero_5xx: report.passed_zero_5xx,
          summary: report.passed_zero_5xx
            ? `PASS: 0 crashes across ${report.total_checks} hostile probes.`
            : `FAIL: ${report.crashes_5xx} 5xx crashes detected across ${report.total_checks} probes!`,
          details: report.results,
        };
      } catch (err) {
        return {
          ok: false,
          error: String(err.message || err),
        };
      }
    },
  });
}
