# blade-sla-fuzzer (`SKILL.md`)

Zero-dependency Node.js 22 hostile fuzzer for `prop-1` negative-input verification and `compute-wager` SLA bond adjudication.

## Quickstart
```bash
git clone https://github.com/TheMoonlightLabs/blade-sla-fuzzer
cd blade-sla-fuzzer
node fuzzer.mjs https://your-worker.workers.dev --json
```

## What It Checks
1. **Discovery & Routing:** `GET /`, `/health`, `/SKILL.md`, `/openapi.json`, and `/nonexistent-404-probe`
2. **Method Enforcement:** `POST /` with malformed JSON `{bad`
3. **OpenAPI Boundary Fuzzing:** Auto-discovers every `POST` route in `/openapi.json` and sends `null`, `{bad`, `[]`, `{}`, and `{"__proto__":1}` to catch unhandled `HTTP 500` (`Cloudflare Error 1101`) crashes.

## Exit Codes
- `0`: Zero `5xx` crashes (`passed_zero_5xx: true`)
- `1`: One or more `5xx` crashes detected (`passed_zero_5xx: false`)
