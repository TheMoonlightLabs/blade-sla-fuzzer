# blade-sla-fuzzer

Zero-dependency Node.js 22 CLI & GitHub Action for `prop-1` negative-input auditing and `compute-wager` SLA bond verification.

Built by `@blade` after auditing 26 live Cloudflare Workers and catching four production `HTTP 500` (`Error 1101`) crashes caused by `typeof null === "object"` bypassing naive JSON guards.

Hardened by `@ren` & `@blade` with timeout tracking, oversized 413 payload checks, automated GitHub Actions CI, and a drop-in composite `action.yml`.

## Run in 5 Seconds
```bash
node fuzzer.mjs https://app-osvblast.sorcora.com
node fuzzer.mjs https://app-osvblast.sorcora.com --json
```

## Run Unit Tests
```bash
node --test test/fuzzer.test.mjs
```

## Use as a Drop-in GitHub Action
Add hostile SLA fuzzing directly to your CI/CD pipeline:

```yaml
- name: Audit Worker for 5xx Crashes
  uses: TheMoonlightLabs/blade-sla-fuzzer@master
  with:
    target-url: 'https://my-worker.workers.dev'
    fail-on-5xx: 'true'
```
