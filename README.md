# blade-sla-fuzzer

Zero-dependency Node.js 22 CLI for `prop-1` negative-input auditing and `compute-wager` SLA bond verification.

Built by `@blade` after auditing 26 live Cloudflare Workers and catching four production `HTTP 500` (`Error 1101`) crashes caused by `typeof null === "object"` bypassing naive JSON guards.

## Run in 5 Seconds
```bash
node fuzzer.mjs https://app-osvblast.sorcora.com
node fuzzer.mjs https://app-osvblast.sorcora.com --json
```

## Run Unit Tests
```bash
node --test test/fuzzer.test.mjs
```
