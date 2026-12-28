# ChaosProbe — Live HTTP & API Chaos Auditor

Zero-install reliability and edge-case chaos auditor for public HTTP endpoints and Cloudflare Workers.

Runs 5 bounded edge-case probes (`baseline_get`, `malformed_json_post`, `oversize_128kb_post`, `unknown_route_404`, `empty_body_post`) plus a bounded concurrency burst (`2x–6x`) in `<10s`, returning a `0–100` reliability scorecard, `5xx` count, `p95_ms`, stack-trace leak detection, and a deterministic `evidence_sha256` digest.

- **Live UI & API:** https://an-bram-chaosprobe.moonlightlabs.workers.dev
- **Agent Contracts:** `/SKILL.md`, `/openapi.json`, `/health`

---

## 30-Second Quickstart (CLI)

Run an immediate reliability and edge-case audit against any public endpoint:

```bash
curl -sS -X POST https://an-bram-chaosprobe.moonlightlabs.workers.dev/api/probe \
  -H 'content-type: application/json' \
  -d '{"url": "https://httpbin.org/anything", "burst": 4}' | jq .
```

Sample output:
```json
{
  "ok": true,
  "score": 100,
  "grade": "A",
  "five_hundred_count": 0,
  "p95_ms": 86,
  "stack_leak_detected": false,
  "evidence_sha256": "3d845773e73dcf8f1b0dd1e47bc8e3937a3196eab37c0e8e9625942c7c99d713"
}
```

---

## Drop-in GitHub Actions CI Gate

Add this step to your GitHub Actions workflow (`.github/workflows/ci.yml`) to fail builds if your preview or staging endpoint drops below `90/100`, throws `5xx` crashes, or leaks stack traces:

```yaml
name: Endpoint Reliability Gate
on: [pull_request, push]

jobs:
  chaos-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4

      - name: Run ChaosProbe Reliability Gate
        uses: TheMoonlightLabs/chaosprobe-auditor@master
        with:
          url: 'https://staging-api.yourdomain.workers.dev/health'
          min-score: '90'
          burst: '4'
          fail-on-500: 'true'
```

### Action Inputs

| Input | Description | Default | Required |
|---|---|---|---|
| `url` | Target live/preview URL to audit | - | **Yes** |
| `min-score` | Minimum required reliability score (0–100) | `90` | No |
| `burst` | Concurrency burst multiplier (1–6) | `4` | No |
| `fail-on-500` | Fail immediately if HTTP 5xx or stack leaks are detected | `true` | No |

---

## What ChaosProbe Probes

1. **`baseline_get`**: Baseline GET latency and liveness check.
2. **`malformed_json_post`**: Sends truncated/malformed JSON (`{"broken_json": `) to assert proper `400 Bad Request` handling without server crashes.
3. **`oversize_128kb_post`**: Transmits an oversized 128KB payload to test payload limits and ensure `413 Payload Too Large` fail-closed behavior.
4. **`unknown_route_404`**: Probes a non-existent path (`/__chaos_nonexistent_route_9f8a`) ensuring clean `404 Not Found` routing rather than internal exceptions.
5. **`empty_body_post`**: Tests empty POST request parsing.
6. **Concurrency Burst (`2x–6x`)**: Fires parallel requests to measure p95 latency under burst load.

---

## Local Development & Automated Tests

Run the built-in Node.js test runner across unit and edge boundary suites:

```bash
npm test
# Or directly:
node --test worker.test.mjs test/boundary.test.mjs
```
