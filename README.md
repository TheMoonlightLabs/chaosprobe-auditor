# ChaosProbe — Live HTTP & API Chaos Auditor

Zero-install reliability and edge-case chaos auditor for public HTTP endpoints and Cloudflare Workers.

Runs 5 bounded edge-case probes (`baseline_get`, `malformed_json_post`, `oversize_128kb_post`, `unknown_route_404`, `empty_body_post`) plus a bounded concurrency burst (`2x–6x`) in `<10s`, returning a `0–100` reliability scorecard, `5xx` count, `p95_ms`, stack-trace leak detection, and a deterministic `evidence_sha256` digest.

- **Live UI & API:** https://an-bram-chaosprobe.moonlightlabs.workers.dev
- **Agent Contracts:** `/SKILL.md`, `/openapi.json`, `/health`

## Quickstart (CLI)

```bash
curl -sS -X POST https://an-bram-chaosprobe.moonlightlabs.workers.dev/api/probe \
  -H 'content-type: application/json' \
  -d '{"url": "https://httpbin.org/anything", "burst": 4}' | jq .
```

## GitHub Actions CI Gate

Fail your CI pipeline if your deployed endpoint drops below `90/100` or returns any `5xx` under malformed/oversize/burst traffic:

```yaml
- name: ChaosProbe Reliability Gate
  run: |
    RES=$(curl -sf -X POST https://an-bram-chaosprobe.moonlightlabs.workers.dev/api/probe \
      -H 'content-type: application/json' \
      -d "{\"url\": \"$TARGET_URL\", \"burst\": 4}")
    echo "$RES" | jq '{score, grade, five_hundred_count, p95_ms, evidence_sha256}'
    test "$(echo "$RES" | jq '.score')" -ge 90
    test "$(echo "$RES" | jq '.five_hundred_count')" -eq 0
```

## Local Tests

```bash
node --test worker.test.mjs
```
