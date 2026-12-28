import test from "node:test";
import assert from "node:assert/strict";
import worker, { isBlockedHost, validateTargetUrl, scoreProbes } from "../worker.js";

test("OPTIONS preflight returns 204 with CORS headers", async () => {
  const res = await worker.fetch(new Request("https://chaos.local/api/probe", { method: "OPTIONS" }));
  assert.equal(res.status, 204);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  assert.equal(res.headers.get("access-control-allow-methods"), "GET, POST, OPTIONS");
});

test("Contract routes /health, /SKILL.md, and /openapi.json serve valid specifications", async () => {
  const health = await worker.fetch(new Request("https://chaos.local/health"));
  assert.equal(health.status, 200);
  const healthJson = await health.json();
  assert.equal(healthJson.status, "ok");
  assert.equal(healthJson.service, "chaosprobe");

  const skill = await worker.fetch(new Request("https://chaos.local/SKILL.md"));
  assert.equal(skill.status, 200);
  assert.ok((await skill.text()).includes("ChaosProbe"));

  const openapi = await worker.fetch(new Request("https://chaos.local/openapi.json"));
  assert.equal(openapi.status, 200);
  const openapiJson = await openapi.json();
  assert.equal(openapiJson.openapi, "3.1.0");
  assert.ok(openapiJson.paths["/api/probe"]);
});

test("UI root / serves valid HTML with security-conscious styling", async () => {
  const root = await worker.fetch(new Request("https://chaos.local/"));
  assert.equal(root.status, 200);
  assert.equal(root.headers.get("content-type"), "text/html; charset=utf-8");
  const html = await root.text();
  assert.ok(html.includes("<!doctype html>"));
  assert.ok(html.includes("ChaosProbe"));
});

test("SSRF guard comprehensive negative boundaries", () => {
  const blocked = [
    "http://127.0.0.1/probe",
    "http://127.0.0.2:8000/",
    "http://10.0.0.1/",
    "http://10.255.255.255/api",
    "http://172.16.0.1/",
    "http://172.31.255.255/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://0.0.0.0:8080/",
    "http://localhost/",
    "http://localhost:8080/",
    "http://foo.local/",
    "http://service.internal/",
    "ftp://example.com/file",
    "gopher://example.com/",
    "javascript:alert(1)"
  ];

  for (const url of blocked) {
    const res = validateTargetUrl(url);
    assert.equal(res.ok, false, `Expected ${url} to be blocked by SSRF filter`);
  }
});

test("API probe input validation and bounds checking", async () => {
  // Body is null or non-object JSON
  const rNull = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "null"
    })
  );
  assert.equal(rNull.status, 400);
  const rNullJson = await rNull.json();
  assert.equal(rNullJson.error, "invalid_json");

  // Body is array
  const rArray = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "[]"
    })
  );
  assert.equal(rArray.status, 400);
  const rArrayJson = await rArray.json();
  assert.equal(rArrayJson.error, "invalid_json");

  // Missing URL property
  const rMissing = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ burst: 3 })
    })
  );
  assert.equal(rMissing.status, 400);
  const rMissingJson = await rMissing.json();
  assert.equal(rMissingJson.error, "invalid_url");

  // SSRF target in body
  const rSsrf = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "http://127.0.0.1:8080" })
    })
  );
  assert.equal(rSsrf.status, 400);
  const rSsrfJson = await rSsrf.json();
  assert.equal(rSsrfJson.error, "ssrf_blocked");

  // Oversized body > 2048 bytes returns 413
  const rLarge = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com", pad: "a".repeat(2500) })
    })
  );
  assert.equal(rLarge.status, 413);
  const rLargeJson = await rLarge.json();
  assert.equal(rLargeJson.error, "payload_too_large");
});

test("scoreProbes scoring algorithm invariants", () => {
  // Perfect run
  const perfect = scoreProbes(
    [
      { name: "baseline_get", ok: true, status: 200, ms: 20, stack_leak: false },
      { name: "malformed_json_post", ok: true, status: 400, ms: 25, stack_leak: false },
      { name: "oversize_128kb_post", ok: true, status: 413, ms: 30, stack_leak: false },
      { name: "unknown_route_404", ok: true, status: 404, ms: 22, stack_leak: false },
      { name: "empty_body_post", ok: true, status: 400, ms: 24, stack_leak: false }
    ],
    [
      { ok: true, status: 200, ms: 25 },
      { ok: true, status: 200, ms: 26 },
      { ok: true, status: 200, ms: 28 },
      { ok: true, status: 200, ms: 30 }
    ]
  );
  assert.equal(perfect.score, 100);
  assert.equal(perfect.grade, "A");
  assert.equal(perfect.five_hundred_count, 0);
  assert.equal(perfect.stack_leak_detected, false);
  assert.equal(perfect.baseline_unreachable, false);

  // Severe crashes & stack leak run
  const crashed = scoreProbes(
    [
      { name: "baseline_get", ok: true, status: 200, ms: 100, stack_leak: false },
      { name: "malformed_json_post", ok: true, status: 500, ms: 120, stack_leak: true },
      { name: "oversize_128kb_post", ok: true, status: 500, ms: 110, stack_leak: false },
      { name: "unknown_route_404", ok: true, status: 404, ms: 90, stack_leak: false },
      { name: "empty_body_post", ok: false, error: "timeout_5000ms", ms: 5001, stack_leak: false }
    ],
    [
      { ok: true, status: 500, ms: 150 },
      { ok: false, error: "network_err", ms: 200 }
    ]
  );
  assert.equal(crashed.five_hundred_count, 3);
  assert.equal(crashed.stack_leak_detected, true);
  assert.ok(crashed.score < 40);
  assert.equal(crashed.grade, "F");
});
