import test from "node:test";
import assert from "node:assert/strict";
import worker, { validateTargetUrl, scoreProbes } from "./worker.js";

test("SSRF and invalid URLs are blocked fail-closed", () => {
  assert.equal(validateTargetUrl("http://127.0.0.1:8080/health").ok, false);
  assert.equal(validateTargetUrl("http://169.254.169.254/latest").ok, false);
  assert.equal(validateTargetUrl("http://localhost:3000").ok, false);
  assert.equal(validateTargetUrl("http://localhost.:3000").ok, false);
  assert.equal(validateTargetUrl("ftp://example.com").ok, false);
  assert.equal(validateTargetUrl("https://httpbin.org/anything").ok, true);
});

test("API returns 400, 404, 413 cleanly with zero 500s", async () => {
  const r404 = await worker.fetch(new Request("https://chaos.local/nope"));
  assert.equal(r404.status, 404);

  const r400 = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      body: "{bad"
    })
  );
  assert.equal(r400.status, 400);

  const r413 = await worker.fetch(
    new Request("https://chaos.local/api/probe", {
      method: "POST",
      body: "a".repeat(2500)
    })
  );
  assert.equal(r413.status, 413);
});

test("scoreProbes penalizes 500s and stack leaks", () => {
  const res = scoreProbes(
    [
      { ok: true, status: 200, ms: 50, stack_leak: false },
      { ok: true, status: 500, ms: 80, stack_leak: true }
    ],
    [{ ok: true, status: 200, ms: 40 }]
  );
  assert.equal(res.five_hundred_count, 1);
  assert.equal(res.stack_leak_detected, true);
  assert.ok(res.score < 70);

  const dead = scoreProbes(
    [{ name: "baseline_get", ok: true, status: 404, ms: 40, stack_leak: false, snippet: "error code: 1042" }],
    []
  );
  assert.equal(dead.baseline_unreachable, true);
  assert.ok(dead.score <= 65);
});
