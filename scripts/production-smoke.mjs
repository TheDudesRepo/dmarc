import assert from "node:assert/strict";
const origin = "https://dmarc.cresswell.rocks";
async function request(path, body) {
  const response = await fetch(origin + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { accept: "application/json", ...(body === undefined ? {} : { "content-type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(45000),
    redirect: "error",
  });
  const contentType = response.headers.get("content-type") || "";
  console.log(path + ": HTTP " + response.status + " " + contentType);
  assert.match(contentType, /application\/json/i, "API must return JSON, not the SPA or a Cloudflare error page");
  const value = await response.json();
  assert.ok(response.ok, JSON.stringify(value).slice(0, 1000));
  return value;
}
const tests = [
  ["health", async () => {
    const health = await request("/api/health");
    assert.equal(health.status, "ok");
    assert.equal(health.service, "cresswell-security-lab");
    console.log("Deployment:", health.deploymentId, "API version:", health.version);
  }],
  ["email", async () => {
    const result = await request("/api/scan", { domain: "example.com" });
    assert.equal(result.domain, "example.com");
    assert.ok(result.checks && ["dmarc","spf","dkim","transport","dns"].every(key => result.checks[key]?.status), "Email checks missing");
  }],
  ["DNS", async () => {
    const result = await request("/api/lookup", { name: "example.com", type: "A" });
    assert.equal(result.type, "A");
    assert.ok(Array.isArray(result.records) && result.records.length > 0, "Expected A records");
  }],
  ["DNS surface", async () => {
    const result = await request("/api/dns-snapshot", { domain: "example.com" });
    assert.equal(result.domain, "example.com");
    assert.ok(Array.isArray(result.groups) && result.groups.length > 0, "DNS inventory missing");
  }],
  ["local IP arithmetic", async () => {
    const result = await request("/api/ip-network", { input: "192.0.2.0/24" });
    assert.equal(result.canonical, "192.0.2.0/24");
  }],
];
const outcomes = await Promise.allSettled(tests.map(async ([name, run]) => {
  try { await run(); console.log("PASS", name); }
  catch (error) { console.error("FAIL", name, error.message); throw error; }
}));
if (outcomes.some(result => result.status === "rejected")) process.exitCode = 1;
