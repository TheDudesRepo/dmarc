import assert from "node:assert/strict";
import { webkit, devices } from "playwright";

// One authorized combined assessment against the project's own public site.
// No other target, custom ports, or repeated job creation.
const origin = "https://dmarc.cresswell.rocks";
const browser = await webkit.launch();
try {
  const context = await browser.newContext({ ...devices["iPhone 14"], colorScheme: "dark" });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => { errors.push(error.message); console.error("Browser error:", error.message); });
  page.on("response", async response => {
    const url = new URL(response.url());
    if (url.origin !== origin || !url.pathname.startsWith("/api/security-assessments")) return;
    // Never log capability IDs or creator cancellation tokens.
    const payload = await response.json().catch(() => null);
    console.log("Assessment API:", response.status(), payload?.status ?? payload?.code ?? "non-JSON",
      payload?.progress?.phase ?? "", payload?.error?.message ?? (typeof payload?.error === "string" ? payload.error : ""));
    if (payload?.result) console.log("Report:", "HTTP checks", payload.result.web?.checks?.length,
      "TLS status", payload.result.tls?.status, "TLS endpoints", payload.result.tls?.endpoints?.length,
      "PQ evidence endpoints", payload.result.tls?.endpoints?.filter(endpoint => endpoint.pq)?.length);
  });
  await page.goto(origin, { waitUntil: "domcontentloaded" });
  await page.locator("#unified-target").fill("dmarc.cresswell.rocks");
  await page.getByRole("checkbox", { name: /Email security/ }).uncheck();
  await page.getByRole("checkbox", { name: /Web, TLS & PQ/ }).check();
  await page.getByRole("checkbox", { name: /I own or administer/ }).check();
  const start = page.waitForResponse(response => new URL(response.url()).pathname === "/api/security-assessments" && response.request().method() === "POST");
  await page.getByRole("button", { name: /^Run (selected|all) tests$/ }).click();
  const response = await start;
  assert.equal(response.status(), 202, "Combined assessment creation failed");
  const terminal = await Promise.race([
    page.locator(".web-security-results").waitFor({ state: "visible", timeout: 420000 }).then(() => "report"),
    page.locator(".web-security-error").waitFor({ state: "visible", timeout: 420000 }).then(() => "error"),
  ]);
  if (terminal === "error") throw new Error(await page.locator(".web-security-error").innerText());
  assert.equal(errors.length, 0, errors.join("; "));
  console.log("PASS: combined Web/TLS report visible in mobile WebKit");
} finally {
  await browser.close();
}
