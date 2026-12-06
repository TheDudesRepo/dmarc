import assert from "node:assert/strict";
import { chromium, webkit, devices } from "playwright";

const origin = "https://dmarc.cresswell.rocks";
const cases = [
  { name: "email", target: "example.com", checks: [/Email security/], api: ["/api/scan"], result: "#results" },
  { name: "exact DNS", target: "example.com", checks: [/DNS record/], api: ["/api/lookup"], result: ".dns-lookup-result" },
  { name: "DNS surface", target: "example.com", checks: [/DNS & OSINT/], api: ["/api/dns-snapshot", "/api/host-discovery"], result: ".dns-surface-results" },
  { name: "IP / subnet", target: "192.0.2.0/24", checks: [/IP \/ subnet/], api: ["/api/ip-network"], result: ".ip-tool-results" },
];
let failures = 0;
for (const [name, browserType, device] of [["Chromium", chromium, devices["Pixel 7"]], ["WebKit", webkit, devices["iPhone 14"]]]) {
  const browser = await browserType.launch();
  try {
    for (const test of cases) {
      const context = await browser.newContext({ ...device, colorScheme: "dark" });
      const page = await context.newPage();
      const seen = [];
      const errors = [];
      page.on("pageerror", error => errors.push(error.message));
      page.on("response", response => {
        const url = new URL(response.url());
        if (url.origin === origin && url.pathname.startsWith("/api/")) {
          seen.push({ path: url.pathname, status: response.status() });
          console.log(name, test.name, url.pathname, response.status());
        }
      });
      try {
        await page.goto(origin, { waitUntil: "domcontentloaded" });
        await page.locator("#unified-target").fill(test.target);
        const options = page.locator(".unified-test-option");
        for (const option of await options.all()) {
          const checkbox = option.getByRole("checkbox");
          if (await checkbox.isChecked() && await checkbox.isEnabled()) await checkbox.uncheck();
        }
        for (const check of test.checks) await page.getByRole("checkbox", { name: check }).check();
        await page.getByRole("button", { name: /^Run (selected|all) tests$/ }).click();
        await page.locator(test.result).waitFor({ state: "visible", timeout: 45000 });
        for (const api of test.api) assert.ok(seen.some(item => item.path === api && item.status === 200), "No successful " + api);
        assert.equal(errors.length, 0, errors.join("; "));
        console.log("PASS", name, test.name);
      } catch (error) {
        failures++;
        console.error("FAIL", name, test.name, error.message, JSON.stringify({ seen, errors }));
        console.error("Page alerts:", await page.getByRole("alert").allTextContents().catch(() => []));
      } finally { await context.close(); }
    }
  } finally { await browser.close(); }
}
if (failures) process.exitCode = 1;
