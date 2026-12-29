import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
const server = spawn(
  ".venv/bin/python",
  [
    "-c",
    `import tempfile, uvicorn
from backend import main
with tempfile.TemporaryDirectory() as d:
 main.DB=d+'/test.db'
 uvicorn.run(main.app,host='127.0.0.1',port=8195)`,
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
let browser;
try {
  await new Promise((resolve, reject) => {
    server.stderr.on("data", (s) => {
      if (s.toString().includes("Uvicorn running")) resolve();
      else console.log(s.toString());
    });
    server.on("exit", () => reject(Error("Server stopped")));
  });
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || "/usr/bin/chromium",
  });
  const page = await browser.newPage({
    viewport: { width: 1366, height: 900 },
  });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const click = (s) => page.getByText(s, { exact: true }).first().click();
  const url = "http://127.0.0.1:8195";
  await page.goto(url);
  await page.waitForSelector(".emptyStart"); await page.setInputFiles("input[type=file]", "samples/otrf-day1.json");
  await page.waitForSelector(".chosen");
  await page.screenshot({ path: "/tmp/redtrace-ui.png" });
  assert.equal(await page.locator(".lane").count(), 2);
  assert.equal(await page.locator(".columns strong").count(), 7);
  assert(
    (await page.locator('path[marker-end][stroke-dasharray="5 4"]').count()) >
      0,
  );
  assert(
    (await page.locator('path[marker-end][stroke="#62d6bb"]').count()) > 0,
  );
  await page.locator(".tech").filter({ hasText: "T1021.002" }).click();
  assert.equal(await page.locator(".proof option").count(), 12);
  await page.selectOption(".proof", { index: 1 });
  await page.getByText("Detection guidance").waitFor();
  await click("Timeline");
  await click("Hide noise");
  assert.equal(await page.locator("button.entry").count(), 30);
  await click("Hide noise");
  await page.setInputFiles("input[type=file]", "samples/otrf.json");
  await page.getByText("otrf.json", { exact: false }).first().waitFor();
  await click("Timeline");
  await page.fill("input:not([hidden])", "net.exe");
  assert.equal(await page.locator("button.entry").count(), 1);
  await page.fill("input:not([hidden])", "");
  await click("Process tree");
  await page.waitForSelector("canvas");
  await click("Fit to view");
  await page.selectOption('[aria-label="Select process"]', "2");
  await page.getByText("#003").waitFor();
  await page.selectOption('[aria-label="Tactic"]', "discovery");
  await page.selectOption('[aria-label="Tactic"]', "");
  await click("Timeline");
  await page.setInputFiles("input[type=file]", "samples/security.csv");
  await page.getByText("security.csv", { exact: false }).first().waitFor();
  await page.reload();
  await page.waitForSelector(".emptyStart"); await page.setInputFiles("input[type=file]", "samples/security.csv");
  await page.waitForSelector(".chosen");
  for (const format of ["Markdown", "JSON"]) {
    await click("Export");
    const promise = page.waitForEvent("download");
    await click(format);
    const contents = await readFile(await (await promise).path(), "utf8");
    assert(contents.includes("T1033"));
    if (format === "JSON") assert.equal(JSON.parse(contents).events.length, 3);
  }
  await page.setViewportSize({ width: 375, height: 812 });
  await page.setInputFiles("input[type=file]", {
    name: "test.json",
    mimeType: "application/json",
    buffer: Buffer.from(
      JSON.stringify({
        EventID: 1,
        UtcTime: "2025-02-01T00:00:00Z",
        Image: "<img src=x onerror=alert(1)>",
      }),
    ),
  });
  await page.getByText("test.json", { exact: false }).first().waitFor();
  await click("Raw log");
  assert((await page.locator("pre").first().innerText()).includes("<img"));
  assert.equal(await page.locator("img").count(), 0);
  assert(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  for (const [file, data, status] of [
    ["a.json", "{}", 422],
    ["a.exe", "x", 415],
    ["a.json", "x".repeat(5242881), 413],
  ]) {
    const r = await page.request.post(url + "/api/upload?filename=" + file, {
      data,
      headers: { "Content-Type": "application/json" },
    });
    assert.equal(r.status(), status);
  }
  assert.deepEqual(errors, []);
  console.log("Browser OK");
} finally {
  await browser?.close();
  server.kill();
}
