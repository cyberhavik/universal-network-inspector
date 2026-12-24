// Run with Node, puppeteer-core and Firefox against the compiled native dashboard.
const puppeteer = require("puppeteer-core");
const { execFileSync } = require("node:child_process");
const assert = require("node:assert/strict");
const { mkdtempSync } = require("node:fs");
const env = {
  ...process.env,
  XDG_RUNTIME_DIR: mkdtempSync("/tmp/uni-firewall-"),
};
const run = (...args) =>
  execFileSync(process.env.UNI_BINARY || "./target/release/uni", args, {
    encoding: "utf8",
    env,
    timeout: 8000,
  });
(async () => {
  let browser;
  try {
    run("start", "--limited", "--no-browser");
    browser = await puppeteer.launch({
      browser: "firefox",
      executablePath: process.env.FIREFOX || "/usr/bin/firefox",
      headless: true,
    });
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(run("url").trim());
    await page.waitForSelector("tbody tr");
    await page.click("#pause");
    await page.evaluate(() =>
      [...document.querySelectorAll("nav button")]
        .find((b) => b.textContent === "Firewall")
        .click(),
    );
    await page.waitForSelector("#coverage button", { timeout: 42000 });
    assert.equal(
      await page.$eval("#health", (n) => n.textContent === "Unavailable"),
      false,
    );
    console.log("Live firewall table loaded");
    await page.evaluate(() => {
      const counts = {
        nft: 844,
        "iptables-save": 46,
        "ip6tables-save": 29,
        "iptables-legacy-save": -1,
        "ip6tables-legacy-save": -1,
        "firewalld live zones": 257,
        "firewalld live policies": 158,
        "firewalld live direct": 0,
        "firewalld saved zones": 257,
        "firewalld saved policies": 158,
        "firewalld saved direct": 0,
        ufw: -1,
      };
      const data = Object.entries(counts).flatMap(([Backend, n]) =>
        Array.from({ length: Math.max(n, 1) }, (_, i) => ({
          Backend,
          State: n < 0 ? "Unavailable" : n === 0 ? "Empty" : "Observed",
          Line: n > 0 ? i + 1 : 0,
          "Rule or output":
            n < 0
              ? "tool not installed"
              : n === 0
                ? "No output"
                : "fixture " + i,
        })),
      );
      const orig = window.fetch;
      window.fetch = (url, ...args) =>
        url === "/api/firewall"
          ? Promise.resolve(
              new Response(JSON.stringify({ data, at: Date.now() / 1000 })),
            )
          : orig(url, ...args);
    });
    await page.select("#fwMode", "raw");
    await page.click("#refresh");
    await page.waitForFunction(
      () => document.querySelector("tbody").textContent.includes("fixture"),
      { timeout: 5000 },
    );
    assert.equal(await page.$$eval("tbody tr", (r) => r.length), 20);
    assert.equal(await page.$eval("#export", (b) => b.disabled), false);
    assert.match(
      await page.$eval("#fwSummary", (n) => n.textContent),
      /3 not installed/,
    );
    assert.match(await page.$eval("#count", (n) => n.textContent), /of 1749$/);
    await page.click("#coverage button:first-child");
    assert.match(await page.$eval("#count", (n) => n.textContent), /of 844$/);
    await page.click("#next");
    assert.match(await page.$eval("#count", (n) => n.textContent), /^21/);
    await page.click("#coverage button:last-child");
    assert.match(
      await page.$eval("#fwSource", (n) => n.textContent),
      /tool not installed/,
    );
    await page.click("#coverage button:last-child");
    assert.equal(await page.$eval("#backend", (n) => n.value), "");
    assert.deepEqual(errors, []);
    console.log(
      "Mixed sources, filtering, pagination and export availability passed",
    );
  } finally {
    await browser?.close();
    run("stop");
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
