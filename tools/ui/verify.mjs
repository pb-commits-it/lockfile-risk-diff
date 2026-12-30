// Headless checks for the self-contained HTML report and the SVG plates.
//
// Usage: node tools/ui/verify.mjs --report <report.html> [--report ...] [--plate <plate.svg> ...]
//        [--shots <dir>] [--json <summary.json>] [--no-lighthouse]
//
// Gates (all must hold, in light and dark themes):
//   - 0 axe-core violations, 0px horizontal overflow, 0 console errors / CSP violations,
//     0 non-local requests, every visible control >= 44x44 CSS px, bundled fonts loaded;
//   - severity filter and theme toggle work;
//   - Lighthouse performance >= 0.95, accessibility = 1.00, best-practices = 1.00
//     (mobile and desktop presets);
//   - SVG plates: bundled WOFF2 faces embedded and loaded, every <text data-max-w> keeps
//     >= 8% horizontal headroom.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const reports = [];
const plates = [];
let shotsDir = null;
let jsonOut = null;
let lighthouseOn = true;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--report") reports.push(path.resolve(args[++i]));
  else if (a === "--plate") plates.push(path.resolve(args[++i]));
  else if (a === "--shots") shotsDir = path.resolve(args[++i]);
  else if (a === "--json") jsonOut = path.resolve(args[++i]);
  else if (a === "--no-lighthouse") lighthouseOn = false;
  else throw new Error(`unknown argument ${a}`);
}
assert.ok(reports.length + plates.length > 0, "nothing to verify");
if (shotsDir) fs.mkdirSync(shotsDir, { recursive: true });

const AXE_SRC = fs.readFileSync(path.join(HERE, "node_modules", "axe-core", "axe.min.js"), "utf8");
const FAMILIES = ["Instrument Serif", "Inter Tight", "LRD Mono"];
const VIEWPORTS = [
  [1440, 900],
  [1170, 800],
  [1024, 768],
  [1920, 1080],
  [390, 844],
];
const THEMES = ["light", "dark"];

function findChrome() {
  const candidates = [
    process.env.CHROME_BIN,
    "/usr/bin/google-chrome",
    "/opt/google/chrome/chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const c of candidates) if (fs.existsSync(c)) return c;
  throw new Error("Chrome not found; set CHROME_BIN");
}
const CHROME = findChrome();

// Loopback-only static server: serves exactly the files passed on the command line.
const routes = new Map();
[...reports, ...plates].forEach((f, i) => {
  routes.set(`/f${i}${path.extname(f)}`, f);
});
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  const file = routes.get(url.pathname);
  if (url.pathname === "/favicon.ico") {
    res.writeHead(204);
    res.end();
    return;
  }
  if (!file) {
    res.writeHead(404);
    res.end();
    return;
  }
  const mime = file.endsWith(".svg") ? "image/svg+xml" : "text/html; charset=utf-8";
  // Served the way any static host or CI artifact server would: gzip when the client asks.
  const body = fs.readFileSync(file);
  const gzip = /\bgzip\b/.test(req.headers["accept-encoding"] || "");
  res.writeHead(200, {
    "Content-Type": mime,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...(gzip ? { "Content-Encoding": "gzip", Vary: "Accept-Encoding" } : {}),
  });
  res.end(gzip ? zlib.gzipSync(body, { level: 9 }) : body);
});
await new Promise((r) => server.listen(0, "localhost", r));
const BASE = `http://localhost:${server.address().port}`;
const routeOf = (f) => [...routes.entries()].find(([, v]) => v === f)[0];

async function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = rej;
  });
  let id = 0;
  const pending = new Map();
  const listeners = new Map();
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) {
      const { res, rej } = pending.get(m.id);
      pending.delete(m.id);
      m.error ? rej(new Error(m.error.message)) : res(m.result);
    } else if (m.method && listeners.has(m.method)) {
      for (const fn of listeners.get(m.method)) fn(m.params);
    }
  };
  return {
    send: (method, params = {}) =>
      new Promise((res, rej) => {
        const mid = ++id;
        pending.set(mid, { res, rej });
        ws.send(JSON.stringify({ id: mid, method, params }));
      }),
    on: (method, fn) => {
      if (!listeners.has(method)) listeners.set(method, []);
      listeners.get(method).push(fn);
    },
    close: () => ws.close(),
  };
}

async function launch() {
  const userData = fs.mkdtempSync(path.join(os.tmpdir(), "lrd-ui-"));
  const proc = spawn(
    CHROME,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--hide-scrollbars",
      "--remote-debugging-port=0",
      `--user-data-dir=${userData}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error(`Chrome start timeout: ${buf}`)), 30000);
    proc.stderr.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(t);
        resolve(m[1]);
      }
    });
  });
  const port = Number(new URL(wsUrl).port);
  const browser = await cdp(wsUrl);
  const { targetId } = await browser.send("Target.createTarget", { url: "about:blank" });
  const page = await cdp(wsUrl.replace(/\/devtools\/browser\/.*/, `/devtools/page/${targetId}`));
  const evalJson = async (expression) => {
    const r = await page.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  const close = async () => {
    page.close();
    browser.close();
    proc.kill("SIGTERM");
    await new Promise((r) => {
      const t = setTimeout(() => {
        proc.kill("SIGKILL");
        r();
      }, 3000);
      proc.once("exit", () => {
        clearTimeout(t);
        r();
      });
    });
    fs.rmSync(userData, { recursive: true, force: true });
  };
  return { page, evalJson, close, port };
}

const summary = { chrome: CHROME, states: [], interactions: [], lighthouse: [], plates: [] };
const { page, evalJson, close, port } = await launch();
let consoleErrors = [];
let externalRequests = [];
page.on("Runtime.consoleAPICalled", (p) => {
  if (p.type === "error" || p.type === "warning") consoleErrors.push(p.args?.map((a) => a.value).join(" "));
});
page.on("Runtime.exceptionThrown", (p) => consoleErrors.push(p.exceptionDetails?.text));
page.on("Log.entryAdded", (p) => {
  if (p.entry.level === "error" || p.entry.level === "warning") consoleErrors.push(`${p.entry.source}: ${p.entry.text}`);
});
page.on("Network.requestWillBeSent", (p) => {
  const u = p.request.url;
  if (!u.startsWith(BASE) && !u.startsWith("data:") && u !== "about:blank") externalRequests.push(u);
});
await page.send("Page.enable");
await page.send("Runtime.enable");
await page.send("Network.enable");
await page.send("Log.enable");

async function load(url, w, h) {
  consoleErrors = [];
  externalRequests = [];
  await page.send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: w <= 480 });
  const loaded = new Promise((r) => page.on("Page.loadEventFired", r));
  await page.send("Page.navigate", { url });
  await loaded;
  await evalJson("document.fonts.ready.then(() => true)");
  await new Promise((r) => setTimeout(r, 80));
}

async function shot(name) {
  if (!shotsDir) return;
  const s = await page.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  fs.writeFileSync(path.join(shotsDir, name), Buffer.from(s.data, "base64"));
}

const METRICS = `(() => {
  const vis = (el) => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== "hidden" && cs.display !== "none"; };
  const controls = Array.from(document.querySelectorAll("button, a[href], summary, select, input, [role=button]"))
    .filter((el) => !el.classList.contains("skip") && vis(el));
  const undersized = controls.map((el) => { const r = el.getBoundingClientRect();
      return { tag: el.tagName, text: (el.textContent || "").trim().slice(0, 30), w: Math.round(r.width), h: Math.round(r.height) }; })
    .filter((c) => c.w < 44 || c.h < 44);
  const families = Array.from(new Set(Array.from(document.fonts).filter((f) => f.status === "loaded")
    .map((f) => f.family.replace(/^["']|["']$/g, "")))).sort();
  return {
    overflowPx: Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    theme: document.documentElement.getAttribute("data-theme"),
    controls: controls.length, undersized, families,
    offenders: Array.from(document.querySelectorAll("*"))
      .map((el) => ({ el, right: el.getBoundingClientRect().right + window.scrollX, sw: el.scrollWidth - el.clientWidth }))
      .filter((o) => o.right > window.innerWidth + 1 || (o.sw > 1 && getComputedStyle(o.el).overflowX === "visible" && o.el !== document.documentElement && o.el !== document.body))
      .slice(-5).map((o) => o.el.tagName + "." + o.el.className + " right=" + Math.round(o.right) + " sw=" + o.sw + ": " + (o.el.textContent || "").trim().slice(0, 60)),
  };
})()`;

for (const report of reports) {
  const route = routeOf(report);
  for (const [w, h] of VIEWPORTS) {
    for (const theme of THEMES) {
      await load(`${BASE}${route}?theme=${theme}&still=1`, w, h);
      const m = await evalJson(METRICS);
      await evalJson(`(() => { ${AXE_SRC}; return true; })()`);
      const axe = await evalJson(
        `axe.run(document, { resultTypes: ["violations"] }).then((r) => r.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })))`,
      );
      const tag = `${path.basename(report)} ${w}x${h} ${theme}`;
      assert.equal(m.theme, theme, `${tag}: theme flag not applied`);
      assert.equal(m.overflowPx, 0, `${tag}: horizontal overflow ${m.overflowPx}px ${JSON.stringify(m.offenders)}`);
      assert.deepEqual(axe, [], `${tag}: axe violations ${JSON.stringify(axe)}`);
      assert.deepEqual(m.undersized, [], `${tag}: controls under 44px ${JSON.stringify(m.undersized)}`);
      assert.deepEqual(consoleErrors, [], `${tag}: console errors ${JSON.stringify(consoleErrors)}`);
      assert.deepEqual(externalRequests, [], `${tag}: external requests ${JSON.stringify(externalRequests)}`);
      for (const fam of FAMILIES) assert.ok(m.families.includes(fam), `${tag}: font ${fam} not loaded (${m.families})`);
      if ((w === 1440 && h === 900) || (w === 390 && h === 844)) await shot(`${path.basename(report, ".html")}-${theme}-${w}x${h}.png`);
      summary.states.push({ report: path.basename(report), viewport: `${w}x${h}`, theme, overflowPx: 0, axeViolations: 0, controls: m.controls, consoleErrors: 0, externalRequests: 0 });
    }
  }

  // Interactions: severity filter hides non-matching findings; theme toggle flips and persists.
  await load(`${BASE}${route}?still=1`, 1440, 900);
  const inter = await evalJson(`(() => {
    const out = {};
    const sec = document.querySelector("section.lockfile");
    const btns = sec ? Array.from(sec.querySelectorAll("button[data-filter]")) : [];
    const target = btns.find((b) => b.getAttribute("data-filter") !== "all");
    if (target) {
      const sev = target.getAttribute("data-filter");
      target.click();
      const items = Array.from(sec.querySelectorAll("[data-sev]"));
      out.filter = sev;
      out.filterOk = items.every((i) => (i.getAttribute("data-sev") === sev) === !i.hidden) && target.getAttribute("aria-pressed") === "true";
      out.status = sec.querySelector("[data-filter-status]").textContent;
      btns.find((b) => b.getAttribute("data-filter") === "all").click();
      out.resetOk = items.every((i) => !i.hidden);
    } else { out.filterOk = true; out.resetOk = true; }
    const t = document.getElementById("theme-toggle");
    const before = document.documentElement.getAttribute("data-theme");
    t.click();
    out.themeOk = document.documentElement.getAttribute("data-theme") !== before && t.getAttribute("aria-pressed") === (before === "light" ? "true" : "false");
    t.click();
    return out;
  })()`);
  assert.ok(inter.filterOk && inter.resetOk && inter.themeOk, `${path.basename(report)}: interactions ${JSON.stringify(inter)}`);
  assert.deepEqual(consoleErrors, [], `${path.basename(report)}: console errors during interaction ${JSON.stringify(consoleErrors)}`);
  summary.interactions.push({ report: path.basename(report), ...inter });
}

for (const plate of plates) {
  await load(`${BASE}${routeOf(plate)}`, 1400, 900);
  const svgText = fs.readFileSync(plate, "utf8");
  assert.ok(svgText.includes("data:font/woff2;base64,"), `${plate}: fonts not embedded`);
  const c = await evalJson(`(() => {
    const texts = Array.from(document.querySelectorAll("text[data-max-w]"));
    let min = 1; const tight = [];
    for (const t of texts) {
      const max = Number(t.getAttribute("data-max-w")); const w = t.getComputedTextLength();
      const head = (max - w) / max; if (head < min) min = head;
      if (head < 0.08) tight.push({ text: t.textContent.slice(0, 40), w: Math.round(w), max });
    }
    const all = document.querySelectorAll("text").length;
    const families = Array.from(new Set(Array.from(document.fonts).filter((f) => f.status === "loaded")
      .map((f) => f.family.replace(/^["']|["']$/g, "")))).sort();
    return { texts: all, bounded: texts.length, minHeadroom: Number(min.toFixed(3)), tight, families };
  })()`);
  const tag = path.basename(plate);
  assert.ok(c.bounded > 0 && c.bounded === c.texts, `${tag}: every <text> needs data-max-w (${c.bounded}/${c.texts})`);
  assert.deepEqual(c.tight, [], `${tag}: text under 8% headroom ${JSON.stringify(c.tight)}`);
  for (const fam of FAMILIES) assert.ok(c.families.includes(fam), `${tag}: font ${fam} not loaded (${c.families})`);
  assert.deepEqual(consoleErrors, [], `${tag}: console errors ${JSON.stringify(consoleErrors)}`);
  await shot(`${path.basename(plate, ".svg")}.png`);
  summary.plates.push({ plate: tag, ...c });
}

await close();

if (lighthouseOn) {
  const { default: lighthouse } = await import("lighthouse");
  const chromeLauncher = await import("chrome-launcher");
  for (const report of reports) {
    for (const preset of ["mobile", "desktop"]) {
      for (const theme of THEMES) {
        const chrome = await chromeLauncher.launch({
          chromePath: CHROME,
          chromeFlags: ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
        });
        try {
          const config = preset === "desktop" ? (await import("lighthouse/core/config/desktop-config.js")).default : undefined;
          const r = await lighthouse(
            `${BASE}${routeOf(report)}?theme=${theme}`,
            { port: chrome.port, output: "json", logLevel: "error", onlyCategories: ["performance", "accessibility", "best-practices"] },
            config,
          );
          const cats = r.lhr.categories;
          const s = {
            report: path.basename(report),
            preset,
            theme,
            performance: cats.performance.score,
            accessibility: cats.accessibility.score,
            bestPractices: cats["best-practices"].score,
            lcpMs: Math.round(r.lhr.audits["largest-contentful-paint"].numericValue),
            cls: r.lhr.audits["cumulative-layout-shift"].numericValue,
          };
          summary.lighthouse.push(s);
          const tag = `${s.report} lighthouse ${preset} ${theme}`;
          assert.ok(s.performance >= 0.95, `${tag}: performance ${s.performance}`);
          const failing = (cat) =>
            cats[cat].auditRefs
              .map((a) => r.lhr.audits[a.id])
              .filter((a) => a.score !== null && a.score < 1 && a.scoreDisplayMode !== "informative" && a.scoreDisplayMode !== "notApplicable" && a.scoreDisplayMode !== "manual")
              .map((a) => a.id);
          assert.equal(s.accessibility, 1, `${tag}: accessibility ${s.accessibility} ${failing("accessibility")}`);
          assert.equal(s.bestPractices, 1, `${tag}: best-practices ${s.bestPractices} ${failing("best-practices")}`);
        } finally {
          await chrome.kill();
        }
      }
    }
  }
}

server.close();
summary.ok = true;
const text = JSON.stringify(summary, null, 2);
if (jsonOut) fs.writeFileSync(jsonOut, text + "\n");
console.log(text);
