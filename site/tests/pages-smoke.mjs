#!/usr/bin/env node
/**
 * Proposal C Phase C1/C2 — Headless Chrome CDP Smoke & Request-Trace Test
 *
 * Reuses the headless Chrome CDP approach from pgextwin/website/scripts/verify-published-ui.mjs
 * to trace cold-load network requests, verify JS-disabled readability, test interactive filters,
 * and verify UTC EOL boundaries in a real browser DOM.
 *
 * Usage:
 *   node site/tests/pages-smoke.mjs --base <preview-dir-or-url> --trace <pages-request-trace.json> [--filters-out <pages-filter-results.json>]
 */

import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, stat, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

function parseArgs(argv) {
  const args = {
    base: "site/out/pages-preview",
    trace: "site/out/pages-request-trace.json",
    filtersOut: null,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === "--base" && argv[i + 1]) args.base = argv[++i];
    else if (key === "--trace" && argv[i + 1]) args.trace = argv[++i];
    else if (key === "--filters-out" && argv[i + 1]) args.filtersOut = argv[++i];
    else throw new Error(`Unknown or incomplete argument: ${key}`);
  }
  if (!args.filtersOut) {
    args.filtersOut = join(dirname(args.trace), "pages-filter-results.json");
  }
  return args;
}

function findChrome() {
  const candidates = [process.env.CHROME_BIN, "google-chrome", "chromium", "chromium-browser"].filter(Boolean);
  for (const bin of candidates) {
    try {
      return execFileSync("which", [bin], { stdio: ["ignore", "pipe", "ignore"] }).toString("utf8").trim();
    } catch {}
  }
  return null;
}

async function startStaticServer(rootDir) {
  const root = resolve(rootDir);
  const server = createServer(async (req, res) => {
    try {
      const urlPath = new URL(req.url || "/", "http://127.0.0.1").pathname;
      const rel = urlPath.endsWith("/") ? `${urlPath}index.html` : urlPath;
      const target = resolve(root, `.${rel}`);
      if (!target.startsWith(root)) {
        res.writeHead(403).end("Forbidden");
        return;
      }
      const info = await stat(target);
      if (!info.isFile()) {
        res.writeHead(404).end("Not found");
        return;
      }
      const data = await readFile(target);
      res.writeHead(200, { "Content-Type": MIME[extname(target)] || "application/octet-stream" });
      res.end(data);
    } catch {
      res.writeHead(404).end("Not found");
    }
  });
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const addr = server.address();
  return { server, baseUrl: `http://127.0.0.1:${addr.port}/` };
}

function classifyRequests(requests, baseOrigin) {
  const dataFetches = [];
  const externalRequests = [];
  const staticAssets = [];
  for (const req of requests) {
    const parsed = new URL(req.url);
    if (parsed.origin !== baseOrigin) {
      externalRequests.push(req);
    } else if (req.type === "Fetch" || req.type === "XHR" || parsed.pathname.endsWith(".json")) {
      dataFetches.push(req);
    } else {
      staticAssets.push(req);
    }
  }
  return { dataFetches, externalRequests, staticAssets };
}

async function main() {
  const args = parseArgs(process.argv);
  const chromeBin = findChrome();
  if (!chromeBin) {
    throw new Error(
      "Headless Chrome binary not found (checked CHROME_BIN, google-chrome, chromium, chromium-browser). " +
      "Cannot run CDP browser smoke in this container."
    );
  }

  let serverHandle = null;
  let baseUrl = args.base;
  if (!/^https?:\/\//i.test(baseUrl)) {
    serverHandle = await startStaticServer(baseUrl);
    baseUrl = serverHandle.baseUrl;
  }
  if (!baseUrl.endsWith("/")) baseUrl += "/";
  const baseOrigin = new URL(baseUrl).origin;

  const profileDir = await mkdtemp(join(tmpdir(), "pgextwin-pages-smoke-"));
  const chrome = spawn(chromeBin, [
    "--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
    "--remote-debugging-port=0", "--remote-allow-origins=*",
    "--no-first-run", "--no-default-browser-check", "--user-data-dir=" + profileDir,
    "--window-size=1280,800", "about:blank",
  ], { stdio: "ignore" });

  let ws;
  try {
    let port = null;
    for (let i = 0; i < 300; i += 1) {
      try {
        const file = await readFile(join(profileDir, "DevToolsActivePort"), "utf8");
        port = Number(file.split("\n")[0]);
        if (port > 0) break;
      } catch {}
      if (chrome.exitCode !== null || chrome.signalCode !== null) {
        throw new Error(`Chrome terminated before opening DevTools (exit=${chrome.exitCode}, signal=${chrome.signalCode})`);
      }
      await delay(100);
    }
    assert.ok(port, "Chrome DevTools port unavailable");
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const tab = targets.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
    assert.ok(tab, "No inspectable browser tab");

    ws = new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((resolveOpen, rejectOpen) => {
      ws.addEventListener("open", resolveOpen, { once: true });
      ws.addEventListener("error", rejectOpen, { once: true });
    });

    let seq = 0;
    const pending = new Map();
    const recordedRequests = [];
    const pausedFilters = [];
    ws.addEventListener("message", (event) => {
      const msg = JSON.parse(event.data);
      if (msg.method === "Fetch.requestPaused") pausedFilters.push(msg.params);
      if (msg.method === "Network.requestWillBeSent") {
        recordedRequests.push({
          url: msg.params.request.url,
          type: msg.params.type,
          method: msg.params.request.method,
        });
      }
      if (msg.id && pending.has(msg.id)) {
        const { resolve: res, reject: rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      }
    });

    function send(method, params = {}) {
      const id = ++seq;
      return new Promise((res, rej) => {
        pending.set(id, { resolve: res, reject: rej });
        ws.send(JSON.stringify({ id, method, params }));
      });
    }

    async function evaluate(expression) {
      const out = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
      if (out.exceptionDetails) throw new Error(out.exceptionDetails.text);
      return out.result.value;
    }

    await send("Page.enable");
    await send("Runtime.enable");
    await send("Network.enable");
    await send("Network.setCacheDisabled", { cacheDisabled: true });

    const traces = {};
    for (const [key, relPath, expectedDataFetches] of [
      ["en_home", "en/", 1],
      ["ja_home", "ja/", 1],
      ["en_cli", "en/cli.html", 1],
      ["ja_cli", "ja/cli.html", 1],
    ]) {
      recordedRequests.length = 0;
      await send("Page.navigate", { url: new URL(relPath, baseUrl).href });
      await delay(800);
      const classified = classifyRequests(recordedRequests, baseOrigin);
      assert.equal(classified.dataFetches.length, expectedDataFetches, `${key} data fetch count mismatch`);
      assert.equal(classified.externalRequests.length, 0, `${key} made unexpected external requests`);
      traces[key] = classified;
    }

    // Interactive filter, tag, sort, external suggestion & modal dialog verification on en/
    await send("Page.navigate", { url: new URL("en/", baseUrl).href });
    await delay(800);
    const homeFilterResults = await evaluate(`(() => {
      const search = document.getElementById("search");
      const pg = document.getElementById("pg-filter");
      const sort = document.getElementById("sort-select");

      search.value = "ossc-db/pg_hint_plan";
      search.dispatchEvent(new Event("input", {bubbles: true}));
      const repoSearch = [...document.querySelectorAll("#extensions article:not([hidden])")].map(a => a.dataset.extension);

      search.value = "postgis";
      search.dispatchEvent(new Event("input", {bubbles: true}));
      const postgisBannerVisible = !document.getElementById("external-match-banner").hidden;

      search.value = "";
      search.dispatchEvent(new Event("input", {bubbles: true}));

      const pgOptions = [...pg.options].map(o => o.value);

      pg.value = "19";
      pg.dispatchEvent(new Event("change", {bubbles: true}));
      const pg19Count = document.querySelectorAll("#extensions article:not([hidden])").length;
      const pg19QuickDls = document.querySelectorAll("#extensions article:not([hidden]) .quick-dl-btn").length;

      pg.value = "";
      pg.dispatchEvent(new Event("change", {bubbles: true}));

      const tagBtn = document.querySelector('#tag-chips .tag-chip[data-tag="search-ai"]');
      tagBtn.click();
      const searchAiTag = [...document.querySelectorAll("#extensions article:not([hidden])")].map(a => a.dataset.extension);
      tagBtn.click();

      sort.value = "name-desc";
      sort.dispatchEvent(new Event("change", {bubbles: true}));
      const firstDesc = document.querySelector("#extensions article:not([hidden])")?.dataset.extension;
      sort.value = "name-asc";
      sort.dispatchEvent(new Event("change", {bubbles: true}));

      const openBtn = document.querySelector('[data-open-extension="vector"]');
      openBtn.click();
      const dialog = document.getElementById("detail-dialog");
      const dialogOpened = dialog.open;
      const dialogTitle = document.getElementById("detail-dialog-title").textContent;
      document.querySelector('.dialog-tab[data-tab="metadata"]').click();
      const metadataVisible = !dialog.querySelector('.detail-panel[data-panel="metadata"]').hidden;
      document.getElementById("dialog-close").click();
      const dialogClosed = !dialog.open;

      return { repoSearch, postgisBannerVisible, pgOptions, pg19Count, pg19QuickDls, searchAiTag, firstDesc, dialogOpened, dialogTitle, metadataVisible, dialogClosed };
    })()`);
    assert.deepEqual(homeFilterResults.repoSearch, ["pg_hint_plan"]);
    assert.equal(homeFilterResults.postgisBannerVisible, true);
    assert.ok(homeFilterResults.pg19Count > 0 && homeFilterResults.pg19QuickDls === homeFilterResults.pg19Count);
    assert.equal(homeFilterResults.pgOptions.includes("14"), false);
    assert.ok(homeFilterResults.pgOptions.includes("19") && homeFilterResults.pgOptions.includes("15"));
    assert.ok(homeFilterResults.searchAiTag.includes("vector") && homeFilterResults.searchAiTag.includes("pg_bigm"));
    assert.equal(homeFilterResults.firstDesc, "wal2json");
    assert.equal(homeFilterResults.dialogOpened, true);
    assert.equal(homeFilterResults.dialogTitle, "vector");
    assert.equal(homeFilterResults.metadataVisible, true);
    assert.equal(homeFilterResults.dialogClosed, true);

    // A legacy detail fragment becomes a single canonical link, including on language switch.
    await send("Page.navigate", { url: new URL("en/?q=vector&pg=19&tag=search-ai#extension-vector", baseUrl).href });
    await delay(800);
    const linkedExtension = await evaluate(`(() => ({
      open: document.getElementById("detail-dialog").open,
      url: location.href,
      ja: document.querySelector(".language-nav a[lang=ja]").href,
      dialogJa: document.querySelector("#detail-dialog a[lang=ja]")?.href,
    }))()`);
    assert.equal(linkedExtension.open, true);
    assert.equal(new URL(linkedExtension.url).hash, "");
    const jaExtension = new URL(linkedExtension.ja);
    assert.equal(jaExtension.href, new URL("ja/?q=vector&pg=19&tag=search-ai&extension=vector", baseUrl).href);
    assert.equal(linkedExtension.dialogJa, jaExtension.href);
    await evaluate('document.querySelector("#detail-dialog a[lang=ja]").click()');
    await delay(800);
    assert.equal(await evaluate('document.getElementById("search").value'), "vector");
    assert.equal(await evaluate('document.getElementById("pg-filter").value'), "19");

    // Tabs own the arrow keys when focused, instead of changing the extension.
    await evaluate('document.getElementById("dialog-tab-downloads").focus()');
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight" });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight" });
    const selectedTab = await evaluate(`(() => ({
      focus: document.activeElement.id,
      selected: document.getElementById("dialog-tab-metadata").getAttribute("aria-selected"),
      panel: document.getElementById("dialog-panel-metadata").getAttribute("aria-labelledby"),
      role: document.getElementById("dialog-panel-metadata").getAttribute("role"),
      visible: !document.getElementById("dialog-panel-metadata").hidden,
      extension: new URL(location.href).searchParams.get("extension"),
    }))()`);
    assert.deepEqual(selectedTab, {
      focus: "dialog-tab-metadata", selected: "true", panel: "dialog-tab-metadata",
      role: "tabpanel", visible: true, extension: "vector",
    });
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await delay(100);
    const afterEscape = await evaluate('location.href');
    assert.equal(new URL(afterEscape).searchParams.has("extension"), false);
    assert.equal(new URL(afterEscape).hash, "");
    assert.equal(await evaluate('document.querySelector("#dialog-panel-metadata") === null'), true);
    await send("Page.reload");
    await delay(800);
    assert.equal(await evaluate('document.getElementById("detail-dialog").open'), false);

    // Interactive CLI landscape filter & dialog verification on en/cli.html
    await send("Page.navigate", { url: new URL("en/cli.html", baseUrl).href });
    await delay(800);
    const cliFilterResults = await evaluate(`(() => {
      const lf = document.getElementById("landscape-filter");
      lf.value = "external-direct";
      lf.dispatchEvent(new Event("change", {bubbles: true}));
      const externalDirect = [...document.querySelectorAll("#landscape-grid article:not([hidden])")].map(a => a.dataset.landscape);
      const openBtn = document.querySelector('[data-open-landscape="postgis"]');
      openBtn.click();
      const dialog = document.getElementById("detail-dialog");
      const cliDialogOpened = dialog.open;
      const cliDialogTitle = document.getElementById("detail-dialog-title").textContent;
      document.getElementById("dialog-close").click();
      return { externalDirect, cliDialogOpened, cliDialogTitle };
    })()`);
    assert.ok(cliFilterResults.externalDirect.includes("postgis") && cliFilterResults.externalDirect.includes("oracle_fdw"));
    assert.equal(cliFilterResults.cliDialogOpened, true);
    assert.equal(cliFilterResults.cliDialogTitle, "PostGIS");

    // Share a combination selected in the UI, then open the copied URL in a fresh document.
    const landscapeState = `(() => ({
      source: document.getElementById("landscape-source-filter").value,
      status: document.getElementById("landscape-filter").value,
      group: document.querySelector("#landscape-quick-pills [aria-pressed=true]")?.dataset.quickStatus,
      visible: [...document.querySelectorAll("#landscape-grid article:not([hidden])")].map(a => a.dataset.landscape),
      url: location.href,
    }))()`;
    await evaluate(`(() => {
      const url = new URL(location.href);
      url.searchParams.set("ref", "share"); url.hash = "filters";
      history.replaceState(null, "", url);
      const source = document.getElementById("landscape-source-filter");
      source.value = "vendor"; source.dispatchEvent(new Event("change"));
      document.querySelector('[data-quick-status="downloadable"]').click();
    })()`);
    const shared = await evaluate(landscapeState);
    assert.equal(new URL(shared.url).searchParams.get("source"), "vendor");
    assert.equal(new URL(shared.url).searchParams.get("group"), "downloadable");
    assert.equal(new URL(shared.url).searchParams.has("status"), false);
    assert.equal(shared.group, "downloadable");
    const totalCards = await evaluate('document.querySelectorAll("#landscape-grid article").length');
    assert.ok(shared.visible.length > 0 && shared.visible.length < totalCards);

    async function openFilteredCli(url) {
      await send("Page.navigate", { url });
      // The reset button becomes visible after the asynchronously fetched index is applied.
      for (let i = 0; i < 100; i++) {
        if (await evaluate('document.getElementById("landscape-reset")?.hidden === false')) return;
        await delay(50);
      }
      assert.fail("CLI filters did not initialize");
    }
    await send("Page.navigate", { url: "about:blank" });
    await openFilteredCli(shared.url);
    assert.deepEqual(await evaluate(landscapeState), shared);

    // The static language link carries shareable filters, but not unrelated query params.
    const jaCli = new URL(await evaluate('document.querySelector(".language-nav a[lang=ja]").href'));
    assert.equal(jaCli.href, new URL("ja/cli.html?source=vendor&group=downloadable#filters", baseUrl).href);
    await openFilteredCli(jaCli.href);
    assert.deepEqual((await evaluate(landscapeState)).visible, shared.visible);

    // Following an in-page link updates the locale target immediately, without touching filters.
    await evaluate(`document.querySelector('[href="#commands-heading"]').click()`);
    await delay(100);
    const anchorLink = new URL(await evaluate('document.querySelector(".language-nav a[lang=en]").href'));
    assert.equal(anchorLink.href, new URL("en/cli.html?source=vendor&group=downloadable#commands-heading", baseUrl).href);
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "/", code: "Digit7", modifiers: 8 });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "/", code: "Digit7", modifiers: 8 });
    assert.equal(await evaluate('document.activeElement.id'), "landscape-search");

    // A linked package outside the selected results must not step into unrelated items.
    const hiddenPackage = new URL("en/cli.html?source=vendor#landscape-postgis", baseUrl);
    await send("Page.navigate", { url: hiddenPackage.href });
    await delay(800);
    assert.equal(await evaluate('document.getElementById("detail-dialog").open'), true);
    assert.equal(await evaluate('document.getElementById("dialog-next").disabled'), true);
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight" });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight" });
    assert.equal(await evaluate('new URL(location.href).searchParams.get("landscape")'), "postgis");
    await evaluate('document.getElementById("dialog-close").click()');
    assert.equal(await evaluate('location.hash'), "");
    assert.equal(await evaluate('new URL(location.href).searchParams.has("landscape")'), false);

    // A valid detailed status wins over a conflicting group; unknown values are ignored.
    const mixed = new URL(shared.url);
    mixed.searchParams.set("status", "external-direct");
    mixed.searchParams.set("source", "unknown");
    await openFilteredCli(mixed.href);
    const detailed = await evaluate(landscapeState);
    assert.equal(detailed.status, "external-direct");
    assert.equal(detailed.source, "");
    assert.equal(detailed.group, "");
    assert.equal(new URL(detailed.url).searchParams.has("group"), false);
    assert.equal(new URL(detailed.url).searchParams.has("source"), false);
    assert.deepEqual(detailed.visible, cliFilterResults.externalDirect);
    await evaluate('document.getElementById("landscape-reset").click()');
    const cleared = new URL((await evaluate(landscapeState)).url);
    assert.deepEqual([...cleared.searchParams], [["ref", "share"]]);
    assert.equal(cleared.hash, "#filters");

    // Research candidates can be found in Japanese without advertising a CLI download.
    await openFilteredCli(new URL("ja/cli.html?status=candidate&q=semver", baseUrl).href);
    const candidateResearch = await evaluate(`(() => {
      const visible = [...document.querySelectorAll("#landscape-grid article:not([hidden])")];
      const card = visible.find(el => el.dataset.landscape === "semver");
      card?.querySelector("[data-open-landscape]")?.click();
      const dialog = document.getElementById("detail-dialog");
      return {
        names: visible.map(el => el.dataset.landscape),
        title: document.getElementById("detail-dialog-title").textContent,
        opened: dialog.open,
        japaneseLabel: card?.textContent.includes("候補・CLI未対応"),
        downloadCommand: Boolean(card?.querySelector("[data-copy-text]") || dialog.querySelector("[data-copy-text]")),
        upstreamLicense: Boolean(dialog.querySelector('a[href^="https://github.com/theory/pg-semver/blob/"][href$="/LICENSE"]')),
      };
    })()`);
    assert.deepEqual(candidateResearch, {
      names: ["semver"], title: "semver", opened: true, japaneseLabel: true,
      downloadCommand: false, upstreamLicense: true,
    });
    await evaluate('document.getElementById("dialog-close").click()');

    const filterResults = { ...homeFilterResults, ...cliFilterResults, candidateResearch };

    // A broken filter index must not silently leave working-looking controls over an unfiltered list.
    async function waitFor(check, label) {
      for (let i = 0; i < 100; i++) {
        if (await check()) return;
        await delay(50);
      }
      assert.fail(label);
    }

    async function pauseIndex(relPath) {
      await send("Fetch.enable", { patterns: [{ urlPattern: baseOrigin + "/*filters.*.json" }] });
      await send("Page.navigate", { url: new URL(relPath, baseUrl).href });
      await waitFor(() => pausedFilters.length === 1, "initial filter request was not made");
      return pausedFilters.shift().requestId;
    }

    // Use a real projected index so the negative cases differ only in the fields under test.
    const goodIndex = await evaluate("fetch(document.documentElement.dataset.filtersUrl).then(r => r.json())");
    async function fulfillIndex(requestId, index) {
      await send("Fetch.fulfillRequest", {
        requestId, responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        body: Buffer.from(JSON.stringify(index)).toString("base64"),
      });
      await send("Fetch.disable");
    }

    async function respondWithInvalidIndex(requestId, index) {
      await fulfillIndex(requestId, index);
      await waitFor(() => evaluate('document.getElementById("filter-retry")?.hidden === false'),
        "invalid index must leave the unfiltered cards and offer retry");
    }

    const offlineHome = "ja/?q=ossc-db%2Fpg_hint_plan&extension=pg_hint_plan";
    let interrupted = await pauseIndex(offlineHome);
    assert.equal(await evaluate('document.getElementById("search").disabled'), true);
    assert.equal(await evaluate('document.getElementById("detail-dialog").open'), true);
    await send("Fetch.failRequest", { requestId: interrupted, errorReason: "Failed" });
    await send("Fetch.disable");
    await waitFor(() => evaluate('document.getElementById("filter-retry")?.hidden === false'),
      "failed home filter request did not expose retry");
    const homeFallback = await evaluate(`(() => ({
      shown: document.querySelectorAll("#extensions article:not([hidden])").length,
      downloadLinks: document.querySelectorAll("a.download-link").length,
      message: document.getElementById("filter-feedback-message").textContent,
      q: new URL(location.href).searchParams.get("q")
    }))()`);
    assert.ok(homeFallback.shown > 1 && homeFallback.downloadLinks > 0);
    assert.match(homeFallback.message, /絞り込まずに表示/);
    assert.equal(homeFallback.q, "ossc-db/pg_hint_plan");
    await evaluate(`(() => {
      document.getElementById("dialog-close").click();
      const retry = document.getElementById("filter-retry");
      retry.focus();
      retry.click();
    })()`);
    await waitFor(() => evaluate('document.getElementById("filter-feedback")?.hidden === true'),
      "retry did not restore home filters");
    assert.deepEqual(await evaluate('[...document.querySelectorAll("#extensions article:not([hidden])")].map(e=>e.dataset.extension)'), ["pg_hint_plan"]);
    assert.equal(await evaluate('document.activeElement.id'), "search");
    assert.equal(await evaluate('document.getElementById("detail-dialog").open'), false);

    interrupted = await pauseIndex("en/?q=ossc-db%2Fpg_hint_plan");
    const invalidText = {
      ...goodIndex,
      landscape: goodIndex.landscape.map((row) => ({ ...row, searchText: { en: 42, ja: row.searchText.ja } })),
    };
    await respondWithInvalidIndex(interrupted, invalidText);
    assert.equal(await evaluate('document.querySelectorAll("#extensions article:not([hidden])").length'), goodIndex.extensions.length);
    assert.equal(await evaluate('document.getElementById("search").disabled'), true);

    const cliUrl = "en/cli.html?source=vendor&group=downloadable";
    for (const invalid of [
      { ...goodIndex, landscape: [] },
      { ...goodIndex, landscape: [...goodIndex.landscape.slice(0, -1), goodIndex.landscape[0]] },
      { ...goodIndex, landscape: [...goodIndex.landscape.slice(0, -1), { ...goodIndex.landscape.at(-1), name: "not-in-the-page" }] },
    ]) {
      await send("Page.navigate", { url: "about:blank" });
      interrupted = await pauseIndex(cliUrl);
      await respondWithInvalidIndex(interrupted, invalid);
      assert.equal(await evaluate('document.querySelectorAll("#landscape-grid article:not([hidden])").length'), goodIndex.landscape.length);
    }
    assert.match(await evaluate('document.getElementById("filter-feedback-message").textContent'), /published, unfiltered list/);
    assert.equal(await evaluate('document.getElementById("landscape-source-filter").disabled'), true);
    await evaluate('document.getElementById("filter-retry").click()');
    await waitFor(() => evaluate('document.getElementById("filter-feedback")?.hidden === true'),
      "retry did not restore CLI filters");
    assert.deepEqual((await evaluate(landscapeState)).visible, shared.visible);
    assert.equal(await evaluate('document.getElementById("landscape-source-filter").disabled'), false);

    // The generator legitimately leaves optional release metadata and byte sizes unknown.
    const hintPlan = goodIndex.extensions.find((row) => row.name === "pg_hint_plan");
    assert.ok(hintPlan?.downloadsByMajor["19"]?.url);
    interrupted = await pauseIndex("en/?q=ossc-db%2Fpg_hint_plan&pg=19");
    await fulfillIndex(interrupted, {
      ...goodIndex,
      extensions: goodIndex.extensions.map((row) => row !== hintPlan ? row : {
        ...row, publishedDate: null, upstreamCommitDate: null, upstreamReleaseDate: null,
        minSizeBytes: null, maxSizeBytes: null,
        downloadsByMajor: { ...row.downloadsByMajor, "19": { ...row.downloadsByMajor["19"], size: null } },
      }),
    });
    await waitFor(() => evaluate('document.getElementById("filter-feedback")?.hidden === true'),
      "known package with unknown byte size should still load");
    assert.equal(await evaluate(`document.querySelector('[data-extension="pg_hint_plan"] .quick-dl-btn').textContent`),
      "PG 19 ZIP");
    assert.equal(await evaluate('document.getElementById("search").disabled'), false);

    // JS-disabled readability check on both home and CLI pages
    await send("Emulation.setScriptExecutionDisabled", { value: true });
    await send("Page.navigate", { url: new URL("en/", baseUrl).href });
    await delay(500);
    const noJsHome = await evaluate(`(() => ({
      extCount: document.querySelectorAll("#extensions article").length,
      zipLinks: document.querySelectorAll("#extensions a.download-link").length
    }))()`);
    assert.equal(noJsHome.extCount, 53);
    assert.ok(noJsHome.zipLinks > 0);

    await send("Page.navigate", { url: new URL("en/cli.html", baseUrl).href });
    await delay(500);
    const noJsCli = await evaluate(`(() => ({
      landCount: document.querySelectorAll("#landscape-grid article").length,
      candidateVisible: Boolean(document.querySelector('[data-landscape="semver"]:not([hidden])'))
    }))()`);
    assert.equal(noJsCli.landCount, goodIndex.landscape.length);
    assert.equal(noJsCli.candidateVisible, true);
    const noJsVisible = { ...noJsHome, ...noJsCli };
    await send("Emulation.setScriptExecutionDisabled", { value: false });

    await mkdir(dirname(resolve(args.trace)), { recursive: true });
    await writeFile(resolve(args.trace), JSON.stringify({ result: "PASS", traces, noJsVisible }, null, 2) + "\n");
    await writeFile(resolve(args.filtersOut), JSON.stringify({ result: "PASS", filterResults }, null, 2) + "\n");
    console.log(JSON.stringify({ result: "PASS", trace: args.trace, filtersOut: args.filtersOut }));
  } finally {
    try { ws?.close(); } catch {}
    chrome.kill("SIGTERM");
    if (serverHandle) serverHandle.server.close();
    await rm(profileDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
  }
}

main().catch((err) => {
  console.error("pages-smoke FAILED:", err.stack);
  process.exit(1);
});
