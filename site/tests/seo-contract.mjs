import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { elements, textContent } from "./html-contract.mjs";

// The static generator emits quoted attributes and escaped HTML/XML text.
function decode(value = "") {
  const entities = { amp: "&", lt: "<", gt: ">", quot: '"', "#x27": "'", "#39": "'" };
  return value.replace(/&(amp|lt|gt|quot|#x27|#39);/g, (_, key) => entities[key]);
}

function attributes(html, tag) {
  return [...html.matchAll(new RegExp("<" + tag + "\\b([^>]*)>", "gi"))]
    .map(([, raw]) => Object.fromEntries(
      [...raw.matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)]
        .map(([, name, a, b]) => [name, decode(a ?? b)])
    ));
}

function htmlFiles(root, rel = "") {
  return readdirSync(join(root, rel), { withFileTypes: true }).flatMap((entry) => {
    const file = posix.join(rel, entry.name);
    return entry.isDirectory() ? htmlFiles(root, file) : file.endsWith(".html") ? [file] : [];
  });
}

function exactlyOne(entries, label) {
  assert.equal(entries.length, 1, label);
  return entries[0];
}

function alternates(links) {
  const relevant = links.filter((item) => item.rel === "alternate" && item.hreflang);
  assert.equal(relevant.length, 3, "a page must declare three hreflang links");
  return Object.fromEntries(relevant.map((item) => [item.hreflang, item.href]));
}

function pageAlternates(url, base) {
  const path = url.slice(base.length);
  assert.match(path, /^(en|ja)\//, "a canonical page must be localized");
  const relative = path.slice(3);
  return { en: base + "en/" + relative, ja: base + "ja/" + relative, "x-default": base + "en/" + relative };
}

function staticPageTarget(href, url, base) {
  const target = new URL(href, url);
  const site = new URL(base);
  if (target.origin !== site.origin || !target.pathname.startsWith(site.pathname)) return null;
  target.search = "";
  target.hash = "";
  target.pathname = target.pathname.replace(/\/index\.html$/, "/");
  return /\/$|\.html$/.test(target.pathname) ? target.href : null;
}

export function verifySearchReadiness(siteDir, base, distributed) {
  const pages = new Map(htmlFiles(siteDir).map((file) => [
    new URL(file.replace(/(^|\/)index\.html$/, "$1"), base).href,
    readFileSync(join(siteDir, file), "utf8"),
  ]));
  const urls = new Map();
  const xml = readFileSync(join(siteDir, "sitemap.xml"), "utf8");
  assert.ok(xml.includes('xmlns:xhtml="http://www.w3.org/1999/xhtml"'), "sitemap language namespace");
  for (const block of elements(xml, "url")) {
    const loc = decode(exactlyOne(elements(block.content, "loc"), "one sitemap loc").content.trim());
    assert.ok(!urls.has(loc), "duplicate sitemap entry: " + loc);
    assert.equal(elements(block.content, "lastmod").length, 0, "no unverified page dates: " + loc);
    urls.set(loc, alternates(attributes(block.content, "xhtml:link")));
  }
  assert.deepEqual(new Set(urls.keys()), new Set([...pages.keys()].filter((url) => url !== base)),
    "all and only localized pages appear in sitemap");
  const robots = readFileSync(join(siteDir, "robots.txt"), "utf8");
  assert.ok(robots.split(/\r?\n/).includes("Sitemap: " + base + "sitemap.xml"), "sitemap advertisement");

  const launcher = pages.get(base);
  assert.match(exactlyOne(attributes(launcher, "meta").filter((a) => a.name === "robots"),
    "language entrypoint has a robots directive").content, /\bnoindex\b/);
  assert.deepEqual(alternates(attributes(launcher, "link")),
    pageAlternates(base + "en/", base), "launcher language fallback");

  const titles = new Set();
  const descriptions = new Set();
  const websiteNodes = [];
  const ledgers = new Map(distributed.map((record) => [record.name, record]));
  let verifiedDownloadPages = 0;
  for (const [url, expectedSitemapAlternates] of urls) {
    const html = pages.get(url);
    const head = exactlyOne(elements(html, "head"), "one head: " + url).content;
    const links = attributes(head, "link");
    const canonical = exactlyOne(links.filter((a) => a.rel === "canonical"), "one canonical: " + url);
    assert.equal(canonical.href, url, "canonical must be self-referencing: " + url);
    assert.equal(exactlyOne(attributes(html, "html"), "one document element").lang,
      url.slice(base.length, base.length + 2), "language matches URL: " + url);
    const expected = pageAlternates(url, base);
    assert.deepEqual(alternates(links), expected, "HTML alternate URLs: " + url);
    assert.deepEqual(expectedSitemapAlternates, expected, "sitemap alternate URLs: " + url);
    assert.ok(Object.values(expected).every((target) => pages.has(target)), "alternate exists: " + url);
    const meta = attributes(head, "meta");
    assert.ok(!meta.some((a) => (a.name === "robots" || a.name === "googlebot") &&
      /\b(noindex|none)\b/i.test(a.content || "")), "localized page remains crawl/index eligible: " + url);
    const title = decode(textContent(exactlyOne(elements(head, "title"), "one title: " + url)));
    const description = exactlyOne(meta.filter((a) => a.name === "description"), "one description: " + url).content;
    assert.ok(title && !titles.has(title), "unique title: " + url);
    assert.ok(description && !descriptions.has(description), "unique description: " + url);
    titles.add(title);
    descriptions.add(description);
    assert.ok(textContent(exactlyOne(elements(html, "h1"), "one main heading: " + url)), "heading: " + url);
    assert.equal(exactlyOne(meta.filter((a) => a.property === "og:url"), "one Open Graph URL").content, url);
    assert.equal(exactlyOne(meta.filter((a) => a.property === "og:title"), "one Open Graph title").content, title);
    assert.equal(exactlyOne(meta.filter((a) => a.property === "og:description"),
      "one Open Graph description").content, description);
    const script = exactlyOne(elements(head, "script").filter((v) => v.attributes.type === "application/ld+json"),
      "one structured data block: " + url);
    const graph = JSON.parse(script.content)["@graph"];
    assert.ok(Array.isArray(graph), "structured data uses one graph: " + url);
    for (const node of graph) {
      if (node["@type"] === "WebSite") websiteNodes.push(node);
      if (node["@type"] !== "BreadcrumbList") continue;
      const crumbs = node.itemListElement;
      assert.ok(crumbs.length >= 2 && crumbs.every((crumb, i) => crumb.position === i + 1
        && typeof crumb.name === "string" && crumb.name.length > 0 && pages.has(crumb.item)),
      "breadcrumbs match published pages: " + url);
      assert.equal(crumbs.at(-1).item, url, "breadcrumb ends at its canonical: " + url);
    }
    const extMatch = /^(?:en|ja)\/extensions\/([^/]+)\/$/.exec(url.slice(base.length));
    if (!extMatch) continue;
    const ledger = ledgers.get(extMatch[1]);
    assert.ok(ledger, "extension has a ledger: " + url);
    const app = exactlyOne(graph.filter((n) => n["@type"] === "SoftwareApplication"), "one extension app");
    assert.equal(app.url, url);
    const rows = Object.entries(ledger.postgresql).filter(([, row]) => row.available === true && row.downloadUrl);
    const expectedDownloads = new Set(rows.map(([, row]) => row.downloadUrl));
    if (ledger.upstream.perPostgresql) {
      assert.equal(app.softwareVersion, undefined, "a heterogeneous bundle has no single version: " + url);
      assert.equal(app.downloadUrl, undefined, "per-major links belong to the individual builds: " + url);
      const parts = app.hasPart || [];
      assert.equal(parts.length, rows.length, "one structured part per downloadable major: " + url);
      for (const [major, row] of rows) {
        const part = exactlyOne(parts.filter((item) => item["@id"] === url + "#software-pg-" + major),
          "one part for PostgreSQL " + major + " on " + url);
        assert.equal(part["@type"], "SoftwareApplication");
        assert.equal(part.softwareRequirements, "PostgreSQL " + major + " (Windows x64)");
        assert.equal(part.softwareVersion, ledger.upstream.perPostgresql[major]?.version,
          "version matches the specific PostgreSQL build: " + url);
        assert.equal(part.downloadUrl, row.downloadUrl, "exact per-major binary URL: " + url);
      }
    } else {
      assert.equal(app.softwareVersion, ledger.upstream.version, "common upstream version: " + url);
      assert.deepEqual(new Set(app.downloadUrl || []), expectedDownloads, "binary URLs match ledger: " + url);
    }
    const hrefs = new Set(attributes(html, "a").map((a) => a.href));
    assert.ok([...expectedDownloads].every((target) => hrefs.has(target)),
      "structured binaries are also visible links: " + url);
    if (ledger.latest.releaseUrl) {
      assert.equal(app.releaseNotes, ledger.latest.releaseUrl, "release page is a note, not a ZIP: " + url);
    }
    assert.ok(description.includes("Windows x64") && description.includes("PostgreSQL") &&
      description.includes("SHA-256"), "snippet retains compatibility facts: " + url);
    const purpose = app.description.trim().replace(/\s+/g, " ").slice(0, 9);
    if (purpose) assert.ok(description.includes(purpose), "snippet leads with extension-specific purpose: " + url);
    verifiedDownloadPages++;
  }
  assert.equal(websiteNodes.length, 2, "shared website node appears on both homes");
  assert.deepEqual(websiteNodes[0], websiteNodes[1], "one shared bilingual website entity");
  assert.deepEqual(websiteNodes[0].inLanguage, ["en", "ja"]);

  const reached = new Set([base]);
  for (const url of reached) {
    for (const anchor of attributes(pages.get(url), "a")) {
      if (!anchor.href) continue;
      const target = staticPageTarget(anchor.href, url, base);
      if (target) {
        assert.ok(pages.has(target), "broken static link from " + url + " to " + target);
        reached.add(target);
      }
    }
  }
  assert.equal(reached.size, pages.size, "all sitemap pages reachable without JavaScript");
  return { sitemapUrls: urls.size, staticReachable: reached.size - 1, verifiedDownloadPages };
}
