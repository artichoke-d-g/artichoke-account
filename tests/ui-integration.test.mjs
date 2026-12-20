import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("page shell: Artichoke common header v2, favicon splash and no old footer developer link", async () => {
  const html = await readFile(resolve(ROOT, "index.html"), "utf8");
  // Favicon splash while mosaicboard boots (disappears on mosaicboard:ready).
  assert.match(html, /<script src="https:\/\/search3958\.github\.io\/frameworks\/favicon-splash\.js"/);
  assert.match(html, /data-root="#app-root"/);
  assert.match(html, /data-event="mosaicboard:ready"/);
  assert.match(html, /data-bg="#f8f9fa"/);
  assert.match(html, /data-accent="#00BBBB"/);
  assert.ok(html.indexOf("favicon-splash.js") > html.indexOf('rel="icon"'), "splash comes after the favicon link");
  // Artichoke common header/footer v2.
  assert.match(html, /<script src="https:\/\/artichoke-d-g\.github\.io\/frameworks\/headerv2\.js"><\/script>/);
  // The old in-page header/footer (and its developer.html link) are gone.
  assert.ok(!html.includes("site-footer"));
  assert.ok(!html.includes("developer.html"));
  assert.ok(!html.includes("site-header"));
  // No module script duplicated: host.js still boots mosaicboard.
  assert.match(html, /<script type="module" src="\.\/host\.js"><\/script>/);
  // Assets referenced relatively by headerv2.js are present in this repository.
  for (const asset of ["images/artichoke-mono.svg", "images/artichoke-logo.svg"]) {
    const svg = await readFile(resolve(ROOT, asset), "utf8");
    assert.match(svg, /<svg[^>]*>/);
  }
});

test("page css: #00BBBB surfaces use white text and the app sits below the 52px common header", async () => {
  const css = await readFile(resolve(ROOT, "page.css"), "utf8");
  assert.match(css, /--mb-on-primary:\s*#ffffff/);
  assert.match(css, /#app-root\s*\{[^}]*top:\s*52px/);
  assert.match(css, /body > header\s*\{[^}]*background:\s*rgba\(255,\s*255,\s*255,\s*0\.733\)\s*!important/);
  assert.match(css, /backdrop-filter:\s*blur\(24px\)/);
  // avatar (#00BBBB background) keeps a white initial.
  assert.match(css, /\[data-mb-id="avatar"\][^}]*background:\s*var\(--ah-brand\)[^}]*color:\s*#fff/);
});

test("host: 52px header top inset, common footer placement and developer screen mount hook", async () => {
  const host = await readFile(resolve(ROOT, "host.js"), "utf8");
  assert.match(host, /ENGINE_URL\}\?app=\$\{encodeURIComponent\(APP_MANIFEST\)\}&top=52/);
  assert.match(host, /function placeCommonFooter\(\)/);
  assert.match(host, /function announceDeveloperScreen\(\)/);
  assert.match(host, /callAppWithString\("onDeveloperOpened"/);
  assert.match(host, /function announceMainScreen\(\)/);
  assert.match(host, /callAppWithString\("onMainScreenMounted"/);
  assert.match(host, /location\.hash !== "#developer"/);
  assert.match(host, /runtime\.navigate\("developer"\)/);
  assert.match(host, /function normalizeCommonHeader\(\)/);
  assert.match(host, /a\.setAttribute\("href", "https:\/\/artichoke-d-g\.github\.io\/artichoke-account\/"\)/);
});

test("developer.html is a light redirect to ./#developer", async () => {
  const html = await readFile(resolve(ROOT, "developer.html"), "utf8");
  assert.match(html, /http-equiv="refresh" content="0; url=\.\/#developer"/);
  assert.match(html, /location\.replace\("\.\/#developer"\)/);
  assert.ok(html.length < 1200, "redirect page stays minimal");
});
