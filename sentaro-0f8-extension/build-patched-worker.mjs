#!/usr/bin/env node
// Builds a deployable, single-file patched `sentaro-0f8-accounts` worker:
//   base   = ../sentaro-existing/worker.js  (unmodified production source, kept locally and not published)
//   add-on = ./artichoke-extension.js       (inlined; scoped inside createArtichokeExtension())
// Output: ./dist/worker.patched.mjs (and ./dist/worker.patched.js copy for dashboard paste)
//
// The existing 0F8 routes, tables and secrets stay exactly as they are; the only change to the
// original code is one hook in fetch() that lets /v1/artichoke/* be handled by the extension.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const basePath = resolve(here, "../sentaro-existing/worker.js");
const extPath = resolve(here, "artichoke-extension.js");
const distDir = resolve(here, "dist");

const base = await readFile(basePath, "utf8");
let ext = await readFile(extPath, "utf8");

// 1) Strip the ES export keyword so it can be inlined into the single-file worker.
if (!ext.includes("export function createArtichokeExtension()")) throw new Error("extension export signature not found");
ext = ext.replace("export function createArtichokeExtension()", "function createArtichokeExtension()");

// 2) Insert extension code + singleton before `export default {`.
const exportAnchor = "export default {";
const exportIndex = base.lastIndexOf(exportAnchor);
if (exportIndex === -1) throw new Error("export default anchor not found in base worker");
const inlined = `${ext}\n\nconst __artichokeExtension = createArtichokeExtension();\n\n`;
let patched = base.slice(0, exportIndex) + inlined + base.slice(exportIndex);

// 3) Hook /v1/artichoke/* in fetch() before the original router runs.
const hookAnchor = "      const response = await handleRoutes(request, env, ctx);";
if (!patched.includes(hookAnchor)) throw new Error("handleRoutes anchor not found in base worker");
const hook = `      if (new URL(request.url).pathname.startsWith("/v1/artichoke")) {
        const extResponse = await __artichokeExtension.handle(request, env, ctx);
        if (extResponse) {
          extResponse.headers.set("X-OF8-Request-Id", rid);
          return extResponse;
        }
      }
`;
patched = patched.replace(hookAnchor, hook + hookAnchor);

// 4) Keep X-OF8-Request-Id on extension responses even when an error bubbles through the outer catch.
if (!patched.includes("__artichokeExtension.handle")) throw new Error("hook insertion failed");

await mkdir(distDir, { recursive: true });
await writeFile(resolve(distDir, "worker.patched.mjs"), patched, "utf8");
await writeFile(resolve(distDir, "worker.patched.js"), patched, "utf8");
const baseLines = base.split("\n").length;
const patchedLines = patched.split("\n").length;
console.log(JSON.stringify({ ok: true, basePath, extPath, baseLines, patchedLines, out: resolve(distDir, "worker.patched.mjs") }));
