// Static, fixture-free checks for the series-aware account UI and central config:
//   - app/main.ui: neutral usage card, dynamic (not fixed 200000) progress max, per-series limit note,
//     policy links for Sentaro + SK (logged-in, gate) and the "系列のの" typo fix.
//   - app/logic.wren: usage: null / limitChars: null handling (hide progress, set max), SK policy link.
//   - host.js: usage formatting per series, footer policy links.
//   - artichoke-worker/wrangler.toml: ALLOWED_ORIGINS has the SK page origins while keeping the old
//     ones; passkey.html relay origins stay limited.
//   - artichoke-worker/schema.sql: sso_bootstrap_nonces table.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFile(resolve(ROOT, rel), "utf8");

test("main.ui: usage card is series-neutral, progress max is dynamic, limit note covers both series, policy links include SK, typo fixed", async () => {
  const ui = await read("app/main.ui");

  assert.match(ui, /<text id="usageCardTitle" size="18">保存容量<\/text>/);
  assert.ok(!ui.includes("Sentaro の保存容量"), "the old Sentaro-only card title must be gone");
  assert.ok(!/Sentaro に保存しているデータの使用量と上限です/.test(ui), "the old Sentaro-only usage lead must be gone");
  assert.match(ui, /<progress id="usageProgress" variant="linear" max="1" value="0" bind="usageValue"\/>/);
  assert.ok(!/<progress id="usageProgress"[^>]*max="200000"/.test(ui), "progress max must not be fixed to 200000");
  assert.match(ui, /<text id="usageLimitsNote" size="12">保存の上限はサービスごとに異なります。Sentaro: 200,000 文字 \/ SK Hub: 合計上限なし（1項目 100,000 文字まで）。上限は変更されることがあります。<\/text>/);

  // Policy card: Sentaro link kept, SK link added, Artichoke privacy policy link added (the
  // "準備中" placeholder is gone), typo removed.
  assert.match(ui, /<button id="policyBtn" variant="text" size="s" icon-end="open_in_new" on-click="openPolicies">Sentaro の利用規約・個人情報処理政策を見る<\/button>/);
  assert.match(ui, /<button id="policySkBtn" variant="text" size="s" icon-end="open_in_new" on-click="openPoliciesSk">SK の利用規約・プライバシーポリシーを見る<\/button>/);
  assert.match(ui, /<button id="policyArtichokeBtn" variant="text" size="s" icon-end="open_in_new" on-click="openPrivacy">Artichoke のプライバシーポリシーを見る<\/button>/);
  assert.ok(!ui.includes("系列のの"), "typo 系列のの must be fixed");
  assert.match(ui, /Artichoke Account は、Artichoke のプライバシーポリシーと、利用する各サービスの利用規約・プライバシーポリシーに従って提供されます。/);
  assert.ok(!ui.includes("準備中"), "the Artichoke policy placeholder must be gone");

  // Gate (logged out): both policy links and the series-terms note.
  assert.match(ui, /<button id="gatePolicySentaro" variant="text" size="s" on-click="openPolicies">Sentaro の規約<\/button>/);
  assert.match(ui, /<button id="gatePolicySk" variant="text" size="s" on-click="openPoliciesSk">SK の規約<\/button>/);
  assert.match(ui, /<text id="gatePolicyNote" size="11">Artichoke Account は、利用するサービスの利用規約とプライバシーポリシーに従って提供されます。<\/text>/);
});

test("main.ui: shows which service the account is connected with (seriesBadge) and a SK Hub gate hint; visible text no longer says 系列", async () => {
  const ui = await read("app/main.ui");
  // ログイン後のホーム（あいさつの横）に、どのサービスで接続しているかのバッジ。
  assert.match(ui, /<text id="seriesBadge" bind="seriesBadge" size="11"><\/text>/);
  assert.ok(ui.indexOf("id=\"seriesBadge\"") > ui.indexOf("id=\"helloSub\""), "badge belongs under the greeting");
  // 未ログインのゲートに、SK Hub のアカウント画面から入れる旨の案内 1 行（SK 側のボタン名と合わせる）。
  assert.match(ui, /<text id="gateSkHint" size="12">SK Hub から来た場合は、SK Hub のアカウント画面で Artichoke Account の「接続する」を押し、「許可する」を選ぶと、この画面にそのまま入れます。<\/text>/);
  // 画面に出る文には「系列」と書かない（SK は SK Hub、Sentaro は Sentaro と呼ぶ）。
  assert.ok(!ui.includes("系列"), "visible UI text must not use 系列");
  assert.ok(ui.includes("SK Hub"), "uses the SK Hub name");
});

test("logic.wren: hides progress when limitChars is null / usage is missing, sets max dynamically, opens both policy pages", async () => {
  const wren = await read("app/logic.wren");

  // Initial hidden state.
  assert.match(wren, /UI\.hide\("usageProgress"\)/);
  // Dynamic max + value + show/hide branch driven by usageHasLimit.
  assert.match(wren, /if \(m\["usageHasLimit"\] == "1"\)/);
  assert.match(wren, /DOM\.setAttr\("usageProgress", "max", mx\)/);
  assert.match(wren, /UI\.set\("usageValue", n\)/);
  assert.match(wren, /UI\.show\("usageProgress"\)/);
  assert.match(wren, /else \{\s*UI\.hide\("usageProgress"\)\s*\}/);
  // Series-aware lead text and lines from host.js.
  assert.match(wren, /UI\.set\("usageCardText", m\["usageLead"\]\)/);
  assert.match(wren, /UI\.set\("usageSummary", m\["usageSummary"\]\)/);
  assert.match(wren, /UI\.set\("usageDetail", m\["usageDetail"\]\)/);
  // Series badge: SK Hub / Sentaro label, hidden when unknown, applied from the session and refreshed from account info.
  assert.match(wren, /if \(seriesId == "sk"\) return "SK Hub"/);
  assert.match(wren, /if \(seriesId == "sentaro"\) return "Sentaro"/);
  assert.match(wren, /UI\.set\("seriesBadge", label \+ " で接続中"\)/);
  assert.match(wren, /UI\.show\("seriesBadge"\)/);
  assert.match(wren, /UI\.hide\("seriesBadge"\)/);
  assert.match(wren, /setSeriesBadge\(m\["seriesId"\]\)/);
  assert.match(wren, /if \(m\["series"\] != null && m\["series"\] != ""\) setSeriesBadge\(m\["series"\]\)/);
  // Policy handlers.
  assert.match(wren, /openPolicies\(\) \{\s*Location\.open\("https:\/\/search3958\.github\.io\/policies\/", true\)\s*\}/);
  assert.match(wren, /openPoliciesSk\(\) \{\s*Location\.open\("https:\/\/sk-hub\.jp\/policies\/", true\)\s*\}/);
});

test("host.js: account info formats Sentaro (limit 200000), SK (limitChars null -> 上限なし 1項目 100,000 文字) and usage null", async () => {
  const host = await read("host.js");

  // Signature takes series_id and usage (which may be null).
  assert.match(host, /function accountInfoLines\(account, usage, seriesIdRaw\)/);
  assert.match(host, /const hasUsage = !!usage && typeof usage === "object" && !Array\.isArray\(usage\)/);
  assert.match(host, /const seriesName = seriesId === "sentaro" \? "Sentaro" : seriesId === "sk" \? "SK Hub"/);
  // sessionLines passes the service id so the home screen can show the badge right after login.
  assert.match(host, /line\("seriesId", creds\.series_id \|\| ""\)/);
  assert.ok(!host.includes("一部の系列と未同期") && !host.includes('"同期済み（全系列）"'), "visible dev wording no longer says 系列");
  // hasUsage=false -> notice lines, no crash.
  assert.match(host, /line\("usageAvailable", "0"\)/);
  assert.match(host, /に保存しているデータの使用量を取得できませんでした。/);
  // Sentaro branch unchanged wording.
  assert.match(host, /使用量 \$\{formatNumber\(usedChars\)\} 文字 \/ 上限 \$\{formatNumber\(limitChars\)\} 文字（\$\{percentText\}%）/);
  // SK branch (limitChars null).
  assert.match(host, /上限なし（1項目 \$\{formatNumber\(perItemChars\)\} 文字まで）/);
  assert.match(host, /合計の上限はありません。/);
  assert.match(host, /const perItemNum = Number\(u\.limits && u\.limits\.maxStorageValueChars\)/);
  assert.match(host, /line\("usageHasLimit", limitChars !== null \? "1" : "0"\)/);
  assert.match(host, /line\("usageMax", limitChars !== null \? limitChars : ""\)/);
  // opAccountInfo passes series_id and null-safe usage.
  assert.match(host, /const seriesId = res && typeof res\.series_id === "string" \? res\.series_id : ""/);
  assert.match(host, /accountInfoLines\(\(res && res\.account\) \|\| \{\}, res \? res\.usage : null, seriesId\)/);

  // Footer policy links: both series URLs, appended once, safe target/rel.
  assert.match(host, /function ensureFooterPolicyLinks\(footer\)/);
  assert.match(host, /href: "https:\/\/search3958\.github\.io\/policies\/"/);
  assert.match(host, /href: "https:\/\/sk-hub\.jp\/policies\/"/);
  assert.match(host, /a\.target = "_blank"/);
  assert.match(host, /a\.rel = "noopener noreferrer"/);
  assert.match(host, /ensureFooterPolicyLinks\(commonFooterEl\)/);
});

test("wrangler.toml: ALLOWED_ORIGINS keeps existing origins and adds https://sk-hub.jp and https://account.sk-hub.jp", async () => {
  const toml = await read("artichoke-worker/wrangler.toml");
  const line = toml.split("\n").find((l) => l.trim().startsWith("ALLOWED_ORIGINS"));
  assert.ok(line, "ALLOWED_ORIGINS must exist");
  const origins = line.split("=")[1].trim().replace(/^"|"$/g, "").split(",");
  for (const origin of [
    "https://artichoke-d-g.github.io",
    "https://search3958.github.io",
    "https://artichoke.sk-hub.jp",
    "https://sk-hub.jp",
    "https://account.sk-hub.jp",
  ]) {
    assert.ok(origins.includes(origin), `missing origin ${origin}`);
  }
  assert.equal(origins.length, 5, "do not widen ALLOWED_ORIGINS beyond the five listed origins");

  // passkey.html relay origins are NOT widened to SK origins.
  const passkey = await read("passkey.html");
  assert.ok(!passkey.includes("sk-hub.jp"), "passkey relay origins must stay limited");
});

test("schema.sql + index.js: sso_bootstrap_nonces table and /v1/sso/bootstrap route exist", async () => {
  const sql = await read("artichoke-worker/schema.sql");
  assert.match(sql, /CREATE TABLE IF NOT EXISTS sso_bootstrap_nonces \(/);
  for (const col of ["nonce TEXT PRIMARY KEY", "series_id TEXT NOT NULL", "user_id TEXT NOT NULL", "expires_at INTEGER NOT NULL", "used_at INTEGER"]) {
    assert.ok(sql.includes(col), `missing column definition: ${col}`);
  }
  const index = await read("artichoke-worker/src/index.js");
  assert.match(index, /if \(method === "POST" && path === "\/v1\/sso\/bootstrap"\) return handleSsoBootstrap\(request, env\);/);
  assert.match(index, /if \(method === "POST" && path === "\/v1\/sso\/bootstrap-form"\) return handleSsoBootstrapForm\(request, env\);/);
  assert.match(index, /form_bootstrap: true/);
  assert.match(index, /createBy: "series-sso"|createdBy: "series-sso"/);
  assert.match(index, /INSERT OR IGNORE INTO sso_bootstrap_nonces/);
  assert.match(index, /function isUsageUnsupportedResponse\(res\)/);
});
