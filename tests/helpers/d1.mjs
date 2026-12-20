// Minimal D1-compatible shim over node:sqlite (in-memory) for local tests.
import { DatabaseSync } from "node:sqlite";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(here, "../..");

function norm(v) {
  if (v === undefined) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (v === null) return null;
  if (typeof v === "number" || typeof v === "bigint" || typeof v === "string") return v;
  if (v instanceof Uint8Array) return v;
  return JSON.stringify(v);
}

export class SqliteD1 {
  constructor() {
    this.raw = new DatabaseSync(":memory:");
  }
  exec(sql) {
    this.raw.exec(sql);
  }
  prepare(sql) {
    const raw = this.raw;
    const api = {
      _params: [],
      bind(...params) {
        this._params = params.map(norm);
        return this;
      },
      async first() {
        const row = raw.prepare(sql).get(...this._params);
        return row ? { ...row } : null;
      },
      async all() {
        const rows = raw.prepare(sql).all(...this._params);
        return { success: true, results: rows.map((r) => ({ ...r })) };
      },
      async run() {
        const info = raw.prepare(sql).run(...this._params);
        return { success: true, meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) }, results: [] };
      },
    };
    return api;
  }
  dumpAll() {
    const tables = this.raw.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
    const out = {};
    for (const t of tables) {
      if (t === "_cf_KV") continue;
      try { out[t] = this.raw.prepare(`SELECT * FROM "${t}"`).all(); } catch { out[t] = []; }
    }
    return out;
  }
}

export async function createSentaroDb() {
  const db = new SqliteD1();
  const existingSchema = await readFile(resolve(ROOT, "sentaro-existing/schema.sql"), "utf8");
  // Strip comment lines and the _cf_KV table (Cloudflare-internal) for local SQLite.
  const cleaned = existingSchema.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n")
    .replace(/CREATE TABLE _cf_KV[^;]*;/s, "");
  const statements = cleaned.split(";").map((s) => s.trim()).filter(Boolean);
  // tables first, then indexes (schema.sql lists the index before the table it belongs to)
  for (const s of statements.filter((s) => /^CREATE\s+TABLE/i.test(s))) db.exec(s + ";");
  for (const s of statements.filter((s) => !/^CREATE\s+TABLE/i.test(s))) db.exec(s + ";");
  const extSchema = await readFile(resolve(ROOT, "sentaro-0f8-extension/schema_artichoke.sql"), "utf8");
  db.exec(extSchema);
  return db;
}

export async function createArtichokeDb() {
  const db = new SqliteD1();
  const schema = await readFile(resolve(ROOT, "artichoke-worker/schema.sql"), "utf8");
  db.exec(schema);
  return db;
}
