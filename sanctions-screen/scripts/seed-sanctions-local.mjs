#!/usr/bin/env node
// Popula a D1 LOCAL (nunca remota) com os feeds oficiais reais OFAC SDN (+ ALT.CSV), UE FSF e UK Sanctions List.
// Usa o MESMO parser em streaming e os mesmos mapeamentos do Worker (src/csv.ts, src/sources.ts),
// lendo os ficheiros do disco bloco a bloco (nunca o CSV inteiro como string).
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";


execFileSync(path.join(path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."), "node_modules", ".bin", "esbuild"), ["src/sources.ts", "src/csv.ts", "src/normalize.ts", "--bundle", "--format=esm", "--outdir=/tmp/ss-seed", "--log-level=warning"], { cwd: path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..") });
const { parseCsvStream } = await import("/tmp/ss-seed/csv.js");
const {
  OFAC_ALT_URL, SOURCE_FEEDS, euAccumulate, euFlush, euHeader, mapOfacAltRow, mapOfacRow,
  namesNormJson, ukAccumulate, ukFlush, ukHeader,
} = await import("/tmp/ss-seed/sources.js");
const { normalizeName } = await import("/tmp/ss-seed/normalize.js");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CACHE = "/tmp/sanctions-screen-feeds";
const SQL_FILE = "/tmp/sanctions-screen-seed.sql";
const args = process.argv.slice(2);
const offline = args.includes("--offline");
const only = (args.find((a) => a.startsWith("--sources=")) ?? "").slice(10).split(",").filter(Boolean).map((s) => s.toUpperCase());

fs.mkdirSync(CACHE, { recursive: true });

function sqlStr(v) { return "'" + String(v ?? "").replace(/'/g, "''") + "'"; }

async function download(name, url) {
  const file = path.join(CACHE, name);
  if (offline && fs.existsSync(file)) { console.log(`  [cache] ${name} (${fs.statSync(file).size} bytes)`); return file; }
  const t0 = Date.now();
  process.stdout.write(`  a descarregar ${name} ... `);
  const res = await fetch(url, { headers: { "user-agent": "sanctions-screen-local-seed/0.1.0" }, redirect: "follow", signal: AbortSignal.timeout(240000) });
  if (!res.ok || !res.body) throw new Error(`HTTP ${res.status} ao descarregar ${url}`);
  const tmp = file + ".part";
  const out = fs.createWriteStream(tmp);
  let bytes = 0, lastLog = Date.now();
  for await (const chunk of Readable.fromWeb(res.body)) {
    bytes += chunk.length;
    out.write(chunk);
    if (Date.now() - lastLog > 5000) { process.stdout.write(`${(bytes / 1048576).toFixed(1)} MiB ... `); lastLog = Date.now(); }
  }
  await new Promise((r, j) => out.end((e) => (e ? j(e) : r())));
  fs.renameSync(tmp, file);
  console.log(`${bytes} bytes em ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  return file;
}

function fileStream(file) { return Readable.toWeb(fs.createReadStream(file, { highWaterMark: 256 * 1024 })); }

async function parseOfac(file, altFile) {
  const ents = new Map();
  let rows = 0;
  await parseCsvStream(fileStream(file), ",", (recs) => {
    for (const r of recs) { rows++; const e = mapOfacRow(r.fields); if (e) ents.set(e.source_ref, e); }
  });
  let altRows = 0;
  if (altFile) {
    await parseCsvStream(fileStream(altFile), ",", (recs) => {
      for (const r of recs) {
        const a = mapOfacAltRow(r.fields);
        if (!a) continue;
        altRows++;
        const e = ents.get(a.source_ref);
        if (e && normalizeName(a.alias) !== e.normalized_name && !e.aliases.some((x) => normalizeName(x) === a.alias_norm)) e.aliases.push(a.alias);
      }
    });
  }
  return { rows, altRows, entities: [...ents.values()] };
}

async function parseGrouped(file, delimiter, kind) {
  const entities = [];
  let header = null, acc = null, rows = 0, skippedNoName = 0;
  const isHeader = kind === "EU" ? euHeader : ukHeader;
  const idCol = kind === "EU" ? "Entity_LogicalId" : "Unique ID";
  const accumulate = kind === "EU" ? euAccumulate : ukAccumulate;
  const flush = kind === "EU" ? euFlush : ukFlush;
  const close = () => { if (!acc) return; const e = flush(acc); if (e) entities.push(e); else skippedNoName++; acc = null; };
  await parseCsvStream(fileStream(file), delimiter, (recs) => {
    for (const r of recs) {
      rows++;
      if (!header) { const h = isHeader(r.fields); if (h) header = h; continue; }
      const ref = (r.fields[header[idCol]] ?? "").trim();
      if (acc && ref && ref !== acc.ref) close();
      acc = accumulate(acc, r.fields, header, r.start);
    }
  });
  close();
  if (!header) throw new Error("cabeçalho não encontrado em " + file);
  return { rows, entities, skippedNoName };
}

function entitySql(e, now) {
  return `INSERT OR REPLACE INTO sanctions_entities (id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json) VALUES (${sqlStr(e.id)}, ${sqlStr(e.source)}, ${sqlStr(e.source_ref)}, ${sqlStr(e.entity_type)}, ${sqlStr(e.primary_name)}, ${sqlStr(e.normalized_name)}, ${sqlStr(JSON.stringify(e.aliases))}, ${sqlStr(JSON.stringify(e.countries))}, ${sqlStr(JSON.stringify(e.programs))}, ${sqlStr(e.remarks)}, ${sqlStr(now)}, ${sqlStr(namesNormJson(e))});`;
}

async function main() {
  const sources = only.length ? only : ["OFAC", "EU", "UK"];
  const now = new Date().toISOString();
  const lines = [];
  const summary = {};
  console.log("Feeds oficiais (D1 local apenas):");
  for (const s of sources) {
    const t0 = Date.now();
    let result;
    if (s === "OFAC") {
      const f = await download("SDN.CSV", SOURCE_FEEDS.OFAC.url);
      const alt = await download("ALT.CSV", OFAC_ALT_URL);
      result = await parseOfac(f, alt);
    } else if (s === "EU") {
      result = await parseGrouped(await download("eu_fsf.csv", SOURCE_FEEDS.EU.url), ";", "EU");
    } else if (s === "UK") {
      result = await parseGrouped(await download("UK-Sanctions-List.csv", SOURCE_FEEDS.UK.url), ",", "UK");
    } else throw new Error("fonte desconhecida " + s);
    const types = {};
    for (const e of result.entities) types[e.entity_type] = (types[e.entity_type] ?? 0) + 1;
    const withAliases = result.entities.filter((e) => e.aliases.length).length;
    summary[s] = { csv_rows: result.rows, alt_rows: result.altRows, entities: result.entities.length, skipped_without_name: result.skippedNoName ?? 0, types, with_aliases: withAliases, parse_s: Number(((Date.now() - t0) / 1000).toFixed(1)) };
    console.log(`  ${s}: ${JSON.stringify(summary[s])}`);
    lines.push(`DELETE FROM sanctions_fts WHERE source = ${sqlStr(s)};`, `DELETE FROM sanctions_entities WHERE source = ${sqlStr(s)};`);
    for (const e of result.entities) lines.push(entitySql(e, now));
    lines.push(`INSERT INTO sanctions_fts (entity_id, source, name_text) SELECT id, source, primary_name || ' ' || COALESCE((SELECT group_concat(value, ' ') FROM json_each(aliases_json)), '') FROM sanctions_entities WHERE source = ${sqlStr(s)};`);
    lines.push(`INSERT OR REPLACE INTO sanctions_meta (key, value) VALUES ('count_${s}', ${sqlStr(String(result.entities.length))});`);
    lines.push(`INSERT OR REPLACE INTO sanctions_meta (key, value) VALUES ('synced_${s}', ${sqlStr(now)});`);
    lines.push(`INSERT OR REPLACE INTO sanctions_meta (key, value) VALUES ('checked_${s}', ${sqlStr(now)});`);
  }
  lines.push(`INSERT OR REPLACE INTO sanctions_meta (key, value) VALUES ('last_synced_at', ${sqlStr(now)});`);
  fs.writeFileSync(SQL_FILE, lines.join("\n") + "\n", "utf8");
  console.log(`SQL escrito em ${SQL_FILE} (${(fs.statSync(SQL_FILE).size / 1048576).toFixed(1)} MiB). A aplicar migrações e seed na D1 LOCAL...`);
  const wr = (a) => execFileSync(path.join(ROOT, "node_modules", ".bin", "wrangler"), a, { cwd: ROOT, stdio: "inherit", env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
  wr(["d1", "migrations", "apply", "sanctions-screen-mpp", "--local"]);
  wr(["d1", "execute", "sanctions-screen-mpp", "--local", "--file", SQL_FILE, "--yes"]);
  wr(["d1", "execute", "sanctions-screen-mpp", "--local", "--command", "SELECT source, COUNT(*) AS n FROM sanctions_entities GROUP BY source; SELECT COUNT(*) AS fts_rows FROM sanctions_fts; SELECT key, value FROM sanctions_meta WHERE key LIKE 'count_%' OR key = 'last_synced_at';", "--json"]);
  fs.unlinkSync(SQL_FILE);
  console.log("Seed local concluído:", JSON.stringify(summary));
}

main().catch((err) => { console.error(err); process.exit(1); });
