import { CsvStreamParser, type CsvRecord } from "./csv";
import { normalizeName } from "./normalize";
import {
  OFAC_ALT_URL,
  SOURCE_FEEDS,
  euAccumulate,
  euFlush,
  euHeader,
  mapOfacAltRow,
  mapOfacRow,
  namesNormJson,
  ukAccumulate,
  ukFlush,
  ukHeader,
  type EuAcc,
  type EuHeader,
  type SanctionEntity,
  type Source,
  type UkAcc,
  type UkHeader,
} from "./sources";

// Plano Free: 10 ms CPU por Cron Trigger e 50 queries D1 por invocação.
// Cada execução do cron processa UM bloco pequeno (Range request) e guarda o progresso no D1.
export const CHUNK_BYTES = 1024 * 1024;
export const MAX_DAILY_D1_WRITES = 30_000;
export const WRITES_PER_ENTITY = 4; // sanctions_entities + FTS5 shadow tables
export const WRITES_PER_META = 1;
export const SOURCE_WEEKDAY: Record<Source, number> = { OFAC: 1, EU: 3, UK: 5 }; // UTC: Mon / Wed / Fri

const SOURCES: Source[] = ["OFAC", "EU", "UK"];
const ROWS_PER_JSON_INSERT = 150;
const MAX_ENTITY_STATEMENTS_JSON = 40;

type Phase = "alt" | "sdn" | "finalize";
type Job = {
  mode: "diff";
  source: Source;
  phase: Phase;
  offset: number;
  total: number | null;
  fingerprint: string | null;
  header: Record<string, number> | null;
  started_at: string;
  rows: number;
  chunk: number;
};

export type StepResult = {
  action: "idle" | "started" | "chunk" | "phase_done" | "synced" | "skipped_unchanged" | "paused_budget" | "error";
  source?: Source;
  detail?: string;
  offset?: number;
  total?: number | null;
};

export type SyncOpts = {
  maxDailyWrites?: number;
  chunkBytes?: number;
};

type ExistingRow = {
  id: string;
  entity_type: string | null;
  primary_name: string;
  normalized_name: string;
  aliases_json: string | null;
  countries_json: string | null;
  programs_json: string | null;
  remarks: string | null;
  content_hash: string | null;
};

type HashFields = {
  entity_type: string | null;
  primary_name: string;
  normalized_name: string;
  aliases_json: string | null;
  countries_json: string | null;
  programs_json: string | null;
  remarks: string | null;
};

export function resolveMaxDailyWrites(raw?: string | number | null): number {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : MAX_DAILY_D1_WRITES;
}

export function utcDateKey(now: string): string {
  return now.slice(0, 10);
}

export function dailyWritesMetaKey(now: string): string {
  return "daily_writes_" + utcDateKey(now);
}

/** FNV-1a 64-bit hex of the canonical entity payload. */
export function fnv1a64Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (const b of bytes) {
    h ^= BigInt(b);
    h = (h * prime) & mask;
  }
  return h.toString(16).padStart(16, "0");
}

export function entityContentPayload(row: HashFields): string {
  return [
    row.entity_type ?? "",
    row.primary_name ?? "",
    row.normalized_name ?? "",
    row.aliases_json ?? "",
    row.countries_json ?? "",
    row.programs_json ?? "",
    row.remarks ?? "",
  ].join("|");
}

export function hashEntityFields(row: HashFields): string {
  return fnv1a64Hex(entityContentPayload(row));
}

export function fieldsFromEntity(e: SanctionEntity): HashFields {
  return {
    entity_type: e.entity_type,
    primary_name: e.primary_name,
    normalized_name: e.normalized_name,
    aliases_json: JSON.stringify(e.aliases),
    countries_json: JSON.stringify(e.countries),
    programs_json: JSON.stringify(e.programs),
    remarks: e.remarks,
  };
}

function canonicalJsonArray(raw: string | null): string {
  try {
    const v = JSON.parse(raw || "[]");
    if (!Array.isArray(v)) return String(raw ?? "");
    return JSON.stringify(v.map(String).slice().sort());
  } catch {
    return String(raw ?? "");
  }
}

function canonicalFieldsEqual(a: HashFields, b: HashFields): boolean {
  return (a.entity_type ?? "") === (b.entity_type ?? "")
    && a.primary_name === b.primary_name
    && a.normalized_name === b.normalized_name
    && (a.remarks ?? "") === (b.remarks ?? "")
    && canonicalJsonArray(a.aliases_json) === canonicalJsonArray(b.aliases_json)
    && canonicalJsonArray(a.countries_json) === canonicalJsonArray(b.countries_json)
    && canonicalJsonArray(a.programs_json) === canonicalJsonArray(b.programs_json);
}

function existingUnchanged(existing: ExistingRow, incoming: HashFields, incomingHash: string): boolean {
  if (existing.content_hash) return existing.content_hash === incomingHash;
  const fromColumns = hashEntityFields(existing);
  if (fromColumns === incomingHash) return true;
  // Production rows loaded before content_hash may differ only in JSON array order.
  return canonicalFieldsEqual(existing, incoming);
}

async function metaGet(db: D1Database, keys: string[]): Promise<Record<string, string>> {
  if (!keys.length) return {};
  const rows = await db
    .prepare(`SELECT key, value FROM sanctions_meta WHERE key IN (${keys.map(() => "?").join(",")})`)
    .bind(...keys)
    .all<{ key: string; value: string }>();
  const out: Record<string, string> = {};
  for (const r of rows.results ?? []) out[r.key] = r.value;
  return out;
}

async function metaGetPrefix(db: D1Database, prefix: string): Promise<{ key: string; value: string }[]> {
  const rows = await db
    .prepare("SELECT key, value FROM sanctions_meta WHERE key LIKE ? ORDER BY key")
    .bind(prefix + "%")
    .all<{ key: string; value: string }>();
  return rows.results ?? [];
}

function metaSet(db: D1Database, key: string, value: string) {
  return db.prepare("INSERT OR REPLACE INTO sanctions_meta (key, value) VALUES (?, ?)").bind(key, value);
}

function fingerprintOf(res: Response): string | null {
  const etag = res.headers.get("etag");
  const lm = res.headers.get("last-modified");
  const cr = res.headers.get("content-range");
  const total = cr ? cr.split("/")[1] : res.headers.get("content-length");
  if (!etag && !lm) return total ? "len:" + total : null;
  return [etag ?? "", lm ?? "", total ?? ""].join("|");
}

function totalOf(res: Response): number | null {
  const cr = res.headers.get("content-range");
  if (cr) {
    const t = Number(cr.split("/")[1]);
    if (Number.isFinite(t)) return t;
  }
  if (res.status === 200) {
    const n = Number(res.headers.get("content-length"));
    if (Number.isFinite(n) && n > 0) return n;
  }
  return null;
}

/** Lê no máximo maxBytes do corpo e cancela o resto (nunca guarda o ficheiro inteiro). */
async function readLimited(res: Response, maxBytes: number): Promise<{ bytes: Uint8Array; eof: boolean }> {
  if (!res.body) return { bytes: new Uint8Array(), eof: true };
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  let eof = false;
  while (size < maxBytes) {
    const { done, value } = await reader.read();
    if (done) { eof = true; break; }
    if (value && value.byteLength) { parts.push(value); size += value.byteLength; }
  }
  if (!eof) await reader.cancel().catch(() => {});
  const out = new Uint8Array(size);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return { bytes: out.subarray(0, Math.min(size, maxBytes)), eof: eof && size <= maxBytes };
}

async function fetchRange(url: string, start: number, end: number) {
  const res = await fetch(url, {
    headers: { Range: `bytes=${start}-${end}`, "user-agent": "sanctions-screen/0.1 (+https://sanctions-screen.kiguary.workers.dev)" },
    redirect: "follow",
  });
  if (res.status !== 206 && res.status !== 200) throw new Error(`HTTP ${res.status} fetching ${url}`);
  if (res.status === 200 && start > 0) {
    await res.body?.cancel().catch(() => {});
    throw new Error("server ignored Range request for " + url);
  }
  return res;
}

async function peekFingerprint(url: string): Promise<string | null> {
  const res = await fetchRange(url, 0, 0);
  const fp = fingerprintOf(res);
  await res.body?.cancel().catch(() => {});
  return fp;
}

function nextSource(s: Source): Source {
  return SOURCES[(SOURCES.indexOf(s) + 1) % SOURCES.length];
}

function utcWeekday(now: string): number {
  return new Date(now).getUTCDay();
}

function sourceForWeekday(day: number): Source | null {
  for (const s of SOURCES) if (SOURCE_WEEKDAY[s] === day) return s;
  return null;
}

function alreadyCheckedToday(checked: string | undefined, now: string): boolean {
  return !!checked && utcDateKey(checked) === utcDateKey(now);
}

async function readDailyWrites(db: D1Database, now: string): Promise<number> {
  const key = dailyWritesMetaKey(now);
  const meta = await metaGet(db, [key]);
  const n = Number(meta[key] ?? "0");
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function dailyWritesStatement(db: D1Database, now: string, total: number) {
  return metaSet(db, dailyWritesMetaKey(now), String(total));
}

/** Converte registos CSV em unidades (entidades) com o offset onde cada unidade começa. */
type Unit = { start: number; entity?: SanctionEntity; alt?: { source_ref: string; alias: string; alias_norm: string } };

type OpenAcc = EuAcc | UkAcc;

function buildUnits(job: Job, records: CsvRecord[], eof: boolean, savedAcc: OpenAcc | null): { units: Unit[]; openAcc: OpenAcc | null; openStart: number | null; header: Record<string, number> | null } {
  const units: Unit[] = [];
  let header = job.header;
  if (job.source === "OFAC" && job.phase === "sdn") {
    for (const r of records) {
      const e = mapOfacRow(r.fields);
      if (e) units.push({ start: r.start, entity: e });
    }
    return { units, openAcc: null, openStart: null, header };
  }
  if (job.source === "OFAC" && job.phase === "alt") {
    for (const r of records) {
      const a = mapOfacAltRow(r.fields);
      if (a) units.push({ start: r.start, alt: a });
    }
    return { units, openAcc: null, openStart: null, header };
  }
  if (job.source === "EU") {
    let acc: EuAcc | null = savedAcc as EuAcc | null;
    for (const r of records) {
      if (!header) {
        const h = euHeader(r.fields);
        if (h) { header = h; continue; }
        continue;
      }
      const ref = (r.fields[(header as EuHeader)["Entity_LogicalId"]] ?? "").trim();
      if (acc && ref && ref !== acc.ref) {
        const e = euFlush(acc);
        if (e) units.push({ start: acc.start, entity: e });
        acc = null;
      }
      acc = euAccumulate(acc, r.fields, header as EuHeader, acc ? acc.start : r.start);
    }
    if (eof && acc) {
      const e = euFlush(acc);
      if (e) units.push({ start: acc.start, entity: e });
      acc = null;
    }
    return { units, openAcc: acc, openStart: acc ? acc.start : null, header };
  }
  // UK
  let acc: UkAcc | null = savedAcc as UkAcc | null;
  for (const r of records) {
    if (!header) {
      const h = ukHeader(r.fields);
      if (h) header = h;
      continue;
    }
    const ref = (r.fields[(header as UkHeader)["Unique ID"]] ?? "").trim();
    if (acc && ref && ref !== acc.ref) {
      const e = ukFlush(acc);
      if (e) units.push({ start: acc.start, entity: e });
      acc = null;
    }
    acc = ukAccumulate(acc, r.fields, header as UkHeader, acc ? acc.start : r.start);
  }
  if (eof && acc) {
    const e = ukFlush(acc);
    if (e) units.push({ start: acc.start, entity: e });
    acc = null;
  }
  return { units, openAcc: acc, openStart: acc ? acc.start : null, header };
}

function applyOfacAlts(entity: SanctionEntity, alts: Map<string, string[]>): SanctionEntity {
  const extra = alts.get(entity.source_ref);
  if (!extra?.length) return entity;
  const aliases = [...entity.aliases];
  for (const alias of extra) {
    const norm = normalizeName(alias);
    if (!norm || norm === entity.normalized_name) continue;
    if (aliases.some((a) => normalizeName(a) === norm)) continue;
    aliases.push(alias);
  }
  return { ...entity, aliases };
}

async function loadOfacAltMap(db: D1Database): Promise<Map<string, string[]>> {
  const rows = await metaGetPrefix(db, "ofac_alt_");
  const map = new Map<string, string[]>();
  for (const row of rows) {
    let parsed: { source_ref: string; alias: string }[] = [];
    try { parsed = JSON.parse(row.value); } catch { parsed = []; }
    if (!Array.isArray(parsed)) continue;
    for (const item of parsed) {
      if (!item?.source_ref || !item.alias) continue;
      const list = map.get(item.source_ref) ?? [];
      list.push(item.alias);
      map.set(item.source_ref, list);
    }
  }
  return map;
}

async function loadExistingByIds(db: D1Database, ids: string[]): Promise<Map<string, ExistingRow>> {
  const out = new Map<string, ExistingRow>();
  if (!ids.length) return out;
  const rows = await db
    .prepare(
      "SELECT id, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, content_hash FROM sanctions_entities WHERE id IN (SELECT value FROM json_each(?))",
    )
    .bind(JSON.stringify(ids))
    .all<ExistingRow>();
  for (const r of rows.results ?? []) out.set(r.id, r);
  return out;
}

function upsertStatements(db: D1Database, rows: SanctionEntity[], now: string): D1PreparedStatement[] {
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < rows.length; i += ROWS_PER_JSON_INSERT) {
    const slice = rows.slice(i, i + ROWS_PER_JSON_INSERT).map((e) => {
      const fields = fieldsFromEntity(e);
      return [
        e.id, e.source, e.source_ref, e.entity_type, e.primary_name, e.normalized_name,
        fields.aliases_json, fields.countries_json, fields.programs_json, e.remarks, now, namesNormJson(e),
        hashEntityFields(fields),
      ];
    });
    stmts.push(
      db.prepare(
        "INSERT OR REPLACE INTO sanctions_entities (id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json, content_hash) " +
          "SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]'), json_extract(value, '$[3]'), json_extract(value, '$[4]'), json_extract(value, '$[5]'), json_extract(value, '$[6]'), json_extract(value, '$[7]'), json_extract(value, '$[8]'), json_extract(value, '$[9]'), json_extract(value, '$[10]'), json_extract(value, '$[11]'), json_extract(value, '$[12]') FROM json_each(?)",
      ).bind(JSON.stringify(slice)),
    );
  }
  return stmts;
}

function ftsReplaceStatements(db: D1Database, rows: SanctionEntity[]): D1PreparedStatement[] {
  if (!rows.length) return [];
  const ids = rows.map((e) => e.id);
  const stmts: D1PreparedStatement[] = [
    db.prepare("DELETE FROM sanctions_fts WHERE entity_id IN (SELECT value FROM json_each(?))").bind(JSON.stringify(ids)),
  ];
  for (let i = 0; i < rows.length; i += ROWS_PER_JSON_INSERT) {
    const slice = rows.slice(i, i + ROWS_PER_JSON_INSERT).map((e) => [
      e.id, e.source, e.primary_name + " " + e.aliases.join(" "),
    ]);
    stmts.push(
      db.prepare(
        "INSERT INTO sanctions_fts (entity_id, source, name_text) SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]') FROM json_each(?)",
      ).bind(JSON.stringify(slice)),
    );
  }
  return stmts;
}

function deleteIdStatements(db: D1Database, ids: string[]): D1PreparedStatement[] {
  if (!ids.length) return [];
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < ids.length; i += ROWS_PER_JSON_INSERT) {
    const slice = ids.slice(i, i + ROWS_PER_JSON_INSERT);
    const payload = JSON.stringify(slice);
    stmts.push(
      db.prepare("DELETE FROM sanctions_fts WHERE entity_id IN (SELECT value FROM json_each(?))").bind(payload),
      db.prepare("DELETE FROM sanctions_entities WHERE id IN (SELECT value FROM json_each(?))").bind(payload),
    );
  }
  return stmts;
}

async function abandonLegacyJob(db: D1Database): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'"),
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_acc'"),
  ]);
}

async function startSource(db: D1Database, source: Source, now: string): Promise<StepResult> {
  const feed = SOURCE_FEEDS[source];
  const fpMain = await peekFingerprint(feed.url);
  let fp = fpMain;
  if (source === "OFAC") {
    const fpAlt = await peekFingerprint(OFAC_ALT_URL);
    fp = [fpMain, fpAlt].filter(Boolean).join("||") || null;
  }
  const meta = await metaGet(db, ["fingerprint_" + source, "synced_" + source]);
  if (fp && meta["fingerprint_" + source] === fp && meta["synced_" + source]) {
    await db.batch([
      metaSet(db, "checked_" + source, now),
      metaSet(db, "next_source", nextSource(source)),
    ]);
    return { action: "skipped_unchanged", source, detail: fp };
  }
  const job: Job = {
    mode: "diff",
    source,
    phase: source === "OFAC" ? "alt" : "sdn",
    offset: 0,
    total: null,
    fingerprint: fp,
    header: null,
    started_at: now,
    rows: 0,
    chunk: 0,
  };
  await db.batch([
    db.prepare("DELETE FROM sanctions_meta WHERE key LIKE ?").bind("seen_" + source + "_%"),
    db.prepare("DELETE FROM sanctions_meta WHERE key LIKE 'ofac_alt_%'"),
    metaSet(db, "sync_job", JSON.stringify(job)),
  ]);
  return { action: "started", source, detail: fp ?? "" };
}

async function finalizeSource(db: D1Database, job: Job, now: string, maxDaily: number): Promise<StepResult> {
  const s = job.source;
  const daily = await readDailyWrites(db, now);
  const seenRows = await metaGetPrefix(db, "seen_" + s + "_");
  const seen = new Set<string>();
  for (const row of seenRows) {
    let ids: string[] = [];
    try { ids = JSON.parse(row.value); } catch { ids = []; }
    if (Array.isArray(ids)) for (const id of ids) if (typeof id === "string") seen.add(id);
  }
  const existing = await db.prepare("SELECT id FROM sanctions_entities WHERE source = ?").bind(s).all<{ id: string }>();
  const removed = (existing.results ?? []).map((r) => r.id).filter((id) => !seen.has(id));
  const altRows = s === "OFAC" ? (await metaGetPrefix(db, "ofac_alt_")).length : 0;
  const cleanupWrites = seenRows.length + altRows + WRITES_PER_META * 9;
  const estimated = removed.length * WRITES_PER_ENTITY + cleanupWrites;
  if (daily + estimated > maxDaily) {
    return { action: "paused_budget", source: s, detail: `daily_writes=${daily} estimated=${estimated} cap=${maxDaily}` };
  }

  const stmts: D1PreparedStatement[] = [...deleteIdStatements(db, removed)];
  stmts.push(
    db.prepare("DELETE FROM sanctions_meta WHERE key LIKE ?").bind("seen_" + s + "_%"),
    db.prepare("DELETE FROM sanctions_meta WHERE key LIKE 'ofac_alt_%'"),
    db.prepare("INSERT OR REPLACE INTO sanctions_meta (key, value) SELECT ?, CAST(COUNT(*) AS TEXT) FROM sanctions_entities WHERE source = ?").bind("count_" + s, s),
    metaSet(db, "synced_" + s, now),
    metaSet(db, "checked_" + s, now),
    metaSet(db, "next_source", nextSource(s)),
    metaSet(db, "last_synced_at", now),
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'"),
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_acc'"),
    dailyWritesStatement(db, now, daily + estimated),
  );
  if (job.fingerprint) stmts.push(metaSet(db, "fingerprint_" + s, job.fingerprint));
  await db.batch(stmts);
  return { action: "synced", source: s, detail: `removed=${removed.length}` };
}

async function processAltChunk(db: D1Database, job: Job, now: string, opts: SyncOpts): Promise<StepResult> {
  const chunkBytes = opts.chunkBytes ?? CHUNK_BYTES;
  const maxDaily = resolveMaxDailyWrites(opts.maxDailyWrites);
  const daily = await readDailyWrites(db, now);
  if (daily >= maxDaily) {
    return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} cap=${maxDaily}` };
  }

  const res = await fetchRange(OFAC_ALT_URL, job.offset, job.offset + chunkBytes - 1);
  const total = totalOf(res) ?? job.total;
  const { bytes, eof: shortRead } = await readLimited(res, chunkBytes);
  const endOfRange = job.offset + bytes.byteLength;
  const eof = (total !== null && endOfRange >= total) || (shortRead && bytes.byteLength < chunkBytes) || bytes.byteLength === 0;

  const parser = new CsvStreamParser(",", job.offset);
  const records = parser.push(bytes);
  if (eof) records.push(...parser.finish());
  const { units } = buildUnits(job, records, eof, null);

  const maxUnits = MAX_ENTITY_STATEMENTS_JSON * ROWS_PER_JSON_INSERT;
  let take = units.length;
  let budgetCut = false;
  if (units.length > maxUnits) { take = maxUnits; budgetCut = true; }
  const chosen = units.slice(0, take);

  let resumeAt: number;
  if (records.length) resumeAt = records[records.length - 1].end;
  else resumeAt = job.offset;

  let nextOffset: number;
  let phaseDone = false;
  if (budgetCut) nextOffset = units[take].start;
  else if (eof) { nextOffset = endOfRange; phaseDone = true; }
  else nextOffset = resumeAt;

  if (!phaseDone && nextOffset <= job.offset) {
    throw new Error("sync made no progress at offset " + job.offset + " for OFAC/alt");
  }

  const estimated = WRITES_PER_META * 3; // alt blob + job + daily counter
  if (daily + estimated > maxDaily) {
    return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} estimated=${estimated} cap=${maxDaily}` };
  }

  const payload = chosen.map((u) => ({ source_ref: u.alt!.source_ref, alias: u.alt!.alias }));
  const updated: Job = { ...job, total, rows: job.rows + chosen.length, chunk: job.chunk + 1 };
  if (phaseDone) {
    updated.phase = "sdn";
    updated.offset = 0;
    updated.total = null;
    updated.chunk = 0;
  } else {
    updated.offset = nextOffset;
  }

  await db.batch([
    metaSet(db, "ofac_alt_" + job.chunk, JSON.stringify(payload)),
    metaSet(db, "sync_job", JSON.stringify(updated)),
    dailyWritesStatement(db, now, daily + estimated),
  ]);
  return { action: phaseDone ? "phase_done" : "chunk", source: job.source, offset: updated.offset, total, detail: `alt: ${chosen.length} aliases` };
}

async function processEntityChunk(db: D1Database, job: Job, now: string, opts: SyncOpts): Promise<StepResult> {
  const chunkBytes = opts.chunkBytes ?? CHUNK_BYTES;
  const maxDaily = resolveMaxDailyWrites(opts.maxDailyWrites);
  const daily = await readDailyWrites(db, now);
  if (daily >= maxDaily) {
    return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} cap=${maxDaily}` };
  }

  const url = SOURCE_FEEDS[job.source].url;
  const delimiter = SOURCE_FEEDS[job.source].delimiter;
  const res = await fetchRange(url, job.offset, job.offset + chunkBytes - 1);
  const total = totalOf(res) ?? job.total;
  const { bytes, eof: shortRead } = await readLimited(res, chunkBytes);
  const endOfRange = job.offset + bytes.byteLength;
  const eof = (total !== null && endOfRange >= total) || (shortRead && bytes.byteLength < chunkBytes) || bytes.byteLength === 0;

  const parser = new CsvStreamParser(delimiter, job.offset);
  const records = parser.push(bytes);
  if (eof) records.push(...parser.finish());
  const savedMeta = await metaGet(db, ["sync_acc"]);
  const savedAcc = savedMeta.sync_acc ? (JSON.parse(savedMeta.sync_acc) as OpenAcc) : null;
  const { units, openAcc, openStart, header } = buildUnits(job, records, eof, savedAcc);

  const maxUnits = MAX_ENTITY_STATEMENTS_JSON * ROWS_PER_JSON_INSERT;
  let take = units.length;
  let budgetCut = false;
  if (units.length > maxUnits) { take = maxUnits; budgetCut = true; }
  let chosen = units.slice(0, take);

  if (job.source === "OFAC") {
    const alts = await loadOfacAltMap(db);
    chosen = chosen.map((u) => ({ ...u, entity: applyOfacAlts(u.entity!, alts) }));
  }

  const entities = chosen.map((u) => u.entity!);
  const existing = await loadExistingByIds(db, entities.map((e) => e.id));
  const changed: SanctionEntity[] = [];
  for (const e of entities) {
    const fields = fieldsFromEntity(e);
    const incomingHash = hashEntityFields(fields);
    const prev = existing.get(e.id);
    if (!prev || !existingUnchanged(prev, fields, incomingHash)) changed.push(e);
  }

  const metaWrites = WRITES_PER_META * 4; // seen ids + job + daily + acc
  const remaining = maxDaily - daily;
  if (changed.length === 0 && remaining < metaWrites) {
    return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} estimated=${metaWrites} cap=${maxDaily}` };
  }
  const maxChanged = Math.max(0, Math.floor((remaining - metaWrites) / WRITES_PER_ENTITY));
  const apply = changed.slice(0, Math.max(0, maxChanged));
  const partial = apply.length < changed.length;

  if (partial && apply.length === 0) {
    return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} changed=${changed.length} cap=${maxDaily}` };
  }

  // Partial apply: write what fits, keep the same file offset so the next UTC day re-diffs the chunk.
  if (partial) {
    const writes = apply.length * WRITES_PER_ENTITY + WRITES_PER_META * 2;
    if (daily + writes > maxDaily) {
      return { action: "paused_budget", source: job.source, detail: `daily_writes=${daily} estimated=${writes} cap=${maxDaily}` };
    }
    const stmts: D1PreparedStatement[] = [
      ...upsertStatements(db, apply, now),
      ...ftsReplaceStatements(db, apply),
      metaSet(db, "sync_job", JSON.stringify({ ...job, header, total })),
      dailyWritesStatement(db, now, daily + writes),
    ];
    await db.batch(stmts);
    return { action: "paused_budget", source: job.source, offset: job.offset, total, detail: `applied=${apply.length}/${changed.length} daily_writes=${daily + writes} cap=${maxDaily}` };
  }

  let resumeAt: number;
  if (openStart !== null && openStart > job.offset) resumeAt = openStart;
  else if (openStart !== null) resumeAt = records.length ? records[records.length - 1].end : job.offset;
  else if (records.length) resumeAt = records[records.length - 1].end;
  else resumeAt = job.offset;

  let nextOffset: number;
  let phaseDone = false;
  if (budgetCut) nextOffset = units[take].start;
  else if (eof) { nextOffset = endOfRange; phaseDone = true; }
  else nextOffset = resumeAt;

  if (!phaseDone && nextOffset <= job.offset) {
    throw new Error("sync made no progress at offset " + job.offset + " for " + job.source + "/" + job.phase);
  }

  const writes = changed.length * WRITES_PER_ENTITY + metaWrites;
  const updated: Job = { ...job, header, total, rows: job.rows + chosen.length, chunk: job.chunk + 1 };
  if (phaseDone) {
    updated.phase = "finalize";
    updated.offset = nextOffset;
  } else {
    updated.offset = nextOffset;
  }

  const stmts: D1PreparedStatement[] = [
    ...upsertStatements(db, changed, now),
    ...ftsReplaceStatements(db, changed),
    metaSet(db, "seen_" + job.source + "_" + job.chunk, JSON.stringify(entities.map((e) => e.id))),
    metaSet(db, "sync_job", JSON.stringify(updated)),
    dailyWritesStatement(db, now, daily + writes),
  ];
  if (!budgetCut && !phaseDone && openAcc && openStart !== null && openStart <= job.offset) {
    stmts.push(metaSet(db, "sync_acc", JSON.stringify(openAcc)));
  } else {
    stmts.push(db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_acc'"));
  }
  await db.batch(stmts);
  return { action: phaseDone ? "phase_done" : "chunk", source: job.source, offset: updated.offset, total, detail: `${job.phase}: ${chosen.length} unidades, ${changed.length} escritas` };
}

async function processChunk(db: D1Database, job: Job, now: string, opts: SyncOpts): Promise<StepResult> {
  if (job.phase === "alt") return processAltChunk(db, job, now, opts);
  if (job.phase === "finalize") return finalizeSource(db, job, now, resolveMaxDailyWrites(opts.maxDailyWrites));
  return processEntityChunk(db, job, now, opts);
}

/** Executa um passo da sincronização incremental. Chamado pelo cron. */
export async function syncStep(db: D1Database, now = new Date().toISOString(), opts: SyncOpts = {}): Promise<StepResult> {
  const meta = await metaGet(db, ["sync_job", "checked_OFAC", "checked_EU", "checked_UK"]);
  if (meta.sync_job) {
    let job: Job | { mode?: string; source?: Source; phase?: string; offset?: number };
    try { job = JSON.parse(meta.sync_job); } catch {
      await abandonLegacyJob(db);
      return { action: "idle", detail: "invalid sync_job cleared" };
    }
    if ((job as Job).mode !== "diff") {
      await abandonLegacyJob(db);
      return { action: "idle", detail: "legacy staging job cleared" };
    }
    const diffJob = job as Job;
    if (diffJob.phase === "finalize" || diffJob.offset === -1) {
      return finalizeSource(db, { ...diffJob, phase: "finalize" }, now, resolveMaxDailyWrites(opts.maxDailyWrites));
    }
    return processChunk(db, diffJob, now, opts);
  }

  const due = sourceForWeekday(utcWeekday(now));
  if (!due) return { action: "idle", detail: "no source scheduled today" };
  if (alreadyCheckedToday(meta["checked_" + due], now)) return { action: "idle", source: due, detail: "already checked today" };
  return startSource(db, due, now);
}

export async function syncSteps(db: D1Database, maxSteps: number, now?: string, opts: SyncOpts = {}): Promise<StepResult[]> {
  const out: StepResult[] = [];
  for (let i = 0; i < maxSteps; i++) {
    const r = await syncStep(db, now ?? new Date().toISOString(), opts);
    out.push(r);
    if (r.action === "idle" || r.action === "paused_budget") break;
  }
  return out;
}
