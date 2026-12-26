import { CsvStreamParser, type CsvRecord } from "./csv";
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
const REFRESH_AFTER_MS = 20 * 60 * 60 * 1000;
const SOURCES: Source[] = ["OFAC", "EU", "UK"];

type Phase = "sdn" | "alt";
type Job = {
  source: Source;
  phase: Phase;
  offset: number;
  total: number | null;
  fingerprint: string | null;
  header: Record<string, number> | null;
  started_at: string;
  rows: number;
};

export type StepResult = {
  action: "idle" | "started" | "chunk" | "phase_done" | "swapped" | "skipped_unchanged" | "error";
  source?: Source;
  detail?: string;
  offset?: number;
  total?: number | null;
};

async function metaGet(db: D1Database, keys: string[]): Promise<Record<string, string>> {
  const rows = await db
    .prepare(`SELECT key, value FROM sanctions_meta WHERE key IN (${keys.map(() => "?").join(",")})`)
    .bind(...keys)
    .all<{ key: string; value: string }>();
  const out: Record<string, string> = {};
  for (const r of rows.results ?? []) out[r.key] = r.value;
  return out;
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

// Inserções via json_each: 1 parâmetro JSON por statement com muitas linhas, para caber no limite
// de 50 queries D1 por invocação e manter o SQL pequeno.
const ROWS_PER_JSON_INSERT = 150;
const MAX_ENTITY_STATEMENTS_JSON = 40;

function entityInsertStatements(db: D1Database, rows: SanctionEntity[], now: string): D1PreparedStatement[] {
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < rows.length; i += ROWS_PER_JSON_INSERT) {
    const slice = rows.slice(i, i + ROWS_PER_JSON_INSERT).map((e) => [
      e.id, e.source, e.source_ref, e.entity_type, e.primary_name, e.normalized_name,
      JSON.stringify(e.aliases), JSON.stringify(e.countries), JSON.stringify(e.programs), e.remarks, now, namesNormJson(e),
    ]);
    stmts.push(
      db.prepare(
        "INSERT OR REPLACE INTO sanctions_stage (id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json) " +
          "SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]'), json_extract(value, '$[3]'), json_extract(value, '$[4]'), json_extract(value, '$[5]'), json_extract(value, '$[6]'), json_extract(value, '$[7]'), json_extract(value, '$[8]'), json_extract(value, '$[9]'), json_extract(value, '$[10]'), json_extract(value, '$[11]') FROM json_each(?)",
      ).bind(JSON.stringify(slice)),
    );
  }
  return stmts;
}

function altInsertStatements(db: D1Database, rows: { source_ref: string; alias: string; alias_norm: string }[]): D1PreparedStatement[] {
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < rows.length; i += ROWS_PER_JSON_INSERT) {
    const slice = rows.slice(i, i + ROWS_PER_JSON_INSERT).map((a) => [a.source_ref, a.alias, a.alias_norm]);
    stmts.push(
      db.prepare(
        "INSERT OR IGNORE INTO sanctions_stage_alias (source, source_ref, alias, alias_norm) SELECT 'OFAC', json_extract(value, '$[0]'), json_extract(value, '$[1]'), json_extract(value, '$[2]') FROM json_each(?)",
      ).bind(JSON.stringify(slice)),
    );
  }
  return stmts;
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

async function startSource(db: D1Database, source: Source, now: string): Promise<StepResult> {
  const feed = SOURCE_FEEDS[source];
  const res = await fetchRange(feed.url, 0, 0);
  const fp = fingerprintOf(res);
  await res.body?.cancel().catch(() => {});
  const meta = await metaGet(db, ["fingerprint_" + source, "synced_" + source]);
  if (fp && meta["fingerprint_" + source] === fp && meta["synced_" + source]) {
    await db.batch([
      metaSet(db, "checked_" + source, now),
      metaSet(db, "next_source", nextSource(source)),
    ]);
    return { action: "skipped_unchanged", source, detail: fp };
  }
  const job: Job = { source, phase: "sdn", offset: 0, total: null, fingerprint: fp, header: null, started_at: now, rows: 0 };
  await db.batch([
    db.prepare("DELETE FROM sanctions_stage WHERE source = ?").bind(source),
    db.prepare("DELETE FROM sanctions_stage_alias WHERE source = ?").bind(source),
    metaSet(db, "sync_job", JSON.stringify(job)),
  ]);
  return { action: "started", source, detail: fp ?? "" };
}

function nextSource(s: Source): Source {
  return SOURCES[(SOURCES.indexOf(s) + 1) % SOURCES.length];
}

async function swapSource(db: D1Database, job: Job, now: string): Promise<StepResult> {
  const s = job.source;
  const stmts: D1PreparedStatement[] = [];
  if (s === "OFAC") {
    // Junta aliases do ALT.CSV (e os a.k.a. das remarks) às entidades em staging.
    stmts.push(
      db.prepare(
        `UPDATE sanctions_stage SET aliases_json = (
           SELECT json_group_array(alias) FROM (
             SELECT value AS alias, lower(value) AS k FROM json_each(sanctions_stage.aliases_json)
             UNION
             SELECT a.alias AS alias, lower(a.alias) AS k FROM sanctions_stage_alias a
               WHERE a.source = 'OFAC' AND a.source_ref = sanctions_stage.source_ref
           ) WHERE k <> lower(sanctions_stage.primary_name)
         ) WHERE source = 'OFAC'`,
      ),
    );
  }
  stmts.push(
    db.prepare("DELETE FROM sanctions_fts WHERE source = ?").bind(s),
    db.prepare("DELETE FROM sanctions_entities WHERE source = ?").bind(s),
    db.prepare(
      "INSERT INTO sanctions_entities (id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json) SELECT id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json FROM sanctions_stage WHERE source = ?",
    ).bind(s),
    db.prepare(
      `INSERT INTO sanctions_fts (entity_id, source, name_text)
       SELECT id, source, primary_name || ' ' || COALESCE((SELECT group_concat(value, ' ') FROM json_each(aliases_json)), '')
       FROM sanctions_entities WHERE source = ?`,
    ).bind(s),
    db.prepare("DELETE FROM sanctions_stage WHERE source = ?").bind(s),
    db.prepare("DELETE FROM sanctions_stage_alias WHERE source = ?").bind(s),
    db.prepare("INSERT OR REPLACE INTO sanctions_meta (key, value) SELECT ?, CAST(COUNT(*) AS TEXT) FROM sanctions_entities WHERE source = ?").bind("count_" + s, s),
    metaSet(db, "synced_" + s, now),
    metaSet(db, "checked_" + s, now),
    metaSet(db, "next_source", nextSource(s)),
    metaSet(db, "last_synced_at", now),
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'"),
    db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_acc'"),
  );
  if (job.fingerprint) stmts.push(metaSet(db, "fingerprint_" + s, job.fingerprint));
  await db.batch(stmts);
  return { action: "swapped", source: s };
}

async function processChunk(db: D1Database, job: Job, now: string): Promise<StepResult> {
  const url = job.phase === "alt" ? OFAC_ALT_URL : SOURCE_FEEDS[job.source].url;
  const delimiter = job.phase === "alt" ? "," : SOURCE_FEEDS[job.source].delimiter;
  const res = await fetchRange(url, job.offset, job.offset + CHUNK_BYTES - 1);
  const total = totalOf(res) ?? job.total;
  const { bytes, eof: shortRead } = await readLimited(res, CHUNK_BYTES);
  const endOfRange = job.offset + bytes.byteLength;
  const eof = (total !== null && endOfRange >= total) || (shortRead && bytes.byteLength < CHUNK_BYTES) || bytes.byteLength === 0;

  const parser = new CsvStreamParser(delimiter, job.offset);
  const records = parser.push(bytes);
  if (eof) records.push(...parser.finish());
  // offset do início do registo incompleto no fim do bloco
  const savedMeta = await metaGet(db, ["sync_acc"]);
  const savedAcc = savedMeta.sync_acc ? (JSON.parse(savedMeta.sync_acc) as OpenAcc) : null;
  const { units, openAcc, openStart, header } = buildUnits(job, records, eof, savedAcc);

  // Limite de escrita por invocação (50 queries D1 no plano Free)
  const maxUnits = MAX_ENTITY_STATEMENTS_JSON * ROWS_PER_JSON_INSERT;
  let take = units.length;
  let budgetCut = false;
  if (units.length > maxUnits) { take = maxUnits; budgetCut = true; }
  const chosen = units.slice(0, take);

  // Posição onde começa a parte ainda não concluída do bloco (registo incompleto ou grupo aberto).
  let resumeAt: number;
  if (openStart !== null && openStart > job.offset) resumeAt = openStart;
  else if (openStart !== null) resumeAt = records.length ? records[records.length - 1].end : job.offset; // grupo maior que o bloco: continua no próximo
  else if (records.length) resumeAt = records[records.length - 1].end;
  else resumeAt = job.offset;

  let nextOffset: number;
  let phaseDone = false;
  if (budgetCut) {
    nextOffset = units[take].start;
  } else if (eof) {
    nextOffset = endOfRange;
    phaseDone = true;
  } else {
    nextOffset = resumeAt;
  }

  if (!phaseDone && nextOffset <= job.offset) {
    // sem progresso (registo/grupo maior que o bloco): falha explícita em vez de ciclo infinito
    throw new Error("sync made no progress at offset " + job.offset + " for " + job.source + "/" + job.phase);
  }

  const stmts: D1PreparedStatement[] = [];
  if (job.phase === "alt") stmts.push(...altInsertStatements(db, chosen.map((u) => u.alt!)));
  else stmts.push(...entityInsertStatements(db, chosen.map((u) => u.entity!), now));

  const updated: Job = { ...job, header, total, rows: job.rows + chosen.length };
  if (phaseDone) {
    if (job.source === "OFAC" && job.phase === "sdn") {
      updated.phase = "alt";
      updated.offset = 0;
      updated.total = null;
    } else {
      // swap na próxima execução (mantém cada invocação pequena)
      updated.phase = job.phase;
      updated.offset = -1; // marcador: pronto para swap
    }
  } else {
    updated.offset = nextOffset;
  }
  stmts.push(metaSet(db, "sync_job", JSON.stringify(updated)));
  // Guarda o grupo aberto quando ele atravessa o fim do bloco (grupos UK podem ter > 2 MB).
  if (!budgetCut && !phaseDone && openAcc && openStart !== null && openStart <= job.offset) {
    stmts.push(metaSet(db, "sync_acc", JSON.stringify(openAcc)));
  } else {
    stmts.push(db.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_acc'"));
  }
  await db.batch(stmts);
  return { action: phaseDone ? "phase_done" : "chunk", source: job.source, offset: updated.offset, total, detail: `${job.phase}: ${chosen.length} unidades` };
}

/** Executa um passo da sincronização incremental. Chamado pelo cron. */
export async function syncStep(db: D1Database, now = new Date().toISOString()): Promise<StepResult> {
  const meta = await metaGet(db, ["sync_job", "next_source", "checked_OFAC", "checked_EU", "checked_UK"]);
  if (meta.sync_job) {
    const job = JSON.parse(meta.sync_job) as Job;
    if (job.offset === -1) return swapSource(db, job, now);
    return processChunk(db, job, now);
  }
  const start = (meta.next_source as Source) || "OFAC";
  const order = [start, nextSource(start), nextSource(nextSource(start))];
  const t = Date.parse(now);
  for (const s of order) {
    const checked = meta["checked_" + s] ? Date.parse(meta["checked_" + s]) : 0;
    if (!checked || t - checked >= REFRESH_AFTER_MS) return startSource(db, s, now);
  }
  return { action: "idle" };
}

export async function syncSteps(db: D1Database, maxSteps: number): Promise<StepResult[]> {
  const out: StepResult[] = [];
  for (let i = 0; i < maxSteps; i++) {
    const r = await syncStep(db);
    out.push(r);
    if (r.action === "idle") break;
  }
  return out;
}
