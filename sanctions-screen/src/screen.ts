import { nameSimilarity, normalizeName, searchTokens } from "./normalize";
import type { EntityType, Source } from "./sources";

export type ScreenQuery = {
  name: string;
  country?: string;
  type?: EntityType;
  source?: Source;
  threshold?: number;
};

export type ScreenMatch = {
  id: string;
  source: Source;
  source_ref: string | null;
  entity_type: string | null;
  primary_name: string;
  matched_name: string;
  score: number;
  aliases: string[];
  countries: string[];
  programs: string[];
  remarks: string | null;
  updated_at: string | null;
};

export const DEFAULT_THRESHOLD = 0.85;
const CANDIDATES = 25;

type Row = {
  id: string;
  source: Source;
  source_ref: string | null;
  entity_type: string | null;
  primary_name: string;
  normalized_name: string;
  aliases_json: string | null;
  countries_json: string | null;
  programs_json: string | null;
  remarks: string | null;
  updated_at: string | null;
  names_norm_json: string | null;
};

function parseArr(s: string | null): string[] {
  if (!s) return [];
  try { const v = JSON.parse(s); return Array.isArray(v) ? v.map(String) : []; } catch { return []; }
}

function ftsQuery(tokens: string[]): string {
  return tokens.map((t) => '"' + t.replace(/"/g, "") + '"').join(" OR ");
}

const COUNTRY_ALIASES: Record<string, string[]> = {
  ru: ["russia", "russian federation"],
  russia: ["ru", "russian federation"],
  ir: ["iran", "iran islamic republic of"],
  iran: ["ir"],
  kp: ["north korea", "korea democratic peoples republic of", "democratic peoples republic of korea"],
  sy: ["syria", "syrian arab republic"],
  cu: ["cuba"],
  by: ["belarus"],
  gb: ["united kingdom", "uk"],
  uk: ["united kingdom", "gb"],
  us: ["united states", "united states of america", "usa"],
  pt: ["portugal"],
};

function countryMatches(query: string, countries: string[]): boolean {
  const q = normalizeName(query);
  if (!q) return true;
  const wanted = new Set([q, ...(COUNTRY_ALIASES[q] ?? []).map(normalizeName)]);
  return countries.some((c) => {
    const n = normalizeName(c);
    return wanted.has(n) || [...wanted].some((w) => w.length > 3 && (n.includes(w) || w.includes(n)));
  });
}

export async function screenName(db: D1Database | undefined, q: ScreenQuery) {
  const threshold = q.threshold ?? DEFAULT_THRESHOLD;
  const qn = normalizeName(q.name);
  const tokens = searchTokens(qn);
  let candidates: Row[] = [];
  if (db && tokens.length) {
    const filters: string[] = [];
    const binds: unknown[] = [ftsQuery(tokens)];
    if (q.source) { filters.push("e.source = ?"); binds.push(q.source); }
    if (q.type) { filters.push("e.entity_type = ?"); binds.push(q.type); }
    const sql =
      "SELECT e.id, e.source, e.source_ref, e.entity_type, e.primary_name, e.normalized_name, e.aliases_json, e.countries_json, e.programs_json, e.remarks, e.updated_at, e.names_norm_json " +
      "FROM (SELECT entity_id, bm25(sanctions_fts) AS rank FROM sanctions_fts WHERE sanctions_fts MATCH ? ORDER BY rank LIMIT " + CANDIDATES * 4 + ") f " +
      "JOIN sanctions_entities e ON e.id = f.entity_id " +
      (filters.length ? "WHERE " + filters.join(" AND ") + " " : "") +
      "ORDER BY f.rank LIMIT " + CANDIDATES;
    const res = await db.prepare(sql).bind(...binds).all<Row>();
    candidates = res.results ?? [];
  }

  const matches: ScreenMatch[] = [];
  for (const r of candidates) {
    const countries = parseArr(r.countries_json);
    if (q.country && countries.length && !countryMatches(q.country, countries)) continue;
    const aliases = parseArr(r.aliases_json);
    let best = nameSimilarity(qn, r.normalized_name);
    let bestName = r.primary_name;
    for (let i = 0; i < aliases.length; i++) {
      const an = normalizeName(aliases[i]);
      const s = nameSimilarity(qn, an);
      if (s > best) { best = s; bestName = aliases[i]; }
    }
    best = Math.round(best * 1000) / 1000;
    if (best >= threshold) {
      matches.push({
        id: r.id,
        source: r.source,
        source_ref: r.source_ref,
        entity_type: r.entity_type,
        primary_name: r.primary_name,
        matched_name: bestName,
        score: best,
        aliases: aliases.slice(0, 25),
        countries,
        programs: parseArr(r.programs_json),
        remarks: r.remarks,
        updated_at: r.updated_at,
      });
    }
  }
  matches.sort((a, b) => b.score - a.score);
  const top = matches.length ? matches[0].score : 0;
  const matched = matches.length > 0;
  const risk_level = !matched ? "none" : top >= 0.97 ? "critical" : top >= 0.9 ? "high" : "medium";
  const verdict = !matched ? "clear" : top >= 0.9 ? "block" : "review";
  return {
    ok: true,
    query: { name: q.name, country: q.country ?? null, type: q.type ?? null, source: q.source ?? null, threshold },
    matched,
    risk_level,
    verdict,
    match_count: matches.length,
    matches: matches.slice(0, 10),
    candidates_evaluated: candidates.length,
    checked_at: new Date().toISOString(),
  };
}

export async function screenBatch(db: D1Database | undefined, queries: ScreenQuery[]) {
  const results = [];
  for (const q of queries) results.push(await screenName(db, q));
  const summary = {
    total: results.length,
    matched: results.filter((r) => r.matched).length,
    block: results.filter((r) => r.verdict === "block").length,
    review: results.filter((r) => r.verdict === "review").length,
    clear: results.filter((r) => r.verdict === "clear").length,
  };
  return { ok: true, summary, results, checked_at: new Date().toISOString() };
}

export async function getEntity(db: D1Database | undefined, id: string) {
  if (!db) return { ok: true, found: false, id };
  const r = await db.prepare("SELECT * FROM sanctions_entities WHERE id = ?").bind(id).first<Row>();
  if (!r) return { ok: true, found: false, id };
  return {
    ok: true,
    found: true,
    entity: {
      id: r.id,
      source: r.source,
      source_ref: r.source_ref,
      entity_type: r.entity_type,
      primary_name: r.primary_name,
      normalized_name: r.normalized_name,
      aliases: parseArr(r.aliases_json),
      countries: parseArr(r.countries_json),
      programs: parseArr(r.programs_json),
      remarks: r.remarks,
      updated_at: r.updated_at,
    },
  };
}
