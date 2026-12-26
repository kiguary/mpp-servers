import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import { resolveMaxDailyWrites, syncStep } from "./ingest";
import { DEFAULT_THRESHOLD, getEntity, screenBatch, screenName, type ScreenQuery } from "./screen";
import { normalizeName } from "./normalize";
import { SOURCE_FEEDS, type EntityType, type Source } from "./sources";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): listas OFAC/UE/UK + FTS5 + store anti-replay do mppx
  MPP_SECRET_KEY?: string;
  MPP_RECIPIENT?: string;
  MPP_CURRENCY?: string;
  MPP_TESTNET?: string;
  PRICE_SCREEN?: string;
  PRICE_ENTITY?: string;
  PRICE_BATCH?: string;
  MAX_DAILY_D1_WRITES?: string;
};

const VERSION = "0.1.0";
const CANONICAL_ORIGIN = "https://sanctions-screen.kiguary.workers.dev";
const DEFAULT_CURRENCY = "0x20c000000000000000000000b9537d11c60e8b50";
const MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=Rz4hmeE1y718APWS47BpMu9ZMfOsr3Nh3G5ogpimN44=";

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const priceScreen = (env: AppEnv) => env.PRICE_SCREEN ?? "0.01";
const priceEntity = (env: AppEnv) => env.PRICE_ENTITY ?? "0.005";
const priceBatch = (env: AppEnv) => env.PRICE_BATCH ?? "0.04";
const currency = (env: AppEnv) => (env.MPP_CURRENCY ?? DEFAULT_CURRENCY) as `0x${string}`;
const baseUnits = (usd: string) => String(Math.round(Number(usd) * 1_000_000));
export const paymentsReady = (env: AppEnv) => !!(env.DB && env.MPP_SECRET_KEY && env.MPP_RECIPIENT);

function json(o: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(o, null, 2) }] };
}
function jsonRes(o: unknown, status = 200) {
  return Response.json(o, { status, headers: CORS_HEADERS });
}
function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

const SOURCES = ["OFAC", "EU", "UK"] as const;
const TYPES = ["individual", "entity", "vessel", "aircraft", "unknown"] as const;

export async function getListStats(db: D1Database | undefined) {
  const counts: Record<string, number> = { OFAC: 0, EU: 0, UK: 0 };
  const synced: Record<string, string | null> = { OFAC: null, EU: null, UK: null };
  let last: string | null = null;
  let syncJob: unknown = null;
  if (db) {
    try {
      const rows = await db.prepare("SELECT key, value FROM sanctions_meta").all<{ key: string; value: string }>();
      for (const r of rows.results ?? []) {
        if (r.key.startsWith("count_")) counts[r.key.slice(6)] = Number(r.value) || 0;
        else if (r.key.startsWith("synced_")) synced[r.key.slice(7)] = r.value;
        else if (r.key === "last_synced_at") last = r.value;
        else if (r.key === "sync_job") {
          try { const j = JSON.parse(r.value); syncJob = { source: j.source, phase: j.phase, offset: j.offset, total: j.total }; } catch {}
        }
      }
    } catch {
      // tabela ainda não migrada
    }
  }
  return {
    counts: { OFAC: counts.OFAC, EU: counts.EU, UK: counts.UK, total: counts.OFAC + counts.EU + counts.UK },
    last_synced_at: last,
    last_synced_by_source: synced,
    sync_in_progress: syncJob,
  };
}

export async function listSources(db: D1Database | undefined) {
  const stats = await getListStats(db);
  return {
    ok: true,
    lists: SOURCES.map((s) => ({
      source: s,
      name: SOURCE_FEEDS[s].label,
      publisher: SOURCE_FEEDS[s].publisher,
      license: SOURCE_FEEDS[s].license,
      homepage: SOURCE_FEEDS[s].homepage,
      download_url: SOURCE_FEEDS[s].url,
      entities: stats.counts[s],
      last_synced_at: stats.last_synced_by_source[s],
    })),
    total_entities: stats.counts.total,
    excluded: [
      { list: "UN Security Council Consolidated List", reason: "UN terms restrict reuse to personal, non-commercial use" },
      { list: "OpenSanctions", reason: "non-commercial license for the free dataset" },
    ],
    attribution: "Contains public sector information from the US OFAC SDN list, the European Commission FSF (CC BY 4.0) and the UK Sanctions List (OGL v3.0).",
    disclaimer: "Screening aid for automated agents; not a legal compliance determination.",
  };
}

// ---------------------------------------------------------------- validação
type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

function parseName(raw: string | null | undefined): Parsed<string> {
  const name = (raw ?? "").trim();
  if (name.length < 2 || name.length > 200) return { ok: false, error: "'name' must be 2 to 200 characters (not charged)." };
  if (!normalizeName(name)) return { ok: false, error: "'name' must contain letters or digits (not charged)." };
  return { ok: true, value: name };
}

function parseOptionalEnum<T extends string>(raw: string | null | undefined, allowed: readonly T[], field: string): Parsed<T | undefined> {
  if (raw === null || raw === undefined || raw.trim() === "") return { ok: true, value: undefined };
  const v = raw.trim();
  const hit = allowed.find((a) => a.toLowerCase() === v.toLowerCase());
  if (!hit) return { ok: false, error: `Invalid '${field}': expected one of ${allowed.join(", ")} (not charged).` };
  return { ok: true, value: hit };
}

function parseThreshold(raw: string | number | null | undefined): Parsed<number | undefined> {
  if (raw === null || raw === undefined || raw === "") return { ok: true, value: undefined };
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0.5 || n > 1) return { ok: false, error: "'threshold' must be a number between 0.5 and 1 (not charged)." };
  return { ok: true, value: n };
}

function parseCountry(raw: string | null | undefined): Parsed<string | undefined> {
  if (raw === null || raw === undefined || raw.trim() === "") return { ok: true, value: undefined };
  const v = raw.trim();
  if (v.length > 80) return { ok: false, error: "'country' too long (not charged)." };
  return { ok: true, value: v };
}

export function parseScreenParams(p: { name?: string | null; country?: string | null; type?: string | null; source?: string | null; threshold?: string | number | null }): Parsed<ScreenQuery> {
  const name = parseName(p.name);
  if (!name.ok) return name;
  const country = parseCountry(p.country);
  if (!country.ok) return country;
  const type = parseOptionalEnum(p.type, TYPES, "type");
  if (!type.ok) return type;
  const source = parseOptionalEnum(p.source, SOURCES, "source");
  if (!source.ok) return source;
  const threshold = parseThreshold(p.threshold);
  if (!threshold.ok) return threshold;
  return { ok: true, value: { name: name.value, country: country.value, type: type.value as EntityType | undefined, source: source.value as Source | undefined, threshold: threshold.value } };
}

const ENTITY_ID_RE = /^(OFAC:\d{1,12}|EU:\d{1,12}|UK:[A-Z]{2,4}\d{3,8})$/;
export function normalizeEntityId(raw: string): string | null {
  const v = decodeURIComponent(raw).trim();
  const up = v.replace(/^([a-z]+):/i, (m) => m.toUpperCase());
  return ENTITY_ID_RE.test(up) ? up : null;
}

const batchItemSchema = z.union([
  z.string().min(1).max(200),
  z.object({
    name: z.string().min(1).max(200),
    country: z.string().max(80).optional(),
    type: z.string().max(20).optional(),
    source: z.string().max(10).optional(),
    threshold: z.number().optional(),
  }),
]);
const batchBodySchema = z.object({ names: z.array(batchItemSchema).min(1).max(10) });

export function validateBatch(raw: unknown): Parsed<ScreenQuery[]> {
  const parsed = batchBodySchema.safeParse(raw);
  if (!parsed.success) {
    return { ok: false, error: "Invalid payload: expected { names: [string | { name, country?, type?, source?, threshold? }] } with 1 to 10 names (not charged)." };
  }
  const out: ScreenQuery[] = [];
  for (let i = 0; i < parsed.data.names.length; i++) {
    const item = parsed.data.names[i];
    const obj = typeof item === "string" ? { name: item } : item;
    const p = parseScreenParams(obj);
    if (!p.ok) return { ok: false, error: `names[${i}]: ${p.error}` };
    out.push(p.value);
  }
  return { ok: true, value: out };
}

// ---------------------------------------------------------------- OpenAPI
function paymentInfo(price: string, cur: string, description: string) {
  return {
    protocols: ["mpp"],
    pricingMode: "fixed",
    price,
    offers: [{ amount: baseUnits(price), currency: cur, description: `${description} (${price} USD)`, intent: "charge", method: "tempo" }],
  };
}

function buildOpenApi(env: AppEnv) {
  const cur = currency(env);
  const screenParams = [
    { name: "name", in: "query", required: true, description: "Person, organisation, vessel or aircraft name to screen (2-200 chars).", schema: { type: "string", example: "Banco Nacional de Cuba" } },
    { name: "country", in: "query", required: false, description: "Optional country filter (ISO2 or English name).", schema: { type: "string", example: "CU" } },
    { name: "type", in: "query", required: false, schema: { type: "string", enum: [...TYPES] } },
    { name: "source", in: "query", required: false, schema: { type: "string", enum: [...SOURCES] } },
    { name: "threshold", in: "query", required: false, description: `Minimum similarity score 0.5-1 (default ${DEFAULT_THRESHOLD}).`, schema: { type: "number", example: 0.85 } },
  ];
  const screenResult = {
    type: "object",
    properties: {
      ok: { type: "boolean" },
      matched: { type: "boolean" },
      risk_level: { type: "string", enum: ["critical", "high", "medium", "none"] },
      verdict: { type: "string", enum: ["block", "review", "clear"] },
      match_count: { type: "integer" },
      matches: { type: "array", items: { type: "object" } },
    },
  };
  return {
    openapi: "3.1.0",
    info: {
      title: "Sanctions Screen (OFAC SDN + EU FSF + UK Sanctions List)",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "Sanctions screening for KYB/compliance agents. Fuzzy name matching (FTS5 candidate retrieval + Jaro-Winkler / token similarity) against the official OFAC SDN (US public domain), EU Consolidated Financial Sanctions List (CC BY 4.0) and UK Sanctions List (OGL v3.0), cached in D1 and refreshed by a cron. Returns matched, risk_level (critical|high|medium|none), verdict (block|review|clear) and scored matches with programs and aliases. Pay-per-call via MPP (Tempo USDC.e), no signup or API keys. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Use GET /v1/lists (free) to inspect list metadata, licences and freshness. Use GET /v1/screen?name=... ($0.01) to screen one name, GET /v1/entity/{id} ($0.005) for full details of a matched entity (ids look like OFAC:306, EU:13, UK:AFG0001), or POST /v1/batch ($0.04) to screen 1 to 10 names. Invalid input returns HTTP 400 without charging. Screening aid only; not a legal compliance determination.",
    },
    servers: [{ url: CANONICAL_ORIGIN }],
    "x-service-info": {
      categories: ["compliance", "finance", "data"],
      docs: { homepage: CANONICAL_ORIGIN + "/", apiReference: CANONICAL_ORIGIN + "/openapi.json" },
    },
    paths: {
      "/v1/screen": {
        get: {
          operationId: "screenName",
          summary: "Screen a name against OFAC, EU and UK sanctions lists",
          parameters: screenParams,
          "x-payment-info": paymentInfo(priceScreen(env), cur, "Sanctions name screening"),
          responses: {
            "200": { description: "Screening result", content: { "application/json": { schema: screenResult } } },
            "400": { description: "Invalid parameters (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/entity/{id}": {
        get: {
          operationId: "getSanctionedEntity",
          summary: "Get full details of a sanctioned entity by id",
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", example: "OFAC:306" } }],
          "x-payment-info": paymentInfo(priceEntity(env), cur, "Sanctioned entity details"),
          responses: {
            "200": { description: "Entity details" },
            "400": { description: "Invalid entity id (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/batch": {
        post: {
          operationId: "screenBatch",
          summary: "Screen 1 to 10 names in a single call",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["names"],
                  properties: { names: { type: "array", minItems: 1, maxItems: 10, items: { oneOf: [{ type: "string" }, { type: "object", required: ["name"], properties: { name: { type: "string" }, country: { type: "string" }, type: { type: "string" }, source: { type: "string" }, threshold: { type: "number" } } }] } } },
                },
              },
            },
          },
          "x-payment-info": paymentInfo(priceBatch(env), cur, "Batch sanctions screening up to 10 names"),
          responses: {
            "200": { description: "Batch screening results" },
            "400": { description: "Invalid batch payload (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/lists": {
        get: {
          operationId: "listSanctionsSources",
          security: [],
          summary: "Metadata, licences and entity counts of the 3 official lists (free)",
          responses: { "200": { description: "List metadata" } },
        },
      },
      "/health": {
        get: { operationId: "health", security: [], summary: "Service health, entity counts per source and pricing (free)", responses: { "200": { description: "Health status JSON" } } },
      },
    },
  };
}

// ---------------------------------------------------------------- MCP
export function createServer(env: AppEnv) {
  const server = new McpServer({ name: "sanctions-screen", version: VERSION });
  const mppx = paymentsReady(env)
    ? Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
        transport: Transport.mcpSdk(),
      })
    : null;
  const notConfigured = () => ({ ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true });

  server.registerTool(
    "list_sanctions_sources",
    { description: "GRÁTIS. Metadados, licenças, contagens e data de sincronização das listas OFAC SDN, UE FSF e UK Sanctions List.", inputSchema: {} },
    async () => json(await listSources(env.DB)),
  );

  server.registerTool(
    "screen_name",
    {
      description: "PAGO (MPP, Tempo, $0.01). Triagem de um nome contra OFAC SDN + UE FSF + UK Sanctions List: matched, risk_level, verdict (block|review|clear) e correspondências com score, programas e aliases.",
      inputSchema: {
        name: z.string().min(1).max(200),
        country: z.string().max(80).optional(),
        type: z.string().max(20).optional(),
        source: z.string().max(10).optional(),
        threshold: z.number().optional(),
      },
    },
    async (args, extra) => {
      const p = parseScreenParams(args);
      if (!p.ok) return { ...json({ error: p.error }), isError: true };
      if (!mppx) return notConfigured();
      const payment = await mppx.charge({ amount: priceScreen(env), currency: currency(env), description: "Sanctions screen " + p.value.name, recipient: env.MPP_RECIPIENT as `0x${string}` })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await screenName(env.DB, p.value)));
    },
  );

  server.registerTool(
    "get_sanctioned_entity",
    {
      description: "PAGO (MPP, Tempo, $0.005). Detalhe completo de uma entidade sancionada pelo id (ex.: OFAC:306, EU:13, UK:AFG0001).",
      inputSchema: { id: z.string().min(3).max(40) },
    },
    async ({ id }, extra) => {
      const norm = normalizeEntityId(id);
      if (!norm) return { ...json({ error: "ID inválido (esperado OFAC:<n>, EU:<n> ou UK:<ref>; não é cobrado).", id }), isError: true };
      if (!mppx) return notConfigured();
      const payment = await mppx.charge({ amount: priceEntity(env), currency: currency(env), description: "Sanctioned entity " + norm, recipient: env.MPP_RECIPIENT as `0x${string}` })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await getEntity(env.DB, norm)));
    },
  );

  server.registerTool(
    "screen_batch",
    {
      description: "PAGO (MPP, Tempo, $0.04). Triagem de 1 a 10 nomes numa só chamada, com resumo agregado e resultado por nome.",
      inputSchema: { names: z.array(batchItemSchema).min(1).max(10) },
    },
    async ({ names }, extra) => {
      const v = validateBatch({ names });
      if (!v.ok) return { ...json({ error: v.error }), isError: true };
      if (!mppx) return notConfigured();
      const payment = await mppx.charge({ amount: priceBatch(env), currency: currency(env), description: `Batch sanctions screen (${v.value.length} names)`, recipient: env.MPP_RECIPIENT as `0x${string}` })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await screenBatch(env.DB, v.value)));
    },
  );

  return server;
}

function httpMppx(env: AppEnv) {
  return Mppx.create({
    methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
    secretKey: env.MPP_SECRET_KEY!,
  });
}

export default {
  async fetch(request: Request, env: AppEnv, ctx: ExecutionContext) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS" && !url.pathname.startsWith("/mcp")) {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (url.pathname === "/.well-known/mcp-registry-auth" && request.method === "GET") {
      return new Response(MCP_REGISTRY_AUTH + "\n", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300", ...CORS_HEADERS },
      });
    }

    if (url.pathname === "/openapi.json" && request.method === "GET") return jsonRes(buildOpenApi(env));

    if ((url.pathname === "/" || url.pathname === "/health") && request.method === "GET") {
      const stats = await getListStats(env.DB);
      return jsonRes({
        name: "sanctions-screen",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        counts: stats.counts,
        last_synced_at: stats.last_synced_at,
        last_synced_by_source: stats.last_synced_by_source,
        sync_in_progress: stats.sync_in_progress,
        rest: { lists: "/v1/lists", screen: "/v1/screen?name=Banco%20Nacional%20de%20Cuba", entity: "/v1/entity/{id}", batch: "POST /v1/batch" },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: {
          list_sanctions_sources: "free",
          screen_name: priceScreen(env) + " USD/call",
          get_sanctioned_entity: priceEntity(env) + " USD/call",
          screen_batch: priceBatch(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/lists" && request.method === "GET") return jsonRes(await listSources(env.DB));

    // Paid: GET /v1/screen
    if (url.pathname === "/v1/screen" && request.method === "GET") {
      const sp = url.searchParams;
      const isBareProbe = [...sp.keys()].length === 0;
      let query: ScreenQuery | null = null;
      if (!isBareProbe) {
        const p = parseScreenParams({ name: sp.get("name"), country: sp.get("country"), type: sp.get("type"), source: sp.get("source"), threshold: sp.get("threshold") });
        if (!p.ok) return jsonRes({ error: p.error }, 400);
        query = p.value;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) return jsonRes({ error: "Missing 'name' query parameter." }, 400);
      const payment = await httpMppx(env).charge({ amount: priceScreen(env), currency: currency(env), description: "Sanctions screen" + (query ? " " + query.name : ""), recipient: env.MPP_RECIPIENT as `0x${string}` })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      return withCors(payment.withReceipt(Response.json(await screenName(env.DB, query ?? { name: "" }))));
    }

    // Paid: GET /v1/entity/{id}
    if ((url.pathname === "/v1/entity" || url.pathname.startsWith("/v1/entity/")) && request.method === "GET") {
      const rawId = url.pathname.startsWith("/v1/entity/") ? url.pathname.slice("/v1/entity/".length).trim() : "";
      const isBareProbe = !rawId;
      let id = "";
      if (!isBareProbe) {
        let norm: string | null = null;
        try { norm = normalizeEntityId(rawId); } catch { norm = null; }
        if (!norm) return jsonRes({ error: "Invalid entity id (expected OFAC:<n>, EU:<n> or UK:<ref>; not charged).", id: rawId }, 400);
        id = norm;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) return jsonRes({ error: "Missing entity id in path (e.g. /v1/entity/OFAC:306)." }, 400);
      const payment = await httpMppx(env).charge({ amount: priceEntity(env), currency: currency(env), description: "Sanctioned entity" + (id ? " " + id : ""), recipient: env.MPP_RECIPIENT as `0x${string}` })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      return withCors(payment.withReceipt(Response.json(await getEntity(env.DB, id))));
    }

    // Paid: POST /v1/batch
    if (url.pathname === "/v1/batch" && request.method === "POST") {
      const rawText = await request.text();
      const isBareProbe = rawText.trim() === "";
      let queries: ScreenQuery[] = [];
      if (!isBareProbe) {
        let parsedJson: unknown;
        try { parsedJson = JSON.parse(rawText); } catch { return jsonRes({ error: "Invalid JSON body (not charged)." }, 400); }
        const v = validateBatch(parsedJson);
        if (!v.ok) return jsonRes({ error: v.error }, 400);
        queries = v.value;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) return jsonRes({ error: "Missing JSON body { names: [...] }." }, 400);
      const payment = await httpMppx(env).charge({ amount: priceBatch(env), currency: currency(env), description: "Batch sanctions screen" + (queries.length ? ` (${queries.length} names)` : ""), recipient: env.MPP_RECIPIENT as `0x${string}` })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      return withCors(payment.withReceipt(Response.json(await screenBatch(env.DB, queries))));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },

  async scheduled(_controller: ScheduledController, env: AppEnv, _ctx: ExecutionContext) {
    if (!env.DB) return;
    try {
      const res = await syncStep(env.DB, new Date().toISOString(), { maxDailyWrites: resolveMaxDailyWrites(env.MAX_DAILY_D1_WRITES) });
      console.log("[sanctions-screen] sync step:", JSON.stringify(res));
    } catch (e) {
      console.error("[sanctions-screen] sync error:", e instanceof Error ? e.message : String(e));
    }
  },
} satisfies ExportedHandler<AppEnv>;
