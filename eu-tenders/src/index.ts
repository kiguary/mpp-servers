import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import {
  TedError,
  buildSearch,
  countriesPayload,
  getNotice,
  normalizeNoticeId,
  searchTenders,
  type NormalizedSearch,
  type SearchParams,
} from "./lib";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): apenas store atómico anti-replay exigido pelo mppx (mppx_store)
  MPP_SECRET_KEY?: string; // secret: assina/verifica desafios MPP
  MPP_RECIPIENT?: string; // secret/var: carteira Tempo que recebe
  MPP_CURRENCY?: string; // var: token TIP-20 (USDC.e mainnet)
  MPP_TESTNET?: string; // var: "true" (testnet) | "false" (mainnet)
  PRICE_TENDER_SEARCH?: string; // var: USD por chamada /v1/search
  PRICE_TENDER_NOTICE?: string; // var: USD por chamada /v1/notice/{id}
};

const VERSION = "0.1.0";
const CANONICAL_ORIGIN = "https://eu-tenders.kiguary.workers.dev";
const DEFAULT_CURRENCY = "0x20c000000000000000000000b9537d11c60e8b50";
const MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=egJdCJAbyN+lyElhpcIHTg3U6vMKuhjn684vbDvm1lg=";

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const priceSearch = (env: AppEnv) => env.PRICE_TENDER_SEARCH ?? "0.005";
const priceNotice = (env: AppEnv) => env.PRICE_TENDER_NOTICE ?? "0.005";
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

function tedErrorBody(e: unknown) {
  if (e instanceof TedError) {
    return { status: e.status, body: { ok: false, error: e.message, upstream_status: e.upstream_status } };
  }
  return { status: 502, body: { ok: false, error: "Unexpected error while querying TED." } };
}

function searchParamsFromUrl(url: URL): SearchParams {
  return {
    country: url.searchParams.get("country"),
    keyword: url.searchParams.get("keyword") ?? url.searchParams.get("q"),
    cpv: url.searchParams.get("cpv"),
    days: url.searchParams.get("days"),
    limit: url.searchParams.get("limit"),
    page: url.searchParams.get("page"),
  };
}

const tenderSummarySchema = {
  type: "object",
  properties: {
    publication_number: { type: "string", example: "831857-2026" },
    title: { type: ["string", "null"] },
    buyer_name: { type: ["string", "null"] },
    buyer_country: { type: ["string", "null"], description: "ISO-3 buyer country (e.g. PRT)" },
    publication_date: { type: ["string", "null"], format: "date" },
    deadline_date: { type: ["string", "null"], format: "date" },
    cpv_codes: { type: "array", items: { type: "string" } },
    estimated_value: { type: ["number", "null"] },
    currency: { type: ["string", "null"] },
    value_type: { type: ["string", "null"], enum: ["estimated", "total", null] },
    notice_type: { type: ["string", "null"], example: "cn-standard" },
    form_type: { type: ["string", "null"], example: "competition" },
    ted_url: { type: "string" },
  },
};

function paymentInfo(price: string, cur: string, description: string) {
  return {
    protocols: ["mpp"],
    pricingMode: "fixed",
    price,
    offers: [{ amount: baseUnits(price), currency: cur, description, intent: "charge", method: "tempo" }],
  };
}

function buildOpenApi(env: AppEnv) {
  const pSearch = priceSearch(env);
  const pNotice = priceNotice(env);
  const cur = currency(env);
  return {
    openapi: "3.1.0",
    info: {
      title: "EU Tenders (TED - Tenders Electronic Daily)",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "Structured search of EU public tenders and contract notices from TED (Tenders Electronic Daily, Publications Office of the EU, open data, no API key). Simple filters (country, keyword, cpv, days, limit, page) are translated automatically into TED expert-query syntax, which is hard for agents to write without errors. Pay-per-call via MPP (Tempo USDC.e), no signup. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Call GET /v1/countries (free) first to get ISO-2 -> ISO-3 country codes and common CPV codes by sector. Then GET /v1/search?country=PT&keyword=software&cpv=72000000&days=30&limit=10 ($0.005) for structured tenders sorted newest first, and GET /v1/notice/{publication_number} ($0.005) for full details of one notice (e.g. 831857-2026). Invalid filters or notice IDs return HTTP 400 without charging. MCP clients can connect directly to POST /mcp (Streamable HTTP).",
    },
    servers: [{ url: CANONICAL_ORIGIN }],
    "x-service-info": {
      categories: ["business", "government", "data", "sales"],
      docs: { homepage: CANONICAL_ORIGIN + "/", apiReference: CANONICAL_ORIGIN + "/openapi.json" },
    },
    paths: {
      "/v1/search": {
        get: {
          operationId: "searchEuTenders",
          summary: "Search EU public tenders on TED with simple filters",
          description:
            "Translates country (ISO-2 or ISO-3), keyword (full text), CPV code(s) and publication window (days) into a valid TED expert query, sorted by publication date (newest first). Returns total_count, page, limit and a structured list. Invalid filters return HTTP 400 without charging.",
          parameters: [
            { name: "country", in: "query", required: false, description: "Buyer country ISO-2 (PT) or ISO-3 (PRT); comma-separated for multiple.", schema: { type: "string", example: "PT" } },
            { name: "keyword", in: "query", required: false, description: "Free-text search (TED FT ~).", schema: { type: "string", example: "software" } },
            { name: "cpv", in: "query", required: false, description: "8-digit CPV code(s), comma-separated. Hierarchical: 72000000 includes its sub-codes.", schema: { type: "string", example: "72000000" } },
            { name: "days", in: "query", required: false, description: "Published within the last N days (default 30, 1-3650, or 'all').", schema: { type: "string", example: "30" } },
            { name: "limit", in: "query", required: false, description: "Results per page (default 10, max 50).", schema: { type: "integer", minimum: 1, maximum: 50, default: 10 } },
            { name: "page", in: "query", required: false, description: "Page number (default 1).", schema: { type: "integer", minimum: 1, default: 1 } },
          ],
          "x-payment-info": paymentInfo(pSearch, cur, `EU tender search on TED (${pSearch} USD)`),
          responses: {
            "200": {
              description: "Structured tender search results",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      total_count: { type: "integer" },
                      page: { type: "integer" },
                      limit: { type: "integer" },
                      has_more: { type: "boolean" },
                      filters: { type: "object" },
                      ted_query: { type: "string" },
                      results: { type: "array", items: tenderSummarySchema },
                      checked_at: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid filter (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
            "502": { description: "TED upstream error" },
            "504": { description: "TED upstream timeout" },
          },
        },
      },
      "/v1/notice/{id}": {
        get: {
          operationId: "getEuTenderNotice",
          summary: "Get full details of one TED notice by publication number",
          description:
            "Looks up a TED notice by publication-number (e.g. 831857-2026) and returns summary fields plus description, lots, procedure type, contract nature, deadlines, buyer contacts, document/submission URLs and winners (for award notices). Unknown but well-formed IDs return HTTP 404; malformed IDs return HTTP 400 without charging.",
          parameters: [
            { name: "id", in: "path", required: true, description: "TED publication number (NNNNNN-YYYY).", schema: { type: "string", example: "831857-2026" } },
          ],
          "x-payment-info": paymentInfo(pNotice, cur, `EU tender notice details from TED (${pNotice} USD)`),
          responses: {
            "200": { description: "Notice details", content: { "application/json": { schema: { type: "object", properties: { ok: { type: "boolean" }, found: { type: "boolean" }, notice: { type: "object" } } } } } },
            "400": { description: "Invalid publication number (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
            "404": { description: "Notice not found on TED" },
            "502": { description: "TED upstream error" },
            "504": { description: "TED upstream timeout" },
          },
        },
      },
      "/v1/countries": {
        get: {
          operationId: "listEuCountriesAndCpv",
          security: [],
          summary: "List ISO-2 -> ISO-3 country codes (EU27 + EEA) and common CPV codes by sector (free)",
          responses: { "200": { description: "Country map and CPV codes" } },
        },
      },
      "/health": {
        get: {
          operationId: "health",
          security: [],
          summary: "Service health and pricing metadata (free)",
          responses: { "200": { description: "Health status JSON" } },
        },
      },
    },
  };
}

const searchInputShape = {
  country: z.string().max(60).optional().describe("Buyer country ISO-2 (PT) or ISO-3 (PRT); comma-separated for multiple"),
  keyword: z.string().max(200).optional().describe("Free-text keyword, e.g. software"),
  cpv: z.string().max(120).optional().describe("8-digit CPV code(s), comma-separated, e.g. 72000000"),
  days: z.union([z.number().int(), z.string().max(10)]).optional().describe("Published within the last N days (default 30) or 'all'"),
  limit: z.union([z.number().int(), z.string().max(4)]).optional().describe("Results per page, 1-50 (default 10)"),
  page: z.union([z.number().int(), z.string().max(6)]).optional().describe("Page number (default 1)"),
};

export function createServer(env: AppEnv) {
  const server = new McpServer({ name: "eu-tenders", version: VERSION });
  const mppx = paymentsReady(env)
    ? Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
        transport: Transport.mcpSdk(),
      })
    : null;

  server.registerTool(
    "list_eu_countries_and_cpv",
    {
      description:
        "GRÁTIS. Devolve o mapa ISO-2 -> ISO-3 dos 27 Estados-Membros + EEE usado pela TED e os códigos CPV mais comuns por setor, para preparar filtros antes de pagar.",
      inputSchema: {},
    },
    async () => json(countriesPayload()),
  );

  server.registerTool(
    "search_eu_tenders",
    {
      description:
        "PAGO (MPP, Tempo, $0.005). Pesquisa concursos e contratos públicos da UE no TED com filtros simples (country, keyword, cpv, days, limit, page), traduzidos automaticamente para a sintaxe expert da TED. Devolve total_count e lista estruturada (publication_number, title, buyer_name, buyer_country, publication_date, deadline_date, cpv_codes, estimated_value, currency, notice_type, ted_url), do mais recente para o mais antigo.",
      inputSchema: searchInputShape,
    },
    async (args, extra) => {
      const built = buildSearch(args as SearchParams);
      if (!built.ok) return { ...json({ error: built.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceSearch(env),
        currency: currency(env),
        description: "EU tender search " + built.value.query.slice(0, 120),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      try {
        return payment.withReceipt(json(await searchTenders(built.value)));
      } catch (e) {
        return { ...json(tedErrorBody(e).body), isError: true };
      }
    },
  );

  server.registerTool(
    "get_eu_tender_notice",
    {
      description:
        "PAGO (MPP, Tempo, $0.005). Obtém os detalhes completos de um anúncio TED pelo publication_number (ex.: 831857-2026): descrição, lotes, procedimento, prazos, contactos do comprador, documentos e adjudicatários.",
      inputSchema: {
        publication_number: z.string().min(6).max(20).describe("TED publication number, e.g. 831857-2026"),
      },
    },
    async ({ publication_number }, extra) => {
      const id = normalizeNoticeId(publication_number);
      if (!id) {
        return {
          ...json({ error: "publication_number inválido (esperado NNNNNN-YYYY, ex.: 831857-2026; não é cobrado).", publication_number }),
          isError: true,
        };
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceNotice(env),
        currency: currency(env),
        description: `EU tender notice ${id}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      try {
        const data = await getNotice(id);
        return data.found ? payment.withReceipt(json(data)) : { ...json(data), isError: true };
      } catch (e) {
        return { ...json(tedErrorBody(e).body), isError: true };
      }
    },
  );

  return server;
}

async function chargeAndRun(
  request: Request,
  env: AppEnv,
  amount: string,
  description: string,
  run: () => Promise<Response>,
): Promise<Response> {
  const httpMppx = Mppx.create({
    methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
    secretKey: env.MPP_SECRET_KEY!,
  });
  const payment = await httpMppx.charge({
    amount,
    currency: currency(env),
    description,
    recipient: env.MPP_RECIPIENT as `0x${string}`,
  })(request);
  if (payment.status === 402) return withCors(payment.challenge);
  const res = await run();
  return withCors(payment.withReceipt(res));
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

    if (url.pathname === "/openapi.json" && request.method === "GET") {
      return jsonRes(buildOpenApi(env));
    }

    if ((url.pathname === "/" || url.pathname === "/health") && request.method === "GET") {
      return jsonRes({
        name: "eu-tenders",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        source: "TED - Tenders Electronic Daily (api.ted.europa.eu)",
        rest: {
          countries: "/v1/countries",
          search: "/v1/search?country=PT&keyword=software&days=30&limit=3",
          notice: "/v1/notice/{publication_number}",
        },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: {
          list_eu_countries_and_cpv: "free",
          search_eu_tenders: priceSearch(env) + " USD/call",
          get_eu_tender_notice: priceNotice(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/countries" && request.method === "GET") {
      return jsonRes(countriesPayload());
    }

    // Pago: GET /v1/search?country=&keyword=&cpv=&days=&limit=&page= (probe sem parâmetros -> 402)
    if (url.pathname === "/v1/search" && request.method === "GET") {
      const params = searchParamsFromUrl(url);
      const isBareProbe = [...url.searchParams.keys()].length === 0;
      let built: NormalizedSearch | null = null;
      if (!isBareProbe) {
        const v = buildSearch(params);
        if (!v.ok) return jsonRes({ error: v.error }, 400);
        built = v.value;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      return chargeAndRun(request, env, priceSearch(env), "EU tender search" + (built ? " " + built.query.slice(0, 120) : ""), async () => {
        const s = built ?? (buildSearch({}) as { ok: true; value: NormalizedSearch }).value;
        try {
          return Response.json(await searchTenders(s));
        } catch (e) {
          const { status, body } = tedErrorBody(e);
          return Response.json(body, { status });
        }
      });
    }

    // Pago: GET /v1/notice/{id} (probe /v1/notice -> 402)
    if ((url.pathname === "/v1/notice" || url.pathname.startsWith("/v1/notice/")) && request.method === "GET") {
      const rawId = url.pathname.startsWith("/v1/notice/") ? url.pathname.slice("/v1/notice/".length).trim() : "";
      const isBareProbe = !rawId;
      let id = "";
      if (!isBareProbe) {
        const norm = normalizeNoticeId(rawId);
        if (!norm) {
          return jsonRes(
            { error: "Invalid publication number (expected NNNNNN-YYYY, e.g. 831857-2026; not charged).", id: rawId.slice(0, 40) },
            400,
          );
        }
        id = norm;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing publication number in path (e.g. /v1/notice/831857-2026)." }, 400);
      }
      return chargeAndRun(request, env, priceNotice(env), "EU tender notice" + (id ? " " + id : ""), async () => {
        if (!id) return Response.json({ error: "Missing publication number in path." }, { status: 400 });
        try {
          const data = await getNotice(id);
          return Response.json(data, { status: data.found ? 200 : 404 });
        } catch (e) {
          const { status, body } = tedErrorBody(e);
          return Response.json(body, { status });
        }
      });
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },
} satisfies ExportedHandler<AppEnv>;
