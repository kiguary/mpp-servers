import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import {
  gleifLookupByBic,
  gleifLookupByLei,
  gleifSearch,
  normalizeBic,
  validateLei,
} from "./lib";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): store atómico anti-replay exigido pelo mppx em Workers
  MPP_SECRET_KEY?: string; // secret: assina/verifica desafios MPP
  MPP_RECIPIENT?: string; // secret/var: carteira Tempo que recebe
  MPP_CURRENCY?: string; // var: token TIP-20 (por defeito pathUSD testnet)
  MPP_TESTNET?: string; // var: "true" (testnet) | "false" (mainnet)
  PRICE_LEI_LOOKUP?: string; // var: USD por chamada lei_lookup
  PRICE_LEI_SEARCH?: string; // var: USD por chamada lei_search
};

const VERSION = "0.1.0";
const DEFAULT_CURRENCY = "0x20c0000000000000000000000000000000000000";
const MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=j1cIUDZs01G9jEdTtO0NMOusF44Q36uNsWic58fD96M=";
const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const priceLookup = (env: AppEnv) => env.PRICE_LEI_LOOKUP ?? "0.005";
const priceSearch = (env: AppEnv) => env.PRICE_LEI_SEARCH ?? "0.005";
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

function buildOpenApi(origin: string, env: AppEnv) {
  const pLookup = priceLookup(env);
  const pSearch = priceSearch(env);
  const cur = currency(env);
  return {
    openapi: "3.1.0",
    info: {
      title: "Global LEI Verify",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "Live Global Legal Entity Identifier (LEI) verification against the official GLEIF API v1 (legal name, jurisdiction, entity & registration status, addresses, SWIFT BIC mapping, and optional direct/ultimate parent hierarchy), plus free offline ISO 17442 LEI checksum validation. Pay-per-call via MPP (Tempo USDC.e), no signup or API keys. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Use GET /v1/lei?lei=5493001KJTIIGC8Y1R12 or GET /v1/lei?bic=CGDIPTPL (paid via MPP, 0.005 USD in Tempo USDC.e; add &includeParents=true for direct & ultimate parent LEIs) to verify any global legal entity live against GLEIF. Use GET /v1/search?q=Bloomberg&country=US (paid via MPP, 0.005 USD) to search companies by name. Invalid LEI/BIC/query formats return HTTP 400 without charging. Use GET /v1/validate?lei=... for free offline ISO 17442 mod-97-10 validation. MCP clients can connect directly to POST /mcp (Streamable HTTP).",
    },
    servers: [{ url: origin }],
    "x-service-info": {
      categories: ["data"],
      docs: {
        homepage: origin + "/",
        apiReference: origin + "/openapi.json",
      },
    },
    paths: {
      "/v1/lei": {
        get: {
          operationId: "lookupLeiOrBic",
          summary: "Verify a Legal Entity Identifier (LEI) or SWIFT BIC live against GLEIF",
          description:
            "Queries the official GLEIF API v1 in real time by 20-character LEI or 8/11-character SWIFT BIC and returns legal name, jurisdiction, registration & entity status, legal/HQ addresses, associated BICs, and optional direct/ultimate parent entities. Invalid formats return HTTP 400 without charging.",
          parameters: [
            {
              name: "lei",
              in: "query",
              required: false,
              description: "20-character ISO 17442 LEI code (e.g. 5493001KJTIIGC8Y1R12). Pass either lei or bic.",
              schema: { type: "string", example: "5493001KJTIIGC8Y1R12" },
            },
            {
              name: "bic",
              in: "query",
              required: false,
              description: "8- or 11-character SWIFT BIC code (e.g. CGDIPTPL or DEUTDEFFXXX). Pass either lei or bic.",
              schema: { type: "string", example: "CGDIPTPLXXX" },
            },
            {
              name: "includeParents",
              in: "query",
              required: false,
              description: "Set to 'true' to also resolve directParent and ultimateParent LEI records.",
              schema: { type: "boolean", default: false },
            },
          ],
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: pLookup,
            offers: [
              {
                amount: baseUnits(pLookup),
                currency: cur,
                description: `Live GLEIF LEI / BIC entity lookup (${pLookup} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "GLEIF LEI verification result",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      found: { type: "boolean" },
                      queryType: { type: "string", enum: ["lei", "bic"] },
                      query: { type: "string" },
                      entity: { type: ["object", "null"] },
                      directParent: { type: ["object", "null"] },
                      ultimateParent: { type: ["object", "null"] },
                      checkedAt: { type: "string" },
                      source: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid LEI or BIC format (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/search": {
        get: {
          operationId: "searchLeiEntities",
          summary: "Search global legal entities by name in GLEIF",
          description:
            "Full-text search across 2.8M+ global legal entities in the official GLEIF registry with optional ISO 3166-1 alpha-2 country filter. Invalid parameters return HTTP 400 without charging.",
          parameters: [
            {
              name: "q",
              in: "query",
              required: true,
              description: "Company or legal entity name query (2 to 100 characters).",
              schema: { type: "string", minLength: 2, maxLength: 100, example: "Jeronimo Martins" },
            },
            {
              name: "country",
              in: "query",
              required: false,
              description: "Optional 2-letter ISO country code filter on legal address (e.g. PT, DE, US).",
              schema: { type: "string", minLength: 2, maxLength: 2, example: "PT" },
            },
            {
              name: "limit",
              in: "query",
              required: false,
              description: "Maximum number of results to return (1 to 10, default 5).",
              schema: { type: "integer", minimum: 1, maximum: 10, default: 5 },
            },
          ],
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: pSearch,
            offers: [
              {
                amount: baseUnits(pSearch),
                currency: cur,
                description: `Live GLEIF legal entity search (${pSearch} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "GLEIF search results",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      query: { type: "string" },
                      country: { type: ["string", "null"] },
                      total: { type: "integer" },
                      count: { type: "integer" },
                      results: { type: "array", items: { type: "object" } },
                      checkedAt: { type: "string" },
                      source: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid query or country parameter (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/validate": {
        get: {
          operationId: "validateLeiChecksum",
          security: [],
          summary: "Validate an ISO 17442 LEI checksum offline (free)",
          description:
            "Validates 20-character LEI structure and ISO 7064 mod-97-10 checksum offline. Free, no payment required.",
          parameters: [
            {
              name: "lei",
              in: "query",
              required: true,
              description: "20-character LEI string to validate.",
              schema: { type: "string", example: "5493001KJTIIGC8Y1R12" },
            },
          ],
          responses: {
            "200": {
              description: "LEI validation result",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      lei: { type: "string" },
                      valid: { type: "boolean" },
                      reason: { type: "string" },
                      louPrefix: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Missing lei query parameter" },
          },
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

export function createServer(env: AppEnv) {
  const server = new McpServer({ name: "lei-verify", version: VERSION });
  const mppx = paymentsReady(env)
    ? Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
        transport: Transport.mcpSdk(),
      })
    : null;

  server.registerTool(
    "lei_validate",
    {
      description: "GRÁTIS. Valida offline a estrutura ISO 17442 (20 caracteres) e o checksum mod-97-10 de um código LEI.",
      inputSchema: { lei: z.string().min(4).max(32) },
    },
    async ({ lei }) => json(validateLei(lei)),
  );

  server.registerTool(
    "lei_lookup",
    {
      description:
        "PAGO (MPP, Tempo). Consulta em tempo real no registo oficial GLEIF um código LEI (20 chars) ou SWIFT BIC (8 ou 11 chars), devolvendo nome legal, jurisdição, estado, moradas, BICs e opcionalmente empresa-mãe direta/final (includeParents).",
      inputSchema: {
        lei: z.string().min(4).max(32).optional(),
        bic: z.string().min(8).max(14).optional(),
        includeParents: z.boolean().optional(),
      },
    },
    async ({ lei, bic, includeParents }, extra) => {
      if (!lei && !bic) {
        return { ...json({ error: "Indica 'lei' ou 'bic' (não é cobrado)." }), isError: true };
      }
      let mode: "lei" | "bic" = "lei";
      let normalized = "";
      if (lei) {
        const check = validateLei(lei);
        if (!check.valid) {
          return { ...json({ error: `LEI inválido (não é cobrado): ${check.reason}`, lei: check.lei }), isError: true };
        }
        normalized = check.lei;
      } else if (bic) {
        const bic11 = normalizeBic(bic);
        if (!bic11) {
          return { ...json({ error: "BIC/SWIFT inválido (esperado 8 ou 11 caracteres ISO 9362; não é cobrado).", bic }), isError: true };
        }
        mode = "bic";
        normalized = bic11;
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceLookup(env),
        currency: currency(env),
        description: `GLEIF ${mode.toUpperCase()} lookup ${normalized}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      const data = mode === "lei"
        ? await gleifLookupByLei(normalized, Boolean(includeParents))
        : await gleifLookupByBic(normalized, Boolean(includeParents));
      return payment.withReceipt(json(data));
    },
  );

  server.registerTool(
    "lei_search",
    {
      description:
        "PAGO (MPP, Tempo). Pesquisa em tempo real entidades legais no registo global GLEIF (2,8M+ empresas/bancos/fundos) por nome/texto completo e filtro opcional de país ISO-2.",
      inputSchema: {
        query: z.string().min(2).max(100),
        country: z.string().length(2).optional(),
        limit: z.number().int().min(1).max(10).optional(),
      },
    },
    async ({ query, country, limit }, extra) => {
      const q = query.trim();
      if (q.length < 2 || q.length > 100) {
        return { ...json({ error: "Parâmetro 'query' deve ter entre 2 e 100 caracteres (não é cobrado)." }), isError: true };
      }
      if (country && !/^[A-Za-z]{2}$/.test(country)) {
        return { ...json({ error: "Parâmetro 'country' deve ser um código ISO-2 de 2 letras (não é cobrado)." }), isError: true };
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceSearch(env),
        currency: currency(env),
        description: "GLEIF entity search",
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await gleifSearch(q, country, limit ?? 5)));
    },
  );

  return server;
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
      return jsonRes(buildOpenApi(url.origin, env));
    }

    if (url.pathname === "/" || url.pathname === "/health") {
      return jsonRes({
        name: "lei-verify",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        rest: {
          validate: "/v1/validate?lei=...",
          lei: "/v1/lei?lei=... | ?bic=... [&includeParents=true]",
          search: "/v1/search?q=... [&country=PT&limit=5]",
        },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: {
          lei_validate: "free",
          lei_lookup: priceLookup(env) + " USD/call",
          lei_search: priceSearch(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/validate" && request.method === "GET") {
      const lei = url.searchParams.get("lei");
      if (!lei || lei.trim().length < 4 || lei.trim().length > 32) {
        return jsonRes({ error: "Parâmetro 'lei' em falta ou inválido." }, 400);
      }
      return jsonRes(validateLei(lei));
    }

    if (url.pathname === "/v1/lei" && request.method === "GET") {
      const rawLei = url.searchParams.get("lei")?.trim() ?? "";
      const rawBic = url.searchParams.get("bic")?.trim() ?? "";
      const includeParents = url.searchParams.get("includeParents") === "true";
      const isBareProbe = !rawLei && !rawBic;

      let mode: "lei" | "bic" = "lei";
      let normalized = "";
      if (!isBareProbe) {
        if (rawLei) {
          const check = validateLei(rawLei);
          if (!check.valid) {
            return jsonRes({ error: `LEI inválido (não é cobrado): ${check.reason}`, lei: check.lei }, 400);
          }
          normalized = check.lei;
        } else {
          const bic11 = normalizeBic(rawBic);
          if (!bic11) {
            return jsonRes({ error: "BIC/SWIFT inválido (esperado 8 ou 11 caracteres ISO 9362; não é cobrado).", bic: rawBic }, 400);
          }
          mode = "bic";
          normalized = bic11;
        }
      }

      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Indica 'lei' ou 'bic' (ex.: ?lei=5493001KJTIIGC8Y1R12 ou ?bic=CGDIPTPL)." }, 400);
      }

      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: priceLookup(env),
        currency: currency(env),
        description: "GLEIF LEI/BIC lookup" + (normalized ? " " + normalized : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = mode === "lei"
        ? await gleifLookupByLei(normalized, includeParents)
        : await gleifLookupByBic(normalized, includeParents);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname === "/v1/search" && request.method === "GET") {
      const q = (url.searchParams.get("q") ?? url.searchParams.get("query") ?? "").trim();
      const country = url.searchParams.get("country")?.trim() ?? undefined;
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit ? Number(rawLimit) : 5;
      const isBareProbe = !q && !country && !rawLimit;

      if (!isBareProbe) {
        if (q.length < 2 || q.length > 100) {
          return jsonRes({ error: "Parâmetro 'q' deve ter entre 2 e 100 caracteres (não é cobrado)." }, 400);
        }
        if (country && !/^[A-Za-z]{2}$/.test(country)) {
          return jsonRes({ error: "Parâmetro 'country' deve ser um código ISO-2 de 2 letras (não é cobrado)." }, 400);
        }
        if (!Number.isFinite(limit) || limit < 1 || limit > 10) {
          return jsonRes({ error: "Parâmetro 'limit' deve ser um inteiro entre 1 e 10 (não é cobrado)." }, 400);
        }
      }

      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Parâmetro 'q' em falta (ex.: ?q=Jeronimo+Martins&country=PT)." }, 400);
      }

      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: priceSearch(env),
        currency: currency(env),
        description: "GLEIF entity search",
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      return withCors(payment.withReceipt(Response.json(await gleifSearch(q, country, limit))));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },
} satisfies ExportedHandler<AppEnv>;
