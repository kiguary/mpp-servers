import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import { EU, normalizeVat, validateIban, viesCheck } from "./lib";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): store atómico anti-replay exigido pelo mppx em Workers
  MPP_SECRET_KEY?: string; // secret: assina/verifica desafios MPP
  MPP_RECIPIENT?: string; // secret/var: carteira Tempo que recebe
  MPP_CURRENCY?: string; // var: token TIP-20 (por defeito pathUSD testnet)
  MPP_TESTNET?: string; // var: "true" (testnet) | "false" (mainnet)
  PRICE_VAT_VERIFY?: string; // var: USD por chamada
};

const DEFAULT_CURRENCY = "0x20c0000000000000000000000000000000000000";
const MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=3WQC6M5TIjb7bHbU6FD4jZLo5+ZSe1GI7+dSlY3FwbU=";
const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const price = (env: AppEnv) => env.PRICE_VAT_VERIFY ?? "0.005";
const currency = (env: AppEnv) => (env.MPP_CURRENCY ?? DEFAULT_CURRENCY) as `0x${string}`;
const baseUnits = (usd: string) => String(Math.round(Number(usd) * 1_000_000));
export const paymentsReady = (env: AppEnv) => !!(env.DB && env.MPP_SECRET_KEY && env.MPP_RECIPIENT);

function json(o: unknown) { return { content: [{ type: "text" as const, text: JSON.stringify(o, null, 2) }] }; }
function jsonRes(o: unknown, status = 200) {
  return Response.json(o, { status, headers: CORS_HEADERS });
}

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function buildOpenApi(origin: string, env: AppEnv) {
  const p = price(env);
  const cur = currency(env);
  return {
    openapi: "3.1.0",
    info: {
      title: "EU VAT Verify",
      version: "0.4.0",
      description:
        "Live EU VAT number verification against the official European Commission VIES registry (validity, registered company name and address) plus free IBAN mod-97 validation. Pay-per-call via MPP (Tempo USDC.e), no signup or API keys. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Use GET /v1/vat?vat=PT500100144 (paid via MPP, 0.005 USD in Tempo USDC.e) to verify any EU VAT number live against European Commission VIES. Invalid formats or non-EU countries return HTTP 400 without charging. Use GET /v1/iban?iban=... for free offline IBAN mod-97 validation. MCP clients can connect directly to POST /mcp (Streamable HTTP).",
      contact: { email: "info@holdingbiz.com" },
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
      "/v1/vat": {
        get: {
          operationId: "verifyEuVat",
          summary: "Verify an EU VAT number live against EU VIES",
          description:
            "Queries the official European Commission VIES registry in real time and returns validity, registered name, address, and timestamp. Invalid formats or non-EU country codes return HTTP 400 without charging.",
          parameters: [
            {
              name: "vat",
              in: "query",
              required: false,
              description: "Full EU VAT number including 2-letter country prefix (e.g. PT500100144). Alternatively pass countryCode and vatNumber.",
              schema: { type: "string", example: "PT500100144" },
            },
            {
              name: "countryCode",
              in: "query",
              required: false,
              description: "2-letter EU country code (e.g. PT, DE, ES, FR, EL, XI).",
              schema: { type: "string", minLength: 2, maxLength: 2 },
            },
            {
              name: "vatNumber",
              in: "query",
              required: false,
              description: "VAT number without country prefix (used together with countryCode).",
              schema: { type: "string" },
            },
          ],
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: p,
            offers: [
              {
                amount: baseUnits(p),
                currency: cur,
                description: `Live EU VAT (VIES) verification (${p} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "VIES verification result",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      valid: { type: "boolean" },
                      country: { type: "string" },
                      vatNumber: { type: "string" },
                      name: { type: ["string", "null"] },
                      address: { type: ["string", "null"] },
                      checkedAt: { type: "string" },
                      source: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid VAT format or non-EU country code (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/iban": {
        get: {
          operationId: "validateIban",
          security: [],
          summary: "Validate an IBAN (free)",
          description: "Validates IBAN structure and ISO 13616 mod-97 checksum offline. Free, no payment required.",
          parameters: [
            {
              name: "iban",
              in: "query",
              required: true,
              description: "IBAN string to validate (spaces allowed).",
              schema: { type: "string", example: "PT50000201231234567890154" },
            },
          ],
          responses: {
            "200": {
              description: "IBAN validation result",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      iban: { type: "string" },
                      country: { type: "string" },
                      valid: { type: "boolean" },
                      reason: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Missing iban query parameter" },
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
  const server = new McpServer({ name: "eu-vat-verify", version: "0.4.0" });
  const mppx = paymentsReady(env) ? Mppx.create({
    methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
    secretKey: env.MPP_SECRET_KEY!,
    transport: Transport.mcpSdk(),
  }) : null;

  server.registerTool("iban_validate", {
    description: "GRÁTIS. Valida a estrutura e o checksum mod-97 de um IBAN (offline).",
    inputSchema: { iban: z.string().min(5).max(50) },
  }, async ({ iban }) => json(validateIban(iban)));

  server.registerTool("vat_verify", {
    description: "PAGO (MPP, Tempo). Confirma em tempo real no sistema oficial EU VIES se um NIF/VAT intracomunitário está ativo e devolve nome e morada registados. Aceita 'PT500100144' ou countryCode+vatNumber.",
    inputSchema: { vat: z.string().min(4).max(20), countryCode: z.string().length(2).optional() },
  }, async ({ vat, countryCode }, extra) => {
    const { country, number } = normalizeVat(vat, countryCode);
    if (!country || !EU.includes(country) || !/^[A-Z0-9]{2,14}$/.test(number))
      return { ...json({ error: "Formato inválido ou país fora da UE (não é cobrado).", country, number }), isError: true };
    if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
    const payment = await mppx.charge({
      amount: price(env),
      currency: currency(env),
      description: "EU VAT verify (VIES) " + country,
      recipient: env.MPP_RECIPIENT as `0x${string}`,
    })(extra as any);
    if (payment.status === 402) throw payment.challenge;
    return payment.withReceipt(json(await viesCheck(country, number)));
  });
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
        name: "eu-vat-verify",
        version: "0.4.0",
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        rest: { iban: "/v1/iban?iban=...", vat: "/v1/vat?vat=..." },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: { iban_validate: "free", vat_verify: price(env) + " USD/call" },
      });
    }

    if (url.pathname === "/v1/iban" && request.method === "GET") {
      const iban = url.searchParams.get("iban");
      if (!iban || iban.trim().length < 5 || iban.trim().length > 50) {
        return jsonRes({ error: "Parâmetro 'iban' em falta ou inválido." }, 400);
      }
      return jsonRes(validateIban(iban));
    }

    if (url.pathname === "/v1/vat" && request.method === "GET") {
      const rawVat = url.searchParams.get("vat") ?? url.searchParams.get("vatNumber") ?? "";
      const cc = url.searchParams.get("countryCode") ?? undefined;
      const isBareProbe = !rawVat.trim() && !cc;
      const { country, number } = normalizeVat(rawVat, cc);
      if (!isBareProbe && (!country || !EU.includes(country) || !/^[A-Z0-9]{2,14}$/.test(number))) {
        return jsonRes({ error: "Formato inválido ou país fora da UE (não é cobrado).", country: country ?? null, number }, 400);
      }
      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Parâmetro 'vat' em falta (ex.: ?vat=PT500100144)." }, 400);
      }
      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: price(env),
        currency: currency(env),
        description: "EU VAT verify (VIES)" + (country ? " " + country : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      return withCors(payment.withReceipt(Response.json(await viesCheck(country!, number))));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },
} satisfies ExportedHandler<AppEnv>;
