import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import { BATCH_SUBREQUEST_BUDGET } from "./budget";
import { MAX_BATCH_EMAIL, MAX_BATCH_FULL, enrichBatch, enrichCompany, enrichEmailInfra, type BatchMode } from "./enrich";
import { normalizeDomainInput, parseIncludeLei, type NormalizedDomain } from "./normalize";
import { signalsPayload } from "./signals";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): store atómico anti-replay exigido pelo mppx
  MPP_SECRET_KEY?: string;
  MPP_RECIPIENT?: string;
  MPP_CURRENCY?: string;
  MPP_TESTNET?: string;
  PRICE_COMPANY?: string;
  PRICE_EMAIL_INFRA?: string;
  PRICE_BATCH?: string;
};

const VERSION = "0.1.0";
const CANONICAL_ORIGIN = "https://company-enrich.kiguary.workers.dev";
const DEFAULT_CURRENCY = "0x20c000000000000000000000b9537d11c60e8b50";
// Placeholder Ed25519 public key; replace on MCP Registry publication after deploy approval.
const MCP_REGISTRY_AUTH = "v=MCPv1; k=ed25519; p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const priceCompany = (env: AppEnv) => env.PRICE_COMPANY ?? "0.008";
const priceEmail = (env: AppEnv) => env.PRICE_EMAIL_INFRA ?? "0.003";
const priceBatch = (env: AppEnv) => env.PRICE_BATCH ?? "0.05";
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

export function validateDomainParam(raw: string | null | undefined): { ok: true; value: NormalizedDomain } | { ok: false; error: string } {
  return normalizeDomainInput(raw);
}

const batchBodySchema = z.object({
  domains: z.array(z.string().min(1).max(2048)).min(1).max(MAX_BATCH_EMAIL),
  mode: z.enum(["email-infra", "full"]).optional(),
});

export function validateBatch(raw: unknown):
  | { ok: true; domains: NormalizedDomain[]; mode: BatchMode }
  | { ok: false; error: string } {
  const parsed = batchBodySchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      error: `Invalid payload: expected { domains: string[], mode?: "email-infra" | "full" } (not charged).`,
    };
  }
  const mode: BatchMode = parsed.data.mode ?? "email-infra";
  const max = mode === "full" ? MAX_BATCH_FULL : MAX_BATCH_EMAIL;
  if (parsed.data.domains.length > max) {
    return { ok: false, error: `Too many domains for mode '${mode}' (max ${max}; not charged).` };
  }
  const domains: NormalizedDomain[] = [];
  for (let i = 0; i < parsed.data.domains.length; i++) {
    const v = normalizeDomainInput(parsed.data.domains[i]);
    if (!v.ok) return { ok: false, error: `domains[${i}]: ${v.error}` };
    domains.push(v.value);
  }
  return { ok: true, domains, mode };
}

function paymentInfo(price: string, cur: string, description: string) {
  return {
    protocols: ["mpp"],
    pricingMode: "fixed",
    price,
    offers: [{ amount: baseUnits(price), currency: cur, description, intent: "charge", method: "tempo" }],
  };
}

function buildOpenApi(env: AppEnv) {
  const pCompany = priceCompany(env);
  const pEmail = priceEmail(env);
  const pBatch = priceBatch(env);
  const cur = currency(env);
  const payment402 = { description: "Payment Required (MPP challenge in WWW-Authenticate: Payment ...)" };
  const badRequest = {
    description: "Invalid input (not charged)",
    content: { "application/json": { schema: { type: "object", properties: { error: { type: "string" } } } } },
  };

  return {
    openapi: "3.1.0",
    info: {
      title: "Company Enrich (public website, DNS and GLEIF)",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "B2B company enrichment from commercially clean public sources: the company's own website (JSON-LD, OpenGraph, social links, tech stack, llms.txt/robots/sitemap/security.txt), public DNS via Cloudflare DoH (MX, SPF, DMARC, SaaS TXT signatures) and optional GLEIF LEI matching with strict name checks. Pay-per-call via MPP (Tempo USDC.e). Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Call GET /v1/signals (free) for supported email providers, SaaS TXT signatures, tech-stack fingerprints and DNS hosts. Use GET /v1/email-infra?domain=stripe.com ($0.003) for a fast DNS/email/SaaS audit. Use GET /v1/company?domain=stripe.com&include_lei=true ($0.008) for full website + DNS + optional LEI enrichment. POST /v1/batch ($0.05) accepts up to 20 domains in email-infra mode or 10 in full mode. Invalid domains, IPs, localhost and non-HTTP schemes return HTTP 400 without charging. MCP clients can connect to POST /mcp.",
    },
    servers: [{ url: CANONICAL_ORIGIN }],
    "x-service-info": {
      categories: ["business", "data", "sales", "security"],
      docs: { homepage: CANONICAL_ORIGIN + "/", apiReference: CANONICAL_ORIGIN + "/openapi.json" },
    },
    paths: {
      "/v1/company": {
        get: {
          operationId: "enrichCompany",
          summary: "Full company enrichment from website, DNS and optional GLEIF LEI",
          parameters: [
            { name: "domain", in: "query", required: true, schema: { type: "string" }, example: "stripe.com" },
            { name: "include_lei", in: "query", required: false, schema: { type: "boolean", default: true } },
          ],
          "x-payment-info": paymentInfo(pCompany, cur, `Company enrichment (${pCompany} USD)`),
          responses: {
            "200": { description: "Company enrichment report", content: { "application/json": { schema: { type: "object" } } } },
            "400": badRequest,
            "402": payment402,
          },
        },
      },
      "/v1/email-infra": {
        get: {
          operationId: "checkEmailInfra",
          summary: "DNS, email authentication and SaaS TXT audit",
          parameters: [{ name: "domain", in: "query", required: true, schema: { type: "string" }, example: "stripe.com" }],
          "x-payment-info": paymentInfo(pEmail, cur, `Email infrastructure audit (${pEmail} USD)`),
          responses: {
            "200": { description: "Email and DNS infrastructure report", content: { "application/json": { schema: { type: "object" } } } },
            "400": badRequest,
            "402": payment402,
          },
        },
      },
      "/v1/batch": {
        post: {
          operationId: "enrichCompaniesBatch",
          summary: "Batch enrichment for up to 20 domains (email-infra) or 10 (full)",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["domains"],
                  properties: {
                    domains: { type: "array", minItems: 1, maxItems: 20, items: { type: "string" } },
                    mode: { type: "string", enum: ["email-infra", "full"], default: "email-infra" },
                  },
                },
                example: { domains: ["stripe.com", "cloudflare.com"], mode: "email-infra" },
              },
            },
          },
          "x-payment-info": paymentInfo(pBatch, cur, `Batch company enrichment (${pBatch} USD)`),
          responses: {
            "200": { description: "Batch enrichment report", content: { "application/json": { schema: { type: "object" } } } },
            "400": badRequest,
            "402": payment402,
          },
        },
      },
      "/v1/signals": {
        get: {
          operationId: "listEnrichmentSignals",
          security: [],
          summary: "Supported detection signatures (free)",
          responses: { "200": { description: "Signal catalogs" } },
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
  const server = new McpServer({ name: "company-enrich", version: VERSION });
  const mppx = paymentsReady(env)
    ? Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
        transport: Transport.mcpSdk(),
      })
    : null;

  server.registerTool(
    "list_enrichment_signals",
    {
      description: "GRÁTIS. Lista fornecedores de email, assinaturas SaaS em TXT/SPF, fingerprints de tech stack e fornecedores DNS suportados.",
      inputSchema: {},
    },
    async () => json(signalsPayload()),
  );

  server.registerTool(
    "enrich_company",
    {
      description:
        "PAGO (MPP, Tempo, $0.008). Enriquece uma empresa a partir do domínio, URL ou email: website público (JSON-LD, OG, redes, tech stack, llms.txt), DNS/email e LEI GLEIF opcional com matching estrito.",
      inputSchema: {
        domain: z.string().min(1).max(2048).describe("Domain, URL or email, e.g. stripe.com or sales@stripe.com"),
        include_lei: z.boolean().optional().describe("Include GLEIF LEI lookup (default true)"),
      },
    },
    async ({ domain, include_lei }, extra) => {
      const v = validateDomainParam(domain);
      if (!v.ok) return { ...json({ error: v.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceCompany(env),
        currency: currency(env),
        description: `Company enrich ${v.value.domain}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await enrichCompany(v.value, include_lei !== false)));
    },
  );

  server.registerTool(
    "check_email_infra",
    {
      description:
        "PAGO (MPP, Tempo, $0.003). Auditoria rápida de MX, SPF, DMARC, MTA-STS, BIMI, CAA, fornecedor de email/DNS e stack SaaS a partir de registos TXT públicos.",
      inputSchema: {
        domain: z.string().min(1).max(2048).describe("Domain, URL or email"),
      },
    },
    async ({ domain }, extra) => {
      const v = validateDomainParam(domain);
      if (!v.ok) return { ...json({ error: v.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceEmail(env),
        currency: currency(env),
        description: `Email infra ${v.value.domain}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await enrichEmailInfra(v.value)));
    },
  );

  server.registerTool(
    "enrich_companies_batch",
    {
      description:
        "PAGO (MPP, Tempo, $0.05). Enriquece até 20 domínios em modo email-infra ou 10 em modo full, com orçamento interno de subrequests <= 45.",
      inputSchema: {
        domains: z.array(z.string().min(1).max(2048)).min(1).max(MAX_BATCH_EMAIL),
        mode: z.enum(["email-infra", "full"]).optional(),
      },
    },
    async ({ domains, mode }, extra) => {
      const v = validateBatch({ domains, mode });
      if (!v.ok) return { ...json({ error: v.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceBatch(env),
        currency: currency(env),
        description: `Batch company enrich (${v.domains.length} domains, ${v.mode})`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await enrichBatch(v.domains, v.mode)));
    },
  );

  return server;
}

function mppxFor(env: AppEnv) {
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

    if (url.pathname === "/openapi.json" && request.method === "GET") {
      return jsonRes(buildOpenApi(env));
    }

    if ((url.pathname === "/" || url.pathname === "/health") && request.method === "GET") {
      return jsonRes({
        name: "company-enrich",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        rest: {
          signals: "/v1/signals",
          company: "/v1/company?domain=stripe.com&include_lei=true",
          email_infra: "/v1/email-infra?domain=stripe.com",
          batch: "POST /v1/batch",
        },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        batch_subrequest_budget: BATCH_SUBREQUEST_BUDGET,
        tools: {
          list_enrichment_signals: "free",
          enrich_company: priceCompany(env) + " USD/call",
          check_email_infra: priceEmail(env) + " USD/call",
          enrich_companies_batch: priceBatch(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/signals" && request.method === "GET") {
      return jsonRes(signalsPayload());
    }

    if (url.pathname === "/v1/company" && request.method === "GET") {
      const hasDomain = url.searchParams.has("domain");
      const raw = url.searchParams.get("domain")?.trim() ?? "";
      const isBareProbe = !hasDomain;
      let input: NormalizedDomain | null = null;
      if (!isBareProbe) {
        const v = validateDomainParam(raw);
        if (!v.ok) return jsonRes({ error: v.error }, 400);
        input = v.value;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing 'domain' (e.g. /v1/company?domain=stripe.com)." }, 400);
      }
      const includeLei = parseIncludeLei(url.searchParams.get("include_lei"), true);
      const payment = await mppxFor(env).charge({
        amount: priceCompany(env),
        currency: currency(env),
        description: "Company enrich" + (input ? ` ${input.domain}` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await enrichCompany(input!, includeLei);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname === "/v1/email-infra" && request.method === "GET") {
      const hasDomain = url.searchParams.has("domain");
      const raw = url.searchParams.get("domain")?.trim() ?? "";
      const isBareProbe = !hasDomain;
      let input: NormalizedDomain | null = null;
      if (!isBareProbe) {
        const v = validateDomainParam(raw);
        if (!v.ok) return jsonRes({ error: v.error }, 400);
        input = v.value;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing 'domain' (e.g. /v1/email-infra?domain=stripe.com)." }, 400);
      }
      const payment = await mppxFor(env).charge({
        amount: priceEmail(env),
        currency: currency(env),
        description: "Email infra" + (input ? ` ${input.domain}` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await enrichEmailInfra(input!);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname === "/v1/batch" && request.method === "POST") {
      const rawText = await request.text();
      const isBareProbe = rawText.trim().length === 0;
      let domains: NormalizedDomain[] = [];
      let mode: BatchMode = "email-infra";
      if (!isBareProbe) {
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(rawText);
        } catch {
          return jsonRes({ error: "Invalid JSON body (not charged)." }, 400);
        }
        const validated = validateBatch(parsedJson);
        if (!validated.ok) return jsonRes({ error: validated.error }, 400);
        domains = validated.domains;
        mode = validated.mode;
      }
      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: 'Missing JSON body { "domains": [...], "mode": "email-infra" | "full" }.' }, 400);
      }
      const payment = await mppxFor(env).charge({
        amount: priceBatch(env),
        currency: currency(env),
        description: "Batch company enrich" + (domains.length ? ` (${domains.length} domains)` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await enrichBatch(domains, mode);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },
} satisfies ExportedHandler<AppEnv>;
