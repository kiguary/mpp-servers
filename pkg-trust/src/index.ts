import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import {
  SUPPORTED_ECOSYSTEMS,
  checkBatchTrust,
  checkPackageTrust,
  normalizeEcosystem,
  normalizePackageName,
  normalizeVersion,
  type Ecosystem,
  type PackageInput,
} from "./lib";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): store atómico anti-replay exigido pelo mppx
  MPP_SECRET_KEY?: string; // secret: assina/verifica desafios MPP
  MPP_RECIPIENT?: string; // secret/var: carteira Tempo que recebe
  MPP_CURRENCY?: string; // var: token TIP-20 (USDC.e mainnet)
  MPP_TESTNET?: string; // var: "true" (testnet) | "false" (mainnet)
  PRICE_PACKAGE_TRUST?: string; // var: USD por chamada /v1/package
  PRICE_BATCH_TRUST?: string; // var: USD por chamada /v1/batch
};

const VERSION = "0.1.0";
const CANONICAL_ORIGIN = "https://pkg-trust.kiguary.workers.dev";
const DEFAULT_CURRENCY = "0x20c000000000000000000000b9537d11c60e8b50";
const MCP_REGISTRY_AUTH =
  "v=MCPv1; k=ed25519; p=eFBAwp+9mS47DyxcrQ5xcAPMJUVoa+MBULUD2tOg0is=";
const MAX_BATCH = 25;

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const pricePackage = (env: AppEnv) => env.PRICE_PACKAGE_TRUST ?? "0.003";
const priceBatch = (env: AppEnv) => env.PRICE_BATCH_TRUST ?? "0.02";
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

type Validated = { ok: true; input: PackageInput } | { ok: false; error: string };

export function validatePackage(ecosystem: string, name: string, version?: string, prefix = ""): Validated {
  const eco = normalizeEcosystem(ecosystem);
  if (!eco) {
    return {
      ok: false,
      error: `${prefix}Unsupported ecosystem '${ecosystem}' (not charged). Call GET /v1/ecosystems for supported values.`,
    };
  }
  const n = normalizePackageName(eco, name);
  if (!n) return { ok: false, error: `${prefix}Invalid package name '${name.slice(0, 80)}' for ecosystem '${eco}' (not charged).` };
  const v = normalizeVersion(version);
  if (v === null) return { ok: false, error: `${prefix}Invalid version '${(version ?? "").slice(0, 80)}' (not charged).` };
  return { ok: true, input: { ecosystem: eco, name: n, version: v } };
}

const batchItemSchema = z.object({
  ecosystem: z.string().min(1).max(40),
  name: z.string().min(1).max(214),
  version: z.string().max(120).optional(),
});

const batchBodySchema = z.object({
  packages: z.array(batchItemSchema).min(1).max(MAX_BATCH),
});

export function validateAndNormalizeBatch(raw: unknown):
  | { ok: true; packages: PackageInput[] }
  | { ok: false; error: string } {
  const parsed = batchBodySchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      error: `Invalid payload: expected { packages: [{ ecosystem, name, version? }] } with 1 to ${MAX_BATCH} packages (not charged).`,
    };
  }
  const normalized: PackageInput[] = [];
  for (let i = 0; i < parsed.data.packages.length; i++) {
    const item = parsed.data.packages[i];
    const v = validatePackage(item.ecosystem, item.name, item.version, `packages[${i}]: `);
    if (!v.ok) return v;
    normalized.push(v.input);
  }
  return { ok: true, packages: normalized };
}

const reportSchema = {
  type: "object",
  properties: {
    ok: { type: "boolean" },
    found: { type: "boolean" },
    package: { type: "object" },
    trust_score: { type: "integer", minimum: 0, maximum: 100 },
    trust_level: { type: "string", enum: ["high", "medium", "low", "critical"] },
    verdict: { type: "string", enum: ["allow", "review", "block"] },
    licenses: { type: "array", items: { type: "string" } },
    scorecard: { type: "object" },
    malware_detected: { type: "boolean" },
    typosquat_warning: { type: "boolean" },
    similar_to: { type: ["string", "null"] },
    dependency_count: { type: ["object", "null"] },
    maintenance: { type: "object" },
    reasons: { type: "array", items: { type: "string" } },
    checked_at: { type: "string" },
  },
};

function buildOpenApi(env: AppEnv) {
  const pPkg = pricePackage(env);
  const pBatch = priceBatch(env);
  const cur = currency(env);
  const offer = (price: string, description: string) => ({
    protocols: ["mpp"],
    pricingMode: "fixed",
    price,
    offers: [{ amount: baseUnits(price), currency: cur, description, intent: "charge", method: "tempo" }],
  });
  const payment402 = { description: "Payment Required (MPP challenge in WWW-Authenticate: Payment ...)" };
  const badRequest = { description: "Invalid input (not charged)" };

  return {
    openapi: "3.1.0",
    info: {
      title: "Pkg Trust (package trust score for coding agents)",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "Deterministic software package trust score (0-100) in a single call: SPDX license, OpenSSF Scorecard, direct/transitive dependency graph (deps.dev), known malware and vulnerabilities (OSV), maintenance and popularity (npm/PyPI) and typosquatting risk against popular packages. Returns trust_level (high|medium|low|critical), verdict (allow|review|block) and reasons. Pay-per-call via MPP (Tempo USDC.e), no signup or API keys. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Use GET /v1/ecosystems (free) to list supported ecosystems (npm, pypi, cargo, go, maven, nuget). Use GET /v1/package?ecosystem=npm&name=express&version=4.21.2 ($0.003) for one package; omit version to evaluate the default/latest version. Use POST /v1/batch ($0.02) for 1 to 25 packages with an aggregated summary. Invalid ecosystems, names, versions or batch sizes return HTTP 400 without charging. MCP clients can connect directly to POST /mcp (Streamable HTTP).",
    },
    servers: [{ url: CANONICAL_ORIGIN }],
    "x-service-info": {
      categories: ["security", "developer-tools", "data"],
      docs: {
        homepage: CANONICAL_ORIGIN + "/",
        apiReference: CANONICAL_ORIGIN + "/openapi.json",
      },
    },
    paths: {
      "/v1/package": {
        get: {
          operationId: "checkPackageTrust",
          summary: "Trust score for a single software package",
          description:
            "Combines SPDX license, OpenSSF Scorecard, dependency graph, OSV malware/vulnerability advisories, maintenance/downloads and typosquatting similarity into trust_score, trust_level, verdict and reasons. If version is omitted, the default (latest stable) version is resolved.",
          parameters: [
            { name: "ecosystem", in: "query", required: true, schema: { type: "string", enum: [...SUPPORTED_ECOSYSTEMS] }, example: "npm" },
            { name: "name", in: "query", required: true, schema: { type: "string" }, example: "express" },
            { name: "version", in: "query", required: false, schema: { type: "string" }, example: "4.21.2" },
          ],
          "x-payment-info": offer(pPkg, `Package trust score (${pPkg} USD)`),
          responses: {
            "200": { description: "Package trust report", content: { "application/json": { schema: reportSchema } } },
            "400": badRequest,
            "402": payment402,
          },
        },
      },
      "/v1/batch": {
        post: {
          operationId: "checkBatchTrust",
          summary: `Trust scores for 1 to ${MAX_BATCH} packages`,
          description:
            "Evaluates 1 to 25 packages in one call and returns an aggregated summary (counts by level/verdict, overall verdict, malware and typosquat counts) plus the per-package trust report.",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["packages"],
                  properties: {
                    packages: {
                      type: "array",
                      minItems: 1,
                      maxItems: MAX_BATCH,
                      items: {
                        type: "object",
                        required: ["ecosystem", "name"],
                        properties: {
                          ecosystem: { type: "string", enum: [...SUPPORTED_ECOSYSTEMS] },
                          name: { type: "string" },
                          version: { type: "string" },
                        },
                      },
                    },
                  },
                },
                example: { packages: [{ ecosystem: "npm", name: "express", version: "4.21.2" }, { ecosystem: "pypi", name: "requests" }] },
              },
            },
          },
          "x-payment-info": offer(pBatch, `Batch package trust (${pBatch} USD)`),
          responses: {
            "200": {
              description: "Batch trust report",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      summary: { type: "object" },
                      results: { type: "array", items: reportSchema },
                      checked_at: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": badRequest,
            "402": payment402,
          },
        },
      },
      "/v1/ecosystems": {
        get: {
          operationId: "listEcosystems",
          summary: "Supported ecosystems (free)",
          responses: { "200": { description: "List of supported ecosystems" } },
        },
      },
    },
  };
}

function ecosystemsPayload() {
  return {
    ok: true,
    ecosystems: SUPPORTED_ECOSYSTEMS,
    aliases: { python: "pypi", "crates.io": "cargo", rust: "cargo", golang: "go" },
    pricing: { package: "$0.003", batch: "$0.02 (1-25 packages)" },
    signals: ["spdx_license", "openssf_scorecard", "dependency_graph", "osv_malware", "osv_vulnerabilities", "maintenance", "downloads", "typosquatting"],
  };
}

export function createServer(env: AppEnv) {
  const server = new McpServer({ name: "pkg-trust", version: VERSION });
  const mppx = paymentsReady(env)
    ? Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
        transport: Transport.mcpSdk(),
      })
    : null;

  server.registerTool(
    "list_ecosystems",
    {
      description: "GRÁTIS. Lista os ecossistemas suportados (npm, pypi, cargo, go, maven, nuget) e os sinais usados no score de confiança.",
      inputSchema: {},
    },
    async () => json(ecosystemsPayload()),
  );

  server.registerTool(
    "check_package_trust",
    {
      description:
        "PAGO (MPP, Tempo, $0.003). Score determinístico de confiança (0-100) de um pacote: licença SPDX, OpenSSF Scorecard, dependências, malware OSV, manutenção/downloads e typosquatting. Devolve trust_level, verdict (allow|review|block) e reasons. version é opcional (usa a versão default).",
      inputSchema: {
        ecosystem: z.string().min(1).max(40),
        name: z.string().min(1).max(214),
        version: z.string().max(120).optional(),
      },
    },
    async ({ ecosystem, name, version }, extra) => {
      const v = validatePackage(ecosystem, name, version);
      if (!v.ok) return { ...json({ error: v.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: pricePackage(env),
        currency: currency(env),
        description: `Package trust ${v.input.ecosystem}:${v.input.name}${v.input.version ? "@" + v.input.version : ""}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await checkPackageTrust(v.input)));
    },
  );

  server.registerTool(
    "check_batch_trust",
    {
      description:
        "PAGO (MPP, Tempo, $0.02). Avalia 1 a 25 pacotes numa única chamada, devolvendo resumo agregado (counts por nível/verdict, malware, typosquatting) e o relatório de confiança por pacote.",
      inputSchema: {
        packages: z.array(batchItemSchema).min(1).max(MAX_BATCH),
      },
    },
    async ({ packages }, extra) => {
      const validated = validateAndNormalizeBatch({ packages });
      if (!validated.ok) return { ...json({ error: validated.error }), isError: true };
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceBatch(env),
        currency: currency(env),
        description: `Batch package trust (${validated.packages.length} packages)`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await checkBatchTrust(validated.packages)));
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
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "public, max-age=300",
          ...CORS_HEADERS,
        },
      });
    }

    if (url.pathname === "/openapi.json" && request.method === "GET") {
      return jsonRes(buildOpenApi(env));
    }

    if ((url.pathname === "/" || url.pathname === "/health") && request.method === "GET") {
      return jsonRes({
        name: "pkg-trust",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        ecosystems: SUPPORTED_ECOSYSTEMS,
        rest: {
          ecosystems: "/v1/ecosystems",
          package: "/v1/package?ecosystem=npm&name=express&version=4.21.2",
          batch: "POST /v1/batch",
        },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: {
          list_ecosystems: "free",
          check_package_trust: pricePackage(env) + " USD/call",
          check_batch_trust: priceBatch(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/ecosystems" && request.method === "GET") {
      return jsonRes(ecosystemsPayload());
    }

    // Pago: GET /v1/package?ecosystem=&name=&version=
    if (url.pathname === "/v1/package" && request.method === "GET") {
      const rawEco = url.searchParams.get("ecosystem")?.trim() ?? "";
      const rawName = url.searchParams.get("name")?.trim() ?? "";
      const rawVersion = url.searchParams.get("version")?.trim() || undefined;
      const isBareProbe = !rawEco && !rawName && !rawVersion;

      let input: PackageInput | null = null;
      if (!isBareProbe) {
        if (!rawEco || !rawName) {
          return jsonRes({ error: "Both 'ecosystem' and 'name' query parameters are required (not charged)." }, 400);
        }
        const v = validatePackage(rawEco, rawName, rawVersion);
        if (!v.ok) return jsonRes({ error: v.error }, 400);
        input = v.input;
      }

      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing 'ecosystem' and 'name' (e.g. /v1/package?ecosystem=npm&name=express&version=4.21.2)." }, 400);
      }

      const payment = await mppxFor(env).charge({
        amount: pricePackage(env),
        currency: currency(env),
        description: "Package trust" + (input ? ` ${input.ecosystem}:${input.name}${input.version ? "@" + input.version : ""}` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await checkPackageTrust(input!);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    // Pago: POST /v1/batch
    if (url.pathname === "/v1/batch" && request.method === "POST") {
      const rawText = await request.text();
      const isBareProbe = rawText.trim().length === 0;
      let packages: PackageInput[] = [];

      if (!isBareProbe) {
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(rawText);
        } catch {
          return jsonRes({ error: "Invalid JSON body (not charged)." }, 400);
        }
        const validated = validateAndNormalizeBatch(parsedJson);
        if (!validated.ok) return jsonRes({ error: validated.error }, 400);
        packages = validated.packages;
      }

      if (!paymentsReady(env)) return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing JSON body { packages: [{ ecosystem, name, version? }] }." }, 400);
      }

      const payment = await mppxFor(env).charge({
        amount: priceBatch(env),
        currency: currency(env),
        description: "Batch package trust" + (packages.length > 0 ? ` (${packages.length} packages)` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await checkBatchTrust(packages);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },
} satisfies ExportedHandler<AppEnv>;

