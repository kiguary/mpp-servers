import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { createLegacyMcpHandler } from "agents/mcp";
import { Mppx, Store, tempo, Transport } from "mppx/server";
import { z } from "zod";
import {
  SUPPORTED_ECOSYSTEMS,
  checkBatch,
  checkCve,
  checkPackage,
  getKevStats,
  normalizeEcosystem,
  normalizeVulnId,
  syncCisaKev,
  type PackageInput,
} from "./lib";

export type AppEnv = {
  DB?: D1Database; // D1 (Free): CISA KEV cache + store atómico anti-replay exigido pelo mppx
  MPP_SECRET_KEY?: string; // secret: assina/verifica desafios MPP
  MPP_RECIPIENT?: string; // secret/var: carteira Tempo que recebe
  MPP_CURRENCY?: string; // var: token TIP-20 (USDC.e mainnet)
  MPP_TESTNET?: string; // var: "true" (testnet) | "false" (mainnet)
  PRICE_CVE_LOOKUP?: string; // var: USD por chamada /v1/cve/{id}
  PRICE_PACKAGE_CHECK?: string; // var: USD por chamada /v1/package
  PRICE_BATCH_CHECK?: string; // var: USD por chamada /v1/batch
};

const VERSION = "0.1.0";
const CANONICAL_ORIGIN = "https://vuln-risk.kiguary.workers.dev";
const DEFAULT_CURRENCY = "0x20c000000000000000000000b9537d11c60e8b50";
const MCP_REGISTRY_AUTH =
  "v=MCPv1; k=ed25519; p=eFXKC4DMIn7xmJV5aZiboYvP3Szdq/3s3ateka4X4rQ=";

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "Authorization, Content-Type, Accept",
  "access-control-expose-headers": "WWW-Authenticate, Payment-Receipt",
};

const priceCve = (env: AppEnv) => env.PRICE_CVE_LOOKUP ?? "0.002";
const pricePackage = (env: AppEnv) => env.PRICE_PACKAGE_CHECK ?? "0.003";
const priceBatch = (env: AppEnv) => env.PRICE_BATCH_CHECK ?? "0.02";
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

const batchItemSchema = z.object({
  ecosystem: z.string().min(1).max(40),
  name: z.string().min(1).max(200),
  version: z.string().min(1).max(120).optional(),
});

const batchBodySchema = z.object({
  packages: z.array(batchItemSchema).min(1).max(50),
});

function validateAndNormalizeBatch(raw: unknown):
  | { ok: true; packages: PackageInput[] }
  | { ok: false; error: string } {
  const parsed = batchBodySchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      error:
        "Invalid payload: expected { packages: [{ ecosystem, name, version? }] } with 1 to 50 packages (not charged).",
    };
  }
  const normalized: PackageInput[] = [];
  for (let i = 0; i < parsed.data.packages.length; i++) {
    const item = parsed.data.packages[i];
    const eco = normalizeEcosystem(item.ecosystem);
    if (!eco) {
      return {
        ok: false,
        error: `Unsupported ecosystem '${item.ecosystem}' at packages[${i}] (not charged). Call GET /v1/ecosystems for supported values.`,
      };
    }
    const name = item.name.trim();
    if (!name) {
      return {
        ok: false,
        error: `Empty package name at packages[${i}] (not charged).`,
      };
    }
    normalized.push({
      ecosystem: eco,
      name,
      version: item.version?.trim() || undefined,
    });
  }
  return { ok: true, packages: normalized };
}

function buildOpenApi(env: AppEnv) {
  const pCve = priceCve(env);
  const pPkg = pricePackage(env);
  const pBatch = priceBatch(env);
  const cur = currency(env);

  return {
    openapi: "3.1.0",
    info: {
      title: "Vuln Risk (OSV + EPSS + CISA KEV)",
      version: VERSION,
      contact: { email: "info@holdingbiz.com" },
      description:
        "Unified vulnerability risk intelligence for coding and security agents. Combines OSV vulnerability advisories, FIRST EPSS exploitation probability, and CISA Known Exploited Vulnerabilities (KEV, cached in D1 via daily sync) into a single deterministic risk_level (critical|high|medium|low|none), verdict (block|review|allow), and fixed_versions response. Pay-per-call via MPP (Tempo USDC.e), no signup or API keys. Also available as a remote MCP server at /mcp.",
      "x-guidance":
        "Use GET /v1/ecosystems (free) to inspect supported OSV ecosystems and KEV cache freshness. Use GET /v1/cve/{id} ($0.002) for a single CVE/GHSA/OSV ID, GET /v1/package?ecosystem=npm&name=lodash&version=4.17.20 ($0.003) for a single dependency, or POST /v1/batch ($0.02) for up to 50 lockfile dependencies in one call. Invalid IDs or ecosystems return HTTP 400 without charging. MCP clients can connect directly to POST /mcp (Streamable HTTP).",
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
      "/v1/cve/{id}": {
        get: {
          operationId: "checkCve",
          summary: "Check real-world exploitation risk for a CVE, GHSA, or OSV ID",
          description:
            "Combines OSV advisory details, FIRST EPSS probability & percentile, and CISA KEV active-exploitation status (with ransomware flag) into a deterministic risk_level, verdict, and fixed_versions list. Invalid IDs return HTTP 400 without charging.",
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              description: "Vulnerability identifier (e.g. CVE-2021-44228, GHSA-jfh8-c2jp-5v3q, PYSEC-2021-108).",
              schema: { type: "string", example: "CVE-2021-44228" },
            },
          ],
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: pCve,
            offers: [
              {
                amount: baseUnits(pCve),
                currency: cur,
                description: `CVE/OSV risk lookup with EPSS + CISA KEV (${pCve} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "Vulnerability risk assessment",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      found: { type: "boolean" },
                      id: { type: "string" },
                      cve_ids: { type: "array", items: { type: "string" } },
                      kev: { type: "boolean" },
                      epss: { type: ["object", "null"] },
                      cvss_score: { type: ["number", "null"] },
                      fixed_versions: { type: "array", items: { type: "string" } },
                      risk_level: { type: "string", enum: ["critical", "high", "medium", "low", "none"] },
                      verdict: { type: "string", enum: ["block", "review", "allow"] },
                      reasons: { type: "array", items: { type: "string" } },
                      checked_at: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid CVE/GHSA/OSV ID format (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/package": {
        get: {
          operationId: "checkPackage",
          summary: "Check an open-source package & version for exploitable vulnerabilities",
          description:
            "Queries OSV for the specified ecosystem, package name, and optional version, enriches all matched advisories with FIRST EPSS and CISA KEV, and returns an aggregate risk_level, verdict, and recommended fixed_versions. Invalid parameters return HTTP 400 without charging.",
          parameters: [
            {
              name: "ecosystem",
              in: "query",
              required: true,
              description: "OSV ecosystem name (case-insensitive, e.g. npm, PyPI, Go, crates.io, Maven).",
              schema: { type: "string", example: "npm" },
            },
            {
              name: "name",
              in: "query",
              required: true,
              description: "Package name in that ecosystem (e.g. lodash, requests, org.apache.logging.log4j:log4j-core).",
              schema: { type: "string", example: "lodash" },
            },
            {
              name: "version",
              in: "query",
              required: false,
              description: "Specific package version to check (e.g. 4.17.20). Omit to check all known advisories for the package.",
              schema: { type: "string", example: "4.17.20" },
            },
          ],
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: pPkg,
            offers: [
              {
                amount: baseUnits(pPkg),
                currency: cur,
                description: `Package vulnerability risk check with OSV + EPSS + CISA KEV (${pPkg} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "Package vulnerability risk assessment",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      package: { type: "object" },
                      vulnerable: { type: "boolean" },
                      vulnerability_count: { type: "integer" },
                      kev_count: { type: "integer" },
                      max_epss: { type: ["number", "null"] },
                      risk_level: { type: "string", enum: ["critical", "high", "medium", "low", "none"] },
                      verdict: { type: "string", enum: ["block", "review", "allow"] },
                      fixed_versions: { type: "array", items: { type: "string" } },
                      vulnerabilities: { type: "array", items: { type: "object" } },
                      checked_at: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid ecosystem or package parameter (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/batch": {
        post: {
          operationId: "checkBatch",
          summary: "Batch-check up to 50 lockfile dependencies in a single call",
          description:
            "Accepts 1 to 50 packages ({ ecosystem, name, version? }), runs a single OSV querybatch plus batched FIRST EPSS and D1 CISA KEV lookup, and returns an aggregate risk summary plus per-package verdicts and fixed versions. Invalid JSON or schemas return HTTP 400 without charging.",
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
                      maxItems: 50,
                      items: {
                        type: "object",
                        required: ["ecosystem", "name"],
                        properties: {
                          ecosystem: { type: "string", example: "npm" },
                          name: { type: "string", example: "lodash" },
                          version: { type: "string", example: "4.17.20" },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
          "x-payment-info": {
            protocols: ["mpp"],
            pricingMode: "fixed",
            price: pBatch,
            offers: [
              {
                amount: baseUnits(pBatch),
                currency: cur,
                description: `Batch lockfile vulnerability risk check up to 50 packages (${pBatch} USD)`,
                intent: "charge",
                method: "tempo",
              },
            ],
          },
          responses: {
            "200": {
              description: "Batch vulnerability risk assessment",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      summary: { type: "object" },
                      results: { type: "array", items: { type: "object" } },
                      checked_at: { type: "string" },
                    },
                  },
                },
              },
            },
            "400": { description: "Invalid batch JSON payload (not charged)" },
            "402": { description: "Payment Required (MPP challenge)" },
          },
        },
      },
      "/v1/ecosystems": {
        get: {
          operationId: "listEcosystems",
          security: [],
          summary: "List supported OSV ecosystems and CISA KEV cache statistics (free)",
          description:
            "Returns the canonical list of supported OSV ecosystems and the current CISA KEV catalog version/count cached in D1. Free, no payment required.",
          responses: {
            "200": {
              description: "Supported ecosystems and KEV cache metadata",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      ecosystems: { type: "array", items: { type: "string" } },
                      kev_count: { type: "integer" },
                      kev_catalog_version: { type: ["string", "null"] },
                      kev_date_released: { type: ["string", "null"] },
                      kev_last_synced_at: { type: ["string", "null"] },
                    },
                  },
                },
              },
            },
          },
        },
      },
      "/health": {
        get: {
          operationId: "health",
          security: [],
          summary: "Service health, CISA KEV cache status, and pricing metadata (free)",
          responses: { "200": { description: "Health status JSON" } },
        },
      },
    },
  };
}

export function createServer(env: AppEnv) {
  const server = new McpServer({ name: "vuln-risk", version: VERSION });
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
      description:
        "GRÁTIS. Lista os ecossistemas OSV suportados (npm, PyPI, Go, crates.io, Maven, etc.) e o estado/versão do catálogo CISA KEV em cache no D1.",
      inputSchema: {},
    },
    async () => {
      const stats = await getKevStats(env.DB);
      return json({
        ok: true,
        ecosystems: SUPPORTED_ECOSYSTEMS,
        ...stats,
      });
    },
  );

  server.registerTool(
    "check_cve",
    {
      description:
        "PAGO (MPP, Tempo, $0.002). Avalia o risco real de exploração de um CVE, GHSA ou ID OSV combinando OSV + FIRST EPSS + CISA KEV (D1), devolvendo risk_level, verdict (block|review|allow) e fixed_versions.",
      inputSchema: {
        id: z.string().min(6).max(64),
      },
    },
    async ({ id }, extra) => {
      const normalized = normalizeVulnId(id);
      if (!normalized) {
        return {
          ...json({
            error: "Formato de ID inválido (esperado CVE-YYYY-NNNN, GHSA-xxxx-xxxx-xxxx ou ID OSV; não é cobrado).",
            id,
          }),
          isError: true,
        };
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceCve(env),
        currency: currency(env),
        description: `Vuln risk lookup ${normalized}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await checkCve(normalized, env.DB)));
    },
  );

  server.registerTool(
    "check_package",
    {
      description:
        "PAGO (MPP, Tempo, $0.003). Verifica um pacote e versão (OSV + EPSS + CISA KEV) devolvendo vulnerabilidades enriquecidas, risk_level, verdict e versões corrigidas.",
      inputSchema: {
        ecosystem: z.string().min(1).max(40),
        name: z.string().min(1).max(200),
        version: z.string().min(1).max(120).optional(),
      },
    },
    async ({ ecosystem, name, version }, extra) => {
      const eco = normalizeEcosystem(ecosystem);
      if (!eco) {
        return {
          ...json({
            error: `Ecossistema '${ecosystem}' não suportado (não é cobrado). Usa list_ecosystems para ver a lista.`,
          }),
          isError: true,
        };
      }
      const pkgName = name.trim();
      if (!pkgName) {
        return { ...json({ error: "Nome do pacote em falta (não é cobrado)." }), isError: true };
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: pricePackage(env),
        currency: currency(env),
        description: `Package vuln risk ${eco}:${pkgName}${version ? "@" + version.trim() : ""}`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await checkPackage(eco, pkgName, version?.trim(), env.DB)));
    },
  );

  server.registerTool(
    "check_batch",
    {
      description:
        "PAGO (MPP, Tempo, $0.02). Analisa até 50 dependências de lockfile numa única chamada (OSV querybatch + EPSS em lote + CISA KEV D1), devolvendo resumo agregado e detalhe por pacote.",
      inputSchema: {
        packages: z.array(batchItemSchema).min(1).max(50),
      },
    },
    async ({ packages }, extra) => {
      const validated = validateAndNormalizeBatch({ packages });
      if (!validated.ok) {
        return { ...json({ error: validated.error }), isError: true };
      }
      if (!mppx) return { ...json({ error: "Pagamentos ainda não configurados neste servidor." }), isError: true };
      const payment = await mppx.charge({
        amount: priceBatch(env),
        currency: currency(env),
        description: `Batch vuln risk (${validated.packages.length} packages)`,
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(extra as any);
      if (payment.status === 402) throw payment.challenge;
      return payment.withReceipt(json(await checkBatch(validated.packages, env.DB)));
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
      const kev = await getKevStats(env.DB);
      return jsonRes({
        name: "vuln-risk",
        version: VERSION,
        ok: true,
        mcp: "/mcp",
        openapi: "/openapi.json",
        ...kev,
        rest: {
          ecosystems: "/v1/ecosystems",
          cve: "/v1/cve/{id}",
          package: "/v1/package?ecosystem=npm&name=lodash&version=4.17.20",
          batch: "POST /v1/batch",
        },
        paymentsConfigured: paymentsReady(env),
        paymentRail: "tempo",
        testnet: env.MPP_TESTNET !== "false",
        tools: {
          list_ecosystems: "free",
          check_cve: priceCve(env) + " USD/call",
          check_package: pricePackage(env) + " USD/call",
          check_batch: priceBatch(env) + " USD/call",
        },
      });
    }

    if (url.pathname === "/v1/ecosystems" && request.method === "GET") {
      const kev = await getKevStats(env.DB);
      return jsonRes({
        ok: true,
        ecosystems: SUPPORTED_ECOSYSTEMS,
        ...kev,
      });
    }

    // Paid: GET /v1/cve/{id} (also supports bare /v1/cve probe -> 402)
    if (
      (url.pathname === "/v1/cve" || url.pathname.startsWith("/v1/cve/")) &&
      request.method === "GET"
    ) {
      const rawId =
        url.pathname.startsWith("/v1/cve/")
          ? decodeURIComponent(url.pathname.slice("/v1/cve/".length)).trim()
          : "";
      const isBareProbe = !rawId;
      let normalized = "";

      if (!isBareProbe) {
        const norm = normalizeVulnId(rawId);
        if (!norm) {
          return jsonRes(
            {
              error:
                "Invalid vulnerability ID format (expected CVE-YYYY-NNNN, GHSA-xxxx-xxxx-xxxx, or OSV ID; not charged).",
              id: rawId,
            },
            400,
          );
        }
        normalized = norm;
      }

      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes({ error: "Missing vulnerability ID in path (e.g. /v1/cve/CVE-2021-44228)." }, 400);
      }

      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: priceCve(env),
        currency: currency(env),
        description: "Vuln risk CVE lookup" + (normalized ? " " + normalized : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await checkCve(normalized, env.DB);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    // Paid: GET /v1/package?ecosystem=&name=&version=
    if (url.pathname === "/v1/package" && request.method === "GET") {
      const rawEco = url.searchParams.get("ecosystem")?.trim() ?? "";
      const rawName = url.searchParams.get("name")?.trim() ?? "";
      const rawVersion = url.searchParams.get("version")?.trim() || undefined;
      const isBareProbe = !rawEco && !rawName && !rawVersion;

      let eco = "";
      if (!isBareProbe) {
        if (!rawEco || !rawName) {
          return jsonRes(
            { error: "Both 'ecosystem' and 'name' query parameters are required (not charged)." },
            400,
          );
        }
        const normEco = normalizeEcosystem(rawEco);
        if (!normEco) {
          return jsonRes(
            {
              error: `Unsupported ecosystem '${rawEco}' (not charged). Call GET /v1/ecosystems for supported values.`,
            },
            400,
          );
        }
        if (rawName.length > 200) {
          return jsonRes({ error: "Package 'name' is too long (max 200 chars; not charged)." }, 400);
        }
        eco = normEco;
      }

      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes(
          { error: "Missing 'ecosystem' and 'name' (e.g. /v1/package?ecosystem=npm&name=lodash&version=4.17.20)." },
          400,
        );
      }

      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: pricePackage(env),
        currency: currency(env),
        description:
          "Package vuln risk" +
          (eco ? ` ${eco}:${rawName}${rawVersion ? "@" + rawVersion : ""}` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await checkPackage(eco, rawName, rawVersion, env.DB);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    // Paid: POST /v1/batch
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
        if (!validated.ok) {
          return jsonRes({ error: validated.error }, 400);
        }
        packages = validated.packages;
      }

      if (!paymentsReady(env)) {
        return jsonRes({ error: "Pagamentos ainda não configurados neste servidor." }, 503);
      }
      if (isBareProbe && request.headers.get("authorization")) {
        return jsonRes(
          { error: "Missing JSON body { packages: [{ ecosystem, name, version? }] }." },
          400,
        );
      }

      const httpMppx = Mppx.create({
        methods: [tempo.charge({ testnet: env.MPP_TESTNET !== "false", store: Store.d1(env.DB!) })],
        secretKey: env.MPP_SECRET_KEY!,
      });
      const payment = await httpMppx.charge({
        amount: priceBatch(env),
        currency: currency(env),
        description:
          "Batch vuln risk" + (packages.length > 0 ? ` (${packages.length} packages)` : ""),
        recipient: env.MPP_RECIPIENT as `0x${string}`,
      })(request);
      if (payment.status === 402) return withCors(payment.challenge);
      const data = await checkBatch(packages, env.DB);
      return withCors(payment.withReceipt(Response.json(data)));
    }

    if (url.pathname.startsWith("/mcp")) {
      return createLegacyMcpHandler(createServer(env) as any)(request, env, ctx);
    }

    return new Response("Not found", { status: 404, headers: CORS_HEADERS });
  },

  async scheduled(_controller: ScheduledController, env: AppEnv, ctx: ExecutionContext) {
    if (!env.DB) return;
    ctx.waitUntil(
      syncCisaKev(env.DB).then((res) => {
        console.log("[vuln-risk] CISA KEV sync:", JSON.stringify(res));
      }),
    );
  },
} satisfies ExportedHandler<AppEnv>;
