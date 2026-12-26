import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "mppx/server";
import { checkBatchTrust, checkPackageTrust, findTyposquatCandidate, levenshtein, classifyLicenses } from "../src/lib";
import migrationSql from "../migrations/0001_init.sql?raw";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;

// Todas as APIs externas (deps.dev, Scorecard, npm, PyPI, pypistats, OSV) são simuladas com
// vi.spyOn(globalThis, "fetch"). Qualquer fetch não simulado falha: nenhum teste toca a rede real.
type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
let handler: Handler | null = null;
const seen: string[] = [];

const jsonRes = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

beforeAll(async () => {
  await applyD1Migrations(DB, [{ name: "0001_init.sql", queries: splitSql(migrationSql) }]);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    seen.push(url);
    if (handler) return handler(url, init);
    throw new Error("fetch externo não simulado no teste: " + url);
  });
});
beforeEach(() => {
  handler = null;
  seen.length = 0;
});
afterEach(() => {
  vi.mocked(globalThis.fetch).mockClear();
});

function splitSql(sql: string): string[] {
  return sql
    .split("\n")
    .filter((l) => !l.trim().startsWith("--"))
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);
}

// ---- Fixtures ---------------------------------------------------------------

const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();

interface Fixture {
  versions?: { v: string; publishedAt: string; isDefault?: boolean }[];
  licenses?: string[];
  deprecated?: boolean;
  project?: string | null;
  scorecard?: number | null;
  checks?: { name: string; score: number }[];
  fallbackScorecard?: number | null;
  deps?: { direct: number; indirect: number };
  downloads?: number | null;
  osv?: unknown[];
  osvStatus?: number;
  projectMissingScorecard?: boolean;
}

const GOOD_CHECKS = [
  { name: "Maintained", score: 10 },
  { name: "Code-Review", score: 10 },
  { name: "Dangerous-Workflow", score: 10 },
  { name: "Token-Permissions", score: 10 },
];

/** Router de fixtures por "eco/name". */
function fixtureRouter(fixtures: Record<string, Fixture>, opts: { failAll?: number } = {}): Handler {
  return (url, init) => {
    if (opts.failAll) return jsonRes({ error: "upstream" }, opts.failAll);
    const find = (eco: string, name: string) => fixtures[`${eco}/${decodeURIComponent(name)}`];

    let m = /^https:\/\/api\.deps\.dev\/v3\/systems\/([^/]+)\/packages\/([^/]+)(?:\/versions\/(.+))?$/.exec(url);
    if (m) {
      const f = find(m[1], m[2]);
      if (!f) return jsonRes({ error: "not found" }, 404);
      const versions = f.versions ?? [{ v: "1.0.0", publishedAt: daysAgo(1500), isDefault: true }];
      if (!m[3]) {
        return jsonRes({
          packageKey: { system: m[1], name: m[2] },
          versions: versions.map((x) => ({ versionKey: { version: x.v }, publishedAt: x.publishedAt, isDefault: !!x.isDefault })),
        });
      }
      if (m[3].endsWith(":dependencies")) {
        const ver = decodeURIComponent(m[3].slice(0, -":dependencies".length));
        const d = f.deps ?? { direct: 2, indirect: 5 };
        return jsonRes({
          nodes: [
            { versionKey: { name: "self", version: ver }, relation: "SELF" },
            ...Array.from({ length: d.direct }, (_, i) => ({ versionKey: { name: "d" + i, version: "1" }, relation: "DIRECT" })),
            ...Array.from({ length: d.indirect }, (_, i) => ({ versionKey: { name: "i" + i, version: "1" }, relation: "INDIRECT" })),
          ],
          edges: [],
        });
      }
      const ver = decodeURIComponent(m[3]);
      if (!versions.some((x) => x.v === ver)) return jsonRes({}, 404);
      const project = f.project === undefined ? "github.com/example/repo" : f.project;
      return jsonRes({
        versionKey: { system: m[1], name: m[2], version: ver },
        publishedAt: versions.find((x) => x.v === ver)?.publishedAt,
        isDeprecated: !!f.deprecated,
        deprecatedReason: f.deprecated ? "no longer maintained" : "",
        licenses: f.licenses ?? ["MIT"],
        relatedProjects: project ? [{ projectKey: { id: project }, relationType: "SOURCE_REPO" }] : [],
      });
    }
    m = /^https:\/\/api\.deps\.dev\/v3\/projects\/(.+)$/.exec(url);
    if (m) {
      const id = decodeURIComponent(m[1]);
      const f = Object.values(fixtures).find((x) => (x.project ?? "github.com/example/repo") === id);
      if (!f) return jsonRes({}, 404);
      const score = f.scorecard === undefined ? 8.5 : f.scorecard;
      return jsonRes({
        projectKey: { id },
        starsCount: 5000,
        scorecard: score === null || f.projectMissingScorecard ? undefined : { date: daysAgo(5), overallScore: score, checks: f.checks ?? GOOD_CHECKS },
      });
    }
    m = /^https:\/\/api\.securityscorecards\.dev\/projects\/(.+)$/.exec(url);
    if (m) {
      const id = m[1];
      const f = Object.values(fixtures).find((x) => (x.project ?? "github.com/example/repo") === id);
      if (!f || f.fallbackScorecard === undefined || f.fallbackScorecard === null) return jsonRes({}, 404);
      return jsonRes({ date: daysAgo(3), score: f.fallbackScorecard, checks: f.checks ?? GOOD_CHECKS });
    }
    m = /^https:\/\/api\.npmjs\.org\/downloads\/point\/last-month\/(.+)$/.exec(url);
    if (m) {
      const f = find("npm", m[1].replace("@", "%40"));
      if (!f || f.downloads === null) return jsonRes({}, 404);
      return jsonRes({ downloads: f?.downloads ?? 5_000_000 });
    }
    m = /^https:\/\/registry\.npmjs\.org\/([^/]+)\/([^/]+)$/.exec(url);
    if (m) {
      const f = find("npm", m[1]);
      if (!f) return jsonRes({}, 404);
      const versions = f.versions ?? [{ v: "1.0.0" }];
      if (!versions.some((x) => x.v === decodeURIComponent(m[2]))) return jsonRes({ error: "version not found" }, 404);
      return jsonRes({ name: decodeURIComponent(m[1]), version: m[2], license: (f.licenses ?? ["MIT"])[0] });
    }
    m = /^https:\/\/pypi\.org\/pypi\/([^/]+)\/json$/.exec(url);
    if (m) {
      const f = find("pypi", m[1]);
      if (!f) return jsonRes({}, 404);
      return jsonRes({
        info: { license: "Apache-2.0", license_expression: null },
        releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(2000), yanked: false }] },
      });
    }
    m = /^https:\/\/pypistats\.org\/api\/packages\/([^/]+)\/recent$/.exec(url);
    if (m) return jsonRes({ data: { last_month: find("pypi", m[1])?.downloads ?? 1_000_000 } });

    if (url === "https://api.osv.dev/v1/query" || url === "https://api.osv.dev/v1/querybatch") {
      const body = JSON.parse(String(init?.body ?? "{}"));
      const lookup = (q: any) => {
        const eco = String(q.package.ecosystem).toLowerCase() === "pypi" ? "pypi" : String(q.package.ecosystem);
        const sys = eco === "crates.io" ? "cargo" : eco;
        return fixtures[`${sys}/${q.package.name}`];
      };
      if (url.endsWith("querybatch")) {
        const results = body.queries.map((q: any) => ({ vulns: (lookup(q)?.osv ?? []).map((v: any) => ({ id: v.id, modified: "x" })) }));
        return jsonRes({ results });
      }
      const f = lookup(body);
      if (f?.osvStatus) return jsonRes({}, f.osvStatus);
      return jsonRes({ vulns: f?.osv ?? [] });
    }
    throw new Error("URL não prevista no fixture: " + url);
  };
}

async function expect402(path: string, amount: string, init?: RequestInit) {
  const res = await call(path, init);
  expect(res.status).toBe(402);
  const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
  expect(header).toMatch(/^Payment /);
  expect(header).toContain('method="tempo"');
  expect(header).toContain('intent="charge"');
  expect(request.amount).toBe(amount);
  expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
  expect(seen).toEqual([]);
}

// ---- Testes -----------------------------------------------------------------

describe("rotas gratuitas", () => {
  it("GET /health -> 200", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("pkg-trust");
    expect(j.paymentsConfigured).toBe(true);
    expect(j.testnet).toBe(false);
    expect(seen).toEqual([]);
  });

  it("GET /openapi.json -> 3.1, contacto, servers e x-payment-info", async () => {
    const res = await call("/openapi.json");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    expect(j.servers).toEqual([{ url: "https://pkg-trust.kiguary.workers.dev" }]);
    expect(j.paths["/v1/package"].get["x-payment-info"].price).toBe("0.003");
    expect(j.paths["/v1/batch"].post["x-payment-info"].price).toBe("0.02");
    for (const p of [j.paths["/v1/package"].get, j.paths["/v1/batch"].post]) {
      expect(p["x-payment-info"].protocols).toContain("mpp");
      expect(p["x-payment-info"].offers[0]).toMatchObject({ method: "tempo", intent: "charge" });
    }
    expect(j.paths["/v1/package"].get["x-payment-info"].offers[0].amount).toBe("3000");
    expect(j.paths["/v1/batch"].post["x-payment-info"].offers[0].amount).toBe("20000");
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/ecosystems lista os 6 ecossistemas", async () => {
    const res = await call("/v1/ecosystems");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ecosystems).toEqual(["npm", "pypi", "cargo", "go", "maven", "nuget"]);
    expect(seen).toEqual([]);
  });

  it("rota desconhecida -> 404", async () => {
    expect((await call("/v1/nope")).status).toBe(404);
  });
});

describe("HTTP 402 MPP", () => {
  it("GET /v1/package -> 402 (0.003 USD = 3000)", () => expect402("/v1/package?ecosystem=npm&name=express&version=4.21.2", "3000"));
  it("GET /v1/package sem versão -> 402", () => expect402("/v1/package?ecosystem=npm&name=express", "3000"));
  it("GET /v1/package (probe) -> 402", () => expect402("/v1/package", "3000"));
  it("POST /v1/batch -> 402 (0.02 USD = 20000)", () =>
    expect402("/v1/batch", "20000", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "express", version: "4.21.2" }] }),
    }));
  it("POST /v1/batch (probe sem corpo) -> 402", () => expect402("/v1/batch", "20000", { method: "POST" }));
});

describe("validação de inputs (400 sem cobrar)", () => {
  for (const p of [
    "/v1/package?ecosystem=unknown-eco&name=lodash",
    "/v1/package?ecosystem=npm",
    "/v1/package?name=lodash",
    "/v1/package?ecosystem=npm&name=" + "a".repeat(215),
    "/v1/package?ecosystem=npm&name=..%2Fetc",
    "/v1/package?ecosystem=npm&name=lodash&version=..%2F1",
    "/v1/package?ecosystem=maven&name=no-colon",
  ]) {
    it(`GET ${p.slice(0, 70)} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(seen).toEqual([]);
    });
  }

  const post = (body: string) => call("/v1/batch", { method: "POST", headers: { "content-type": "application/json" }, body });
  it("POST /v1/batch packages vazio -> 400", async () => {
    const res = await post(JSON.stringify({ packages: [] }));
    expect(res.status).toBe(400);
    expect(res.headers.get("www-authenticate")).toBeNull();
  });
  it("POST /v1/batch JSON inválido -> 400", async () => {
    expect((await post("{nope")).status).toBe(400);
  });
  it("POST /v1/batch com mais de 25 pacotes -> 400", async () => {
    const packages = Array.from({ length: 26 }, (_, i) => ({ ecosystem: "npm", name: "pkg" + i }));
    expect((await post(JSON.stringify({ packages }))).status).toBe(400);
  });
  it("POST /v1/batch com ecossistema inválido -> 400", async () => {
    expect((await post(JSON.stringify({ packages: [{ ecosystem: "nope", name: "x" }] }))).status).toBe(400);
  });
  it("POST /v1/batch com nome inválido -> 400", async () => {
    expect((await post(JSON.stringify({ packages: [{ ecosystem: "npm", name: "bad name!" }] }))).status).toBe(400);
  });

  it("MCP check_package_trust com ecossistema inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_package_trust", arguments: { ecosystem: "nope", name: "express" } });
    expect(body.result?.isError).toBe(true);
    expect(seen).toEqual([]);
  });
  it("MCP check_package_trust sem nome -> erro de validação Zod", async () => {
    const { body } = await mcp("tools/call", { name: "check_package_trust", arguments: { ecosystem: "npm" } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(seen).toEqual([]);
  });
  it("MCP check_batch_trust com lista vazia -> erro sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_batch_trust", arguments: { packages: [] } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(seen).toEqual([]);
  });
  it("MCP check_batch_trust com 26 pacotes -> erro sem cobrar", async () => {
    const packages = Array.from({ length: 26 }, (_, i) => ({ ecosystem: "npm", name: "pkg" + i }));
    const { body } = await mcp("tools/call", { name: "check_batch_trust", arguments: { packages } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(seen).toEqual([]);
  });
});

describe("MCP", () => {
  it("tools/list devolve as 3 tools com inputSchema", async () => {
    const { status, body } = await mcp("tools/list");
    expect(status).toBe(200);
    const tools = body.result.tools;
    expect(tools.map((t: any) => t.name).sort()).toEqual(["check_batch_trust", "check_package_trust", "list_ecosystems"]);
    for (const t of tools) expect(t.inputSchema.type).toBe("object");
  });

  it("list_ecosystems (grátis) funciona", async () => {
    const { body } = await mcp("tools/call", { name: "list_ecosystems", arguments: {} });
    const p = JSON.parse(body.result.content[0].text);
    expect(p.ok).toBe(true);
    expect(p.ecosystems).toContain("pypi");
  });

  it("check_package_trust válido sem pagamento -> -32042 com desafio tempo/charge", async () => {
    const { body } = await mcp("tools/call", { name: "check_package_trust", arguments: { ecosystem: "npm", name: "express", version: "4.21.2" } });
    expect(body.error.code).toBe(-32042);
    const challenges = body.error.data?.challenges ?? [];
    expect(challenges.length).toBeGreaterThan(0);
    expect(challenges[0]).toMatchObject({ method: "tempo", intent: "charge" });
    expect(seen).toEqual([]);
  });
  it("check_batch_trust válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "check_batch_trust", arguments: { packages: [{ ecosystem: "npm", name: "express" }] } });
    expect(body.error.code).toBe(-32042);
    expect(seen).toEqual([]);
  });
});

describe("D1 local (Miniflare) — store mppx", () => {
  it("migração 0001 aplicada", async () => {
    const t = await DB.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all<{ name: string }>();
    expect(t.results.map((r) => r.name)).toContain("pkg_trust_meta");
  });

  it("store mppx (Store.d1) cria e usa a tabela mppx_store no D1", async () => {
    await expect402("/v1/package?ecosystem=npm&name=express", "3000");
    const store = Store.d1(DB) as any;
    await store.put("pkg-trust-test", { ok: true });
    expect(await store.get("pkg-trust-test")).toEqual({ ok: true });
    const t = await DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").all<{ name: string }>();
    const names = t.results.map((r) => r.name);
    expect(names).toContain("mppx_store");
  });

  it("D1 aceita leitura/escrita", async () => {
    await DB.prepare("INSERT OR REPLACE INTO pkg_trust_meta (key, value) VALUES (?, ?)").bind("k", "v").run();
    const row = await DB.prepare("SELECT value FROM pkg_trust_meta WHERE key = ?").bind("k").first<{ value: string }>();
    expect(row?.value).toBe("v");
  });
});

describe("scoring determinístico (fetch simulado)", () => {
  it("pacote saudável e popular -> high/allow", async () => {
    handler = fixtureRouter({ "npm/express": { downloads: 90_000_000 } });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(r.found).toBe(true);
    expect(r.licenses).toEqual(["MIT"]);
    expect(r.license_category).toBe("permissive");
    expect(r.scorecard.overall).toBe(8.5);
    expect(r.scorecard.source).toBe("deps.dev");
    expect(r.scorecard.checks.Maintained).toBe(10);
    expect(r.dependency_count).toEqual({ direct: 2, transitive: 5, total: 7 });
    expect(r.maintenance.monthly_downloads).toBe(90_000_000);
    expect(r.malware_detected).toBe(false);
    expect(r.typosquat_warning).toBe(false);
    expect(r.trust_level).toBe("high");
    expect(r.verdict).toBe("allow");
    expect(r.trust_score).toBeGreaterThanOrEqual(75);
    expect(r.subrequests).toBeLessThanOrEqual(12);
  });

  it("versão omitida -> resolve a versão default", async () => {
    handler = fixtureRouter({
      "npm/express": {
        versions: [
          { v: "1.0.0", publishedAt: daysAgo(3000) },
          { v: "5.3.0", publishedAt: daysAgo(70), isDefault: true },
        ],
      },
    });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express" });
    expect(r.package.version).toBe("5.3.0");
    expect(r.package.version_inferred).toBe(true);
    expect(r.maintenance.version_count).toBe(2);
  });

  it("malware OSV (MAL-*) -> score 0, critical, block", async () => {
    handler = fixtureRouter({ "npm/evil-pkg": { osv: [{ id: "MAL-2025-4710", summary: "Malicious code" }], downloads: 50 } });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "evil-pkg", version: "1.0.0" });
    expect(r.malware_detected).toBe(true);
    expect(r.malware_advisories).toEqual(["MAL-2025-4710"]);
    expect(r.trust_score).toBe(0);
    expect(r.trust_level).toBe("critical");
    expect(r.verdict).toBe("block");
  });

  it("malware descrito em GHSA (CWE-506 / 'Malicious Package') também é detetado", async () => {
    handler = fixtureRouter({
      "npm/eslint-scope": {
        versions: [{ v: "3.7.2", publishedAt: daysAgo(3000), isDefault: true }],
        osv: [{ id: "GHSA-hxxf-q3w9-4xgw", summary: "Malicious Package in eslint-scope", database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-506"] } }],
      },
    });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "eslint-scope", version: "3.7.2" });
    expect(r.malware_detected).toBe(true);
    expect(r.verdict).toBe("block");
  });

  it("typosquat recente com poucos downloads -> warning, similar_to e penalização", async () => {
    handler = fixtureRouter({
      "npm/expresss": { versions: [{ v: "0.0.1", publishedAt: daysAgo(10), isDefault: true }], downloads: 12, scorecard: null, project: null, licenses: [] },
    });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "expresss", version: "0.0.1" });
    expect(r.typosquat_warning).toBe(true);
    expect(r.similar_to).toBe("express");
    expect(r.typosquat.distance).toBe(1);
    expect(r.score_breakdown.some((b) => b.factor === "typosquat" && b.points === -40)).toBe(true);
    expect(r.verdict).not.toBe("allow");
  });

  it("nome parecido mas pacote popular e antigo não é sinalizado", async () => {
    handler = fixtureRouter({ pypi: {} } as any);
    handler = fixtureRouter({ "pypi/requests-oauthlib": { downloads: 50_000_000 } });
    const r = await checkPackageTrust({ ecosystem: "pypi", name: "requests-oauthlib", version: "1.0.0" });
    expect(r.typosquat_warning).toBe(false);
  });

  it("PyPI: normalização de nome, downloads via pypistats e licença", async () => {
    handler = fixtureRouter({ "pypi/requests": { downloads: 1_400_000_000, licenses: ["Apache-2.0"] } });
    const r = await checkPackageTrust({ ecosystem: "pypi", name: "Requests", version: "1.0.0" });
    expect(r.package.name).toBe("requests");
    expect(r.maintenance.monthly_downloads).toBe(1_400_000_000);
    expect(r.maintenance.first_published).toBeTruthy();
    expect(r.trust_level).toBe("high");
  });

  it("scorecard fraco + deprecado + sem licença -> score baixo", async () => {
    handler = fixtureRouter({
      "npm/old-lib": { scorecard: 1.5, deprecated: true, licenses: [], downloads: 500, checks: [{ name: "Maintained", score: 0 }] },
    });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "old-lib", version: "1.0.0" });
    expect(r.maintenance.deprecated).toBe(true);
    expect(r.license_category).toBe("unknown");
    expect(r.trust_score).toBeLessThan(50);
    expect(["low", "critical"]).toContain(r.trust_level);
    expect(r.verdict).not.toBe("allow");
  });

  it("fallback para api.securityscorecards.dev quando o deps.dev não traz scorecard", async () => {
    handler = fixtureRouter({ "cargo/serde": { projectMissingScorecard: true, fallbackScorecard: 7.2 } });
    const r = await checkPackageTrust({ ecosystem: "cargo", name: "serde", version: "1.0.0" });
    expect(r.scorecard.source).toBe("securityscorecards.dev");
    expect(r.scorecard.overall).toBe(7.2);
    expect(seen.some((u) => u.startsWith("https://api.securityscorecards.dev/"))).toBe(true);
  });

  it("vulnerabilidade crítica (não malware) penaliza sem marcar malware", async () => {
    handler = fixtureRouter({ "npm/express": { osv: [{ id: "GHSA-xxxx", summary: "RCE", database_specific: { severity: "CRITICAL" } }] } });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(r.malware_detected).toBe(false);
    expect(r.vulnerabilities.critical).toBe(1);
    expect(r.score_breakdown.some((b) => b.factor === "vulnerabilities" && b.points === -15)).toBe(true);
  });

  it("versão maliciosa removida do deps.dev/npm continua detetada via OSV", async () => {
    handler = fixtureRouter({
      "npm/eslint-scope": {
        versions: [{ v: "3.7.1", publishedAt: daysAgo(3000), isDefault: true }],
        osv: [{ id: "GHSA-hxxf-q3w9-4xgw", summary: "Malicious Package in eslint-scope" }],
        downloads: null,
      },
    });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "eslint-scope", version: "3.7.2" });
    expect(r.malware_detected).toBe(true);
    expect(r.trust_score).toBe(0);
    expect(r.trust_level).toBe("critical");
    expect(r.verdict).toBe("block");
    expect(r.reasons[0]).toMatch(/MALWARE/);
  });

  it("pacote inexistente -> found false, block", async () => {
    handler = fixtureRouter({});
    const r = await checkPackageTrust({ ecosystem: "npm", name: "does-not-exist-xyz", version: "1.0.0" });
    expect(r.found).toBe(false);
    expect(r.verdict).toBe("block");
  });

  it("versão inexistente -> found false", async () => {
    handler = fixtureRouter({ "npm/express": {} });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "9.9.9" });
    expect(r.found).toBe(false);
  });

  it("OSV em baixo (HTTP 500) degrada com penalização e erro registado", async () => {
    handler = fixtureRouter({ "npm/express": { osvStatus: 500 } });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(r.found).toBe(true);
    expect(r.upstream_errors.some((e) => e.includes("OSV"))).toBe(true);
    expect(r.score_breakdown.some((b) => b.factor === "osv_unavailable")).toBe(true);
  });

  it("deps.dev em baixo (HTTP 503) -> resposta controlada sem exceção", async () => {
    handler = fixtureRouter({}, { failAll: 503 });
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(r.ok).toBe(true);
    expect(r.found).toBe(false);
    expect(r.upstream_errors.length).toBeGreaterThan(0);
  });

  it("timeout upstream -> resposta controlada", async () => {
    handler = () => {
      throw new DOMException("The operation was aborted", "TimeoutError");
    };
    const r = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(r.ok).toBe(true);
    expect(r.found).toBe(false);
  });

  it("determinístico: duas execuções dão o mesmo score", async () => {
    handler = fixtureRouter({ "npm/express": {} });
    const a = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    const b = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "1.0.0" });
    expect(a.trust_score).toBe(b.trust_score);
    expect(a.score_breakdown).toEqual(b.score_breakdown);
  });
});

describe("batch", () => {
  it("resumo agregado + detalhe por pacote, <= 46 subrequests", async () => {
    handler = fixtureRouter({
      "npm/express": {},
      "npm/evil-pkg": { osv: [{ id: "MAL-2024-1" }] },
      "pypi/requests": {},
    });
    const r = await checkBatchTrust([
      { ecosystem: "npm", name: "express", version: "1.0.0" },
      { ecosystem: "npm", name: "evil-pkg", version: "1.0.0" },
      { ecosystem: "pypi", name: "requests" },
      { ecosystem: "npm", name: "missing-pkg", version: "1.0.0" },
    ]);
    expect(r.summary.total).toBe(4);
    expect(r.summary.malware_detected).toBe(1);
    expect(r.summary.overall_verdict).toBe("block");
    expect(r.summary.not_found).toBe(1);
    expect(r.results[1].malware_detected).toBe(true);
    expect(r.results[2].package.version).toBe("1.0.0");
    expect(r.subrequests).toBeLessThanOrEqual(46);
    expect(seen.length).toBe(r.subrequests);
  });

  it("batch de 25 pacotes respeita o limite de 50 subrequests do plano Free", async () => {
    const fixtures: Record<string, Fixture> = {};
    const inputs = Array.from({ length: 25 }, (_, i) => {
      fixtures[`npm/pkg-${i}`] = { osv: i % 3 === 0 ? [{ id: "GHSA-abc", summary: "x" }] : [] };
      return { ecosystem: "npm" as const, name: `pkg-${i}` };
    });
    handler = fixtureRouter(fixtures);
    const r = await checkBatchTrust(inputs);
    expect(r.summary.total).toBe(25);
    expect(r.subrequests).toBeLessThanOrEqual(46);
    expect(seen.length).toBeLessThanOrEqual(46);
    expect(r.results.every((x) => x.found)).toBe(true);
  });
});

describe("utilitários", () => {
  it("levenshtein", () => {
    expect(levenshtein("express", "expresss")).toBe(1);
    expect(levenshtein("lodash", "1odash")).toBe(1);
    expect(levenshtein("abc", "xyz")).toBe(3);
  });
  it("typosquat: populares exatos não são suspeitos; ecossistemas sem lista não são verificados", () => {
    expect(findTyposquatCandidate("npm", "react").is_popular).toBe(true);
    expect(findTyposquatCandidate("pypi", "reqeusts").similar_to).toBe("requests");
    expect(findTyposquatCandidate("cargo", "serde").checked).toBe(false);
  });
  it("classifyLicenses", () => {
    expect(classifyLicenses(["MIT"])).toBe("permissive");
    expect(classifyLicenses(["Apache-2.0 OR MIT"])).toBe("permissive");
    expect(classifyLicenses(["GPL-3.0-only"])).toBe("strong_copyleft");
    expect(classifyLicenses([])).toBe("unknown");
  });
});
