import { env } from "cloudflare:workers";
import worker from "../src/index";
import { applyD1Migrations, createExecutionContext, createScheduledController, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { checkCve, checkPackage, getKevStats, syncCisaKev } from "../src/lib";
import migrationSql from "../migrations/0001_init.sql?raw";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;
const LOG4J = "CVE-2021-44228";

// Nota: @cloudflare/vitest-plugin (sucessor de @cloudflare/vitest-pool-workers) já não exporta
// `fetchMock` de "cloudflare:test"; OSV, FIRST EPSS e CISA KEV são simulados com vi.spyOn(globalThis, "fetch").
// Qualquer fetch não simulado falha, garantindo que nenhum teste toca a rede real.
type Routes = { osv?: (url: string, init?: RequestInit) => Response; epss?: () => Response; kev?: () => Response };
let routes: Routes = {};
const seen: string[] = [];

beforeAll(async () => {
  await applyD1Migrations(DB, [{ name: "0001_init.sql", queries: splitSql(migrationSql) }]);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    seen.push(url);
    if (url.startsWith("https://api.osv.dev/") && routes.osv) return routes.osv(url, init);
    if (url.startsWith("https://api.first.org/") && routes.epss) return routes.epss();
    if (url.startsWith("https://www.cisa.gov/") && routes.kev) return routes.kev();
    throw new Error("fetch externo não simulado no teste: " + url);
  });
});
beforeEach(() => {
  routes = {};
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

const jsonRes = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const kevFeed = (version: string, ids: string[]) => ({
  catalogVersion: version,
  dateReleased: "2026-12-18T00:00:00.000Z",
  count: ids.length,
  vulnerabilities: ids.map((id) => ({
    cveID: id,
    vendorProject: "Apache",
    product: "Log4j2",
    vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability",
    dateAdded: "2021-12-10",
    dueDate: "2021-12-24",
    knownRansomwareCampaignUse: "Known",
    shortDescription: "Apache Log4j2 contains a vulnerability.",
    requiredAction: "Apply updates.",
  })),
});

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

describe("rotas gratuitas", () => {
  it("GET /health -> 200 com estatísticas KEV", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("vuln-risk");
    expect(j.paymentsConfigured).toBe(true);
  });

  it("GET /openapi.json -> 200 com contacto e x-payment-info", async () => {
    const res = await call("/openapi.json");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    expect(j.paths["/v1/cve/{id}"].get["x-payment-info"].price).toBe("0.002");
    expect(j.paths["/v1/package"].get["x-payment-info"].price).toBe("0.003");
    expect(j.paths["/v1/batch"].post["x-payment-info"].price).toBe("0.02");
    for (const p of [j.paths["/v1/cve/{id}"].get, j.paths["/v1/package"].get, j.paths["/v1/batch"].post]) {
      expect(p["x-payment-info"].protocols).toContain("mpp");
    }
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/ecosystems (grátis) lista npm e PyPI", async () => {
    const res = await call("/v1/ecosystems");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.ecosystems).toContain("npm");
    expect(j.ecosystems).toContain("PyPI");
  });
});

describe("HTTP 402 MPP", () => {
  it("GET /v1/cve/{id} -> 402 (0.002 USD)", () => expect402("/v1/cve/" + LOG4J, "2000"));
  it("GET /v1/cve (probe) -> 402", () => expect402("/v1/cve", "2000"));
  it("GET /v1/package -> 402 (0.003 USD)", () => expect402("/v1/package?ecosystem=npm&name=lodash&version=4.17.20", "3000"));
  it("GET /v1/package (probe) -> 402", () => expect402("/v1/package", "3000"));
  it("POST /v1/batch -> 402 (0.02 USD)", () =>
    expect402("/v1/batch", "20000", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] }),
    }));
  it("POST /v1/batch (probe sem corpo) -> 402", () => expect402("/v1/batch", "20000", { method: "POST" }));
});

describe("validação de inputs (400 sem cobrar)", () => {
  for (const p of ["/v1/cve/INVALID-ID", "/v1/package?ecosystem=unknown-eco&name=lodash", "/v1/package?ecosystem=npm", "/v1/package?ecosystem=npm&name=" + "a".repeat(201)]) {
    it(`GET ${p.slice(0, 60)} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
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
  it("POST /v1/batch com mais de 50 pacotes -> 400", async () => {
    const packages = Array.from({ length: 51 }, (_, i) => ({ ecosystem: "npm", name: "pkg" + i }));
    expect((await post(JSON.stringify({ packages }))).status).toBe(400);
  });
  it("POST /v1/batch com ecossistema inválido -> 400", async () => {
    expect((await post(JSON.stringify({ packages: [{ ecosystem: "nope", name: "x" }] }))).status).toBe(400);
  });

  it("MCP check_cve inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_cve", arguments: { id: "BAD-123" } });
    expect(body.result?.isError).toBe(true);
    expect(seen).toEqual([]);
  });
  it("MCP check_cve com tipo errado -> erro de validação Zod", async () => {
    const { body } = await mcp("tools/call", { name: "check_cve", arguments: { id: 42 } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
  });
  it("MCP check_package sem nome -> erro sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_package", arguments: { ecosystem: "npm" } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(seen).toEqual([]);
  });
  it("MCP check_batch com lista vazia -> erro sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_batch", arguments: { packages: [] } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(seen).toEqual([]);
  });
});

describe("MCP", () => {
  it("tools/list devolve as 4 tools com inputSchema", async () => {
    const { status, body } = await mcp("tools/list");
    expect(status).toBe(200);
    const tools = body.result.tools;
    expect(tools.map((t: any) => t.name).sort()).toEqual(["check_batch", "check_cve", "check_package", "list_ecosystems"]);
    for (const t of tools) expect(t.inputSchema.type).toBe("object");
  });

  it("list_ecosystems (grátis) funciona", async () => {
    const { body } = await mcp("tools/call", { name: "list_ecosystems", arguments: {} });
    expect(JSON.parse(body.result.content[0].text).ok).toBe(true);
  });

  it("check_cve válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "check_cve", arguments: { id: LOG4J } });
    expect(body.error.code).toBe(-32042);
  });
  it("check_package válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "check_package", arguments: { ecosystem: "npm", name: "lodash", version: "4.17.20" } });
    expect(body.error.code).toBe(-32042);
  });
  it("check_batch válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "check_batch", arguments: { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] } });
    expect(body.error.code).toBe(-32042);
    expect(seen).toEqual([]);
  });
});

describe("D1 local (Miniflare) — cache CISA KEV", () => {
  it("migração 0001 cria kev_entries e kev_meta", async () => {
    const t = await DB.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all<{ name: string }>();
    const names = t.results.map((r) => r.name);
    expect(names).toContain("kev_entries");
    expect(names).toContain("kev_meta");
  });

  it("syncCisaKev (feed simulado) grava entradas e metadados", async () => {
    routes.kev = () => jsonRes(kevFeed("2026.12.18", [LOG4J, "CVE-2024-3094"]));
    const r = await syncCisaKev(DB, true);
    expect(r).toMatchObject({ ok: true, skipped: false, catalog_version: "2026.12.18", count: 2 });
    const stats = await getKevStats(DB);
    expect(stats.kev_count).toBe(2);
    expect(stats.kev_catalog_version).toBe("2026.12.18");
    const row = await DB.prepare("SELECT product, known_ransomware_campaign_use FROM kev_entries WHERE cve_id = ?").bind(LOG4J).first<any>();
    expect(row.product).toBe("Log4j2");
    expect(row.known_ransomware_campaign_use).toBe("Known");
  });

  it("syncCisaKev com a mesma versão é ignorado (cache)", async () => {
    routes.kev = () => jsonRes(kevFeed("2026.12.18", [LOG4J, "CVE-2024-3094"]));
    const r = await syncCisaKev(DB);
    expect(r.skipped).toBe(true);
    expect((await getKevStats(DB)).kev_count).toBe(2);
  });

  it("handler scheduled (cron diário) sincroniza o KEV no D1", async () => {
    routes.kev = () => jsonRes(kevFeed("2026.12.25", [LOG4J, "CVE-2024-3094", "CVE-2023-1234"]));
    const ctrl = createScheduledController({ cron: "0 6 * * *" });
    const ctx = createExecutionContext();
    await worker.scheduled!(ctrl as ScheduledController, env as any, ctx);
    await waitOnExecutionContext(ctx);
    const stats = await getKevStats(DB);
    expect(stats.kev_catalog_version).toBe("2026.12.25");
    expect(stats.kev_count).toBe(3);
  });

  it("feed KEV com HTTP 500 -> erro controlado e cache anterior intacta", async () => {
    routes.kev = () => jsonRes({}, 500);
    await expect(syncCisaKev(DB, true)).rejects.toThrow(/Failed to fetch CISA KEV feed \(HTTP 500\)/);
    expect((await getKevStats(DB)).kev_count).toBe(3);
  });

  it("/health e /v1/ecosystems refletem o KEV em D1", async () => {
    const h: any = await (await call("/health")).json();
    expect(h.kev_count).toBe(3);
    const e: any = await (await call("/v1/ecosystems")).json();
    expect(e.kev_count).toBe(3);
  });
});

describe("OSV + EPSS + KEV simulados (fetch mock)", () => {
  const osvLog4j = {
    id: "GHSA-jfh8-c2jp-5v3q",
    aliases: [LOG4J],
    summary: "Remote code injection in Log4j",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }],
    affected: [{ package: { name: "org.apache.logging.log4j:log4j-core", ecosystem: "Maven" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.15.0" }] }] }],
  };

  it("checkCve combina OSV, EPSS e KEV em D1 -> critical/block", async () => {
    routes.osv = () => jsonRes(osvLog4j);
    routes.epss = () => jsonRes({ data: [{ cve: LOG4J, epss: "0.99999", percentile: "1.00000", date: "2026-12-25" }] });
    const r: any = await checkCve(LOG4J, DB);
    expect(r.found).toBe(true);
    expect(r.kev).toBe(true);
    expect(r.risk_level).toBe("critical");
    expect(r.verdict).toBe("block");
    expect(seen.some((u) => u.startsWith("https://api.osv.dev/"))).toBe(true);
    expect(seen.some((u) => u.startsWith("https://api.first.org/"))).toBe(true);
  });

  it("checkCve com OSV 404 e sem EPSS/KEV -> found: false limpo", async () => {
    routes.osv = () => jsonRes({ code: 5, message: "not found" }, 404);
    routes.epss = () => jsonRes({ data: [] });
    const r: any = await checkCve("CVE-1999-0001", DB);
    expect(r).toMatchObject({ ok: true, found: false, risk_level: "none", verdict: "allow" });
  });

  it("checkCve com EPSS em baixo (HTTP 500) degrada sem falhar", async () => {
    routes.osv = () => jsonRes(osvLog4j);
    routes.epss = () => jsonRes({}, 500);
    const r: any = await checkCve(LOG4J, DB);
    expect(r.found).toBe(true);
    expect(r.kev).toBe(true);
  });

  it("checkCve com timeout do OSV rejeita de forma controlada", async () => {
    routes.osv = () => { throw new DOMException("The operation was aborted", "AbortError"); };
    routes.epss = () => jsonRes({ data: [] });
    await expect(checkCve(LOG4J, DB)).rejects.toThrow(/aborted/);
  });

  it("checkPackage com OSV HTTP 500 -> erro controlado", async () => {
    routes.osv = () => jsonRes({}, 500);
    routes.epss = () => jsonRes({ data: [] });
    await expect(checkPackage("npm", "lodash", "4.17.20", DB)).rejects.toThrow(/OSV query failed with HTTP 500/);
  });

  it("checkPackage com vulnerabilidades conhecidas", async () => {
    routes.osv = () => jsonRes({ vulns: [{ id: "GHSA-p6mc-m468-83gw", aliases: ["CVE-2020-8203"], summary: "Prototype pollution in lodash" }] });
    routes.epss = () => jsonRes({ data: [{ cve: "CVE-2020-8203", epss: "0.01", percentile: "0.7", date: "2026-12-25" }] });
    const r: any = await checkPackage("npm", "lodash", "4.17.20", DB);
    expect(r.ok).toBe(true);
    expect(JSON.stringify(r)).toContain("GHSA-p6mc-m468-83gw");
  });
});
