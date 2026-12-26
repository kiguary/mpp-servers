import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { Store } from "mppx/server";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { gleifLookupByLei, gleifSearch } from "../src/lib";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;
const LEI = "5493001KJTIIGC8Y1R12";

// Nota: @cloudflare/vitest-plugin (sucessor de @cloudflare/vitest-pool-workers) já não exporta
// `fetchMock` de "cloudflare:test"; a GLEIF é simulada com vi.spyOn(globalThis, "fetch").
// Qualquer fetch não simulado falha, garantindo que nenhum teste toca a rede real.
beforeAll(() => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    throw new Error("fetch externo não simulado no teste: " + String(input instanceof Request ? input.url : input));
  });
});
afterEach(() => {
  vi.mocked(globalThis.fetch).mockClear();
});

function mockGleif(handler: (url: string) => Response | Promise<Response>) {
  vi.mocked(globalThis.fetch).mockImplementation(async (input) => {
    const url = String(input instanceof Request ? input.url : input);
    if (!url.startsWith("https://api.gleif.org/api/v1/")) throw new Error("URL inesperado: " + url);
    return handler(url);
  });
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/vnd.api+json" } });

async function expect402(path: string, amount: string) {
  const res = await call(path);
  expect(res.status).toBe(402);
  const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
  expect(header).toMatch(/^Payment /);
  expect(header).toContain('method="tempo"');
  expect(header).toContain('intent="charge"');
  expect(request.amount).toBe(amount);
  expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
  expect(globalThis.fetch).not.toHaveBeenCalled();
}

describe("rotas gratuitas", () => {
  it("GET /health -> 200", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("lei-verify");
    expect(j.paymentsConfigured).toBe(true);
  });

  it("GET /openapi.json -> 200 com contacto e x-payment-info", async () => {
    const res = await call("/openapi.json");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    for (const p of ["/v1/lei", "/v1/search"]) {
      const pay = j.paths[p].get["x-payment-info"];
      expect(pay.protocols).toContain("mpp");
      expect(pay.price).toBe("0.005");
      expect(pay.offers[0].method).toBe("tempo");
    }
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/validate (grátis) valida checksum ISO 17442", async () => {
    const ok = await call("/v1/validate?lei=" + LEI);
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as any).valid).toBe(true);
    const bad: any = await (await call("/v1/validate?lei=5493001KJTIIGC8Y1R13")).json();
    expect(bad.valid).toBe(false);
  });

  it("GET /v1/validate sem parâmetro -> 400", async () => {
    expect((await call("/v1/validate")).status).toBe(400);
  });
});

describe("HTTP 402 MPP", () => {
  it("GET /v1/lei?lei=... -> 402", () => expect402("/v1/lei?lei=" + LEI, "5000"));
  it("GET /v1/lei?bic=CGDIPTPL -> 402", () => expect402("/v1/lei?bic=CGDIPTPL", "5000"));
  it("GET /v1/lei (probe) -> 402", () => expect402("/v1/lei", "5000"));
  it("GET /v1/search?q=... -> 402", () => expect402("/v1/search?q=Jeronimo+Martins&country=PT", "5000"));
  it("GET /v1/search (probe) -> 402", () => expect402("/v1/search", "5000"));
});

describe("validação de inputs (400 sem cobrar)", () => {
  for (const p of ["/v1/lei?lei=INVALID123", "/v1/lei?lei=5493001KJTIIGC8Y1R13", "/v1/lei?bic=123"]) {
    it(`GET ${p} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
    });
  }
  for (const p of ["/v1/search?q=a", "/v1/search?q=Bloomberg&country=USA", "/v1/search?q=Bloomberg&limit=50", "/v1/search?q=Bloomberg&limit=abc"]) {
    it(`GET ${p} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
    });
  }

  it("MCP lei_lookup com LEI inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "lei_lookup", arguments: { lei: "INVALID123" } });
    expect(body.result?.isError).toBe(true);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("MCP lei_lookup sem lei nem bic -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "lei_lookup", arguments: {} });
    expect(body.result?.isError).toBe(true);
  });

  it("MCP lei_search com query curta -> erro de validação sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "lei_search", arguments: { query: "a" } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("MCP lei_search com limit fora do esquema -> erro de validação", async () => {
    const { body } = await mcp("tools/call", { name: "lei_search", arguments: { query: "Bloomberg", limit: 99 } });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
  });
});

describe("MCP", () => {
  it("tools/list devolve as 3 tools com inputSchema", async () => {
    const { status, body } = await mcp("tools/list");
    expect(status).toBe(200);
    const tools = body.result.tools;
    expect(tools.map((t: any) => t.name).sort()).toEqual(["lei_lookup", "lei_search", "lei_validate"]);
    for (const t of tools) expect(t.inputSchema.type).toBe("object");
  });

  it("lei_validate (grátis) funciona", async () => {
    const { body } = await mcp("tools/call", { name: "lei_validate", arguments: { lei: LEI } });
    expect(JSON.parse(body.result.content[0].text).valid).toBe(true);
  });

  it("lei_lookup válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "lei_lookup", arguments: { lei: LEI } });
    expect(body.error.code).toBe(-32042);
  });

  it("lei_search válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "lei_search", arguments: { query: "Jeronimo Martins", country: "PT" } });
    expect(body.error.code).toBe(-32042);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });
});

describe("D1 local (Miniflare) — store anti-replay mppx", () => {
  it("Store.d1 cria mppx_store e persiste/lê valores", async () => {
    const store = Store.d1(DB);
    await store.put("vitest:key", { hello: "lei" });
    expect(await store.get("vitest:key")).toEqual({ hello: "lei" });
    const row = await DB.prepare("SELECT key FROM mppx_store WHERE key = ?").bind("vitest:key").first<{ key: string }>();
    expect(row?.key).toBe("vitest:key");
    await store.delete("vitest:key");
    expect(await store.get("vitest:key")).toBeNull();
  });

  it("applyD1Migrations aplica migrações no D1 local", async () => {
    await applyD1Migrations(DB, [
      { name: "0001_test", queries: ["CREATE TABLE IF NOT EXISTS vitest_probe (id INTEGER PRIMARY KEY, v TEXT)"] },
    ]);
    await DB.prepare("INSERT INTO vitest_probe (v) VALUES (?)").bind("ok").run();
    expect((await DB.prepare("SELECT v FROM vitest_probe").first<{ v: string }>())?.v).toBe("ok");
  });
});

describe("GLEIF simulado (fetch mock)", () => {
  const record = {
    data: {
      id: LEI,
      attributes: {
        lei: LEI,
        entity: { legalName: { name: "Bloomberg Finance L.P." }, status: "ACTIVE", jurisdiction: "US-DE", legalAddress: { city: "New York", country: "US" } },
        registration: { status: "ISSUED" },
        bic: ["BFILUS33"],
      },
    },
  };

  it("lookup por LEI encontrado", async () => {
    mockGleif(() => json(record));
    const r = await gleifLookupByLei(LEI);
    expect(r).toMatchObject({ ok: true, found: true, queryType: "lei" });
    expect(r.entity?.legalName).toBe("Bloomberg Finance L.P.");
  });

  it("lookup por LEI com includeParents (pais 404 -> null)", async () => {
    mockGleif((url) => (url.endsWith("-parent") ? json({}, 404) : json(record)));
    const r = await gleifLookupByLei(LEI, true);
    expect(r.found).toBe(true);
    expect(r.directParent ?? null).toBeNull();
    expect(r.ultimateParent ?? null).toBeNull();
  });

  it("lookup 404 -> found: false (limpo)", async () => {
    mockGleif(() => json({ errors: [{ status: "404" }] }, 404));
    expect(await gleifLookupByLei(LEI)).toMatchObject({ ok: true, found: false, entity: null });
  });

  it("lookup HTTP 500 -> erro controlado 'GLEIF upstream error'", async () => {
    mockGleif(() => json({}, 500));
    await expect(gleifLookupByLei(LEI)).rejects.toThrow(/GLEIF upstream error: HTTP 500/);
  });

  it("timeout/falha de rede -> rejeita (sem bloquear)", async () => {
    mockGleif(() => Promise.reject(new DOMException("The operation was aborted", "AbortError")));
    await expect(gleifLookupByLei(LEI)).rejects.toThrow(/aborted/);
  });

  it("pesquisa devolve resultados mapeados", async () => {
    mockGleif(() => json({ data: [record.data], meta: { pagination: { total: 1 } } }));
    const r = await gleifSearch("Bloomberg", "US", 5);
    expect(r).toMatchObject({ ok: true, total: 1, count: 1, country: "US" });
    expect(r.results[0].lei).toBe(LEI);
  });

  it("pesquisa HTTP 503 -> erro controlado", async () => {
    mockGleif(() => json({}, 503));
    await expect(gleifSearch("Bloomberg")).rejects.toThrow(/GLEIF upstream error: HTTP 503/);
  });
});
